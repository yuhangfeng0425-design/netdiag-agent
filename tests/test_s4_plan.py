"""S4.1-A synthetic inputs only. No live inventory, sockets or commands."""
import ast
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
import builtins
import io
import os
import socket
import subprocess

import pytest

from scripts import s4_plan as p


TAG = "Abc012XYZ789"
BOOT = "12345678-1234-1234-1234-123456789abc"
HOST = p.NamespaceId(4, 100)
CLEAR = p.Conflicts((), (), (), ())
C, S = p.Role.CLIENT, p.Role.SERVER
L1, L2, L3 = p.Link.L1, p.Link.L2, p.Link.L3
PAIR, SERVER, CLIENT = p.Removal.PAIR, p.Removal.SERVER_NS, p.Removal.CLIENT_NS
# Hand-written truth. Neither the topology nor the journal comes from the planner.
ENDPOINTS = (
    p.Endpoint(L1, C, "nd4-Abc012XYZ789-c1", "c1Abc012XYZ789", "192.0.2.0/30", "192.0.2.1", 41001),
    p.Endpoint(L1, S, "nd4-Abc012XYZ789-s1", "s1Abc012XYZ789", "192.0.2.0/30", "192.0.2.2", 42001),
    p.Endpoint(L2, C, "nd4-Abc012XYZ789-c2", "c2Abc012XYZ789", "192.0.2.4/30", "192.0.2.5", 41002),
    p.Endpoint(L2, S, "nd4-Abc012XYZ789-s2", "s2Abc012XYZ789", "192.0.2.4/30", "192.0.2.6", 42002),
    p.Endpoint(L3, C, "nd4-Abc012XYZ789-c3", "c3Abc012XYZ789", "192.0.2.8/30", "192.0.2.9", 41003),
    p.Endpoint(L3, S, "nd4-Abc012XYZ789-s3", "s3Abc012XYZ789", "192.0.2.8/30", "192.0.2.10", 42003),
)
ORDER = (
    ("CREATE_NS", C), ("CREATE_NS", S), ("CREATE_PAIR", C), ("MOVE_PEER", S),
    ("ADD_IPV4", C), ("ADD_IPV4", S), ("SET_UP", C), ("SET_UP", S),
    ("ADD_NEIGHBOR", C), ("ADD_NEIGHBOR", S),
)
STEPS = tuple(p.Step(link, p.Operation[op], role)
              for link in (L1, L2, L3) for op, role in ORDER)
NS = tuple(p.NamespaceId(4, i) for i in (111, 222, 333, 444, 555, 666))
GONE = tuple(p.View(ep.namespace, p.Presence.ABSENT, None, (), ()) for ep in ENDPOINTS)


def pair_at(offset: int, moved: bool) -> p.Pair:
    # Migration deliberately renumbers the server end to the same numerical
    # index as the client, now in a different namespace.
    client = NS[offset]
    server = NS[offset + 1] if moved else client
    index = 2 if moved else 3
    a = p.Veth(ENDPOINTS[offset].interface, client, 2, f"02:ab:00:00:00:0{offset}", server, index)
    b = p.Veth(ENDPOINTS[offset+1].interface, server, index, f"02:cd:00:00:00:0{offset}", client, 2)
    return p.Pair(a, b)


def fixture_at(n: int) -> tuple[p.Journal, p.Snapshot]:
    receipts = []
    views = list(GONE)
    for pos in range(n):
        base = (pos // 10) * 2
        stage = pos % 10
        if stage < 2:
            i = base + stage
            views[i] = p.View(ENDPOINTS[i].namespace, p.Presence.PRESENT, NS[i], (), ())
            proof = NS[i]
        else:
            proof = pair_at(base, stage >= 3)
            if stage == 2:
                views[base] = replace(views[base], interfaces=(proof.client, proof.server))
            else:
                views[base] = replace(views[base], interfaces=(proof.client,))
                views[base+1] = replace(views[base+1], interfaces=(proof.server,))
        receipts.append(p.Entry(STEPS[pos], p.Outcome.CONFIRMED, proof))
    return (p.Journal(TAG, BOOT, HOST, tuple(receipts)),
            p.Snapshot(BOOT, HOST, CLEAR, tuple(views)))


def change(snapshot: p.Snapshot, i: int, **kwargs: object) -> p.Snapshot:
    views = list(snapshot.views)
    views[i] = replace(views[i], **kwargs)
    return replace(snapshot, views=tuple(views))


def test_exact_endpoints_and_dependencies():
    plan = p.plan_topology(TAG, CLEAR)
    assert plan.endpoints == ENDPOINTS
    assert len({e.namespace for e in plan.endpoints}) == 6
    assert len({e.interface for e in plan.endpoints}) == 6
    assert all(len(e.interface.encode("ascii")) == 14 for e in plan.endpoints)
    assert tuple(a.step for a in plan.actions) == STEPS
    assert tuple(a.after for a in plan.actions) == (None,) + STEPS[:-1]
    expected = {8: p.PeerMac(L1, S), 9: p.PeerMac(L1, C), 18: p.PeerMac(L2, S),
                19: p.PeerMac(L2, C), 28: p.PeerMac(L3, S), 29: p.PeerMac(L3, C)}
    assert {i: a.peer_mac for i, a in enumerate(plan.actions) if a.peer_mac} == expected
    assert p.plan_topology(TAG, p.Conflicts(("unrelated",), (), (), ("other",))) == plan


@pytest.mark.parametrize("tag", ("a"*12, "0"*12, "Z"*12, TAG))
def test_accepted_tags(tag):
    assert p.plan_topology(tag, CLEAR).endpoints[5].interface == "s3" + tag


@pytest.mark.parametrize("tag", ("", "0"*11, "0"*13, "a"*2048,
                                *("a"*11 + c for c in "_-/\\. ;:$\n\t\x00\rµα１字")))
def test_bad_tag(tag):
    with pytest.raises(ValueError, match="tag"):
        p.plan_topology(tag, CLEAR)
    j, s = fixture_at(0)
    with pytest.raises(ValueError, match="tag"):
        p.plan_rollback(replace(j, tag=tag), s)


@pytest.mark.parametrize("field,name", (
    ("run_entries", ENDPOINTS[1].namespace), ("config_entries", ENDPOINTS[2].namespace),
    ("dangling", ENDPOINTS[5].namespace), ("host_interfaces", ENDPOINTS[0].interface),
))
def test_conflicts(field, name):
    conflict = replace(CLEAR, **{field: (name,)})
    with pytest.raises(ValueError, match="conflict"):
        p.plan_topology(TAG, conflict)
    j, s = fixture_at(30)
    result = p.plan_rollback(j, replace(s, conflicts=conflict))
    assert len(result.actions) == 6
    assert result.blocked[0].checks == (p.Check.NAME_CONFLICT,)


def test_run_directory_collision_is_global():
    conflict = replace(CLEAR, dangling=("nd4.Abc012XYZ789",))
    with pytest.raises(ValueError, match="conflict"):
        p.plan_topology(TAG, conflict)
    j, s = fixture_at(30)
    result = p.plan_rollback(j, replace(s, conflicts=conflict))
    assert not result.actions
    assert [b.checks for b in result.blocked] == [(p.Check.NAME_CONFLICT,)] * 3


def test_strict_types_limits_and_no_arbitrary_targets():
    class Alias(str):
        pass

    for invalid in (Alias(TAG), b"0123456789ab", 1, None, True):
        with pytest.raises(TypeError):
            p.plan_topology(invalid, CLEAR)
    for names in (["a"], ("x", "x"), ("../etc",), ("x"*256,), (False,), ("a",)*4097):
        with pytest.raises((TypeError, ValueError)):
            p.plan_topology(TAG, replace(CLEAR, run_entries=names))
    with pytest.raises(ValueError):
        p.plan_topology(TAG, replace(CLEAR, host_interfaces=("x"*16,)))
    for field in ("command", "host", "address", "device", "port", "actions"):
        with pytest.raises(TypeError):
            p.plan_topology(TAG, CLEAR, **{field: "invalid"})
        with pytest.raises(TypeError):
            p.plan_rollback(*fixture_at(1), **{field: "invalid"})


def test_frozen_and_deterministic():
    plan = p.plan_topology(TAG, CLEAR)
    j, s = fixture_at(30)
    cleanup = p.plan_rollback(j, s)
    assert p.plan_topology(TAG, CLEAR) == plan
    assert p.plan_rollback(j, s) == cleanup
    assert p.plan_rollback(j, replace(s, views=s.views[::-1])) == cleanup
    for obj, field in ((plan, "actions"), (plan.endpoints[0], "address"),
                       (plan.actions[0].step, "link"), (plan.actions[9].peer_mac, "role"),
                       (j.entries[2], "receipt"), (cleanup, "blocked"),
                       (cleanup.actions[0], "expected"), (cleanup.actions[0].expected.client, "mac"),
                       (cleanup.actions[0].initial[1].identity, "device")):
        assert not hasattr(obj, "__dict__")
        with pytest.raises(FrozenInstanceError):
            setattr(obj, field, None)
    with pytest.raises(TypeError):
        cleanup.actions[0].initial[0].interfaces[0] = None


# Independent removal thresholds. Configuration actions disappear with the pair.
REMOVALS = (
    (23, L3, PAIR), (22, L3, SERVER), (21, L3, CLIENT),
    (13, L2, PAIR), (12, L2, SERVER), (11, L2, CLIENT),
    (3, L1, PAIR), (2, L1, SERVER), (1, L1, CLIENT),
)


def targets(plan: p.CleanupPlan) -> list[tuple[p.Link, p.Removal]]:
    return [(a.link, a.target) for a in plan.actions]


@pytest.mark.parametrize("n", range(31))
def test_every_successful_prefix(n):
    j, s = fixture_at(n)
    result = p.plan_rollback(j, s)
    assert (result.tag, result.boot_id, result.host) == (TAG, BOOT, HOST)
    assert not result.blocked and not result.already_absent
    assert targets(result) == [(link, target) for count, link, target in REMOVALS if count <= n]
    for action in result.actions:
        base = (L1, L2, L3).index(action.link) * 2
        assert action.initial == s.views[base:base+2]
        if action.target is PAIR:
            assert action.expected == pair_at(base, n >= base*5 + 4)
            assert action.require_absent == ()
        else:
            assert action.expected == NS[base + (action.target is SERVER)]
            local = n - base*5
            deps = (PAIR,) if local >= 3 else ()
            if action.target is CLIENT and local >= 2:
                deps += (SERVER,)
            assert action.require_absent == deps


@pytest.mark.parametrize("n", range(30))
def test_interruption_before_receipt_even_if_object_is_visible(n):
    j, before = fixture_at(n)
    _, after = fixture_at(n + 1)
    intent = p.Entry(STEPS[n], p.Outcome.INTENT, None)
    pending = replace(j, entries=j.entries + (intent,))
    for snapshot in (before, after):
        result = p.plan_rollback(pending, snapshot)
        blocked, = result.blocked
        assert blocked.link is STEPS[n].link and blocked.registered.intent == STEPS[n]
        assert p.Check.CREATION_RECEIPT in blocked.checks
        assert targets(result) == [(link, target) for count, link, target in REMOVALS
                                   if count <= n and link != STEPS[n].link]
        assert result == p.plan_rollback(pending, snapshot)


def test_absence_is_explicit_and_cleanup_is_idempotent():
    j, s = fixture_at(30)
    gone = replace(s, views=GONE, absent_pairs=tuple(pair_at(i, True) for i in (0, 2, 4)))
    result = p.plan_rollback(j, gone)
    assert not result.actions and not result.blocked
    assert result.already_absent == tuple((link, target) for _, link, target in REMOVALS)
    assert p.plan_rollback(j, gone) == result
    assert p.plan_rollback(*fixture_at(0)).already_absent == ()
    # Pair and server namespace gone, client still present and empty.
    rest = replace(gone, views=(replace(s.views[0], interfaces=()),) + GONE[1:])
    last, = p.plan_rollback(j, rest).actions
    assert last.expected == NS[0] and last.require_absent == (PAIR, SERVER)
    empty, _ = fixture_at(0)
    assert not p.plan_rollback(empty, s).actions
    assert len(p.plan_rollback(empty, s).blocked) == 3


def test_empty_views_alone_do_not_confirm_pair_removal():
    j, s = fixture_at(30)
    empty = change(change(s, 2, interfaces=()), 3, interfaces=())
    assert_middle_blocked(p.plan_rollback(j, empty), p.Check.BOTH_VETH_ENDPOINTS)


def test_pair_absence_must_match_last_registration_and_observations():
    j, s = fixture_at(30)
    pair = pair_at(2, True)
    for proofs in ((pair, pair), (pair_at(2, False),), (None,), [pair]):
        with pytest.raises((TypeError, ValueError)):
            p.plan_rollback(j, replace(s, absent_pairs=proofs))
    conflict = replace(s, absent_pairs=(pair,))
    result = p.plan_rollback(j, conflict)
    assert_middle_blocked(result, p.Check.BOTH_VETH_ENDPOINTS)
    assert result.blocked[0].registered == p.Registered((NS[2], NS[3]), pair, None)
    confirmed = change(change(conflict, 2, interfaces=()), 3, interfaces=())
    plan = p.plan_rollback(j, confirmed)
    assert not plan.blocked and plan.already_absent == ((L2, PAIR),)
    assert targets(plan)[3:5] == [(L2, SERVER), (L2, CLIENT)]
    assert plan.actions[3].require_absent == (PAIR,)


def assert_middle_blocked(result: p.CleanupPlan, check: p.Check) -> None:
    block, = result.blocked
    assert block.link is L2 and check in block.checks
    assert targets(result) == [(link, target) for _, link, target in REMOVALS if link is not L2]


@pytest.mark.parametrize("hazard", list(p.Hazard))
def test_foreign_dependencies_protect_both_parents(hazard):
    j, s = fixture_at(30)
    for i in (2, 3):
        result = p.plan_rollback(j, change(s, i, hazards=(hazard,)))
        assert_middle_blocked(result, p.Check.DEPENDENCIES)
        assert hazard in result.blocked[0].observed[i-2].hazards


def test_reused_names_and_unknown_observations():
    j, s = fixture_at(30)
    for identity in (p.NamespaceId(4, 999), p.NamespaceId(5, 333), HOST):
        reused = change(s, 2, identity=identity, interfaces=())
        assert_middle_blocked(p.plan_rollback(j, reused), p.Check.NAMESPACE_IDENTITY)
    unknown = change(s, 2, presence=p.Presence.UNKNOWN, identity=None, interfaces=())
    assert_middle_blocked(p.plan_rollback(j, unknown), p.Check.NAMESPACE_IDENTITY)
    for stale in (replace(s, boot_id="a"+BOOT[1:]), replace(s, host=p.NamespaceId(5, 100))):
        result = p.plan_rollback(j, stale)
        assert not result.actions
        assert all(p.Check.BOOT_AND_HOST in b.checks for b in result.blocked)


def test_missing_extra_and_changed_veth():
    j, s = fixture_at(30)
    v, = s.views[2].interfaces
    other = replace(v, name="foreign", ifindex=9)
    for devices in ((), (v, other), (replace(v, name="different"),),
                    (replace(v, mac="02:ff:ff:ff:ff:ff"),), (replace(v, ifindex=8),),
                    (replace(v, iflink=7),), (replace(v, peer_namespace=HOST),)):
        result = p.plan_rollback(j, change(s, 2, interfaces=devices))
        assert_middle_blocked(result, p.Check.BOTH_VETH_ENDPOINTS)
    # No parent deletion on finding a foreign interface before pair creation.
    j, s = fixture_at(2)
    foreign = replace(other, namespace=NS[0])
    result = p.plan_rollback(j, change(s, 0, interfaces=(foreign,)))
    assert not result.actions and result.blocked[0].link is L1


def test_migration_is_not_inferred_from_names():
    pre, before = fixture_at(3)
    post, after = fixture_at(4)
    for j, s in ((pre, after), (post, before)):
        result = p.plan_rollback(j, s)
        assert not result.actions
        assert result.blocked[0].checks == (p.Check.BOTH_VETH_ENDPOINTS,)
    reversed_pair = change(before, 0, interfaces=before.views[0].interfaces[::-1])
    assert p.plan_rollback(pre, reversed_pair).actions[0].expected == pair_at(0, False)


def test_cross_link_reference_protects_both_links():
    j, s = fixture_at(30)
    v, = s.views[0].interfaces
    cross = change(s, 0, interfaces=(replace(v, peer_namespace=NS[2]),))
    result = p.plan_rollback(j, cross)
    assert {b.link for b in result.blocked} == {L1, L2}
    assert targets(result) == [(L3, PAIR), (L3, SERVER), (L3, CLIENT)]


def test_corrupt_receipts_rejected_as_a_whole():
    j, s = fixture_at(5)
    a, b, c, d, e = j.entries
    moved = d.receipt
    old = c.receipt
    for entries in (
        (b,), (a, a), (a, c), (a, replace(b, receipt=NS[0])), (replace(a, receipt=HOST),),
        (replace(a, receipt=None),), (replace(a, outcome="confirmed"),),
        (replace(a, step=replace(a.step, operation="shell")),),
        (replace(a, step=replace(a.step, link=1)),), (replace(a, step=replace(a.step, role="c")),),
        (replace(a, outcome=p.Outcome.INTENT),),
        (replace(a, outcome=p.Outcome.INTENT, receipt=None), b),
        (a, b, replace(c, receipt=moved)), (a, b, c, replace(d, receipt=old)),
        (a, b, c, d, replace(e, receipt=old)), (a, b, c, d, replace(e, receipt=None)),
        (replace(a, receipt=p.NamespaceId(True, 1)),), (replace(a, receipt=p.NamespaceId(1, 0)),),
        (replace(a, receipt=p.NamespaceId(1, 2**64)),), (a,)*31, [a],
    ):
        with pytest.raises((TypeError, ValueError)):
            p.plan_rollback(replace(j, entries=entries), s)
    for bad in (replace(moved.client, mac="02:11:22:33:44:55"),
                replace(moved.client, peer_namespace=NS[0]), replace(moved.client, iflink=4),
                replace(moved.client, name="another"), replace(moved.client, ifindex=False),
                replace(moved.client, mac="ff:ff:ff:ff:ff:ff")):
        corrupt = replace(d, receipt=replace(moved, client=bad))
        with pytest.raises((TypeError, ValueError)):
            p.plan_rollback(replace(j, entries=(a, b, c, corrupt)), s)


def test_incomplete_or_contradictory_snapshots_rejected():
    j, s = fixture_at(30)
    v, = s.views[0].interfaces
    for bad in (
        None, replace(s, views=s.views[:-1]), replace(s, views=list(s.views)),
        replace(s, boot_id="invalid"), replace(s, host=p.NamespaceId(0, 1)),
        replace(s, conflicts=None), change(s, 0, hazards=("clear",)),
        change(s, 0, hazards=[p.Hazard.HOLDER]), change(s, 0, interfaces=[v]),
        change(s, 0, hazards=(p.Hazard.HOLDER,)*2),
        change(s, 0, identity=None), change(s, 0, name=ENDPOINTS[1].namespace),
        change(s, 0, name="wrong"), change(s, 0, presence=True),
        change(s, 0, presence=p.Presence.ABSENT), change(s, 0, presence=p.Presence.UNKNOWN),
        change(s, 0, identity=NS[1], interfaces=()), change(s, 0, interfaces=(v, v)),
        change(s, 0, interfaces=(v, replace(v, name="other"))),
        change(s, 0, interfaces=(replace(v, namespace=NS[1]),)),
        change(s, 0, interfaces=(replace(v, mac="00:00:00:00:00:00"),)),
    ):
        with pytest.raises((TypeError, ValueError)):
            p.plan_rollback(j, bad)
    with pytest.raises(TypeError):
        p.plan_rollback(None, s)


def test_offline_dependency_boundary():
    tree = ast.parse(Path(p.__file__).read_text(encoding="utf-8"))
    imports = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            imports.add(node.module)
        elif isinstance(node, ast.Import):
            imports.update(name.name for name in node.names)
        if isinstance(node, ast.Name):
            assert node.id not in {"exec", "eval", "__import__", "open", "compile"}
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            assert node.value not in {"ip", "tc", "sudo"}
            assert "/proc" not in node.value and "/run" not in node.value
    assert imports <= {"dataclasses", "enum", "re"}


def test_no_side_effects(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("planner attempted I/O")

    j, s = fixture_at(30)
    with monkeypatch.context() as guard:
        for module, names in (
            (builtins, ("open",)), (io, ("open",)),
            (os, ("system", "popen", "open", "stat", "listdir", "readlink", "execve", "kill")),
            (socket, ("socket", "getaddrinfo", "create_connection")),
            (subprocess, ("Popen", "run", "call", "check_output", "check_call")),
        ):
            for name in names:
                guard.setattr(module, name, forbidden)
        p.plan_topology(TAG, CLEAR)
        p.plan_rollback(j, s)
        p.plan_rollback(j, change(s, 0, hazards=(p.Hazard.UNKNOWN_REFERENCES,)))
        with pytest.raises(ValueError):
            p.plan_topology("!", CLEAR)
