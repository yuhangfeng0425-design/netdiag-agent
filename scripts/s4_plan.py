"""Offline three-link plans. No discovery, execution, or proof of ownership.

A journal is a prefix of the serial creation plan. A missing suffix means
unattempted. The last entry alone may be an intent without a receipt.
A rollback snapshot must explicitly cover all six names. ABSENT means checked
absence (including dependencies), never a failed lookup. Revalidate all guards
against fresh observations before any future deletion.
"""
from dataclasses import dataclass
from enum import Enum, auto
import re


class Link(Enum):
    L1 = 1
    L2 = 2
    L3 = 3


class Role(Enum):
    CLIENT = "c"
    SERVER = "s"


class Operation(Enum):
    CREATE_NS = auto()
    CREATE_PAIR = auto()  # both ends created in the client namespace
    MOVE_PEER = auto()    # server end moves from client to server namespace
    ADD_IPV4 = auto()
    SET_UP = auto()
    ADD_NEIGHBOR = auto()


@dataclass(frozen=True, slots=True)
class Endpoint:
    link: Link
    role: Role
    namespace: str
    interface: str
    subnet: str
    address: str
    port: int


@dataclass(frozen=True, slots=True)
class Step:
    link: Link
    operation: Operation
    role: Role


@dataclass(frozen=True, slots=True)
class PeerMac:
    """Resolve only from the verified opposite endpoint after migration."""
    link: Link
    role: Role


@dataclass(frozen=True, slots=True)
class Action:
    step: Step
    after: Step | None
    peer_mac: PeerMac | None


@dataclass(frozen=True, slots=True)
class TopologyPlan:
    tag: str
    endpoints: tuple[Endpoint, ...]
    actions: tuple[Action, ...]


@dataclass(frozen=True, slots=True)
class Conflicts:
    """Complete inventories of conflicting names, including dangling links.

    Include conflicting nd4.<tag> directories as well as namespace names.
    Exclude a verified own run directory and, on rollback, names covered by views.
    """
    run_entries: tuple[str, ...]
    config_entries: tuple[str, ...]
    dangling: tuple[str, ...]
    host_interfaces: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class NamespaceId:
    device: int
    inode: int


@dataclass(frozen=True, slots=True)
class Veth:
    """A positively identified veth. Indices are local to their namespaces."""
    name: str
    namespace: NamespaceId
    ifindex: int
    mac: str
    peer_namespace: NamespaceId
    iflink: int


@dataclass(frozen=True, slots=True)
class Pair:
    client: Veth
    server: Veth


class Outcome(Enum):
    INTENT = auto()
    CONFIRMED = auto()


@dataclass(frozen=True, slots=True)
class Entry:
    step: Step
    outcome: Outcome
    # After MOVE_PEER and all subsequent operations, record the current pair.
    receipt: NamespaceId | Pair | None


@dataclass(frozen=True, slots=True)
class Journal:
    tag: str
    boot_id: str
    host: NamespaceId
    entries: tuple[Entry, ...]


class Presence(Enum):
    ABSENT = auto()
    PRESENT = auto()
    UNKNOWN = auto()


class Hazard(Enum):
    HOLDER = auto()
    UNKNOWN_REFERENCES = auto()
    FOREIGN_INTERFACE = auto()
    UNEXPECTED_DEPENDENCY = auto()
    INCOMPLETE_INSPECTION = auto()


@dataclass(frozen=True, slots=True)
class View:
    """Enumerate all veths. Exclude only verified baseline loopback.

    Any other device, unexplained child state, alias, unverified peer, holder
    or incomplete dependency check must be reported as a hazard.
    """
    name: str
    presence: Presence
    identity: NamespaceId | None
    interfaces: tuple[Veth, ...]
    hazards: tuple[Hazard, ...]


@dataclass(frozen=True, slots=True)
class Snapshot:
    boot_id: str
    host: NamespaceId
    conflicts: Conflicts
    views: tuple[View, ...]
    # Positive checks for both ends of an exact, last-registered pair.
    # Empty interface inventories alone never establish pair removal.
    absent_pairs: tuple[Pair, ...] = ()


class Removal(Enum):
    PAIR = auto()
    SERVER_NS = auto()
    CLIENT_NS = auto()


@dataclass(frozen=True, slots=True)
class Delete:
    """Conditional action. Recheck boot/host, identities and all dependencies.

    For PAIR recheck both complete views. For NS, also require both ends
    gone, no foreign dependencies, and an empty target at execution time.
    The recorded views describe the initial snapshot, before any removals.
    """
    link: Link
    target: Removal
    expected: Pair | NamespaceId
    initial: tuple[View, View]
    require_absent: tuple[Removal, ...]


class Check(Enum):
    BOOT_AND_HOST = auto()
    CREATION_RECEIPT = auto()
    NAME_CONFLICT = auto()
    NAMESPACE_IDENTITY = auto()
    DEPENDENCIES = auto()
    BOTH_VETH_ENDPOINTS = auto()


@dataclass(frozen=True, slots=True)
class Registered:
    namespaces: tuple[NamespaceId, ...]  # client then server, if created
    pair: Pair | None
    intent: Step | None


@dataclass(frozen=True, slots=True)
class Blocked:
    link: Link
    checks: tuple[Check, ...]
    registered: Registered
    observed: tuple[View, View]


@dataclass(frozen=True, slots=True)
class CleanupPlan:
    tag: str
    boot_id: str
    host: NamespaceId
    actions: tuple[Delete, ...]
    blocked: tuple[Blocked, ...]
    already_absent: tuple[tuple[Link, Removal], ...]


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def _exact(value: object, cls: type) -> None:
    if type(value) is not cls:
        raise TypeError(f"expected {cls.__name__}")


def _items(values: tuple, cls: type, maximum: int) -> None:
    _exact(values, tuple)
    _require(len(values) <= maximum, "collection too large")
    for item in values:
        _exact(item, cls)


def _names(values: tuple[str, ...], maximum: int) -> None:
    _items(values, str, 4096)
    for name in values:
        _require(0 < len(name) <= maximum and name not in (".", "..")
                 and re.fullmatch(r"[a-zA-Z0-9_.-]+", name) is not None, "invalid name")
    _require(len(set(values)) == len(values), "duplicate name")


def _conflicts(snapshot: Conflicts) -> frozenset[str]:
    _exact(snapshot, Conflicts)
    for names in (snapshot.run_entries, snapshot.config_entries, snapshot.dangling):
        _names(names, 255)
    _names(snapshot.host_interfaces, 15)
    return frozenset((*snapshot.run_entries, *snapshot.config_entries,
                      *snapshot.dangling, *snapshot.host_interfaces))


def _topology(tag: str) -> TopologyPlan:
    _exact(tag, str)
    _require(len(tag) == 12 and tag.isascii() and tag.isalnum(), "invalid tag")
    endpoints: list[Endpoint] = []
    actions: list[Action] = []
    c, s = Role.CLIENT, Role.SERVER
    op = Operation
    order = ((op.CREATE_NS, c), (op.CREATE_NS, s), (op.CREATE_PAIR, c), (op.MOVE_PEER, s),
             (op.ADD_IPV4, c), (op.ADD_IPV4, s), (op.SET_UP, c), (op.SET_UP, s),
             (op.ADD_NEIGHBOR, c), (op.ADD_NEIGHBOR, s))
    for link in Link:
        i = link.value
        base = 4 * (i - 1)
        for role, offset, port in ((c, 1, 41000), (s, 2, 42000)):
            suffix = f"{role.value}{i}"
            endpoints.append(Endpoint(link, role, f"nd4-{tag}-{suffix}", suffix + tag,
                                      f"192.0.2.{base}/30", f"192.0.2.{base + offset}", port + i))
        for operation, role in order:
            mac = None
            if operation is op.ADD_NEIGHBOR:
                mac = PeerMac(link, s if role is c else c)
            actions.append(Action(Step(link, operation, role), actions[-1].step if actions else None, mac))
    _names(tuple(ep.namespace for ep in endpoints), 255)
    _names(tuple(ep.interface for ep in endpoints), 15)
    return TopologyPlan(tag, tuple(endpoints), tuple(actions))


def plan_topology(tag: str, snapshot: Conflicts) -> TopologyPlan:
    """Reject any conflict before returning the complete serial plan."""
    plan = _topology(tag)
    occupied = _conflicts(snapshot)
    _require(f"nd4.{tag}" not in occupied, "run directory conflict")
    for ep in plan.endpoints:
        _require(ep.namespace not in occupied and ep.interface not in occupied, "name conflict")
    return plan


def _namespace(ns: NamespaceId) -> None:
    _exact(ns, NamespaceId)
    for number in (ns.device, ns.inode):
        _exact(number, int)
        _require(0 < number < 2**64, "invalid namespace identity")


def _environment(boot: str, host: NamespaceId) -> None:
    _exact(boot, str)
    _require(re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot) is not None
             and boot != "00000000-0000-0000-0000-000000000000", "invalid boot ID")
    _namespace(host)


def _veth(v: Veth) -> None:
    _exact(v, Veth)
    _names((v.name,), 15)
    _namespace(v.namespace)
    _namespace(v.peer_namespace)
    for index in (v.ifindex, v.iflink):
        _exact(index, int)
        _require(1 < index < 2**31, "invalid veth index")
    _exact(v.mac, str)
    _require(re.fullmatch(r"[0-9a-f][02468ace](?::[0-9a-f]{2}){5}", v.mac) is not None
             and v.mac != "00:00:00:00:00:00", "invalid unicast MAC")


def _pair(pair: Pair, endpoints: tuple[Endpoint, Endpoint],
          client_ns: NamespaceId, server_ns: NamespaceId) -> None:
    _exact(pair, Pair)
    a, b = pair.client, pair.server
    _veth(a)
    _veth(b)
    _require((a.name, b.name) == (endpoints[0].interface, endpoints[1].interface)
             and (a.namespace, b.namespace) == (client_ns, server_ns)
             and (a.peer_namespace, b.peer_namespace) == (server_ns, client_ns)
             and (a.iflink, b.iflink) == (b.ifindex, a.ifindex)
             and (client_ns != server_ns or a.ifindex != b.ifindex)
             and a.mac != b.mac, "inconsistent veth receipt")


def _replay(journal: Journal, plan: TopologyPlan) -> dict[Link, Registered]:
    """Validate a gap-free prefix, including the transition across migration."""
    _environment(journal.boot_id, journal.host)
    _items(journal.entries, Entry, len(plan.actions))
    seen = {journal.host}
    result = {link: Registered((), None, None) for link in Link}
    for pos, entry in enumerate(journal.entries):
        step = entry.step
        _exact(step, Step)
        _exact(step.link, Link)
        _exact(step.operation, Operation)
        _exact(step.role, Role)
        _exact(entry.outcome, Outcome)
        _require(step == plan.actions[pos].step, "out-of-order or duplicate entry")
        link = step.link
        owned = result[link]
        ns, pair = owned.namespaces, owned.pair
        proof = entry.receipt
        if entry.outcome is Outcome.INTENT:
            _require(pos == len(journal.entries) - 1 and proof is None, "invalid pending intent")
            result[link] = Registered(ns, pair, step)
            break
        if step.operation is Operation.CREATE_NS:
            if type(proof) is not NamespaceId:
                raise TypeError("namespace receipt required")
            _namespace(proof)
            _require(proof not in seen, "duplicate or host namespace")
            seen.add(proof)
            ns += (proof,)
        else:
            if type(proof) is not Pair:
                raise TypeError("pair receipt required")
            offset = (link.value - 1) * 2
            endpoints = (plan.endpoints[offset], plan.endpoints[offset + 1])
            creating = step.operation is Operation.CREATE_PAIR
            _pair(proof, endpoints, ns[0], ns[0] if creating else ns[1])
            if step.operation is Operation.MOVE_PEER:
                # The moved end can receive a new ifindex in the server namespace.
                _require(pair is not None and pair.client.ifindex == proof.client.ifindex
                         and pair.client.mac == proof.client.mac and pair.server.mac == proof.server.mac,
                         "migration identity changed")
            elif not creating:
                _require(proof == pair, "pair identity changed during setup")
            pair = proof
        result[link] = Registered(ns, pair, None)
    return result


def _views(snapshot: Snapshot, plan: TopologyPlan) -> dict[str, View]:
    _exact(snapshot, Snapshot)
    _environment(snapshot.boot_id, snapshot.host)
    _items(snapshot.views, View, len(plan.endpoints))
    by_name: dict[str, View] = {}
    seen: set[NamespaceId] = set()
    for view in snapshot.views:
        _names((view.name,), 255)
        _exact(view.presence, Presence)
        _items(view.interfaces, Veth, 64)
        _items(view.hazards, Hazard, len(Hazard))
        _require(len(set(view.hazards)) == len(view.hazards), "duplicate hazard")
        _require(view.name not in by_name, "duplicate observation")
        if view.presence is Presence.PRESENT:
            if view.identity is None:
                raise ValueError("missing namespace identity")
            _namespace(view.identity)
            _require(view.identity not in seen, "aliased namespace")
            seen.add(view.identity)
            for v in view.interfaces:
                _veth(v)
                _require(v.namespace == view.identity, "misplaced observation")
            _names(tuple(v.name for v in view.interfaces), 15)
            _require(len({v.ifindex for v in view.interfaces}) == len(view.interfaces),
                     "duplicate interface index")
        else:
            _require(view.identity is None and not view.interfaces, "unexpected observation data")
        by_name[view.name] = view
    _require(set(by_name) == {ep.namespace for ep in plan.endpoints}, "incomplete or foreign scope")
    return by_name


def _validate_absences(snapshot: Snapshot, receipts: dict[Link, Registered]) -> None:
    _items(snapshot.absent_pairs, Pair, len(Link))
    remaining = {record.pair for record in receipts.values() if record.pair is not None}
    for pair in snapshot.absent_pairs:
        _veth(pair.client)
        _veth(pair.server)
        _require(pair in remaining, "unknown or duplicate pair absence")
        remaining.remove(pair)


def _check_link(owned: Registered, views: tuple[View, View], endpoints: tuple[Endpoint, Endpoint],
                snapshot: Snapshot, conflicts: frozenset[str]) -> list[Check]:
    checks: list[Check] = []
    if owned.intent is not None:
        checks.append(Check.CREATION_RECEIPT)
    names = {ep.interface for ep in endpoints}
    if conflicts.intersection(names | {ep.namespace for ep in endpoints}):
        checks.append(Check.NAME_CONFLICT)
    for index, view in enumerate(views):
        if (view.presence is Presence.UNKNOWN or
                (view.presence is Presence.PRESENT and
                 (index >= len(owned.namespaces) or view.identity != owned.namespaces[index]))):
            checks.append(Check.NAMESPACE_IDENTITY)
            break
    if any(v.hazards for v in views):
        checks.append(Check.DEPENDENCIES)

    # A peer or former identity visible elsewhere invalidates even an apparent
    # absence here. Never delete a parent on the strength of a single endpoint.
    for other in snapshot.views:
        if other.name in (views[0].name, views[1].name):
            continue
        if other.identity in owned.namespaces or any(
            v.name in names or v.peer_namespace in owned.namespaces for v in other.interfaces
        ):
            checks.append(Check.BOTH_VETH_ENDPOINTS)
            return checks
    actual = frozenset(v for view in views for v in view.interfaces)
    if owned.pair is None or owned.pair in snapshot.absent_pairs:
        expected = set()
    else:
        expected = {owned.pair.client, owned.pair.server}
    if actual != expected:
        checks.append(Check.BOTH_VETH_ENDPOINTS)
    return checks


def plan_rollback(journal: Journal, snapshot: Snapshot) -> CleanupPlan:
    """Reject malformed inputs. Isolate unresolved observations by link.

    Both veths disappear with the pair, including addresses and neighbors.
    Namespace removal always requires a new empty-child inspection, even
    when both ends were already absent from the supplied snapshot.
    """
    _exact(journal, Journal)
    plan = _topology(journal.tag)
    receipts = _replay(journal, plan)
    by_name = _views(snapshot, plan)
    _validate_absences(snapshot, receipts)
    conflicts = _conflicts(snapshot.conflicts)
    same_host = journal.boot_id == snapshot.boot_id and journal.host == snapshot.host
    actions: list[Delete] = []
    blocked: list[Blocked] = []
    absent: list[tuple[Link, Removal]] = []
    for link in reversed(tuple(Link)):
        offset = (link.value - 1) * 2
        endpoints = (plan.endpoints[offset], plan.endpoints[offset + 1])
        views = (by_name[endpoints[0].namespace], by_name[endpoints[1].namespace])
        owned = receipts[link]
        checks = _check_link(owned, views, endpoints, snapshot, conflicts)
        if f"nd4.{plan.tag}" in conflicts and Check.NAME_CONFLICT not in checks:
            checks.append(Check.NAME_CONFLICT)
        if not same_host:
            checks.insert(0, Check.BOOT_AND_HOST)
        if checks:
            blocked.append(Blocked(link, tuple(checks), owned, views))
            continue

        prerequisites: tuple[Removal, ...] = ()
        if owned.pair is not None:
            if any(v.interfaces for v in views):
                actions.append(Delete(link, Removal.PAIR, owned.pair, views, ()))
            else:
                absent.append((link, Removal.PAIR))
            prerequisites = (Removal.PAIR,)
        for index in reversed(range(len(owned.namespaces))):
            target = Removal.SERVER_NS if index else Removal.CLIENT_NS
            if views[index].presence is Presence.ABSENT:
                absent.append((link, target))
            else:
                actions.append(Delete(link, target, owned.namespaces[index], views, prerequisites))
            prerequisites += (target,)
    return CleanupPlan(journal.tag, journal.boot_id, journal.host,
                       tuple(actions), tuple(blocked), tuple(absent))
