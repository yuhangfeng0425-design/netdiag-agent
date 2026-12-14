"""Test-only in-memory kernel and storage. Never installed or imported by the CLI."""
from dataclasses import replace

from scripts import s4_lab as lab
from scripts import s4_plan as p

TAG = "Abc012XYZ789"
BOOT = "12345678-1234-1234-1234-123456789abc"
HOST = p.NamespaceId(4, 100)
VERSION = "d" * 64
BASELINE = "b" * 64


class Memory:
    controller = VERSION
    tag = TAG
    data = b""

    def __init__(self):
        self.writes = []

    def load(self):
        return lab.restore(self.data, self.tag, self.controller)

    def save(self, book):
        raw = lab.encode(book)
        lab.need(lab.restore(raw, self.tag, self.controller) == book)
        self.data = raw
        self.writes.append(book)


class Simulation:
    """Model the observed state separately from durable receipts."""

    def __init__(self):
        self.names = {}
        self.pairs = {}
        self.hazards = {}
        self.commands = []
        self.observations = 0
        self.closed = False
        self.faults = {}  # command ordinal -> (status, applied)
        self.hook = lambda book, live: live

    def start(self, tag, d):
        return p.Journal(tag, BOOT, HOST, ()), BASELINE

    def close(self):
        self.closed = True

    def observe(self, book, d):
        self.observations += 1
        views = []
        for ep in book.plan.endpoints:
            ns = self.names.get(ep.namespace)
            interfaces = tuple(v for pair in self.pairs.values() for v in (pair.client, pair.server)
                               if v.namespace == ns)
            views.append(p.View(ep.namespace, lab.PRESENT if ns else lab.ABSENT, ns, interfaces,
                                self.hazards.get(ep.namespace, ())))
        gone = tuple(book.pair(k) for k in p.Link if book.pair(k) and k not in self.pairs)
        snap = p.Snapshot(BOOT, HOST, lab.CLEAR, tuple(views))
        return self.hook(book, lab.Observation(snap, BASELINE, gone))

    def mutate(self, book, d):
        argv = lab.mutation_argv(book)
        self.commands.append(argv)
        status, apply = self.faults.get(len(self.commands), ("exit:0", True))
        if apply:
            if book.phase == "setup":
                self.create(book)
            else:
                delete = book.deletes[-1]
                a, b = lab.endpoints(book.plan, delete.link)
                if delete.target is lab.PAIR:
                    del self.pairs[delete.link]
                else:
                    assert delete.link not in self.pairs
                    del self.names[(a if delete.target is lab.CLIENT else b).namespace]
        return lab.Result(status)

    def create(self, book):
        step = book.journal.entries[-1].step
        a, b = lab.endpoints(book.plan, step.link)
        i = step.link.value
        if step.operation is lab.OP.CREATE_NS:
            ep = a if step.role is lab.C else b
            self.names[ep.namespace] = p.NamespaceId(4, 200 + 2 * i + int(ep == b))
        elif step.operation in (lab.OP.CREATE_PAIR, lab.OP.MOVE_PEER):
            moved = step.operation is lab.OP.MOVE_PEER
            x, y = self.names[a.namespace], self.names[(b if moved else a).namespace]
            peer = 7 if moved else 3
            self.pairs[step.link] = p.Pair(
                p.Veth(a.interface, x, 2, f"02:00:00:00:0{i}:01", y, peer),
                p.Veth(b.interface, y, peer, f"02:00:00:00:0{i}:02", x, 2))
        else:
            assert self.pairs[step.link].server.namespace == self.names[b.namespace]


def built():
    """Synthetic state after 30 successful steps, before cleanup."""
    store, kernel = Memory(), Simulation()
    d = lab.budget(30)
    journal, digest = kernel.start(TAG, d)
    book = lab.Ledger("a" * 32, VERSION, digest, journal)
    store.save(book)
    lab.Lifecycle(store, kernel)._build(book, d)
    return store, kernel
