"""Read-only view of an already published S4 round. No receiver or replay entry point."""
from dataclasses import dataclass
import json
import time

from analyzer.active_models import Measurement, MeasurementRound, MeasurementWindow, Sampling
from analyzer.link_quality import Decision, DEFAULT_POLICY, DEFAULT_PROFILE
from scripts.s4_run import LiveSession
from scripts.s4_window import PROFILES, queue_counters

LINKS = ("L1", "L2", "L3")


@dataclass(frozen=True, slots=True)
class Configuration:
    evidence_id: str
    sampling: Sampling
    plan_sha256: str
    stage: str
    profile: str
    devices: tuple[str, str]
    before: tuple[str, str]
    after: tuple[str, str]


@dataclass(frozen=True, slots=True)
class LiveWindow:
    session: LiveSession
    publication: MeasurementRound
    window: MeasurementWindow

    def check_fresh(self, decision: Decision) -> None:
        now = time.monotonic_ns()
        if (self.session._published is not self.publication or now < decision.as_of_ns
                or any(now - x.finished_ns > decision.policy.max_age_ns for x in decision.links)):
            raise ValueError("expired")

    def evaluate(self) -> Decision:
        # evaluate authenticates the window. Also bind the actual round (not a
        # shallow replacement sharing those same windows) for journal access.
        if (type(self.session) is not LiveSession or type(self.publication) is not MeasurementRound
                or self.session._published is not self.publication
                or not any(self.window is w for w in self.publication.windows)):
            raise ValueError("publication")
        at = time.monotonic_ns()
        decision = LiveSession.evaluate(self.session, self.window, as_of_ns=at)
        if (decision.source != "live" or decision.as_of_ns != at
                or decision.profile != DEFAULT_PROFILE or decision.policy != DEFAULT_POLICY
                or decision.window_id != self.window.window_id):
            raise ValueError("decision")
        return decision

    def evidence(self, decision: Decision) -> dict[str, Measurement | Configuration]:
        """Called only for a freshly evaluated decision. Values never leave the host."""
        stage, = (s for s, w in zip("ABC", self.publication.windows, strict=True)
                  if w is self.window)
        events = [json.loads(line) for line in self.publication.journal.splitlines()]
        base, before, sample, after = [
            next_event(events, stage, name) for name in ("base", "before", "sample", "after")]
        if (base["window"] != self.window.window_id
                or sample["batches"] != [m.batch_id for m in self.window.slots]
                or len(before["queues"]) != 3 or len(after["queues"]) != 3):
            raise ValueError("configuration")
        result = {}
        for i, (link, m, item) in enumerate(zip(LINKS, self.window.slots, decision.links, strict=True)):
            if (type(m) is not Measurement or m.run_id != decision.run_id
                    or m.window_id != decision.window_id or m.link_id != link or item.link_id != link
                    or item.batch_id != m.batch_id or item.metrics is not m.summary
                    or m.queue != PROFILES[stage][i] or m.plan_sha256 != decision.plan_sha256
                    or m.sampling_sha256 != decision.sampling_sha256):
                raise ValueError("slot")
            prefix = f"{m.run_id}/{m.window_id}/{link}/{m.batch_id}/"
            if item.evidence_ids != (prefix + "summary", prefix + "config"):
                raise ValueError("binding")
            pairs = []
            for snapshot in (before, after):
                client, server = snapshot["queues"][i]
                queue_counters(client, "plain")
                queue_counters(server, m.queue)
                pairs.append((client, server))
            result[prefix + "summary"] = m
            result[prefix + "config"] = Configuration(
                prefix + "config", m.sampling, m.plan_sha256, stage, m.queue,
                (m.client.interface, m.server.interface), pairs[0], pairs[1])
        return result


def next_event(events: list[dict], stage: str, name: str) -> dict:
    event, = (e for e in events if e.get("stage") == stage and e["event"] == name)
    return event
