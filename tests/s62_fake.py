"""Offline only. Select a fact using the tool-delivered alias, never supply the count."""
import json
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root), str(root / "tests")]
from app.worker import main
from s53_provider import Fake, call, message


def choose(outputs, wire, n):
    if n == 1:
        return call("get_flow_stats", {"flow_id": None, "limit": 1}, "flow")
    ref = outputs[0]["data"]["rows"][0]["summary"]
    return message(json.dumps(dict(facts=[dict(metric="packets", evidence_id=ref)],
                                   possible_causes=[], recommendations=[])))


if __name__ == "__main__":
    main(Fake(choose))
