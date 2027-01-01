"""Score a report.json against the planted bugs: python evals/score.py vulnscan-out/report.json"""

import json
import sys
from pathlib import Path


def score(report: dict, expected: dict) -> dict:
    confirmed = [f["candidate"] for f in report["findings"]
                 if f["verdict"] and f["verdict"]["verdict"] == "confirmed"]

    def hits(entry):
        """Confirmed claims of the planted kind on the planted lines."""
        low, high = entry["lines"]
        return [c for c in confirmed
                if c["file"] == entry["file"] and low <= c["line"] <= high
                and (c.get("cwe") in entry.get("cwes", ())
                     or any(word in f"{c['attack_class']} {c['title']}".lower()
                            for word in entry["keywords"]))]

    found = [e["name"] for e in expected["vulnerable"] if hits(e)]
    false_positives = [e["name"] for e in expected["safe"] if hits(e)]
    return {
        # Of the planted bugs, the share found; of planted-or-decoy claims, the share that are real.
        "recall": round(len(found) / len(expected["vulnerable"]), 2),
        "precision": round(len(found) / (len(found) + len(false_positives)), 2)
        if found or false_positives else None,
        "found": found,
        "missed": [e["name"] for e in expected["vulnerable"] if not hits(e)],
        "false_positives": false_positives,
        # Anything else confirmed: read these by hand, they may be real.
        "unplanned": [f"{c['file']}:{c['line']} {c['title']}" for c in confirmed
                      if not any(c in hits(e) for e in expected["vulnerable"] + expected["safe"])],
    }


if __name__ == "__main__":
    expected = json.loads(Path(__file__).with_name("expected.json").read_text(encoding="utf-8"))
    # Say the encoding: Windows would otherwise guess one that cannot read model output.
    report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    print(json.dumps(score(report, expected), indent=2))
