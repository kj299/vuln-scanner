"""Score a report.json against the planted bugs: python evals/score.py vulnscan-out/report.json"""

import json
import re
import sys
from pathlib import Path


def _aimed_at(task: dict, entry: dict) -> bool:
    """Whether a hunt task looked for the entry's kind of flaw in the entry's function."""
    kind, scope = task["attack_class"].lower(), task["scope"]
    low, high = entry["lines"]
    right_kind = (any(word in kind for word in entry["keywords"])
                  or any(cwe.lower() in kind for cwe in entry.get("cwes", ())))
    right_place = (re.search(rf"\b{re.escape(entry['function'])}\b", scope) is not None
                   or any(low <= int(n) <= high for n in re.findall(r"(?<![\w.-])\d+(?![\w.])", scope)))
    return right_kind and right_place


def score(report: dict, expected: dict) -> dict:
    confirmed = [f for f in report["findings"]
                 if f["verdict"] and f["verdict"]["verdict"] == "confirmed"]

    def hits(entry):
        """Confirmed claims of the planted kind on the planted lines."""
        low, high = entry["lines"]
        return [f for f in confirmed
                if (c := f["candidate"])["file"] == entry["file"] and low <= c["line"] <= high
                and (c.get("cwe") in entry.get("cwes", ())
                     or any(word in f"{c['attack_class']} {c['title']}".lower()
                            for word in entry["keywords"]))]

    found = [e["name"] for e in expected["vulnerable"] if hits(e)]
    false_positives = [e["name"] for e in expected["safe"] if hits(e)]
    matched = [f for e in expected["vulnerable"] + expected["safe"] for f in hits(e)]
    result = {
        # Of the planted bugs, the share found; of planted-or-decoy claims, the share that are real.
        "recall": round(len(found) / len(expected["vulnerable"]), 2),
        "precision": round(len(found) / (len(found) + len(false_positives)), 2)
        if found or false_positives else None,
        "found": found,
        "missed": [e["name"] for e in expected["vulnerable"] if not hits(e)],
        "false_positives": false_positives,
        # Anything else confirmed, repeats left out: read these by hand, they may be real.
        "unplanned": [f"{f['candidate']['file']}:{f['candidate']['line']} {f['candidate']['title']}"
                      for f in confirmed if f not in matched and not f.get("duplicate_of")],
    }
    if "scanned_tasks" in report:
        # A look-alike that no hunt was aimed at says nothing about precision.
        tested = [e["name"] for e in expected["safe"]
                  if any(_aimed_at(task, e) for task in report["scanned_tasks"])]
        result["look_alikes_tested"] = tested
        result["look_alikes_not_tested"] = [e["name"] for e in expected["safe"] if e["name"] not in tested]
    return result


if __name__ == "__main__":
    expected = json.loads(Path(__file__).with_name("expected.json").read_text(encoding="utf-8"))
    # Say the encoding: Windows would otherwise guess one that cannot read model output.
    report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    print(json.dumps(score(report, expected), indent=2))
