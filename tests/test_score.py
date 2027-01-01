import json
import os
import runpy
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
EVALS = ROOT / "evals"


def test_score_separates_hits_misses_and_false_positives():
    score = runpy.run_path(str(EVALS / "score.py"))["score"]
    expected = json.loads((EVALS / "expected.json").read_text())

    def finding(line, verdict="confirmed", kind="SQL injection"):
        return {"candidate": {"file": "app.py", "line": line, "title": "t", "attack_class": kind},
                "verdict": {"verdict": verdict}}

    sql, decoy = expected["vulnerable"][0]["lines"][0], expected["safe"][0]["lines"][0]
    result = score({"findings": [finding(sql), finding(decoy), finding(999),
                                 finding(expected["vulnerable"][1]["lines"][0], "rejected"),
                                 finding(expected["vulnerable"][2]["lines"][0], kind="logging")]},
                   expected)
    assert result["found"] == ["SQL injection"]
    assert result["missed"][:2] == ["command injection", "path traversal"] and len(result["missed"]) == 7
    assert (result["recall"], result["precision"]) == (0.12, 0.5)
    by_cwe = {"candidate": {"file": "app.py", "line": expected["vulnerable"][3]["lines"][0],
                            "title": "t", "attack_class": "unsafe object decoding", "cwe": "CWE-502"},
              "verdict": {"verdict": "confirmed"}}
    assert score({"findings": [by_cwe]}, expected)["found"] == ["unsafe deserialization"]
    assert score({"findings": []}, expected)["precision"] is None
    assert result["false_positives"] == ["parameterized query"]
    # The wrong kind of claim on a planted line is not a hit; someone has to read it.
    assert [u.split()[0] for u in result["unplanned"]] == [
        "app.py:999", f"app.py:{expected['vulnerable'][2]['lines'][0]}"]


def test_scripts_work_where_utf8_is_not_the_default(tmp_path):
    """Windows reads and writes in a legacy code page unless told otherwise."""
    env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONPATH": str(ROOT)}
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"findings": []}), encoding="utf-8")
    strict = ["-X", "warn_default_encoding", "-W", "error::EncodingWarning"]
    done = subprocess.run([sys.executable, *strict, str(ROOT / "evals/score.py"), str(report)],
                          env=env, capture_output=True)
    assert done.returncode == 0, done.stderr

    (tmp_path / "\u043f.py").write_text("x = 1\n")
    done = subprocess.run([sys.executable, "-m", "vulnscan.cli", str(tmp_path), "--dry-run"],
                          env=env, capture_output=True)
    assert done.returncode == 0, done.stderr
    assert b"\\u043f.py" in done.stdout
