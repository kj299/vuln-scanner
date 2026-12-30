import json
import runpy
from pathlib import Path

EVALS = Path(__file__).parent.parent / "evals"


def test_score_separates_hits_misses_and_false_positives():
    score = runpy.run_path(str(EVALS / "score.py"))["score"]
    expected = json.loads((EVALS / "expected.json").read_text())

    def finding(line, verdict="confirmed"):
        return {"candidate": {"file": "app.py", "line": line, "title": "t"},
                "verdict": {"verdict": verdict}}

    sql, decoy = expected["vulnerable"][0]["lines"][0], expected["safe"][0]["lines"][0]
    result = score({"findings": [finding(sql), finding(decoy), finding(999),
                                 finding(expected["vulnerable"][1]["lines"][0], "rejected")]}, expected)
    assert result["found"] == ["SQL injection"]
    assert result["missed"] == ["command injection", "path traversal"]
    assert result["false_positives"] == ["parameterized query"]
    assert result["unplanned"] == ["app.py:999 t"]
