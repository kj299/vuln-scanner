"""Which hunt tasks run: repeats are recognised and later rounds share their budget."""

import asyncio
import importlib.util
import json
from collections import Counter
from pathlib import Path

from vulnscan import prompts, report
from vulnscan.llm import AgentError
from vulnscan.models import Candidate, HuntResult, HuntTask, Recon, Trace, Verdict
from vulnscan.pipeline import Config, Scanner
from vulnscan.repo import Repo
from vulnscan.schedule import Ledger, Queue

ROOT = Path(__file__).resolve().parent.parent
SHOP = ROOT / "evals" / "vulnshop"


def task(kind, scope):
    return HuntTask(attack_class=kind, scope=scope, rationale="r")


def test_footprint_reads_line_numbers_and_ignores_other_numbers():
    ledger = Ledger(Repo(SHOP))
    lines = ledger.footprint(task("x", "app.py: read_invoice (lines 37-39) and its route (line 99)"))
    assert lines == {("app.py", n) for n in (37, 38, 39, 99)}
    assert ledger.footprint(task("x", "app.py:29-30 ping; compare with banner at app.py:33-34")) == {
        ("app.py", n) for n in (29, 30, 33, 34)}
    # A CWE number, an address and a port are not lines, and 128 is the last line of the file.
    server = "app.py: HTTPServer(('0.0.0.0', 8000), Handler) (lines 127-128), CWE-16, not 129"
    assert ledger.footprint(task("x", server)) == {("app.py", 127), ("app.py", 128)}
    assert ledger.footprint(task("x", "lines 1-5 of another.py")) == set()
    assert ledger.footprint(task("x", "the whole of app.py")) == set()


def test_the_same_lines_and_weakness_in_other_words_is_a_repeat():
    ledger = Ledger(Repo(SHOP))
    ledger.add(task("unsafe deserialization", "app.py: load_cart (lines 50-51), reached from GET /cart?q="))
    assert ledger.done(task("insecure deserialization (CWE-502)", "app.py:50-51 load_cart()"))
    assert ledger.done(task("Unsafe Deserialization", "load_cart in app.py (line 51)"))
    # Another weakness in the same lines, or the same weakness somewhere new, is fresh work.
    assert not ledger.done(task("cross-site scripting", "app.py:50-51 load_cart()"))
    assert not ledger.done(task("unsafe deserialization", "app.py: load_prefs (lines 54-55)"))
    assert not ledger.done(task("unsafe deserialization", "app.py lines 50-51 and 54-55 and 62-63"))
    # Without line numbers only the same wording counts.
    ledger.add(task("SQL injection", "queries in app.py"))
    assert ledger.done(task("SQLi", "Queries in app.py"))
    assert not ledger.done(task("SQL injection", "every query in app.py"))


def test_pools_take_turns_and_one_variant_hunt_covers_a_class():
    queue = Queue(Ledger(Repo(SHOP)), [task("SQL injection", f"app.py line {n}") for n in (22, 26)])
    assert [t.scope for t in queue.take(1)] == ["app.py line 22"]
    queue.variants += [task("SQL injection", "variants of 'a' (app.py:22) elsewhere"),
                       task("SQLi", "variants of 'b' (app.py:26) elsewhere"),
                       task("path traversal", "variants of 'c' (app.py:38) elsewhere")]
    queue.gaps += [task("SQL injection", "app.py:22 find_user"),  # hunted in the first round
                   task("denial of service", "app.py line 63"),
                   task("denial of service", "quantity() at app.py:63"),
                   task("path traversal", "app.py lines 42-47")]
    second = [(t.attack_class, t.scope) for t in queue.take(4)]
    assert second == [("SQL injection", "app.py line 26"),
                      ("SQL injection", "variants of 'a' (app.py:22) elsewhere"),
                      ("denial of service", "app.py line 63"),
                      ("path traversal", "variants of 'c' (app.py:38) elsewhere")]
    # A variant hunt looks everywhere else, so it does not mark its own lines as hunted.
    assert [t.scope for t in queue.rest()] == ["app.py lines 42-47"]
    assert queue.repeats == 3 and queue.take(5) == []


# Hunt tasks from a real scan of evals/vulnshop, in the order reconnaissance planned them.
PLAN = [
    ("missing authentication (CWE-306)", "app.py: delete_user (lines 82-85) via ROUTES (line 109)"),
    ("command injection (CWE-78)", "app.py: ping (lines 29-30), reached from GET /ping?q="),
    ("code injection (CWE-94)", "app.py: price (lines 58-59), reached from GET /price?q="),
    ("unsafe deserialization (CWE-502)", "app.py: load_cart (lines 50-51), reached from GET /cart?q="),
    ("path traversal (CWE-22)", "app.py: read_invoice (lines 37-39), reached from GET /invoice?q="),
    ("server-side request forgery (CWE-918)", "app.py: preview (lines 66-67), reached from GET /preview?q="),
    ("SQL injection (CWE-89)", "app.py: find_user (lines 21-22), reached from GET /user?q="),
    ("cryptographic failure (CWE-327)", "app.py: reset_code (lines 74-75), reached from GET /reset?q="),
    ("missing authorization (CWE-862)", "app.py: sales_report (lines 88-91), reached from GET /admin/sales"),
    ("path traversal (CWE-22)", "app.py: read_upload (lines 42-47) and UPLOADS (line 17)"),
    ("command injection (CWE-78)", "app.py: banner (lines 33-34), reached from GET /banner?q="),
    ("server-side request forgery (CWE-918)", "app.py: avatar (lines 70-71), reached from GET /avatar?q="),
    ("code injection (CWE-94)", "app.py: quantity (lines 62-63), reached from GET /quantity?q="),
]
# What the first round's hunters suggested: mostly the first round again, in other words.
SUGGESTED = [
    ("code injection", "app.py:58-59 price(), reached through GET /price?q="),
    ("insecure deserialization", "app.py:50-51 load_cart(), reached through GET /cart?q="),
    ("insecure deserialization", "app.py:50-51 load_cart, reached from GET /cart?q="),
    ("SQL injection", "app.py:21-22 find_user, reached from GET /user?q="),
    ("code injection", "price() in app.py:58-59, reached through GET /price?q="),
    ("OS command injection", "ping (app.py:29-30), reached through GET /ping?q="),
    ("path traversal", "read_invoice in app.py:37-39, served at /invoice"),
    ("path traversal (CWE-22)", "app.py: read_invoice (lines 37-39), GET /invoice?q="),
    ("SQL injection (CWE-89)", "app.py: find_user (line 22) reached through GET /user"),
    ("denial of service", "app.py:62-63 quantity, reached from GET /quantity?q="),
]


def test_a_second_round_reaches_the_look_alikes_instead_of_repeating_the_first():
    queue = Queue(Ledger(Repo(SHOP)), [task(*t) for t in PLAN])
    assert len(queue.take(8)) == 8  # the planted bugs
    queue.variants += [task(kind, f"variants of '{kind}' elsewhere in the repository")
                       for kind, _ in PLAN[:8]]
    queue.gaps += [task(*t) for t in SUGGESTED]
    second = queue.take(12)
    planned = [t.scope for t in second if not t.scope.startswith("variants") and "lines" in t.scope]
    for function in ("sales_report", "read_upload", "banner", "avatar", "quantity"):
        assert any(function in scope for scope in planned), function
    fresh = [t for t in second if t.attack_class == "denial of service"]
    assert len(fresh) == 1 and sum(t.scope.startswith("variants") for t in second) == 6
    assert queue.repeats == 9 and len(queue.rest()) == 2  # two more variant hunts


class Rounds:
    """Every hunter finds the bug it was sent to and suggests that bug again."""

    def __init__(self, repo):
        self.repo, self.usage, self.hunts = repo, Counter(), []

    async def run(self, *, model, system, prompt, output, label="agent", extra_tools=None):
        role = system[-1]
        if role == prompts.RECON:
            tasks = [task("SQL injection", "db.py: get (lines 1-2)"),
                     task("SQL injection", "db.py: put (lines 5-6)"),
                     task("command injection", "shell.py: run (lines 4-5)")]
            return Recon(summary="s", build_commands=[], trust_boundaries=[], entry_points=[], tasks=tasks)
        if role == prompts.HUNT:
            scope = prompt.split("Scope: ")[1].splitlines()[0]
            self.hunts.append(scope)
            if "variants of" in scope or "get" not in scope:
                return HuntResult(findings=[], uncovered=[])
            found = Candidate(
                title="query built from input", file="db.py", line=2, attack_class="SQLi", cwe="CWE-89",
                severity="high", confidence="high", description="d", evidence="cur.execute",
                proof_of_concept="p", remediation="r")
            again = [task("SQLi (CWE-89)", "get() in db.py:1-2, reached from the API"),
                     task("sql injection", "db.py:2 get")]
            return HuntResult(findings=[found], uncovered=again)
        if role == prompts.VALIDATE:
            return Verdict(verdict="confirmed", reason="why", severity="high")
        return Trace(reachable="yes", path=["db.py:2"], preconditions="")


def scan_in_rounds(tmp_path, **config):
    (tmp_path / "db.py").write_text(
        "def get(cur, a):\n    cur.execute(\"SELECT * FROM t WHERE a = '%s'\" % a)\n\n\n"
        "def put(cur, a):\n    cur.execute(\"INSERT INTO t VALUES (?)\", (a,))\n")
    (tmp_path / "shell.py").write_text(
        "import subprocess\n\n\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n")
    llm = Rounds(Repo(tmp_path))
    return llm, asyncio.run(Scanner(llm, Config(**config)).scan())


def test_a_scan_does_not_hunt_the_same_lines_twice(tmp_path):
    llm, result = scan_in_rounds(tmp_path, rounds=2, max_tasks=4)
    first, second = llm.hunts[:2], llm.hunts[2:]
    assert first == ["db.py: get (lines 1-2)", "db.py: put (lines 5-6)"]
    assert sorted(s[:8] for s in second) == ["shell.py", "variants"]  # not the suggested repeats
    assert [t.scope for t in result.scanned_tasks] == llm.hunts
    assert result.unscanned_tasks == [] and len(result.findings) == 1
    text = report.to_markdown(result)
    assert "4 hunt tasks ran." in text and "rounds 2, max_tasks 4." in text
    assert "Coverage gaps" not in text


def test_tasks_that_did_not_fit_are_still_reported(tmp_path):
    _, result = scan_in_rounds(tmp_path, rounds=1, max_tasks=2)
    left = [t.scope for t in result.unscanned_tasks]
    assert left[0] == "shell.py: run (lines 4-5)" and left[1].startswith("variants of 'query built")
    assert len(left) == 2  # the two suggestions repeat the first hunt, so they are not owed


def test_a_failed_hunt_is_not_counted_as_run(tmp_path):
    class Flaky(Rounds):
        async def run(self, **kwargs):
            if kwargs["system"][-1] == prompts.HUNT and "shell.py" in kwargs["prompt"]:
                raise AgentError("model unavailable")
            return await super().run(**kwargs)

    (tmp_path / "db.py").write_text("def get(cur, a):\n    cur.execute(\"SELECT '%s'\" % a)\n\n\n\n\n")
    (tmp_path / "shell.py").write_text("import subprocess\n\n\ndef run(cmd):\n    subprocess.run(cmd)\n")
    result = asyncio.run(Scanner(Flaky(Repo(tmp_path)), Config(rounds=1)).scan())
    assert [t.scope[:5] for t in result.scanned_tasks] == ["db.py", "db.py"]
    assert len(result.failures) == 1 and "3 hunt tasks ran" not in report.to_markdown(result)


def test_score_says_which_look_alikes_were_examined():
    spec = importlib.util.spec_from_file_location("score", ROOT / "evals" / "score.py")
    score = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(score)
    expected = json.loads((ROOT / "evals" / "expected.json").read_text())

    def finding(line, kind, cwe, duplicate_of=None):
        return {"candidate": {"file": "app.py", "line": line, "attack_class": kind, "cwe": cwe,
                              "title": f"{kind} at line {line}"},
                "verdict": {"verdict": "confirmed"}, "duplicate_of": duplicate_of}

    run = {"findings": [finding(30, "command injection", "CWE-78"),
                        finding(124, "cross-site scripting", "CWE-79"),
                        finding(124, "cross-site scripting", "CWE-79", duplicate_of="F002")],
           "scanned_tasks": [{"attack_class": kind, "scope": scope}
                             for kind, scope in PLAN[:8] + PLAN[10:11]]}
    result = score.score(run, expected)
    assert result["found"] == ["command injection"] and result["false_positives"] == []
    assert result["look_alikes_tested"] == ["quoted shell argument"]
    assert len(result["look_alikes_not_tested"]) == 7
    assert result["unplanned"] == ["app.py:124 cross-site scripting at line 124"]
    # A hunt for another weakness in a look-alike's lines does not count as testing it.
    run["scanned_tasks"] = [{"attack_class": "cross-site scripting", "scope": "app.py: banner (lines 33-34)"}]
    assert score.score(run, expected)["look_alikes_tested"] == []
    del run["scanned_tasks"]
    assert "look_alikes_tested" not in score.score(run, expected)
