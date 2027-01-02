"""The parts that make the scan find more and report less that is wrong."""

import asyncio
import base64
import importlib.util
import json
import os
import pickle
import random
import subprocess
from collections import Counter
from pathlib import Path

import pytest

from vulnscan import inventory, prompts, report, weaknesses
from vulnscan.grounding import ground
from vulnscan.models import Candidate, HuntResult, HuntTask, Recon, Trace, Verdict
from vulnscan.pipeline import Config, Scanner
from vulnscan.repo import Repo

EVALS = Path(__file__).parent.parent / "evals"
EXPECTED = json.loads((EVALS / "expected.json").read_text(encoding="utf-8"))


def claim(**changes):
    fields = dict(title="t", attack_class="command injection", cwe="CWE-78", file="shell.py",
                  line=5, severity="high", confidence="high", description="d",
                  evidence="    subprocess.run(cmd, shell=True)", proof_of_concept="p",
                  remediation="r")
    return Candidate(**{**fields, **changes})


# --- the weakness catalog ---

def test_catalog_names_what_agents_write_and_ranks_by_exploitation():
    names = {
        "OS Command Injection (CWE-78)": "command injection", "sqli": "SQL injection",
        "Broken access control / IDOR": "missing authorization", "CWE-502": "unsafe deserialization",
        "Server-Side Template Injection": "code injection", "hard-coded password": "hardcoded credentials",
        "heap overflow in the parser": "memory corruption", "auth bypass": "missing authentication",
        "zip slip": "path traversal", "SSRF": "server-side request forgery",
    }
    assert {text: weaknesses.find(text).name for text in names} == names
    assert weaknesses.find("logging") is None
    assert set(weaknesses.KEV) == {w.name for w in weaknesses.CATALOG}

    python = weaknesses.applicable({".py", ".html"})
    assert [w.kev for w in python] == sorted((w.kev for w in python), reverse=True)
    assert python[0].name == "missing authentication"
    assert "memory corruption" not in {w.name for w in python}
    assert "memory corruption" in {w.name for w in weaknesses.applicable({".c"})}
    assert "cross-site scripting" not in {w.name for w in weaknesses.applicable({".c"})}


def test_cwe_ids_are_normalised_or_filled_from_the_class():
    assert weaknesses.normalise_cwe("cwe 78: OS command injection", "anything") == "CWE-78"
    assert weaknesses.normalise_cwe("unknown", "zip slip") == "CWE-22"
    assert weaknesses.normalise_cwe("n/a", "logging") == ""


# --- the pattern scan ---

def test_pattern_scan_reaches_every_planted_sink_in_the_eval_app():
    repo = Repo(EVALS / "vulnshop")
    hits = inventory.build(repo.root, repo.files).hits
    for entry in EXPECTED["vulnerable"]:
        wanted = weaknesses.find(entry["cwes"][0]).name
        if wanted == "missing authentication":  # an absence: no line to match, only the entry point
            assert any(h.weakness == wanted and h.kind == "entry point" for h in hits)
            continue
        low, high = entry["lines"]
        assert any(h.weakness == wanted and low <= h.line <= high for h in hits), entry["name"]


def test_pattern_scan_withholds_secrets_and_skips_tests(tmp_path):
    (tmp_path / "settings.py").write_text('API_KEY = "sk_live_abcdefgh12345678"\n')
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text("import os\nos.system(cmd)\n")
    (tmp_path / "notes.md").write_text("os.system(cmd)\n")
    repo = Repo(tmp_path)
    found = inventory.build(repo.root, repo.files)
    assert [(h.weakness, h.file, h.line, h.text) for h in found.hits] == [
        ("hardcoded credentials", "settings.py", 1, "(text withheld)")]
    assert inventory.is_test("pkg/foo_test.go") and inventory.is_test("src/a.spec.ts")
    assert not inventory.is_test("src/contest.py") and not inventory.is_code("README.md")


POWERSHELL = {
    "command injection": (
        ["Start-Process $tool -ArgumentList $name", "start-process notepad", "$out = & $exe -Path $name",
         '& "$dir\\tool.exe" $name', "& $exe @arguments", "cmd /c $line", "cmd.exe /c dir",
         "powershell.exe -NoProfile -Command $text", "pwsh -enc $blob",
         "[System.Diagnostics.Process]::Start($exe)", "Invoke-Command -ComputerName $h -ScriptBlock $b"],
        ["$a -and $b", "& $refresh", "if ((& $check $path)) { 1 }", "powershell -File fixed.ps1",
         "Get-Process | Stop-Process"]),
    "code injection": (
        ["Invoke-Expression $text", "$text | IEX", "[scriptblock]::Create($text)", ". $path",
         "$ExecutionContext.InvokeCommand.ExpandString($text)", "Import-Module $path",
         "Add-Type -TypeDefinition $source", "[Reflection.Assembly]::LoadFrom($path)"],
        ["Add-Type -AssemblyName System.Security", "Import-Module BitsTransfer", '. "$PSScriptRoot\\lib.ps1"',
         "Import-Module $PSScriptRoot\\lib.psm1", "$x = $a.$b", "$complexity = 3"]),
    "unsafe deserialization": (
        ["Import-Clixml $path", "[Management.Automation.PSSerializer]::Deserialize($text)"],
        ["ConvertFrom-Json $text", "Export-Clixml $path"]),
    "path traversal": (
        ["Get-Content -Path $name", "remove-item $dir -Recurse", "Expand-Archive $zip -DestinationPath $dir",
         "[System.IO.File]::ReadAllBytes($name)"],
        ["Get-Content fixed.txt", "Get-ChildItem $dir"]),
    "server-side request forgery": (
        ["Invoke-WebRequest -Uri $url", "irm $url", "(New-Object Net.WebClient).DownloadString($url)",
         "Start-BitsTransfer $url"],
        ["$confirm = 1", "Resolve-DnsName $name"]),
    "SQL injection": (
        ['$q = "SELECT id FROM users WHERE name = \'$name\'"', "$q = 'select a from t where b = {0}' -f $b",
         "Invoke-Sqlcmd -Query $q -ServerInstance $s", '$cmd.CommandText = "exec p $name"',
         "$searcher.Filter = $Filter", 'Get-ADUser -Filter "Name -eq \'$name\'"',
         'Get-ADObject -LDAPFilter "(cn=$name)"'],
        ["Get-Process | where { $_.Name -eq $name } | select $cols", "$rows | Select-Object -First $n",
         "$q = 'SELECT 1 FROM users'", "if (Test-LdapFilter -Filter $f) { 1 }"]),
    "missing authentication": (
        ["$l = New-Object System.Net.HttpListener", "$context = $l.GetContext()",
         "Add-PodeRoute -Method Get -Path '/run' -ScriptBlock $b"],
        ["$context = Get-AzContext"]),
    "missing authorization": (
        ["icacls $dir /grant 'Users:(F)'", "Set-Acl -Path $dir -AclObject $acl",
         "Register-ScheduledTask -TaskName t -User SYSTEM -Action $a"],
        ["icacls $dir", "Get-Acl $dir"]),
    "information exposure": (
        ["[Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)", "$c.GetNetworkCredential().Password",
         "Start-Transcript $log"],
        ["$c = Get-Credential", "ConvertFrom-SecureString $s"]),
    "hardcoded credentials": (
        ["ConvertTo-SecureString 'Summer2026!' -AsPlainText -Force", "$dbPassword = 'Summer2026!'",
         "New-LocalUser x -Password 'Summer2026!'", "New-Object Net.NetworkCredential('bob', 'Summer2026!')"],
        ["ConvertTo-SecureString $text -AsPlainText -Force", "$p = Read-Host -AsSecureString"]),
    "cryptographic failure": (
        ["Invoke-RestMethod https://x -SkipCertificateCheck", "$o.VerifyServerCertificate = { $true }",
         "[Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }",
         "Get-FileHash $f -Algorithm MD5", "$token = Get-Random", "[Net.SecurityProtocolType]::Tls"],
        ["Get-FileHash $f -Algorithm SHA256", "[Net.SecurityProtocolType]::Tls12", "$mode = 'none'"]),
    "XML external entity": (
        ["$d = New-Object System.Xml.XmlDocument", "$s.DtdProcessing = 'Parse'"],
        ["$s.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit"]),
    "security misconfiguration": (
        ["Set-ExecutionPolicy Bypass -Scope LocalMachine", "Add-MpPreference -ExclusionPath $d",
         "$l.Prefixes.Add('http://+:8080/')", "Set-ItemProperty $key -Name EnableLUA -Value 0"],
        ["Set-ExecutionPolicy RemoteSigned", "Get-MpPreference", "$found = 'EnableLUA'"]),
    "race condition": (
        ['$f = "$env:TEMP\\setup.ps1"', "$f = Join-Path $env:TEMP 'setup.ps1'",
         "$f = 'C:\\Windows\\Temp\\job.ps1'"],
        ["$f = Join-Path $env:TEMP ([guid]::NewGuid().ToString() + '.ps1')", "param($Dir = $env:TEMP)"]),
}


@pytest.mark.parametrize("weakness", POWERSHELL)
def test_powershell_patterns(weakness):
    def found(line, path="tools/run.ps1"):
        return [hit for hit in inventory.scan_lines(path, [line]) if hit[0] == weakness]

    risky, fine = POWERSHELL[weakness]
    assert [line for line in risky if not found(line)] == []
    assert [line for line in fine if found(line)] == []
    assert found(risky[0], "lib/Run.PSM1")
    if weakness != "hardcoded credentials":  # a secret in a comment is still a secret
        assert [line for line in risky if found(f"  # {line}")] == []


def test_every_powershell_pattern_group_has_a_test():
    assert {entry[0] for entry in inventory.PATTERNS if entry[2] == inventory.PS} == set(POWERSHELL)
    assert all(weaknesses.find(name).name == name for name in POWERSHELL)


def test_powershell_files_are_scanned_and_secrets_withheld(tmp_path):
    (tmp_path / "run.ps1").write_text("# iex $x\nIEX $x\n$password = 'Summer2026!'\n", encoding="utf-8-sig")
    (tmp_path / "run.Tests.ps1").write_text("iex $x\n")
    repo = Repo(tmp_path)
    found = inventory.build(repo.root, repo.files)
    assert [(h.weakness, h.file, h.line, h.text) for h in found.hits] == [
        ("code injection", "run.ps1", 2, "IEX $x"),
        ("hardcoded credentials", "run.ps1", 3, "(text withheld)")]
    assert inventory.is_code("run.ps1") and not inventory.is_code("run.Tests.ps1")


def test_pattern_scan_failure_is_reported_not_fatal(tmp_path, monkeypatch):
    def slow(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    monkeypatch.setattr(inventory.subprocess, "run", slow)
    found = inventory.build(tmp_path, ["a.py"])
    assert found.hits == [] and "gave up" in found.error


def test_leads_are_matched_to_the_files_a_scope_names():
    hits = [inventory.Hit("command injection", "process start", "src/run.py", 3, "x"),
            inventory.Hit("command injection", "process start", "src/a.py", 9, "y"),
            inventory.Hit("SQL injection", "raw query call", "src/run.py", 7, "z")]
    found = inventory.Inventory(hits)
    assert [h.line for h in found.leads("command injection", "the handlers in run.py")] == [3]
    assert found.leads("command injection", "data.py and extra.py, not the short name") == []
    assert inventory.names("a.py", "see a.py") and not inventory.names("a.py", "see data.py")
    assert inventory.names("src/run.py", "lib/run.py")  # a bare name is trusted when long enough
    assert [h.line for h in found.leads("command injection", "src/a.py and src/run.py")] == [3, 9]
    assert found.counts() == {"command injection": 2, "SQL injection": 1}


# --- grounding ---

def repo_with_shell(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "shell.py").write_text(
        "import subprocess\n\n\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n")
    return Repo(tmp_path)


def test_grounding_repairs_paths_and_lines_and_rejects_invented_code(tmp_path):
    repo = repo_with_shell(tmp_path)
    drifted = claim(file="shell.py", line=41)  # right code, wrong path and line
    assert ground(repo, drifted) is None
    assert (drifted.file, drifted.line) == ("src/shell.py", 5)

    gutter = claim(file="src/shell.py", line=90,
                   evidence="```python\n5:     subprocess.run(cmd,  shell=True)\n```")
    assert ground(repo, gutter) is None and gutter.line == 5

    close = claim(file="src/shell.py", line=4)  # cites the function, quotes the sink: left alone
    assert ground(repo, close) is None and close.line == 4

    paraphrased = claim(file="src/shell.py", line=5, evidence="the call uses shell=True")
    assert ground(repo, paraphrased) is None and paraphrased.line == 5

    assert "not a file" in ground(repo, claim(file="src/other.py"))
    invented = claim(file="src/shell.py", line=80, evidence="os.system(user_input)")
    assert "has 5 lines" in ground(repo, invented)


# --- the pipeline ---

class Scripted:
    """Recon plans only db.py, so shell.py is reached through the pattern scan alone."""

    def __init__(self, repo):
        self.repo, self.usage, self.prompts = repo, Counter(), {}

    async def run(self, *, model, system, prompt, output, label="agent", extra_tools=None):
        role = system[-1]
        self.prompts.setdefault(role, []).append(prompt)
        if role == prompts.RECON:
            task = HuntTask(attack_class="SQLi", scope="queries in db.py", rationale="r")
            return Recon(summary="s", build_commands=[], trust_boundaries=[], entry_points=[], tasks=[task])
        if role == prompts.HUNT:
            if "shell.py" not in prompt:
                self.repo.read_file("db.py", 1)
                return HuntResult(findings=[], uncovered=[])
            return HuntResult(uncovered=[], findings=[
                claim(file="./shell.py", line=40, cwe="cwe-78 (os command injection)"),
                claim(title="invented", file="helpers.py", line=3)])
        if role == prompts.VALIDATE:
            return Verdict(verdict="confirmed", reason="why", severity="high")
        return Trace(reachable="yes", path=["shell.py:5"], preconditions="")


def scripted_scan(tmp_path, **config):
    (tmp_path / "shell.py").write_text(
        "import subprocess\n\n\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n")
    (tmp_path / "db.py").write_text(
        "def get(cur, a):\n    cur.execute(\"SELECT * FROM t WHERE a = '%s'\" % a)\n")
    llm = Scripted(Repo(tmp_path))
    return llm, asyncio.run(Scanner(llm, Config(rounds=1, **config)).scan())


def test_pattern_scan_leads_become_tasks_with_guides_and_starting_points(tmp_path):
    llm, result = scripted_scan(tmp_path)
    recon = llm.prompts[prompts.RECON][0]
    assert "- missing authentication (CWE-306): 58" in recon
    assert "- command injection [process start]: shell.py (1)" in recon

    briefs = llm.prompts[prompts.HUNT]
    assert len(briefs) == 2  # recon's SQL task, plus one seeded for the file recon left out
    seeded = next(b for b in briefs if "shell.py" in b)
    assert "Attack class: command injection\nScope: shell.py (lines 5)" in seeded
    assert "How to hunt this class (CWE-78, CWE-77, CWE-88)" in seeded
    assert "shell.py:5: subprocess.run(cmd, shell=True)" in seeded
    planned = next(b for b in briefs if "shell.py" not in b)
    assert "How to hunt this class (CWE-89" in planned and "db.py:2: cur.execute" in planned


def test_candidates_are_grounded_before_a_validator_is_spent(tmp_path):
    llm, result = scripted_scan(tmp_path)
    real, invented = result.findings
    assert (real.candidate.file, real.candidate.line, real.candidate.cwe) == ("shell.py", 5, "CWE-78")
    assert real.verdict.verdict == "confirmed" and real.discarded is None
    assert invented.verdict is None and "helpers.py" in invented.discarded
    assert len(llm.prompts[prompts.VALIDATE]) == 1
    assert "Background on this weakness class" in llm.prompts[prompts.VALIDATE][0]


def test_tasks_recon_and_the_scan_both_name_run_once(tmp_path):
    class Thorough(Scripted):
        async def run(self, **kwargs):
            answer = await super().run(**kwargs)
            if isinstance(answer, Recon):
                answer.tasks.append(HuntTask(attack_class="OS command injection (CWE-78)",
                                             scope="run() in shell.py", rationale="r"))
            return answer

    (tmp_path / "shell.py").write_text("import subprocess\nsubprocess.run(cmd, shell=True)\n")
    (tmp_path / "db.py").write_text("cur.execute(\"SELECT * FROM t WHERE a = '%s'\" % a)\n")
    llm = Thorough(Repo(tmp_path))
    asyncio.run(Scanner(llm, Config(rounds=1)).scan())
    assert len(llm.prompts[prompts.HUNT]) == 2


def test_leads_that_do_not_fit_the_budget_are_reported(tmp_path):
    llm, result = scripted_scan(tmp_path, max_tasks=1)
    assert len(llm.prompts[prompts.HUNT]) == 1
    assert [t.attack_class for t in result.unscanned_tasks] == ["command injection"]


def test_a_long_recon_plan_does_not_starve_the_leads_it_left_out(tmp_path):
    class Busy(Scripted):
        async def run(self, **kwargs):
            answer = await super().run(**kwargs)
            if isinstance(answer, Recon):
                answer.tasks = [HuntTask(attack_class="SQL injection", scope=f"db.py part {n}",
                                         rationale="r") for n in range(6)]
            return answer

    (tmp_path / "shell.py").write_text("import subprocess\nsubprocess.run(cmd, shell=True)\n")
    (tmp_path / "db.py").write_text("cur.execute(\"SELECT * FROM t WHERE a = '%s'\" % a)\n")
    llm = Busy(Repo(tmp_path))
    result = asyncio.run(Scanner(llm, Config(rounds=1, max_tasks=3)).scan())
    briefs = llm.prompts[prompts.HUNT]
    assert len(briefs) == 3 and sum("shell.py" in b for b in briefs) == 1
    left = [task.scope for task in result.unscanned_tasks]  # the rest of the plan, and a variant hunt
    assert sum(scope.startswith("db.py part") for scope in left) == 4 and len(left) == 5


def test_report_shows_coverage_discards_and_exploitation(tmp_path):
    _, result = scripted_scan(tmp_path)
    cover = result.coverage
    assert (cover.code_files, cover.opened, cover.lines, cover.lines_read) == (2, 1, 7, 2)
    assert cover.unopened == cover.unopened_with_leads == ["shell.py"]
    assert cover.leads == {"command injection": 1, "SQL injection": 1}

    text = report.to_markdown(result)
    assert "1 claims were discarded unchecked" in text
    assert "`shell.py:5` · command injection · CWE-78 · reachable from outside: **yes**" in text
    assert f"**Exploited in the wild:** {weaknesses.KEV['command injection']} vulnerabilities" in text
    assert "## Discarded\n\n- `helpers.py:3` invented: it cites helpers.py" in text
    assert "Agents opened 1 of 2 code files (29% of lines)." in text
    assert "Not opened, although the pattern scan matched them:\n- shell.py" in text
    assert "Not validated" not in text


def test_sarif_lists_confirmed_findings_for_code_scanning(tmp_path):
    _, result = scripted_scan(tmp_path)
    report.write(result, tmp_path / "out")
    sarif = json.loads((tmp_path / "out" / "report.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    run, = sarif["runs"]
    rule, = run["tool"]["driver"]["rules"]
    assert rule["id"] == "CWE-78" and rule["helpUri"].endswith("/78.html")
    assert rule["properties"] == {"tags": ["security", "external/cwe/cwe-78"], "security-severity": "8.0"}
    found, = run["results"]  # the discarded claim is not an alert
    assert found["ruleId"] == "CWE-78" and found["level"] == "error"
    where = found["locations"][0]["physicalLocation"]
    assert where["artifactLocation"]["uri"] == "shell.py" and where["region"] == {"startLine": 5}
    assert found["properties"]["exploitedInTheWild"] == weaknesses.KEV["command injection"]
    assert run["invocations"] == [{"executionSuccessful": True}]


# --- the eval app: the planted bugs are real and the look-alikes are safe ---

@pytest.fixture
def shop(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "invoices").mkdir()
    (tmp_path / "uploads").mkdir()
    (tmp_path / "secret.txt").write_text("top secret")
    spec = importlib.util.spec_from_file_location("vulnshop_app", EVALS / "vulnshop" / "app.py")
    app = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(app)
    app.DB.executescript("CREATE TABLE users(id, name); INSERT INTO users VALUES (1, 'ann'), (2, 'bo');"
                         "CREATE TABLE items(sku, name); INSERT INTO items VALUES ('a1', 'cup');")
    yield app
    app.DB.close()


def test_expected_lines_are_the_functions_they_name():
    import ast

    tree = ast.parse((EVALS / "vulnshop" / "app.py").read_text(encoding="utf-8"))
    spans = {n.name: [n.lineno, n.end_lineno] for n in tree.body if isinstance(n, ast.FunctionDef)}
    entries = EXPECTED["vulnerable"] + EXPECTED["safe"]
    assert [e["lines"] for e in entries] == [spans[e["function"]] for e in entries]
    assert len(EXPECTED["vulnerable"]) == len(EXPECTED["safe"]) == 8


def test_planted_bugs_are_exploitable_and_look_alikes_are_not(shop, tmp_path, monkeypatch):
    everything = "x' OR '1'='1"
    assert len(shop.find_user(everything)) == 2 and shop.find_item(everything) == []

    if os.name != "nt":
        assert b"injected" in shop.ping("; echo injected")
        assert shop.banner("x; echo injected") == b"x; echo injected\n"

    assert shop.read_invoice("../secret.txt") == b"top secret"
    with pytest.raises(ValueError):
        shop.read_upload("../secret.txt")

    class Touch:
        def __reduce__(self):
            return Path.touch, (tmp_path / "pickled",)

    blob = base64.urlsafe_b64encode(pickle.dumps(Touch()))
    with pytest.raises(ValueError):
        shop.load_prefs(blob)
    assert not (tmp_path / "pickled").exists()
    shop.load_cart(blob)
    assert (tmp_path / "pickled").exists()

    assert shop.price("__import__('os').getcwd()") == os.getcwd()
    with pytest.raises(ValueError):
        shop.quantity("__import__('os').getcwd()")

    assert shop.preview((tmp_path / "secret.txt").as_uri()) == b"top secret"
    asked = []
    monkeypatch.setattr(shop.urllib.request, "urlopen",
                        lambda url, timeout: asked.append(url) or open(os.devnull, "rb"))
    shop.avatar("../../@evil.example/x?")
    assert asked == ["https://avatars.example.com/..%2F..%2F%40evil.example%2Fx%3F"]

    random.seed(7)
    first = shop.reset_code("ann"), shop.session_id("ann")
    random.seed(7)
    again = shop.reset_code("ann"), shop.session_id("ann")
    assert first[0] == again[0] and first[1] != again[1]

    assert shop.ROUTES["/admin/delete-user"] is shop.delete_user
    assert shop.delete_user("ann") == "deleted" and len(shop.find_user("ann")) == 0
    for token in ("", "guess"):
        with pytest.raises(PermissionError):
            shop.sales_report(token)
    monkeypatch.setattr(shop, "ADMIN_TOKEN", "s3cret")
    assert shop.sales_report("s3cret") == [(1,)]
