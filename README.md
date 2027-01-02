# vulnscan

A multi-agent vulnerability scanner for source repositories that runs on Claude or OpenAI
models. The design
follows the harness Cloudflare describes in
[Project Glasswing: what Mythos showed us](https://blog.cloudflare.com/cyber-frontier-models/):
many narrow agents in parallel, adversarial validation, and reachability tracing.
The post publishes no code or prompts, so those here are original. Also drawn on:

- [Okta: hunting vulnerabilities using frontier models](https://sec.okta.com/articles/2026/09/hunting-vulnerabilities-using-frontier-models/):
  operator hints, per-step transcripts, severity tied to real deployment, human review.
- [Unit 42: AI software security risks](https://unit42.paloaltonetworks.com/ai-software-security-risks/):
  chaining findings into attack paths.
- [Chainguard's harness](https://www.chainguard.dev/unchained/how-chainguards-frontier-ai-harness-keeps-your-code-safe):
  replaying proofs in an isolated sandbox.
- [docs/threat-intel-vulnerability-scanners.md](docs/threat-intel-vulnerability-scanners.md):
  which weakness classes attackers exploited in 2026 and what published work says makes
  scanners like this one find more. It is the reason for the pattern scan, the class
  ranking and the grounding check below.

## Pipeline

| Stage | What it does |
|---|---|
| Pattern scan | Lists risky calls and entry points with regular expressions. No model, no cost |
| Recon | Maps the repository and writes hunt tasks (one attack class plus one scope) |
| Hunt | One agent per task, run in parallel, with a guide for its class and the pattern-scan leads |
| Ground | Drops claims that cite code that is not there, and corrects drifted paths and line numbers |
| Validate | A second agent tries to disprove each finding; it cannot add findings |
| Dedupe | Groups findings that one fix would resolve |
| Trace | Decides whether outside input can reach each confirmed finding |
| Reproduce | With `--sandbox`, runs a proof of concept in an offline container |
| Gapfill and variants | Queues under-covered areas and look-alikes for the next round. Later rounds give every other task to the rest of the plan and share the others between one look-alike hunt per confirmed weakness class and hunters' suggestions; a suggestion that names lines already hunted for that class is dropped |
| Chain | Combines confirmed findings into attack paths |
| Report | `report.md` for people, `report.json` with everything including rejections, `report.sarif` for code-scanning tools |

## What it looks for first

`vulnscan/weaknesses.py` holds 22 weakness classes, each with its CWE ids and a short hunting
guide. They are ranked by how many vulnerabilities of the class were added to
[CISA's Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
in the 12 months to 31 December 2026: missing or bypassed authentication (58), memory
corruption (36, C-family and other native code only), command injection (35), code
injection (30), path traversal (27), missing authorization (26), unsafe deserialization (18),
server-side request forgery (16), SQL injection (14), and so on. Reconnaissance is told to
cover the most exploited classes that fit the code first, and the report says how often each
confirmed finding's class is exploited. Refresh the numbers with:

```bash
python scripts/kev_counts.py
```

The pattern scan gives recall a floor that does not depend on a model noticing a file. Every
match that reconnaissance leaves out becomes a hunt task of its own, and up to a third of the
first round is kept for those tasks. Matches are leads, not findings: most are safe code, and
the scan cannot see a missing check. It covers Python, JavaScript and TypeScript, Java and
Kotlin, PHP, Ruby, Go, C and C++, C#, Rust and PowerShell, and skips test files. Lines that
look like embedded secrets are listed by location only: the pattern scan does not copy their
text into prompts, though an agent that opens the file still sees it. Files saved as UTF-16,
which older Windows tools do with some scripts, are not scanned; `--dry-run` lists them as
binary. Save them as UTF-8 first.

The report's Coverage section says how many code files the agents opened and lists the ones
nobody opened. Code that was not opened was not reviewed; raise `--max-tasks` to reach more.

## API keys

vulnscan uses Claude unless you pass `--provider openai`. You need access only for the one
you use.

### Claude (default)

Use one of these two.

**Sign in with your browser.** This creates no key to store. It needs the
[`ant` CLI](https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart):

```bash
ant auth login
```

**Or use an API key.** Create one at
<https://platform.claude.com/keys/api-keys>, then set it in the terminal you will run
vulnscan from.

macOS and Linux (run this, paste the key, press Enter; it is not shown or saved in your
shell history):

```bash
read -rs ANTHROPIC_API_KEY && export ANTHROPIC_API_KEY
```

Windows PowerShell:

```powershell
$env:ANTHROPIC_API_KEY = [System.Net.NetworkCredential]::new('', (Read-Host -AsSecureString)).Password
```

Some Windows consoles cut off text pasted at a hidden prompt. This prints how many
characters were stored, not the key. If it is far shorter than your key, run the command
again and paste with a right-click instead of Ctrl+V:

```powershell
$env:ANTHROPIC_API_KEY.Length
```

A key set this way takes priority over the browser sign-in. API usage is billed to your
Claude Console account.

### OpenAI (`--provider openai`)

Create a key at <https://platform.openai.com/api-keys>, then set it the same way.

macOS and Linux:

```bash
read -rs OPENAI_API_KEY && export OPENAI_API_KEY
```

Windows PowerShell:

```powershell
$env:OPENAI_API_KEY = [System.Net.NetworkCredential]::new('', (Read-Host -AsSecureString)).Password
```

Check it the same way, with `$env:OPENAI_API_KEY.Length`.

### Keeping keys

- A variable set as above lasts until you close that terminal, so run vulnscan in the same
  one. To keep it on macOS or Linux, add an `export NAME=value` line to `~/.zshrc` or
  `~/.bashrc`. On Windows, set it as above and then run
  `[Environment]::SetEnvironmentVariable('NAME', $env:NAME, 'User')` with the variable's
  name in both places. Either way the key is stored in plain text under your account.
- vulnscan reads environment variables, not `.env` files.
- Never commit a key or paste one into a chat or an issue. If one leaks, revoke it on the
  page where you created it.
- Your keys are not passed into `--sandbox` containers.

## Use

Requires Python 3.11+.

```bash
pip install -e .
```

On Windows, install into a virtual environment with a short path. The dependencies have very
long file names, and installing into the default location can fail with
`OSError: [Errno 2] No such file or directory` at Windows' 260-character limit. In
PowerShell, from the vuln-scanner folder:

```powershell
python -m venv "$HOME\vs"
```

```powershell
& "$HOME\vs\Scripts\python.exe" -m pip install -e .
```

Then run vulnscan as `& "$HOME\vs\Scripts\vulnscan.exe"` wherever this README says
`vulnscan`. So far vulnscan has only been tested on Linux.

After pulling a new version, run the install command again in case the dependencies changed.

Then give it access to a model provider: see [API keys](#api-keys).

See which files would be sent to the API and what the pattern scan finds, without calling it:

```bash
vulnscan path/to/repo --dry-run
```

Run a small first scan:

```bash
vulnscan path/to/repo --rounds 1 --max-tasks 5
```

Tell the agents what only you know. Severity depends on how the code is deployed, and
past bugs are good leads:

```bash
vulnscan path/to/repo --context notes.md
```

Each agent's transcript is saved under `vulnscan-out/sessions/` so you can check why it
reached a conclusion. These files contain your source code; `--no-sessions` turns them off.

`vulnscan-out/report.sarif` holds the confirmed findings in SARIF 2.1.0. To show them as
code-scanning alerts on GitHub, upload it from a workflow with
`github/codeql-action/upload-sarif`.

## Choosing a provider

| `--provider` | Default model | Cheaper to try |
|---|---|---|
| `anthropic` (default) | `claude-opus-5-6` | `--model claude-sonnet-5-6` |
| `openai` | `gpt-6.3-astra` | `--model gpt-6.2-sol` |

```bash
vulnscan path/to/repo --provider openai --rounds 1 --max-tasks 5
```

Every other option works with both. One scan uses one provider, so `--validator-model` must
be from the same one. `--effort` sets reasoning effort on either.

The prompts were written for Claude and have not been tuned for OpenAI. Compare the two
with the [eval](#measure-it) before relying on either.

### Before using OpenAI for this

OpenAI runs automated
[cybersecurity safeguards](https://developers.openai.com/api/docs/guides/safety-checks/cybersecurity).
Its guide says flagged access can be temporarily limited, that defensive work is sometimes
flagged, and that without a per-user `safety_identifier` a limit can cover your **whole
organization**. The guide names OpenAI's cyber models and does not say whether ordinary
models are covered.

- If others depend on your organization's API access, read the guide first. It also
  describes Trusted Access for Cyber, a reviewed access program.
- `--safety-identifier ID` sends an ID for the person running the scan. Use an opaque one,
  not a name or email address.
- A `cyber_policy` error stops the whole scan rather than retrying other agents.

## Reproducing findings

With `--sandbox`, an agent writes a script for each confirmed finding and runs it in a
container. A finding is marked **reproduced** only if the harness itself sees that:

1. the script succeeds on every replay (`--replays`, default 3), each in a fresh container;
2. it fails once the cited source file is emptied, so a script that never needed that file
   is thrown out;
3. a separate judge agent agrees it exercises the target instead of faking the effect.

These checks have limits. Emptying a file shows that the script needs the file, not that it
needs the flaw, and code in a hostile repository can read the success marker and print it.
The judge is a model and can be wrong, so read the script before you rely on a result. A
control run that hits the time or memory limit is marked **inconclusive**.

Needs Docker and a local image with `sh` in it. The default has only Python:

```bash
docker pull python:3.13-slim
```

```bash
vulnscan path/to/repo --sandbox
```

The sandbox is offline, so dependencies must already be in the image. Build one that has
them and pass `--sandbox-image`. Files under vendored or build directories are not copied
in.

Each container has no network, no capabilities, an unprivileged user, a read-only
filesystem, and limits on memory, processes, time and output. It still shares the host
kernel: for code you do not trust, add `--sandbox-runtime runsc`
([gVisor](https://gvisor.dev)) or run the whole scan in a disposable VM.

Findings that could not be reproduced stay in the report, ranked below reproduced ones.
Some real flaws cannot be shown in an offline container.

Exit status: `0` nothing confirmed, `1` confirmed findings, `2` error, `3` nothing
confirmed but some agents failed, `130` interrupted.

## Before you run it

- **Source code is sent to the provider you choose.** Files with names that usually mean secrets
  (`.env`, keys, state files, credential files) are withheld. Secrets hard-coded in source,
  or kept under other names, are sent. For OpenAI, vulnscan asks for responses not to be
  stored (`store: false`); your organization's retention settings still apply.
- **Not every file is read.** Binary files, files over 1 MB, and dependency and build
  directories (`vendor`, `node_modules`, `build`, `dist`, `target`) are skipped. The report
  lists them under "Files not scanned".
- **It costs money, with no spend cap.** `--max-tasks` limits hunt tasks only. Validator,
  tracer and reproducer calls grow with the number of findings. The report shows token
  usage.
- **Nothing is executed unless you pass `--sandbox`.** Then model-written scripts run the
  target's code in containers on your machine.
- **Results need review.** An empty report does not mean the code is safe.
- Only scan code you are authorized to test.
- With Claude, requests opt in to the API's server-side refusal fallback, so another Claude
  model may answer a request the chosen model declines. There is no fallback with OpenAI.

## Measure it

`evals/vulnshop` is a small app with eight planted bugs and eight safe look-alikes, one pair
for each of SQL injection, command injection, path traversal, unsafe deserialization, code
injection, server-side request forgery, predictable tokens and missing authentication. The
tests exploit every planted bug and show that every look-alike resists the same input. Run
the scan after changing prompts or models; the score reports recall and precision:

```bash
vulnscan evals/vulnshop
```

```bash
python evals/score.py vulnscan-out/report.json
```

The score also lists which look-alikes a hunt was aimed at. A look-alike that no hunt
examined says nothing about precision, so raise `--max-tasks` until that list is complete.

Two runs have been scored, both with `claude-opus-5-6` at the default settings on
2027-01-01, before and after a change that stops later rounds repeating earlier hunts:

| | Before | After |
|---|---|---|
| Planted bugs confirmed | 8 of 8 | 8 of 8 |
| Planned look-alike hunts that never ran | 5 | 0 |
| Look-alikes wrongly confirmed | 0 | 0 |
| Findings that repeated another | 15 of 35 | 4 of 26 |
| Distinct confirmed findings | 12 | 16 |
| Tokens written by the model | 87,666 | 84,389 |

Each column is a single run, so small differences between them may be chance.

## Not built yet

- Generating fixes and checking that the proof fails against them
- Building the sandbox image from the target automatically
- Cross-repository tracing with a symbol index
- Resuming an interrupted scan
- Dependency inventory (SBOM) and known-vulnerable version checks
- Fuzzing, which the AI Cyber Challenge systems paired with model reasoning
- A score to rely on: one run on one small Python app is not a measurement of other code,
  and the OpenAI provider has not been scored at all

## Develop

```bash
pip install -e '.[dev]'
```

```bash
pytest
```
