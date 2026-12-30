# vulnscan

A multi-agent vulnerability scanner for source repositories, built on Claude. The design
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

## Pipeline

| Stage | What it does |
|---|---|
| Recon | Maps the repository and writes hunt tasks (one attack class plus one scope) |
| Hunt | One agent per task, run in parallel |
| Validate | A second agent tries to disprove each finding; it cannot add findings |
| Dedupe | Groups findings that one fix would resolve |
| Trace | Decides whether outside input can reach each confirmed finding |
| Reproduce | With `--sandbox`, runs a proof of concept in an offline container |
| Gapfill and variants | Queues under-covered areas and look-alikes for the next round |
| Chain | Combines confirmed findings into attack paths |
| Report | `report.md` for people, `report.json` with everything including rejections |

## API keys

vulnscan runs on Claude, so **it needs Anthropic access only**. It has no OpenAI support
yet: setting an OpenAI key changes nothing about a scan.

### Anthropic (required)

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

Windows PowerShell 7.1 or later:

```powershell
$env:ANTHROPIC_API_KEY = Read-Host -MaskInput
```

A key set this way takes priority over the browser sign-in. API usage is billed to your
Claude Console account.

### OpenAI (not used by vulnscan)

Only for other tools that need it. Create a key at <https://platform.openai.com/api-keys>,
then set it the same way.

macOS and Linux:

```bash
read -rs OPENAI_API_KEY && export OPENAI_API_KEY
```

Windows PowerShell 7.1 or later:

```powershell
$env:OPENAI_API_KEY = Read-Host -MaskInput
```

### Keeping keys

- A variable set as above lasts until you close that terminal. To keep it, add an
  `export NAME=value` line to `~/.zshrc` or `~/.bashrc`. That stores the key in plain text,
  so keep the file private.
- vulnscan reads environment variables, not `.env` files.
- Never commit a key or paste one into a chat or an issue. If one leaks, revoke it on the
  page where you created it.
- Your keys are not passed into `--sandbox` containers.

## Use

Requires Python 3.11+.

```bash
pip install -e .
```

Then give it access to the Claude API: see [API keys](#api-keys).

See which files would be sent to the API, without calling it:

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

- **Source code is sent to the Claude API.** Files with names that usually mean secrets
  (`.env`, keys, state files, credential files) are withheld. Secrets hard-coded in source,
  or kept under other names, are sent.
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
- Requests opt in to the API's server-side refusal fallback, so another Claude model may
  answer a request the chosen model declines.

## Measure it

`evals/vulnshop` is a small app with three planted bugs and three safe look-alikes. Run it
after changing prompts or models:

```bash
vulnscan evals/vulnshop
```

```bash
python evals/score.py vulnscan-out/report.json
```

## Not built yet

- Generating fixes and checking that the proof fails against them
- Building the sandbox image from the target automatically
- Cross-repository tracing with a symbol index
- Resuming an interrupted scan
- SARIF output
- Dependency inventory (SBOM) and known-vulnerable version checks

## Develop

```bash
pip install -e '.[dev]'
```

```bash
pytest
```
