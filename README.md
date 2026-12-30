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

## Pipeline

| Stage | What it does |
|---|---|
| Recon | Maps the repository and writes hunt tasks (one attack class plus one scope) |
| Hunt | One agent per task, run in parallel |
| Validate | A second agent tries to disprove each finding; it cannot add findings |
| Dedupe | Groups findings that one fix would resolve |
| Trace | Decides whether outside input can reach each confirmed finding |
| Gapfill and variants | Queues under-covered areas and look-alikes for the next round |
| Chain | Combines confirmed findings into attack paths |
| Report | `report.md` for people, `report.json` with everything including rejections |

## Use

Requires Python 3.11+.

```bash
pip install -e .
```

```bash
export ANTHROPIC_API_KEY=...   # or: ant auth login
```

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

Exit status: `0` nothing confirmed, `1` confirmed findings, `2` error, `3` nothing
confirmed but some agents failed, `130` interrupted.

## Before you run it

- **Source code is sent to the Claude API.** Files that look like secret stores (`.env`,
  keys, state files) are withheld, but secrets hard-coded in source are not detected.
- **It costs money.** A scan makes many long model calls; there is no spend cap beyond
  `--max-tasks`, `--rounds` and `--max-turns`. The report shows token usage.
- **Nothing in the target is executed.** Proofs of concept are written, not run.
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

- Reproducing each finding in an isolated sandbox with no network or credentials, and
  reporting only what replays, as
  [Chainguard's harness](https://www.chainguard.dev/unchained/how-chainguards-frontier-ai-harness-keeps-your-code-safe) does
- Generating fixes and checking that the exploit fails against them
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
