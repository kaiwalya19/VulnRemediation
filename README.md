# VulnRemediation

A reference implementation of an analyst-reviewed, LLM-assisted vulnerability
remediation workflow using synthetic demonstration data.

> **Important:** This is a reference/demo project, not a production security
> product. The included classifier and risk model train on synthetic data. They
> are not calibrated and must not drive production security decisions. This tool
> generates recommendations and ticket payloads; it does not execute patches.

![Workflow](docs/workflow.png)

## Workflow

| Stage | Implementation | Current behavior |
| --- | --- | --- |
| Ingest | `vulnremediation/ingest.py` | Validates a bounded JSON scanner export |
| Classify | `models.py` | TF-IDF + logistic regression trained on synthetic examples |
| Risk indicator | `models.py` | XGBoost trained on synthetic rule-generated labels |
| Analyze | `rag.py` | TF-IDF retrieval over local Markdown; optional Claude generation |
| Recommend | `tickets.py` | Builds a human-review-first ticket |
| Integrate | ServiceNow Table API | Explicit opt-in via `--send`; pre-create correlation lookup |

Low-confidence classifications and findings without matching guidance are routed to
**Security Triage**. All recommendations require analyst verification.

## Quick start

Python 3.10+ is required.

```bash
python -m venv .venv
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
# macOS/Linux:
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m vulnremediation.pipeline
python -m pytest -q
```

The demo writes `tickets.json`. To use another findings file:

```bash
python -m vulnremediation.pipeline --findings data/findings.json --out output/tickets.json
```

Each finding requires: `id`, `title`, `description`, `cvss` (0–10),
`internet_facing` (boolean), `exploit_available` (boolean),
`asset_criticality` (integer 1–5), and `asset`. Duplicate IDs and unknown
fields are rejected. See `data/findings.json`.

## Optional Claude guidance

Only enable this after data-owner approval. Finding text and retrieved knowledge
are sent to the configured external provider.

```bash
pip install langchain-anthropic
# Set ANTHROPIC_API_KEY and LLM_MODEL in your environment.
```

## Optional ServiceNow integration

The integration is disabled by default and requires explicit `--send`. Start with
a developer instance and a dedicated least-privilege integration account.

Copy `.env.example` to `.env` and set the environment variables in your shell
(or use an approved secrets manager). Do not commit real credentials.

Before writes, configure `SNOW_CORRELATION_FIELD` to a unique, indexed field in
your target incident table. The client checks for an existing incident before
creation and fails closed if the lookup fails. The lookup is not an atomic
uniqueness guarantee; a unique database constraint is required to prevent races.

```bash
python -m vulnremediation.pipeline --dry-run-send
python -m vulnremediation.pipeline --send
```

Read [the production readiness guide](docs/PRODUCTION_READINESS.md) and
[architecture notes](docs/architecture.md) before connecting a real instance.

## CI

GitHub Actions runs tests across Python 3.10–3.12, executes the offline demo,
and audits dependencies. External integrations are not used in CI.

## Production-readiness status

This repository is **not production-ready yet**. Remaining work includes a
representative labeled dataset, evaluation/calibration, versioned model artifacts,
real scanner adapters, durable state and job orchestration, atomic ServiceNow
idempotency, analyst approvals, monitoring, audit retention and formal security
review. See the production readiness guide.

## Data handling

Use synthetic or explicitly approved sanitized data. Never commit credentials,
tokens, customer data, scanner exports or confidential remediation content.
