# VulnRemediation

A reference implementation of an LLM-assisted vulnerability remediation workflow.

> **Scope:** this is a demonstration built on synthetic data. It contains no employer or client code or data, and it is not a production system.

![Workflow](docs/workflow.png)

## How it works

| Stage | Code | In this demo |
| --- | --- | --- |
| Ingest | `ingest.py` | Reads a JSON export in place of a live Qualys API |
| Classify | `models.py` | TF-IDF and logistic regression |
| Score risk | `models.py` | XGBoost on CVSS, exposure, exploit and asset criticality |
| Analyze | `rag.py` | LangChain retriever over local notes; optional Claude generation |
| Assign | `tickets.py` | Builds a ticket; creates it in ServiceNow only with `--send` |

The trigger here is a manual command (or a CI run). Low-confidence classifications, and findings with no matching guidance, go to **Security Triage** for a person to review.

## Quick start

Requires Python 3.10 or later.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m vulnremediation.pipeline
```

The run prints one line per ticket and writes the full tickets to `tickets.json`.

## Use your own findings

```bash
python -m vulnremediation.pipeline --findings my_findings.json --out my_tickets.json
```

Each record needs `id`, `title`, `description`, `cvss` (0-10), `internet_facing`, `exploit_available` (both true/false), `asset_criticality` (1-5) and `asset`. See `data/findings.json`.

Add remediation notes as `.md` files in `data/knowledge/`.

## Optional: Claude-generated guidance

Without this, the retrieved note is used as the guidance.

```bash
pip install langchain-anthropic
export ANTHROPIC_API_KEY=...
export LLM_MODEL=...             # a model name available to your account
```

This sends finding titles, descriptions and notes to an external API. Do not use it with confidential data without approval.

## Optional: create ServiceNow incidents

```bash
export SNOW_URL=https://your-dev-instance.service-now.com
export SNOW_USER=...
export SNOW_PASSWORD=...
python -m vulnremediation.pipeline --send
```

Use a developer instance. `assignment_group` values are group names; your instance may need matching groups. Running twice creates duplicate incidents.

## Tests

```bash
python -m pytest
```

GitHub Actions runs the tests and the demo on each push and pull request.

## Limitations

- The classifier and risk model train at startup on rule-generated synthetic data, so their outputs show the flow, not real accuracy.
- Retrieval returns only the closest note, using keyword similarity.
- LLM guidance must be verified by a person before use.
- The ServiceNow client is tested with a fake connection, not a live instance.

## Possible next steps

- A scanner API adapter for ingestion
- A labeled evaluation set for classification and retrieval
- Duplicate detection before ticket creation
