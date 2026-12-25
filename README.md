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
| Review | `admin.py` | Standard-library web panel for reviewing tickets, findings and notes |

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

## Optional: review in the browser

```bash
export ADMIN_PASSWORD=...             # without it the panel uses the development password 'admin'
python -m vulnremediation.admin       # serves http://127.0.0.1:8080/
```

No extra dependencies: the panel is a `http.server` app plus one static HTML page. Review state lives in `admin_state.json` (gitignored); knowledge edits are written straight to `data/knowledge/*.md`.

| Page | What you can do |
| --- | --- |
| Tickets | Run the pipeline, filter and open tickets, move them through the status flow, reassign the group or priority, add reviewer notes, export CSV or JSON, and send approved tickets to ServiceNow |
| Findings | Add, edit, delete, import (JSON or CSV) and reset the findings the pipeline runs on |
| Knowledge | Create, edit, delete and search the remediation notes |
| Audit | Every sign-in, pipeline run, ticket change, send and edit, newest first |
| Settings | Review-confidence and high/medium risk thresholds for the next run |

A ticket cannot be moved straight to `sent`: approve it first, then use the send action, so every ServiceNow incident has an approval behind it. Manual group and priority changes survive a re-run of the pipeline. The server binds to `127.0.0.1`, keeps sessions in an `HttpOnly`, `SameSite=Strict` cookie, throttles repeated failed sign-ins, and requires a JSON body for every write.

## Tests

```bash
python -m pytest
```

GitHub Actions runs the tests and the demo on each push and pull request.

`tests/test_pipeline.py` covers the pipeline; `tests/test_admin.py` starts the panel on a free port and covers sign-in, the ticket workflow, findings, notes, settings, the audit log and sending (with a fake ServiceNow client).

## Project layout

| Path | Contents |
| --- | --- |
| `vulnremediation/ingest.py` | Reads and validates the findings export |
| `vulnremediation/models.py` | Category classifier, risk model and categories |
| `vulnremediation/rag.py` | Note retrieval and optional Claude guidance |
| `vulnremediation/tickets.py` | Ticket builder and ServiceNow client |
| `vulnremediation/store.py` | State for the panel: tickets, findings, audit log, settings |
| `vulnremediation/admin.py` | HTTP server and JSON API for the panel |
| `vulnremediation/static/admin.html` | Single-page UI served at `/` |
| `data/findings.json`, `data/knowledge/` | Demo findings and remediation notes |

## Limitations

- The classifier and risk model train at startup on rule-generated synthetic data, so their outputs show the flow, not real accuracy.
- Retrieval returns only the closest note, using keyword similarity.
- LLM guidance must be verified by a person before use.
- The ServiceNow client is tested with a fake connection, not a live instance.
- The admin panel has one shared password, keeps sessions in memory (a restart signs everyone out) and stores its state in a single JSON file, so it suits a single reviewer, not a team.

## Possible next steps

- A scanner API adapter for ingestion
- A labeled evaluation set for classification and retrieval
- Duplicate detection before ticket creation
