# VulnRemediation

A reference implementation of an LLM-assisted vulnerability remediation workflow.

> **Scope:** this is a demonstration built on synthetic data. It contains no employer or client code or data, and it is not a production system.

![Workflow](docs/workflow.png)

## How it works

| Stage | Code | In this demo |
| --- | --- | --- |
| Ingest | `sources.py`, `ingest.py`, `demo.py` | Qualys VM API, Microsoft Defender (patch) API, CSV/JSON files or 1,000 generated demo rows, with asset details |
| Classify | `models.py` | TF-IDF and logistic regression |
| Score risk | `models.py` | XGBoost on CVSS, exposure, exploit and asset criticality |
| Analyze | `rag.py` | LangChain retriever over local notes; optional Claude generation |
| Assign | `tickets.py` | Builds a ticket with a fix-by date; creates it in ServiceNow only with `--send` |
| Review | `admin.py` | Standard-library web panel for reviewing tickets, findings and notes |
| Remediate | `remediate.py` | Tool-calling agent on a local LLM or DeepSeek that works one finding on one asset through a simulated runner |
| Close | `store.py` | A verified remediation closes the ticket |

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

Need more rows to try the flow at scale? The generator in `demo.py` produces 1,000 assets and 1,000 findings, one finding per asset, the same rows every time:

```bash
python -m vulnremediation.demo --count 1000 --out data/demo   # writes assets.json and findings.json
```

The Sources page has the same generator behind **Generate demo data**.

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

## Where the data comes from

The admin panel pulls findings and asset details from one of these sources (Sources page):

| Source | Environment | What it reads |
| --- | --- | --- |
| Qualys | `QUALYS_URL`, `QUALYS_USER`, `QUALYS_PASSWORD` | Host list (OS, IP, criticality, tags) and active VM detections |
| Microsoft Defender (patch data) | `MS_DEFENDER_TOKEN`, optional `MS_DEFENDER_URL` | Managed machines and their missing-patch vulnerabilities |
| Demo data | none | 1,000 generated assets and 1,000 findings (one per asset): OS, IP, owner, environment, criticality, exposure |
| CSV / JSON file | none | The eight finding fields; asset records are derived from the rows |

A pull replaces the stored findings and refreshes the asset records the remediation agent works from. Run the pipeline afterwards to create tickets. Both API clients are tested with fake connections, not a live tenant.

## Fix-by dates

Each ticket gets a `fix_by` date from its priority: P1 7 days, P2 30 days, P3 90 days (`SLA_DAYS` in `tickets.py`). Changing a ticket's priority moves the date; typing a date by hand pins it and later priority changes leave it alone. The ticket list, the ticket drawer and the CSV export show the date, and the overview counts open tickets past it as overdue.

## Remediation agent: local LLM, DeepSeek or simulated

Open a ticket and press **Start remediation**. The agent receives the ticket, the remediation guidance and the asset record, and can only act through five tools: `inspect_asset`, `check_prerequisites`, `apply_fix`, `verify_fix` and `finish`. A run ends `completed` only when `verify_fix` reported the finding gone, and that closes the ticket. A failed verification or a model error leaves the ticket open with the run recorded in its history.

The engine dropdown picks the model:

| Engine | What it uses |
| --- | --- |
| `auto` (default) | a reachable local LLM, else DeepSeek when `DEEPSEEK_API_KEY` is set, else the scripted simulation |
| `local` | a local OpenAI-compatible server; answers 409 when none responds |
| `deepseek` | the DeepSeek API; answers 409 when `DEEPSEEK_API_KEY` is unset |
| `simulated` | the same five tools in a fixed order, with no model at all |

### Local LLM (OpenAI-compatible server on your machine)

Ollama is detected automatically on `http://127.0.0.1:11434/v1`:

```bash
ollama pull qwen2.5:7b        # pick a model that supports tool calling (qwen2.5, llama3.1+, mistral-nemo...)
ollama serve
```

The panel asks `GET /v1/models`, picks a tool-capable model (`qwen`, `llama3`, `mistral`, ...) and the header badge shows **Local LLM on (model)**. For LM Studio (`:1234/v1`), llama.cpp (`:8080/v1`) or vLLM (`:8000/v1`) point it at the right endpoint:

```bash
export LOCAL_LLM_URL=http://127.0.0.1:1234/v1   # optional, default is Ollama
export LOCAL_LLM_MODEL=qwen2.5:7b-instruct      # optional, default is the best match from /v1/models
export LOCAL_LLM_API_KEY=...                    # optional, only if the server was started with a key
```

The local endpoint is plain http on purpose, so the client accepts http for it while DeepSeek stays https-only. Small models are less reliable at tool calling: if one answers with prose instead of a tool call the run ends `incomplete` with the reply as its summary, and it never closes the ticket.

### DeepSeek

```bash
export DEEPSEEK_API_KEY=...
export DEEPSEEK_MODEL=deepseek-chat                # optional, this is the default
export DEEPSEEK_BASE_URL=https://api.deepseek.com  # optional
```

This sends the ticket, guidance and asset details to an external API, so do not use it with confidential data without approval.

With no local server and no `DEEPSEEK_API_KEY` the same five tools run in a fixed order as a scripted simulation (`engine: simulated`), so the flow can be demonstrated without a model. The default runner only simulates the host work: nothing is patched anywhere, whichever engine runs.

## Optional: review in the browser

```bash
export ADMIN_PASSWORD=...             # without it the panel uses the development password 'admin'
python -m vulnremediation.admin       # serves http://127.0.0.1:8080/
```

No extra dependencies: the panel is a `http.server` app plus one static HTML page. Review state lives in `admin_state.json` (gitignored); knowledge edits are written straight to `data/knowledge/*.md`.

| Page | What you can do |
| --- | --- |
| Tickets | Run the pipeline, filter and open tickets, move them through the status flow, reassign the group or priority, change the fix-by date, add reviewer notes, export CSV or JSON, send approved tickets to ServiceNow, and start the remediation agent |
| Sources | Fetch findings and asset details from Qualys or Microsoft Defender, import a CSV / JSON file or generate 1,000 demo rows, and review the asset records |
| Findings | Add, edit, delete, import (JSON or CSV) and reset the findings the pipeline runs on |
| Knowledge | Create, edit, delete and search the remediation notes |
| Audit | Every sign-in, pipeline run, ticket change, send, source pull, remediation run and edit, newest first |
| Settings | Review-confidence and high/medium risk thresholds for the next run |

A ticket cannot be moved straight to `sent`: approve it first, then use the send action, so every ServiceNow incident has an approval behind it. Manual group and priority changes survive a re-run of the pipeline. The server binds to `127.0.0.1`, keeps sessions in an `HttpOnly`, `SameSite=Strict` cookie, throttles repeated failed sign-ins, and requires a JSON body for every write.

## Tests

```bash
python -m pytest
```

GitHub Actions runs the tests and the demo on each push and pull request.

`tests/test_pipeline.py` covers the pipeline; `tests/test_admin.py` starts the panel on a free port and covers sign-in, the ticket workflow, findings, notes, settings, the audit log and sending (with a fake ServiceNow client); `tests/test_workflow.py` covers the Qualys, Microsoft, file and demo sources, fix-by dates, the DeepSeek and local LLM clients and agent loop, the 1,000-row demo dataset and a 1,000-ticket pipeline run, and the source and remediation endpoints (with fake connections for every external service).

## Project layout

| Path | Contents |
| --- | --- |
| `vulnremediation/ingest.py` | Reads and validates the findings export |
| `vulnremediation/sources.py` | Qualys and Microsoft Defender clients, CSV/JSON rows, asset records |
| `vulnremediation/demo.py` | Deterministic generator for 1,000 demo assets and findings, plus its CLI |
| `vulnremediation/models.py` | Category classifier, risk model and categories |
| `vulnremediation/rag.py` | Note retrieval and optional Claude guidance |
| `vulnremediation/tickets.py` | Ticket builder, fix-by SLA and ServiceNow client |
| `vulnremediation/remediate.py` | Local LLM and DeepSeek clients, tool-calling agent loop and the simulated runner |
| `vulnremediation/store.py` | State for the panel: tickets, findings, assets, remediation runs, audit log, settings |
| `vulnremediation/admin.py` | HTTP server and JSON API for the panel |
| `vulnremediation/static/admin.html` | Single-page UI served at `/` |
| `data/findings.json`, `data/knowledge/` | Demo findings and remediation notes |

## Limitations

- The classifier and risk model train at startup on rule-generated synthetic data, so their outputs show the flow, not real accuracy.
- Retrieval returns only the closest note, using keyword similarity.
- LLM guidance must be verified by a person before use.
- The ServiceNow client is tested with a fake connection, not a live instance.
- The Qualys and Microsoft Defender clients are tested with fake connections; the XML element names and Graph paths follow the published API docs but have not been checked against a live tenant.
- The remediation runner simulates every host action. A real runner (SSH, Ansible, Intune) would sit behind the same five agent tools and needs its own safety review: the agent can propose any command, so a runner must restrict what it will execute.
- The local LLM client is tested with fake responses, not against a running Ollama or LM Studio, so how well a given local model calls the five tools depends on the model. It talks plain http to the configured endpoint, so keep that endpoint on localhost or a trusted network.
- The agent can only close a ticket when `verify_fix` reports the finding gone, but `verify_fix` itself is only as trustworthy as the runner that answers it.
- Fix-by SLA days are constants in `tickets.py` (P1 7, P2 30, P3 90) rather than panel settings.
- The admin panel has one shared password, keeps sessions in memory (a restart signs everyone out) and stores its state in a single JSON file, so it suits a single reviewer, not a team.

## Possible next steps

- A real runner behind the remediation agent's tools
- Fix-by SLA days as panel settings
- A labeled evaluation set for classification and retrieval
- Duplicate detection before ticket creation
