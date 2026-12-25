# VulnRemediation

An analyst-reviewed, LLM-assisted vulnerability remediation demo. Import findings from JSON/CSV, filter them, and generate remediation guidance manually or using an automatic filter rule.

> **Safety:** recommendations are advisory. This app does not execute patches or shell commands. Automatic mode means automatically generating recommendations for findings that match your chosen filters; it does not mean automatic system changes or ServiceNow writes.

## Launch the interactive app

```bash
python -m venv .venv
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

Upload a JSON array or CSV file. Required normalized fields are:
`id`, `title`, `description`, `cvss`, `internet_facing`,
`exploit_available`, `asset_criticality` (1–5), and `asset`.

CSV accepts common aliases such as `finding_id`, `qid`, `name`,
`cvss_score`, `hostname`, `ip`, `is_exploitable`, and `criticality`.
Boolean values may be true/false, yes/no or 1/0. A sample is in
`data/findings.csv`.

## Manual and automatic recommendation modes

- **Manual:** select individual findings and click **Generate remediation**.
- **Automatic by filters:** choose severities and optional internet-facing/exploit filters, then enable **Generate for matching findings**. The app generates recommendations for the matching imported rows during that app session.
- **Review:** inspect recommendation, knowledge sources, priority and suggested assignment. Export generated recommendations as JSON.

## LLM configuration

By default the app uses local Markdown guidance from `data/knowledge`. To enable Claude:
```bash
pip install langchain-anthropic
# Set ANTHROPIC_API_KEY and LLM_MODEL in your environment before starting Streamlit.
```
Only approved finding data is sent to the configured provider. Review provider retention and data residency terms before using real scanner exports.

## ServiceNow

The existing CLI ServiceNow integration remains explicit opt-in only. The Streamlit workflow does not create incidents or execute remediation. See `docs/PRODUCTION_READINESS.md` before connecting real systems.

## Limitations

The bundled classifier and risk scorer train on synthetic examples and are not calibrated. This is a demonstration, not a production security product. Validate on representative labeled data, add authentication/RBAC, durable persistence, audit logging, approval workflows and security review before deployment.
