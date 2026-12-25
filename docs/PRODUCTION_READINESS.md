# Production readiness

This repository is a reference implementation using synthetic training data. It is not approved for production security decisions or automated remediation.

## Current capabilities

- JSON and CSV file ingestion into a normalized finding schema.
- Interactive Streamlit console with severity, asset, internet-facing and exploit filters.
- Manual finding selection or filter-based batch generation of remediation recommendations.
- Local Markdown retrieval and optional Claude-based language generation.
- JSON export of generated recommendations.

Automatic mode means automatic generation of advisory recommendations for rows matching the selected filters. It does **not** mean automatic patch deployment, command execution, or ServiceNow incident creation.

## Current safety boundaries

- Findings are validated against a bounded schema; scanner-specific exports must be mapped and enriched before use.
- Model confidence and risk indicators are not calibrated because bundled models train on synthetic data.
- LLM output is advisory. Never execute model-generated commands.
- ServiceNow writes remain a separate CLI opt-in and require human approval.
- Uploaded finding text may be sent to the configured LLM provider. Obtain data-owner approval, redact sensitive data and review provider retention and regional processing terms.

## Before production

- Train and validate on an approved representative labeled dataset; measure precision, recall, false negatives, calibration and category-level performance.
- Version model artifacts, training data, evaluation reports and thresholds.
- Implement authenticated scanner adapters with pagination, rate limiting, checkpoints and schema-specific tests.
- Add authenticated user access, role-based approval and durable job orchestration.
- Persist findings and recommendations in a database with tenant isolation and retention controls.
- Enforce least-privilege integration credentials and protected secret storage.
- Add immutable audit events, structured logs, metrics and alerting.
- Add approval-gated remediation runners with allowlisted actions, prechecks, maintenance windows, rollback and post-change verification. Keep execution disabled until independently security-reviewed.
- Add deployment rollback, backups, recovery tests and load testing.
- Complete threat modeling, penetration testing and security sign-off.

## Data handling

Use synthetic or explicitly approved sanitized data. Never commit credentials, tokens, customer data, scanner exports or confidential remediation content.
