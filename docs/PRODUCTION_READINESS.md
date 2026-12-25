# Production readiness

This repository is a reference implementation using synthetic training data. It is not approved for production security decisions or automated remediation.

## Current safety boundaries

- Findings are ingested from bounded JSON exports; validate vendor API payloads before adapting them to this schema.
- Model confidence and risk indicators are not calibrated because the bundled models train on synthetic data.
- LLM output is advisory. Never execute model-generated commands.
- ServiceNow writes must remain opt-in and must require human approval.
- Use a unique, indexed correlation field in ServiceNow to prevent duplicate incidents under concurrent requests.

## Before production

- Train and validate on an approved representative labeled dataset; measure precision, recall, false negatives, calibration and category-level performance.
- Version model artifacts, training data, evaluation reports and thresholds.
- Implement authenticated scanner adapters with pagination, rate limiting and checkpoints.
- Add durable queues, persistent state, idempotent jobs and dead-letter handling.
- Enforce least-privilege integration credentials and protected secret storage.
- Add role-based approval, immutable audit events, structured logs, metrics and alerting.
- Add deployment rollback, backups, recovery tests and load testing.
- Complete threat modeling, penetration testing and security sign-off.

## Data handling

Optional external LLM integration transmits finding text and retrieved notes to the configured provider. Obtain data-owner approval, redact sensitive data and review retention and regional processing terms before use.
