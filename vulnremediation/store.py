"""JSON-backed state for the admin panel: findings, tickets, knowledge notes, settings and audit.

The store keeps the human side of the workflow (reviews, approvals, notes, overrides) in one
state file. Writes are atomic and serialised with a lock, so the panel and a pipeline run can
share the state without corrupting it.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

from .ingest import Finding, finding_row, parse_findings
from .sources import asset_row
from .tickets import DEFAULT_THRESHOLDS, SLA_DAYS, TEAMS, fix_by

ROOT = Path(__file__).resolve().parent.parent

STATUSES = ("new", "in_review", "approved", "sent", "closed")
STATUS_FLOW = {
    "new": {"in_review", "approved", "closed"},
    "in_review": {"approved", "new", "closed"},
    "approved": {"sent", "in_review", "closed"},
    "sent": {"closed", "in_review"},
    "closed": {"new"},
}
PRIORITIES = ("1", "2", "3")
ASSIGNMENT_GROUPS = ("Security Triage", *TEAMS.values())
ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$")
NOTE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,48}\.md$")
NOTE_LIMIT = 20_000
AUDIT_LIMIT = 1000
RUN_LIMIT = 100
REMEDIATION_LIMIT = 5


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _today():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _clean_due(value):
    """Validate a YYYY-MM-DD fix date."""
    text = str(value or "").strip()
    try:
        datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        raise ValueError("fix_by must be a date like 2026-01-31") from None
    return text


def _stamp(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_atomic(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name, suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
        os.replace(temp, path)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise


def _coerce_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        text = value.strip().lower()
        if text in ("true", "1", "yes", "y"):
            return True
        if text in ("false", "0", "no", "n"):
            return False
    raise ValueError(f"{value!r} is not true or false")


def _coerce_number(value, name):
    if value is None or isinstance(value, bool):
        raise ValueError(f"{name} must be a number")
    try:
        return float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a number") from None


def _clean_finding(row):
    """Coerce and validate one finding row (JSON or CSV values). Returns a plain dict."""
    if not isinstance(row, dict):
        raise ValueError("a finding must be an object")

    def text(name, limit):
        value = row.get(name)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} is required")
        return value.strip()[:limit]

    criticality = _coerce_number(row.get("asset_criticality"), "asset_criticality")
    if int(criticality) != criticality:
        raise ValueError("asset_criticality must be a whole number from 1 to 5")
    candidate = {
        "id": text("id", 40),
        "title": text("title", 200),
        "description": text("description", 2000),
        "cvss": _coerce_number(row.get("cvss"), "cvss"),
        "internet_facing": _coerce_bool(row.get("internet_facing")),
        "exploit_available": _coerce_bool(row.get("exploit_available")),
        "asset_criticality": int(criticality),
        "asset": text("asset", 120),
    }
    if not ID_PATTERN.match(candidate["id"]):
        raise ValueError("id may only contain letters, digits, '.', '_' and '-'")
    try:
        finding = Finding(**candidate)
    except ValueError as error:
        raise ValueError(str(error)) from None
    return finding_row(finding)


class AdminStore:
    """Thread-safe store. `state_path` is a JSON file created on first write."""

    def __init__(self, state_path, knowledge_dir=None, seed_findings=None):
        self.state_path = Path(state_path)
        self.knowledge_dir = Path(knowledge_dir) if knowledge_dir else ROOT / "data" / "knowledge"
        self.seed_findings = Path(seed_findings) if seed_findings else ROOT / "data" / "findings.json"
        self._lock = threading.RLock()
        self._state = self._load()

    # --- persistence -----------------------------------------------------
    @staticmethod
    def _blank_state():
        return {"findings": None, "tickets": [], "audit": [], "runs": [], "assets": {},
                "settings": dict(DEFAULT_THRESHOLDS), "run_counter": 0, "remediation_counter": 0}

    def _load(self):
        state = self._blank_state()
        if self.state_path.exists():
            try:
                stored = json.loads(self.state_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as error:
                raise ValueError(f"cannot read {self.state_path}: {error}") from None
            if not isinstance(stored, dict):
                raise ValueError(f"{self.state_path} does not contain a state object")
            state.update({
                "findings": stored.get("findings"),
                "tickets": [ticket for ticket in stored.get("tickets") or [] if isinstance(ticket, dict)],
                "audit": [entry for entry in stored.get("audit") or [] if isinstance(entry, dict)],
                "runs": [run for run in stored.get("runs") or [] if isinstance(run, dict)],
                "assets": {name: row for name, row in (stored.get("assets") or {}).items()
                           if isinstance(name, str) and isinstance(row, dict)},
                "settings": {**DEFAULT_THRESHOLDS,
                             **{key: value for key, value in (stored.get("settings") or {}).items()
                                if key in DEFAULT_THRESHOLDS}},
                "run_counter": int(stored.get("run_counter") or 0),
                "remediation_counter": int(stored.get("remediation_counter") or 0),
            })
        if state["findings"] is None:
            state["findings"] = self._read_seed()
        return state

    def _read_seed(self):
        rows = json.loads(self.seed_findings.read_text(encoding="utf-8"))
        return [finding_row(finding) for finding in parse_findings(rows)]

    def _save(self):
        _write_atomic(self.state_path, json.dumps(self._state, indent=2))

    # --- findings --------------------------------------------------------
    def findings(self):
        with self._lock:
            return [dict(row) for row in self._state["findings"]]

    def save_finding(self, row):
        finding = _clean_finding(row)
        with self._lock:
            rows = self._state["findings"]
            for index, existing in enumerate(rows):
                if existing["id"] == finding["id"]:
                    rows[index] = finding
                    break
            else:
                rows.append(finding)
            self._save()
            return finding

    def delete_finding(self, finding_id):
        with self._lock:
            rows = self._state["findings"]
            for index, existing in enumerate(rows):
                if existing["id"] == finding_id:
                    del rows[index]
                    self._save()
                    return True
            return False

    def replace_findings(self, rows):
        if not isinstance(rows, list) or not rows:
            raise ValueError("the import must contain at least one finding")
        cleaned, seen = [], set()
        for index, row in enumerate(rows):
            try:
                finding = _clean_finding(row)
            except ValueError as error:
                raise ValueError(f"row {index + 1}: {error}") from None
            if finding["id"] in seen:
                raise ValueError(f"row {index + 1}: duplicate id {finding['id']}")
            seen.add(finding["id"])
            cleaned.append(finding)
        with self._lock:
            self._state["findings"] = cleaned
            self._save()
            return [dict(row) for row in cleaned]

    def reset_findings(self):
        with self._lock:
            self._state["findings"] = self._read_seed()
            self._save()
            return self.findings()

    # --- assets ----------------------------------------------------------
    def assets(self):
        with self._lock:
            return [dict(row) for row in sorted(self._state["assets"].values(), key=lambda row: row.get("name", ""))]

    def asset(self, name):
        """Return the stored asset record for a name, or None when it has not been fetched."""
        with self._lock:
            row = self._state["assets"].get(name)
            return dict(row) if row else None

    def merge_assets(self, rows, source=None):
        """Upsert asset records by name. Returns every stored asset, sorted by name."""
        if not isinstance(rows, list):
            raise ValueError("assets must be a list of objects")
        cleaned = []
        for index, row in enumerate(rows):
            candidate = dict(row) if isinstance(row, dict) else row
            if isinstance(candidate, dict) and source and not candidate.get("source"):
                candidate["source"] = source
            try:
                cleaned.append(asset_row(candidate))
            except ValueError as error:
                raise ValueError(f"asset row {index + 1}: {error}") from None
        with self._lock:
            now = _now()
            for row in cleaned:
                if not row["source"]:
                    row["source"] = source or "file"
                self._state["assets"][row["name"]] = {**row, "updated_at": now}
            self._save()
            return [dict(row) for row in sorted(self._state["assets"].values(), key=lambda row: row.get("name", ""))]

    # --- knowledge base --------------------------------------------------
    def notes(self):
        if not self.knowledge_dir.exists():
            return []
        notes = []
        for path in sorted(self.knowledge_dir.glob("*.md")):
            stat = path.stat()
            notes.append({"name": path.name, "size": stat.st_size, "updated_at": _stamp(stat.st_mtime)})
        return notes

    def _note_path(self, name):
        if not isinstance(name, str) or not NOTE_PATTERN.match(name):
            raise ValueError("note names must look like 'tls.md' (lowercase letters, digits, '.', '_' or '-')")
        path = (self.knowledge_dir / name).resolve()
        if path.parent != self.knowledge_dir.resolve():
            raise ValueError("notes must live in the knowledge folder")
        return path

    def read_note(self, name):
        path = self._note_path(name)
        if not path.exists():
            raise KeyError(name)
        return path.read_text(encoding="utf-8")

    def write_note(self, name, content):
        path = self._note_path(name)
        if not isinstance(content, str) or not content.strip():
            raise ValueError("the note cannot be empty")
        content = content.strip()
        if len(content) > NOTE_LIMIT:
            raise ValueError(f"notes are limited to {NOTE_LIMIT} characters")
        with self._lock:
            _write_atomic(path, content + "\n")
        return {"name": name, "size": path.stat().st_size}

    def delete_note(self, name):
        path = self._note_path(name)
        if not path.exists():
            return False
        with self._lock:
            path.unlink()
        return True

    # --- tickets ---------------------------------------------------------
    def tickets(self):
        with self._lock:
            return [dict(ticket) for ticket in self._state["tickets"]]

    def ticket(self, correlation_id):
        with self._lock:
            return dict(self._ticket_locked(correlation_id))

    def _ticket_locked(self, correlation_id):
        for ticket in self._state["tickets"]:
            if ticket.get("correlation_id") == correlation_id:
                return ticket
        raise KeyError(correlation_id)

    def merge_tickets(self, tickets, actor="pipeline", trigger="manual"):
        """Store a pipeline run. Human review state is kept for matching ticket ids."""
        with self._lock:
            self._state["run_counter"] += 1
            run_id = self._state["run_counter"]
            now = _now()
            previous = {ticket["correlation_id"]: ticket for ticket in self._state["tickets"]}
            merged = []
            for fresh in tickets:
                record = dict(fresh)
                record["risk_score"] = int(record.get("risk_score", 0))
                record["review_required"] = bool(record.get("review_required", not record.get("sources")))
                old = previous.get(record["correlation_id"])
                history = []
                if old is None:
                    priority = str(record.get("urgency", "3"))
                    record.update({"status": "new", "assignee": "", "notes": [], "snow_number": None,
                                   "manual_assignment": False, "manual_due": False, "created_at": now,
                                   "closed_at": None, "remediation": None, "remediations": [],
                                   "sla_days": SLA_DAYS.get(priority, SLA_DAYS["3"]),
                                   "fix_by": record.get("fix_by") or fix_by(priority)})
                else:
                    history = list(old.get("history", []))
                    priority = str(old.get("urgency", record.get("urgency", "3")))
                    record.update({
                        "status": old.get("status", "new"),
                        "assignee": old.get("assignee", ""),
                        "notes": list(old.get("notes", [])),
                        "snow_number": old.get("snow_number"),
                        "manual_assignment": bool(old.get("manual_assignment")),
                        "manual_due": bool(old.get("manual_due")),
                        "created_at": old.get("created_at", now),
                        "closed_at": old.get("closed_at"),
                        "remediation": old.get("remediation"),
                        "remediations": list(old.get("remediations", [])),
                        "sla_days": old.get("sla_days", SLA_DAYS.get(priority, SLA_DAYS["3"])),
                        "fix_by": old.get("fix_by") or record.get("fix_by") or fix_by(priority),
                    })
                    if record["manual_assignment"]:
                        for key in ("assignment_group", "urgency", "impact"):
                            record[key] = old.get(key, record[key])
                    priority = str(record.get("urgency", "3"))
                    record["sla_days"] = SLA_DAYS.get(priority, SLA_DAYS["3"])
                    if not record["manual_due"]:
                        record["fix_by"] = fix_by(priority)
                record["history"] = history + [{"at": now, "actor": actor, "action": "analyzed",
                                                "detail": f"run #{run_id} ({trigger})"}]
                record["updated_at"] = now
                merged.append(record)
            self._state["tickets"] = merged
            summary = {
                "id": run_id, "at": now, "actor": actor, "trigger": trigger,
                "findings": len(self._state["findings"]), "tickets": len(merged),
                "review_queue": sum(1 for ticket in merged if ticket["review_required"]),
                "high_risk": sum(1 for ticket in merged
                                 if ticket["risk_score"] >= self._state["settings"]["high_risk"]),
            }
            self._state["runs"] = (self._state["runs"] + [summary])[-RUN_LIMIT:]
            self._save()
            return dict(summary)

    def update_ticket(self, correlation_id, actor, changes):
        """Apply a reviewer's change. Raises KeyError for unknown ids and ValueError for bad input."""
        if not isinstance(changes, dict):
            raise ValueError("changes must be an object")
        with self._lock:
            ticket = self._ticket_locked(correlation_id)
            now = _now()
            history = ticket.setdefault("history", [])
            changed = []
            status = changes.get("status")
            if status is not None and status != ticket["status"]:
                if status not in STATUSES:
                    raise ValueError(f"unknown status {status!r}")
                if status == "sent":
                    raise ValueError("use the send action to create the ServiceNow incident")
                if status not in STATUS_FLOW[ticket["status"]]:
                    raise ValueError(f"cannot move a ticket from {ticket['status']} to {status}")
                changed.append(f"status {ticket['status']} -> {status}")
                ticket["status"] = status
            group = changes.get("assignment_group")
            if group is not None and group != ticket["assignment_group"]:
                if group not in ASSIGNMENT_GROUPS:
                    raise ValueError(f"unknown assignment group {group!r}")
                changed.append(f"group {ticket['assignment_group']} -> {group}")
                ticket["assignment_group"] = group
                ticket["manual_assignment"] = True
            priority = changes.get("priority")
            if priority is not None and str(priority) != ticket["urgency"]:
                priority = str(priority)
                if priority not in PRIORITIES:
                    raise ValueError(f"unknown priority {priority!r}")
                changed.append(f"priority {ticket['urgency']} -> {priority}")
                ticket["urgency"] = priority
                ticket["impact"] = priority
                ticket["manual_assignment"] = True
                ticket["sla_days"] = SLA_DAYS[priority]
                if not ticket.get("manual_due"):
                    due = fix_by(priority)
                    if due != ticket.get("fix_by"):
                        changed.append(f"fix by {ticket.get('fix_by') or 'unset'} -> {due}")
                    ticket["fix_by"] = due
            due = changes.get("fix_by")
            if due is not None:
                due = _clean_due(due)
                if due != ticket.get("fix_by"):
                    changed.append(f"fix by {ticket.get('fix_by') or 'unset'} -> {due}")
                    ticket["fix_by"] = due
                    ticket["manual_due"] = True
            assignee = changes.get("assignee")
            if assignee is not None:
                assignee = str(assignee).strip()[:80]
                if assignee != ticket.get("assignee", ""):
                    changed.append(f"assignee {ticket.get('assignee') or 'unassigned'} -> {assignee or 'unassigned'}")
                    ticket["assignee"] = assignee
            note = changes.get("note")
            if note is not None:
                note = str(note).strip()[:2000]
                if note:
                    ticket.setdefault("notes", []).append({"at": now, "actor": actor, "text": note})
                    changed.append("note added")
            if changed:
                history.append({"at": now, "actor": actor, "action": "updated", "detail": "; ".join(changed)})
                ticket["updated_at"] = now
                self._save()
            return dict(ticket)

    def mark_sent(self, correlation_id, actor, number):
        """Record that an approved ticket was created in ServiceNow."""
        with self._lock:
            ticket = self._ticket_locked(correlation_id)
            if ticket["status"] != "approved":
                raise ValueError("approve the ticket before sending it")
            now = _now()
            ticket["status"] = "sent"
            ticket["snow_number"] = number
            ticket.setdefault("history", []).append({"at": now, "actor": actor, "action": "sent",
                                                     "detail": f"ServiceNow incident {number}"})
            ticket["updated_at"] = now
            self._save()
            return dict(ticket)

    def record_remediation(self, correlation_id, actor, record):
        """Attach an agent run to a ticket. A verified, completed run closes the ticket."""
        if not isinstance(record, dict):
            raise ValueError("a remediation record must be an object")
        with self._lock:
            ticket = self._ticket_locked(correlation_id)
            now = _now()
            self._state["remediation_counter"] += 1
            stored = dict(record)
            stored["id"] = self._state["remediation_counter"]
            stored["actor"] = actor
            runs = ticket.setdefault("remediations", [])
            runs.append(stored)
            if len(runs) > REMEDIATION_LIMIT:
                del runs[:-REMEDIATION_LIMIT]
            ticket["remediation"] = stored
            history = ticket.setdefault("history", [])
            done = stored.get("status") == "completed" and bool(stored.get("verified"))
            summary = str(stored.get("summary") or "")[:400]
            action = "remediated" if done else f"remediation.{stored.get('status') or 'failed'}"
            history.append({"at": now, "actor": actor, "action": action,
                            "detail": f"{stored.get('engine')}: {summary}"})
            if done and ticket.get("status") != "closed":
                ticket["status"] = "closed"
                ticket["closed_at"] = now
                history.append({"at": now, "actor": actor, "action": "closed",
                                "detail": f"verified remediation: {summary}"[:400]})
            ticket["updated_at"] = now
            self._save()
            return dict(ticket)

    # --- audit, runs, settings -------------------------------------------
    def log(self, actor, action, target="", detail=""):
        with self._lock:
            self._state["audit"].append({"at": _now(), "actor": actor, "action": action,
                                         "target": str(target), "detail": str(detail)[:400]})
            self._state["audit"] = self._state["audit"][-AUDIT_LIMIT:]
            self._save()

    def audit(self, limit=200):
        """Newest audit entries first."""
        with self._lock:
            limit = max(1, min(int(limit), AUDIT_LIMIT))
            return list(reversed(self._state["audit"][-limit:]))

    def runs(self):
        with self._lock:
            return list(self._state["runs"])

    def settings(self):
        with self._lock:
            return dict(self._state["settings"])

    def update_settings(self, changes):
        if not isinstance(changes, dict):
            raise ValueError("settings must be an object")
        with self._lock:
            updated = dict(self._state["settings"])
            for key, value in changes.items():
                if key not in DEFAULT_THRESHOLDS:
                    raise ValueError(f"unknown setting {key!r}")
                updated[key] = _coerce_number(value, key)
            if not 0 <= updated["review_confidence"] <= 1:
                raise ValueError("review_confidence must be between 0 and 1")
            for key in ("high_risk", "medium_risk"):
                if not 0 <= updated[key] <= 100:
                    raise ValueError(f"{key} must be between 0 and 100")
            if updated["medium_risk"] > updated["high_risk"]:
                raise ValueError("medium_risk cannot be above high_risk")
            cleaned = {"review_confidence": round(updated["review_confidence"], 4),
                       "high_risk": int(round(updated["high_risk"])),
                       "medium_risk": int(round(updated["medium_risk"]))}
            self._state["settings"] = cleaned
            self._save()
            return dict(cleaned)

    def stats(self):
        with self._lock:
            tickets = self._state["tickets"]
            settings = self._state["settings"]
            status_counts = {status: 0 for status in STATUSES}
            priority_counts = {priority: 0 for priority in PRIORITIES}
            group_counts = {group: 0 for group in ASSIGNMENT_GROUPS}
            for ticket in tickets:
                status_counts[ticket.get("status", "new")] = status_counts.get(ticket.get("status", "new"), 0) + 1
                priority_counts[ticket.get("urgency", "3")] = priority_counts.get(ticket.get("urgency", "3"), 0) + 1
                group = ticket.get("assignment_group", "")
                group_counts[group] = group_counts.get(group, 0) + 1
            risks = [int(ticket.get("risk_score", 0)) for ticket in tickets]
            today = _today()
            overdue = sum(1 for ticket in tickets if ticket.get("status") != "closed"
                          and 0 < len(str(ticket.get("fix_by") or "")) and str(ticket["fix_by"]) < today)
            return {
                "findings": len(self._state["findings"]),
                "assets": len(self._state["assets"]),
                "tickets": len(tickets),
                "review_queue": sum(1 for ticket in tickets
                                    if ticket.get("review_required") and ticket.get("status") in ("new", "in_review")),
                "high_risk": sum(1 for risk in risks if risk >= settings["high_risk"]),
                "medium_risk": sum(1 for risk in risks if settings["medium_risk"] <= risk < settings["high_risk"]),
                "low_risk": sum(1 for risk in risks if risk < settings["medium_risk"]),
                "open": len(tickets) - status_counts.get("closed", 0),
                "overdue": overdue,
                "remediated": sum(1 for ticket in tickets if (ticket.get("remediation") or {}).get("status") == "completed"),
                "sent": status_counts.get("sent", 0),
                "closed": status_counts.get("closed", 0),
                "knowledge_notes": len(list(self.knowledge_dir.glob("*.md"))) if self.knowledge_dir.exists() else 0,
                "runs": len(self._state["runs"]),
                "last_run": self._state["runs"][-1] if self._state["runs"] else None,
                "status_counts": status_counts,
                "priority_counts": priority_counts,
                "group_counts": group_counts,
            }
