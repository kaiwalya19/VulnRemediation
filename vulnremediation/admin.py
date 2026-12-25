"""Web admin panel for the remediation pipeline. Standard library only: no new dependencies.

Run it with:  python -m vulnremediation.admin [--host 127.0.0.1] [--port 8080]

Security notes
- This is a demo tool. Set ADMIN_PASSWORD before putting it anywhere other people can reach.
- Sessions are random tokens in an HttpOnly, SameSite=Strict cookie.
- Mutating endpoints require a JSON body, which a cross-site HTML form cannot send.
- The server binds to 127.0.0.1 by default and sends no-store / nosniff headers on every reply.
"""
from __future__ import annotations

import argparse
import csv
import hmac
import io
import json
import logging
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from . import pipeline
from .ingest import parse_findings
from .rag import TfidfRetriever, default_llm
from .demo import MAX_DEMO, dummy_dataset
from .remediate import (SimulatedRunner, deepseek_agent_client, deepseek_configured, default_agent_client,
                       local_agent_client, local_llm_status, run_agent)
from .sources import (MicrosoftPatchClient, QualysClient, SourceError, asset_row, assets_from_findings,
                      rows_from_text)
from .store import ASSIGNMENT_GROUPS, PRIORITIES, ROOT, STATUSES, STATUS_FLOW, AdminStore
from .tickets import SLA_DAYS, ServiceNowClient

logger = logging.getLogger("vulnremediation.admin")

COOKIE_NAME = "vg_session"
SESSION_TTL = 8 * 3600
MAX_BODY = 200_000
MAX_FAILURES = 5
FAILURE_WINDOW = 60
MAX_SEND = 50
STATIC_PAGE = Path(__file__).resolve().parent / "static" / "admin.html"

ROUTES = [
    ("GET", re.compile(r"^/$"), "_page"),
    ("GET", re.compile(r"^/api/session$"), "api_session"),
    ("POST", re.compile(r"^/api/login$"), "api_login"),
    ("POST", re.compile(r"^/api/logout$"), "api_logout"),
    ("GET", re.compile(r"^/api/overview$"), "api_overview"),
    ("GET", re.compile(r"^/api/tickets$"), "api_tickets"),
    ("GET", re.compile(r"^/api/tickets/export$"), "api_tickets_export"),
    ("GET", re.compile(r"^/api/tickets/(?P<id>[^/]+)$"), "api_ticket"),
    ("POST", re.compile(r"^/api/tickets/send$"), "api_tickets_send"),
    ("POST", re.compile(r"^/api/tickets/(?P<id>[^/]+)/remediate$"), "api_ticket_remediate"),
    ("POST", re.compile(r"^/api/tickets/(?P<id>[^/]+)$"), "api_ticket_update"),
    ("GET", re.compile(r"^/api/assets$"), "api_assets"),
    ("POST", re.compile(r"^/api/sources/fetch$"), "api_source_fetch"),
    ("POST", re.compile(r"^/api/analyze$"), "api_analyze"),
    ("GET", re.compile(r"^/api/findings$"), "api_findings"),
    ("POST", re.compile(r"^/api/findings$"), "api_finding_save"),
    ("POST", re.compile(r"^/api/findings/import$"), "api_findings_import"),
    ("POST", re.compile(r"^/api/findings/reset$"), "api_findings_reset"),
    ("DELETE", re.compile(r"^/api/findings/(?P<id>[^/]+)$"), "api_finding_delete"),
    ("GET", re.compile(r"^/api/knowledge$"), "api_knowledge"),
    ("POST", re.compile(r"^/api/knowledge$"), "api_note_save"),
    ("POST", re.compile(r"^/api/knowledge/search$"), "api_knowledge_search"),
    ("GET", re.compile(r"^/api/knowledge/(?P<name>[^/]+)$"), "api_note"),
    ("DELETE", re.compile(r"^/api/knowledge/(?P<name>[^/]+)$"), "api_note_delete"),
    ("GET", re.compile(r"^/api/audit$"), "api_audit"),
    ("POST", re.compile(r"^/api/settings$"), "api_settings"),
]
PUBLIC_API = {"api_session", "api_login"}


class ApiError(Exception):
    """Raised inside a handler to send a JSON error response."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


class Reply:
    """A non-JSON response: raw body, content type and extra headers."""

    def __init__(self, body, content_type, headers=None):
        self.body = body
        self.content_type = content_type
        self.headers = headers or {}


def _llm_configured():
    return bool(os.getenv("ANTHROPIC_API_KEY") and os.getenv("LLM_MODEL"))


def _servicenow_configured():
    return all(os.getenv(name) for name in ("SNOW_URL", "SNOW_USER", "SNOW_PASSWORD"))


def _servicenow_from_env():
    if not _servicenow_configured():
        raise RuntimeError("ServiceNow is not configured: set SNOW_URL, SNOW_USER and SNOW_PASSWORD")
    return ServiceNowClient(os.environ["SNOW_URL"], os.environ["SNOW_USER"], os.environ["SNOW_PASSWORD"])


def _qualys_configured():
    return all(os.getenv(name) for name in ("QUALYS_URL", "QUALYS_USER", "QUALYS_PASSWORD"))


def _microsoft_configured():
    return bool(os.getenv("MS_DEFENDER_TOKEN"))


def _qualys_from_env():
    if not _qualys_configured():
        raise RuntimeError("Qualys is not configured: set QUALYS_URL, QUALYS_USER and QUALYS_PASSWORD")
    return QualysClient(os.environ["QUALYS_URL"], os.environ["QUALYS_USER"], os.environ["QUALYS_PASSWORD"])


def _microsoft_from_env():
    if not _microsoft_configured():
        raise RuntimeError("Microsoft Defender is not configured: set MS_DEFENDER_TOKEN")
    return MicrosoftPatchClient(os.environ["MS_DEFENDER_TOKEN"],
                                base_url=os.getenv("MS_DEFENDER_URL") or "https://api.security.microsoft.com")


def analyze(store, actor="admin", trigger="panel", llm=None):
    """Run the pipeline over the findings in the store and merge the result into it."""
    findings = parse_findings(store.findings())
    settings = store.settings()
    thresholds = {key: settings[key] for key in ("review_confidence", "high_risk", "medium_risk")}
    tickets = pipeline.analyze(findings, knowledge=store.knowledge_dir, llm=llm, thresholds=thresholds)
    return store.merge_tickets(tickets, actor=actor, trigger=trigger)


def send_tickets(store, ids, client, actor="admin"):
    """Create approved tickets in ServiceNow. Each id gets an outcome: sent, skipped or error."""
    results = []
    for correlation_id in ids:
        try:
            ticket = store.ticket(correlation_id)
        except KeyError:
            results.append({"id": correlation_id, "outcome": "error", "detail": "unknown ticket"})
            continue
        if ticket.get("status") == "sent":
            results.append({"id": correlation_id, "outcome": "skipped",
                            "detail": f"already sent as {ticket.get('snow_number')}"})
            continue
        if ticket.get("status") != "approved":
            results.append({"id": correlation_id, "outcome": "skipped",
                            "detail": "approve the ticket before sending"})
            continue
        try:
            number = client.create(ticket)["number"]
        except Exception as error:  # network and ServiceNow errors are reported per ticket
            results.append({"id": correlation_id, "outcome": "error", "detail": f"{type(error).__name__}: {error}"})
            continue
        store.mark_sent(correlation_id, actor, number)
        results.append({"id": correlation_id, "outcome": "sent", "number": number})
    return results


def _read_import(text):
    """Parse a pasted JSON array or CSV export into finding rows."""
    return rows_from_text(text)


def _simulated_runner(asset, ticket):
    """Default runner for the remediation agent: simulates the host work, changes nothing."""
    label = f"{ticket.get('correlation_id')} {ticket.get('short_description') or ''}".strip()
    return SimulatedRunner(asset, label)


def asset_from_ticket(ticket):
    """Fallback asset record built from ticket fields when no asset export has been loaded."""
    return asset_row({
        "name": str(ticket.get("asset") or ticket.get("correlation_id") or "unknown"),
        "criticality": int(ticket.get("asset_criticality") or 3),
        "internet_facing": bool(ticket.get("internet_facing")),
        "source": "ticket", "details": {"note": "built from ticket fields; fetch a source for full details"},
    })


class AdminApp:
    """State shared by every request: the store, the password and the session table."""

    def __init__(self, store=None, password=None, llm_factory=default_llm, snow_factory=None,
                 source_factories=None, agent_factory=None, runner_factory=None, local_factory=None,
                 deepseek_factory=None):
        self.store = store if store is not None else AdminStore(ROOT / "admin_state.json")
        configured = password if password is not None else os.getenv("ADMIN_PASSWORD", "")
        self.default_password = not configured
        self.password = configured or "admin"
        self.llm_factory = llm_factory
        self.snow_factory = snow_factory or _servicenow_from_env
        self.source_factories = (source_factories if source_factories is not None
                                 else {"qualys": _qualys_from_env, "microsoft": _microsoft_from_env})
        # engine "auto" picks a reachable local LLM, then DeepSeek; the other engines are explicit.
        self.agent_factory = agent_factory if agent_factory is not None else default_agent_client
        self.deepseek_factory = deepseek_factory if deepseek_factory is not None else (
            deepseek_agent_client if agent_factory is None else agent_factory)
        self.local_factory = local_factory if local_factory is not None else local_agent_client
        self.runner_factory = runner_factory or _simulated_runner
        self.sessions = {}
        self.failures = {}
        self.lock = threading.Lock()

    def login(self, password, client):
        """Return (token, None) on success or (None, reason). Failed attempts are throttled."""
        now = time.monotonic()
        with self.lock:
            recent = [stamp for stamp in self.failures.get(client, []) if now - stamp < FAILURE_WINDOW]
            if len(recent) >= MAX_FAILURES:
                self.failures[client] = recent
                return None, "locked"
            if isinstance(password, str) and hmac.compare_digest(password.encode("utf-8"),
                                                                 self.password.encode("utf-8")):
                self.failures.pop(client, None)
                token = secrets.token_urlsafe(32)
                self.sessions = {key: expiry for key, expiry in self.sessions.items() if expiry > now}
                self.sessions[token] = now + SESSION_TTL
                return token, None
            recent.append(now)
            self.failures[client] = recent
            return None, "invalid"

    def logout(self, token):
        with self.lock:
            self.sessions.pop(token, None)

    def session_valid(self, token):
        if not token:
            return False
        with self.lock:
            expiry = self.sessions.get(token)
        return expiry is not None and expiry > time.monotonic()


class AdminHandler(BaseHTTPRequestHandler):
    """Routes requests to the AdminApp. make_server sets `app` on a per-server subclass."""

    app = None
    server_version = "VulnRemediationAdmin/1.0"

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def log_message(self, pattern, *args):
        logger.info("%s %s", self.address_string(), pattern % args)

    # --- plumbing --------------------------------------------------------
    def _dispatch(self, method):
        parsed = urlparse(self.path)
        # Read the body before anything can answer early: an unread body would make the
        # connection close abruptly and could be parsed as the next request on keep-alive.
        self._raw = b""
        if method in ("POST", "DELETE"):
            try:
                self._raw = self._read_raw()
            except ApiError as error:
                self._json(error.status, {"error": error.message})
                return
        for route_method, pattern, name in ROUTES:
            if route_method != method:
                continue
            match = pattern.match(parsed.path)
            if not match:
                continue
            if parsed.path.startswith("/api/") and name not in PUBLIC_API and not self._authenticated():
                self._json(401, {"error": "Sign in to use the admin panel."})
                return
            try:
                if method in ("POST", "DELETE"):
                    self._require_json()
                result = getattr(self, name)(match, parse_qs(parsed.query))
            except ApiError as error:
                self._json(error.status, {"error": error.message})
                return
            except Exception:
                logger.exception("unhandled error on %s %s", method, parsed.path)
                self._json(500, {"error": "Unexpected server error. See the server log."})
                return
            if isinstance(result, Reply):
                self._send(200, result.body, result.content_type, result.headers)
            elif isinstance(result, dict):
                self._json(200, result)
            else:
                self._json(500, {"error": "Unexpected server error. See the server log."})
            return
        self._json(404, {"error": "Not found"})

    def _send(self, status, body, content_type, headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status, payload):
        self._send(status, json.dumps(payload), "application/json; charset=utf-8")

    def _reply_json(self, payload, headers=None):
        return Reply(json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8", headers)

    def _require_json(self):
        content_type = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if content_type != "application/json":
            raise ApiError(415, "send JSON with Content-Type: application/json")

    def _read_raw(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError(400, "Content-Length must be a number")
        if length < 0 or length > MAX_BODY:
            self.close_connection = True
            raise ApiError(413, f"request body is limited to {MAX_BODY} bytes")
        return self.rfile.read(length) if length else b""

    def _body(self):
        raw = getattr(self, "_raw", b"")
        if not raw:
            return {}
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ApiError(400, "request body must be JSON")
        if not isinstance(payload, dict):
            raise ApiError(400, "request body must be a JSON object")
        return payload

    def _token(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except CookieError:
            return None
        morsel = jar.get(COOKIE_NAME)
        return morsel.value if morsel else None

    def _authenticated(self):
        return self.app.session_valid(self._token())

    # --- page and sessions ----------------------------------------------
    def _page(self, match, query):
        try:
            page = STATIC_PAGE.read_bytes()
        except OSError:
            raise ApiError(500, "the admin page is missing from the installation")
        return Reply(page, "text/html; charset=utf-8")

    def api_session(self, match, query):
        return {"authenticated": self._authenticated(), "default_password": self.app.default_password}

    def api_login(self, match, query):
        payload = self._body()
        token, problem = self.app.login(payload.get("password"), self.client_address[0])
        if problem == "locked":
            raise ApiError(429, "Too many failed attempts. Wait a minute and try again.")
        if problem:
            self.app.store.log("anonymous", "login.failed", self.client_address[0])
            raise ApiError(401, "Incorrect password.")
        self.app.store.log("admin", "login", self.client_address[0])
        cookie = f"{COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL}"
        return self._reply_json({"ok": True}, {"Set-Cookie": cookie})

    def api_logout(self, match, query):
        token = self._token()
        self.app.logout(token)
        if token:
            self.app.store.log("admin", "logout", self.client_address[0])
        cookie = f"{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
        return self._reply_json({"ok": True}, {"Set-Cookie": cookie})

    # --- overview --------------------------------------------------------
    def api_overview(self, match, query):
        store = self.app.store
        return {
            "stats": store.stats(),
            "settings": store.settings(),
            "config": {
                "llm": _llm_configured(),
                "servicenow": _servicenow_configured(),
                "deepseek": deepseek_configured(),
                "local_llm": local_llm_status(),
                "sources": {
                    "qualys": "qualys" in self.app.source_factories and _qualys_configured(),
                    "microsoft": "microsoft" in self.app.source_factories and _microsoft_configured(),
                    "file": True,
                    "demo": True,
                },
                "default_password": self.app.default_password,
                "state_path": str(store.state_path),
                "knowledge_dir": str(store.knowledge_dir),
            },
            "enums": {
                "statuses": list(STATUSES),
                "groups": list(ASSIGNMENT_GROUPS),
                "priorities": list(PRIORITIES),
                "sla_days": dict(SLA_DAYS),
                "flow": {status: sorted(targets) for status, targets in STATUS_FLOW.items()},
            },
            "runs": list(reversed(store.runs()[-10:])),
            "audit": store.audit(12),
        }

    # --- tickets ---------------------------------------------------------
    def api_tickets(self, match, query):
        def first(name):
            values = query.get(name) or []
            return values[0].strip() if values else ""

        tickets = self.app.store.tickets()
        status, group, priority = first("status"), first("group"), first("priority")
        needle = first("q").lower()
        if first("review") == "1":
            tickets = [ticket for ticket in tickets if ticket.get("review_required")]
        if status:
            tickets = [ticket for ticket in tickets if ticket.get("status") == status]
        if group:
            tickets = [ticket for ticket in tickets if ticket.get("assignment_group") == group]
        if priority:
            tickets = [ticket for ticket in tickets if ticket.get("urgency") == priority]
        if needle:
            tickets = [ticket for ticket in tickets if needle in _haystack(ticket)]
        tickets.sort(key=lambda ticket: (ticket.get("urgency", "3"), -ticket.get("risk_score", 0)))
        return {"tickets": tickets, "count": len(tickets)}

    def api_ticket(self, match, query):
        try:
            ticket = self.app.store.ticket(unquote(match["id"]))
        except KeyError:
            raise ApiError(404, "No ticket with that id.")
        return {"ticket": ticket, "asset": self.app.store.asset(ticket.get("asset"))}

    def api_ticket_update(self, match, query):
        correlation_id = unquote(match["id"])
        payload = self._body()
        changes = {key: payload[key] for key in
                   ("status", "assignment_group", "priority", "assignee", "note", "fix_by") if key in payload}
        if not changes:
            raise ApiError(400, "nothing to update")
        try:
            ticket = self.app.store.update_ticket(correlation_id, "admin", changes)
        except KeyError:
            raise ApiError(404, "No ticket with that id.")
        except ValueError as error:
            raise ApiError(400, str(error))
        self.app.store.log("admin", "ticket.update", correlation_id, json.dumps(changes, sort_keys=True)[:300])
        return {"ticket": ticket}

    def api_ticket_remediate(self, match, query):
        """Run the remediation agent for one ticket. A verified run closes the ticket."""
        correlation_id = unquote(match["id"])
        payload = self._body()
        engine = str(payload.get("engine") or "auto").strip().lower()
        if engine not in ("auto", "deepseek", "local", "simulated"):
            raise ApiError(400, "engine must be auto, deepseek, local or simulated")
        store = self.app.store
        try:
            ticket = store.ticket(correlation_id)
        except KeyError:
            raise ApiError(404, "No ticket with that id.")
        if ticket.get("status") == "closed":
            raise ApiError(409, "the ticket is already closed")
        client = None
        if engine != "simulated":
            factory = {"auto": self.app.agent_factory, "deepseek": self.app.deepseek_factory,
                       "local": self.app.local_factory}[engine]
            try:
                client = factory()
            except (RuntimeError, ValueError) as error:
                raise ApiError(409, str(error))
            if client is None and engine == "deepseek":
                raise ApiError(409, "DeepSeek is not configured: set DEEPSEEK_API_KEY")
            if client is None and engine == "local":
                raise ApiError(409, f"no local LLM is reachable at {local_llm_status()['url']}: start Ollama or set "
                                    "LOCAL_LLM_URL and LOCAL_LLM_MODEL, then restart the panel")
        asset = store.asset(ticket.get("asset")) or asset_from_ticket(ticket)
        record = run_agent(client, ticket, asset, runner=self.app.runner_factory(asset, ticket),
                           guidance=ticket.get("description"))
        ticket = store.record_remediation(correlation_id, "admin", record)
        store.log("admin", "ticket.remediate", correlation_id,
                  f"{record.get('engine')}: {record.get('status')} - {str(record.get('summary') or '')[:160]}")
        if record.get("status") == "error":
            raise ApiError(502, record.get("error") or "the remediation agent failed")
        return {"ticket": ticket, "asset": asset, "remediation": ticket.get("remediation") or record,
                "closed": ticket.get("status") == "closed"}

    def api_tickets_send(self, match, query):
        payload = self._body()
        ids = payload.get("ids")
        if not isinstance(ids, list) or not ids:
            raise ApiError(400, "select at least one ticket")
        ids = [str(item) for item in ids][:MAX_SEND]
        try:
            client = self.app.snow_factory()
        except RuntimeError as error:
            raise ApiError(409, str(error))
        results = send_tickets(self.app.store, ids, client, actor="admin")
        sent = sum(1 for result in results if result["outcome"] == "sent")
        self.app.store.log("admin", "ticket.send", f"{len(ids)} ticket(s)",
                           f"{sent} sent, {len(results) - sent} skipped or failed")
        return {"results": results, "sent": sent}

    def api_tickets_export(self, match, query):
        fmt = ((query.get("format") or ["json"])[0]).lower()
        tickets = self.app.store.tickets()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        if fmt == "csv":
            columns = ["correlation_id", "short_description", "assignment_group", "urgency", "impact", "status",
                       "fix_by", "risk_score", "confidence", "category", "asset", "cvss", "review_required",
                       "assignee", "snow_number", "updated_at"]
            buffer = io.StringIO()
            writer = csv.DictWriter(buffer, fieldnames=columns, extrasaction="ignore")
            writer.writeheader()
            for ticket in tickets:
                writer.writerow({key: ticket.get(key, "") for key in columns})
            headers = {"Content-Disposition": f'attachment; filename="vulnremediation-tickets-{stamp}.csv"'}
            return Reply(buffer.getvalue().encode("utf-8"), "text/csv; charset=utf-8", headers)
        headers = {"Content-Disposition": f'attachment; filename="vulnremediation-tickets-{stamp}.json"'}
        return Reply(json.dumps(tickets, indent=2).encode("utf-8"), "application/json; charset=utf-8", headers)

    # --- assets and sources ----------------------------------------------
    def api_assets(self, match, query):
        return {"assets": self.app.store.assets()}

    def api_source_fetch(self, match, query):
        """Pull findings and asset details from Qualys, Microsoft Defender, a pasted file or demo data."""
        payload = self._body()
        name = str(payload.get("source") or "").strip().lower()
        if name not in ("qualys", "microsoft", "file", "demo"):
            raise ApiError(400, "source must be qualys, microsoft, file or demo")
        store = self.app.store
        assets = []
        if name == "demo":
            count = payload.get("count")
            count = MAX_DEMO if count is None else count
            if isinstance(count, bool) or not isinstance(count, (int, float)) or int(count) != count \
                    or not 1 <= int(count) <= MAX_DEMO:
                raise ApiError(400, f"count must be a whole number from 1 to {MAX_DEMO}")
            pulled = dummy_dataset(int(count))
            rows, assets = pulled["findings"], pulled["assets"]
        elif name == "file":
            text = payload.get("text")
            if not isinstance(text, str) or not text.strip():
                raise ApiError(400, "paste JSON or CSV findings first")
            try:
                rows = _read_import(text)
            except ValueError as error:
                raise ApiError(400, str(error))
        else:
            factory = self.app.source_factories.get(name)
            if factory is None:
                raise ApiError(409, f"{name} is not configured")
            try:
                client = factory()
            except (RuntimeError, ValueError) as error:
                raise ApiError(409, str(error))
            try:
                pulled = client.fetch()
            except SourceError as error:
                raise ApiError(502, str(error))
            except (RuntimeError, ValueError) as error:
                raise ApiError(502, f"{name} fetch failed: {error}")
            rows = pulled.get("findings") if isinstance(pulled, dict) else None
            assets = pulled.get("assets") if isinstance(pulled, dict) else None
            if not isinstance(rows, list) or not isinstance(assets, list):
                raise ApiError(502, f"{name} returned an unexpected result")
        if not rows:
            raise ApiError(422, f"{name} returned no findings")
        try:
            findings = store.replace_findings(rows)
        except ValueError as error:
            raise ApiError(400, f"{name}: {error}")
        try:
            stored = store.merge_assets(assets or assets_from_findings(findings, source=name), source=name)
        except ValueError as error:
            raise ApiError(400, f"{name}: {error}")
        store.log("admin", "source.fetch", name, f"{len(findings)} finding(s), {len(stored)} asset(s)")
        return {"source": name, "findings": findings, "assets": stored, "count": len(findings)}

    # --- analyse ---------------------------------------------------------
    def api_analyze(self, match, query):
        payload = self._body()
        llm = None
        if payload.get("llm"):
            if not _llm_configured():
                raise ApiError(409, "LLM guidance needs ANTHROPIC_API_KEY and LLM_MODEL.")
            llm = self.app.llm_factory()
        try:
            summary = analyze(self.app.store, actor="admin", trigger="panel", llm=llm)
        except ValueError as error:
            raise ApiError(400, str(error))
        self.app.store.log("admin", "pipeline.run", f"run #{summary['id']}",
                           f"{summary['tickets']} tickets, {summary['review_queue']} for review")
        return {"run": summary, "tickets": self.app.store.tickets(), "stats": self.app.store.stats()}

    # --- findings --------------------------------------------------------
    def api_findings(self, match, query):
        return {"findings": self.app.store.findings()}

    def api_finding_save(self, match, query):
        payload = self._body()
        try:
            finding = self.app.store.save_finding(payload)
        except ValueError as error:
            raise ApiError(400, str(error))
        self.app.store.log("admin", "finding.save", finding["id"], finding["title"])
        return {"finding": finding, "findings": self.app.store.findings()}

    def api_findings_import(self, match, query):
        payload = self._body()
        text = payload.get("text")
        if not isinstance(text, str) or not text.strip():
            raise ApiError(400, "paste JSON or CSV findings first")
        try:
            findings = self.app.store.replace_findings(_read_import(text))
        except ValueError as error:
            raise ApiError(400, str(error))
        try:
            self.app.store.merge_assets(assets_from_findings(findings, source="file"))
        except ValueError as error:
            raise ApiError(400, str(error))
        self.app.store.log("admin", "findings.import", f"{len(findings)} finding(s)")
        return {"findings": findings, "count": len(findings)}

    def api_findings_reset(self, match, query):
        findings = self.app.store.reset_findings()
        self.app.store.log("admin", "findings.reset", f"{len(findings)} finding(s)")
        return {"findings": findings, "count": len(findings)}

    def api_finding_delete(self, match, query):
        finding_id = unquote(match["id"])
        if not self.app.store.delete_finding(finding_id):
            raise ApiError(404, "No finding with that id.")
        self.app.store.log("admin", "finding.delete", finding_id)
        return {"deleted": finding_id, "findings": self.app.store.findings()}

    # --- knowledge base --------------------------------------------------
    def api_knowledge(self, match, query):
        return {"notes": self.app.store.notes()}

    def api_note(self, match, query):
        name = unquote(match["name"])
        try:
            content = self.app.store.read_note(name)
        except ValueError as error:
            raise ApiError(400, str(error))
        except KeyError:
            raise ApiError(404, "No note with that name.")
        return {"name": name, "content": content}

    def api_note_save(self, match, query):
        payload = self._body()
        try:
            saved = self.app.store.write_note(payload.get("name"), payload.get("content"))
        except ValueError as error:
            raise ApiError(400, str(error))
        self.app.store.log("admin", "knowledge.save", saved["name"], f"{saved['size']} bytes")
        return {"note": saved, "notes": self.app.store.notes()}

    def api_note_delete(self, match, query):
        name = unquote(match["name"])
        try:
            deleted = self.app.store.delete_note(name)
        except ValueError as error:
            raise ApiError(400, str(error))
        if not deleted:
            raise ApiError(404, "No note with that name.")
        self.app.store.log("admin", "knowledge.delete", name)
        return {"deleted": name, "notes": self.app.store.notes()}

    def api_knowledge_search(self, match, query):
        payload = self._body()
        text = payload.get("query")
        if not isinstance(text, str) or not text.strip():
            raise ApiError(400, "type a question to search the knowledge base")
        try:
            limit = max(1, min(int(payload.get("limit", 3)), 10))
        except (TypeError, ValueError):
            raise ApiError(400, "limit must be a number")
        try:
            retriever = TfidfRetriever.from_folder(self.app.store.knowledge_dir)
        except ValueError as error:
            raise ApiError(409, str(error))
        results = [{"score": round(score, 4), "source": document.metadata.get("source", ""),
                    "excerpt": document.page_content[:600].strip()}
                   for score, document in retriever.rank(text, limit=limit) if score > 0]
        return {"results": results}

    # --- audit and settings ----------------------------------------------
    def api_audit(self, match, query):
        raw_limit = (query.get("limit") or ["100"])[0]
        try:
            limit = max(1, min(int(raw_limit), 1000))
        except ValueError:
            raise ApiError(400, "limit must be a number")
        return {"audit": self.app.store.audit(limit)}

    def api_settings(self, match, query):
        payload = self._body()
        try:
            settings = self.app.store.update_settings(payload)
        except ValueError as error:
            raise ApiError(400, str(error))
        self.app.store.log("admin", "settings.update", json.dumps(settings, sort_keys=True))
        return {"settings": settings}


def _haystack(ticket):
    parts = [ticket.get("correlation_id"), ticket.get("short_description"), ticket.get("description"),
             ticket.get("assignment_group"), ticket.get("category"), ticket.get("asset"), ticket.get("assignee")]
    return " ".join(str(part) for part in parts if part).lower()


def make_server(app, host="127.0.0.1", port=8080):
    """Build an HTTP server bound to host:port. Pass port 0 to let the OS pick a free port."""
    handler = type("BoundAdminHandler", (AdminHandler,), {"app": app})
    return ThreadingHTTPServer((host, port), handler)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Serve the VulnRemediation admin panel.")
    parser.add_argument("--host", default="127.0.0.1", help="address to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="port to bind (default: 8080)")
    parser.add_argument("--state", type=Path, default=None,
                        help="state file (default: <repo>/admin_state.json)")
    parser.add_argument("--knowledge", type=Path, default=None,
                        help="knowledge folder (default: data/knowledge)")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    store = AdminStore(args.state or ROOT / "admin_state.json", knowledge_dir=args.knowledge)
    app = AdminApp(store, password=os.getenv("ADMIN_PASSWORD") or "")
    if app.default_password:
        logger.warning("ADMIN_PASSWORD is not set: using the development password 'admin'")
    server = make_server(app, args.host, args.port)
    host, port = server.server_address[:2]
    print(f"VulnRemediation admin panel: http://{host}:{port}/  (Ctrl+C to stop)")
    print(f"State file: {store.state_path}")
    if app.default_password:
        print("ADMIN_PASSWORD is not set: signing in with the development password 'admin'")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
