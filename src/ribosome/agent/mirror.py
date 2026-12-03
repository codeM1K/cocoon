"""The Mirror: the principal's local view and control surface (RIB-ICD-006 §7).

Requirements: SEE-3, SEE-7, ACT-3, ACT-6, INJ-8, MIR-1, MIR-2.
Every value is HTML-escaped. Untrusted and AI-generated text is labelled as such.
"""

from __future__ import annotations

import hmac
import html
import secrets
import threading
from datetime import UTC, datetime
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, quote, urlparse

from ribosome.agent.principal import (
    load_principal_key,
    sign_action_approval,
    sign_promotion,
)
from ribosome.agent.reader import LocalFact
from ribosome.errors import RibosomeError
from ribosome.provenance import Provenance
from ribosome.schemas.common import TIERS

if TYPE_CHECKING:
    from ribosome.agent.runtime import Ribosome

MAX_FORM = 64 * 1024
SESSION_COOKIE = "ribosome_session"
CSP = ("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
       "frame-ancestors 'none'; base-uri 'none'")
e = html.escape

STYLE = """
body{font:15px/1.5 system-ui,sans-serif;max-width:980px;margin:24px auto;padding:0 16px;
color:#1d1d1f;background:#fafaf8}
nav a{margin-right:14px}h1{font-size:22px}h2{font-size:17px;margin-top:28px}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:6px;
text-align:left;vertical-align:top}.untrusted{border-left:3px solid #c0392b;background:#fbeeee;
padding:6px 10px;white-space:pre-wrap;word-break:break-word}.ai{border-left:3px solid #8e44ad;
background:#f4eefa;padding:6px 10px}.msg{background:#e7f1fb;padding:8px 12px}
pre{white-space:pre-wrap;background:#f0efec;padding:8px}form{display:inline}
.label{font-size:12px;color:#666}
"""


def _ts(t: int | None) -> str:
    if not t:
        return ""
    return datetime.fromtimestamp(int(t), tz=UTC).strftime("%Y-%m-%d %H:%M UTC")


class MirrorServer:
    def __init__(self, ribosome: Ribosome, port: int = 0) -> None:
        self.ribosome = ribosome
        self.csrf = secrets.token_urlsafe(32)
        # Loopback is not authentication: any local user can connect. The login secret is
        # shown only to the principal (console output of `ribosome run`); opening the login link
        # sets an HttpOnly, SameSite=Strict session cookie that every other request needs.
        self.login_secret = secrets.token_urlsafe(32)
        self.session = secrets.token_urlsafe(32)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), self._handler())  # MIR-1
        self.httpd.daemon_threads = True
        self.port = int(self.httpd.server_address[1])
        self.allowed_hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}

    @property
    def login_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/login?key={self.login_secret}"

    def start(self) -> None:
        threading.Thread(target=self.httpd.serve_forever, name="ribosome-mirror",
                         daemon=True).start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    # pages ------------------------------------------------------------------------------

    def _form(self, action: str, fields: dict[str, str], label: str,
              extra: str = "") -> str:
        hidden = "".join(f'<input type="hidden" name="{e(k)}" value="{e(v)}">'
                         for k, v in fields.items())
        return (f'<form method="post" action="{e(action)}">'
                f'<input type="hidden" name="csrf" value="{e(self.csrf)}">{hidden}{extra}'
                f'<button type="submit">{e(label)}</button></form>')

    def _page(self, title: str, body: str, msg: str = "") -> str:
        nav = " ".join(f'<a href="{p}">{n}</a>' for p, n in (
            ("/", "Overview"), ("/records", "Everything stored"), ("/proposals", "Proposals"),
            ("/actions", "Actions and approvals"), ("/trust", "Trust")))
        m = f'<p class="msg">{e(msg)}</p>' if msg else ""
        return (f"<!doctype html><html><head><meta charset='utf-8'><title>{e(title)}</title>"
                f"<style>{STYLE}</style></head><body><nav>{nav}</nav><h1>{e(title)}</h1>{m}"
                f"{body}</body></html>")

    def page_overview(self) -> str:
        c = self.ribosome
        g = c.state.held_genome()
        rows = "".join(f"<tr><td>{e(k)}</td><td>{v}</td></tr>" for k, v in c.state.rungs().items())
        sources = ""
        for s in c.sight.effective_sources():
            tiers = "".join(f'<option value="{t}">{t}</option>' for t in ("S0", "S1", "S2"))
            sel = f'<select name="tier">{tiers}<option value="remove">remove</option></select>'
            form = self._form("/sight/lower", {"source_id": s.source.source_id}, "Lower", sel)
            sources += (f"<tr><td>{e(s.source.source_id)}</td><td>{e(s.source.kind)}</td>"
                        f"<td>{e(s.source.location)}</td><td>{e(s.tier)}</td><td>"
                        f"{form}</td></tr>")
        notes = "".join(
            f"<li>{e(r.body['text'])} <span class='label'>{e(_ts(r.created_at))}</span></li>"
            for r in c.store.records("notification")[:20])
        pause = (self._form("/unpause", {}, "Resume the ribosome") if c.state.paused
                 else self._form("/pause", {}, "Pause the ribosome"))
        body = (
            f"<p>Ribosome <b>{e(c.ribosome_id)}</b> on host <b>{e(c.state.cert.host_id)}</b>, "
            f"working for <b>{e(c.state.seed.who.principal_name)}</b> "
            f"({e(c.state.seed.who.role)}). Stage: <b>{e(c.stage())}</b>.</p>"
            f"<p>{pause}</p>"
            f"<h2>Purpose</h2><p>{e(g.purpose if g else 'No policy received yet.')}</p>"
            f"<h2>What it may observe</h2><table><tr><th>Source</th><th>Kind</th>"
            f"<th>Location</th><th>Tier</th><th></th></tr>{sources}</table>"
            f"<p class='label'>Lowering takes effect before the next cycle and needs no "
            f"passphrase. Raising needs a new grant signed with your key.</p>"
            f"<h2>Trust per action class (rung 0–4)</h2><table>{rows}</table>"
            f"<h2>Notifications</h2><ul>{notes}</ul>")
        return self._page("Your ribosome", body)

    def _render_fact(self, f: LocalFact) -> str:
        parts = []
        for name, pv in sorted(f.fields.items()):
            if pv.prov == Provenance.TAINTED and name == "summary":
                # RIB-TR-013: planted instructions can take over the summary, so the label
                # says what the text is (RIB-SEC-007 RR-5).
                parts.append(f"<div class='ai'><span class='label'>AI-generated summary of "
                             f"untrusted content. The content can dictate what this says; read "
                             f"the text itself before relying on it.</span><br>"
                             f"{e(str(pv.value))}</div>")
            elif pv.prov == Provenance.TAINTED:
                parts.append(f"<div class='untrusted'><span class='label'>{e(name)} — untrusted "
                             f"text from source {e(f.source_id)}</span>\n{e(str(pv.value))}</div>")
            else:
                parts.append(f"<span class='label'>{e(name)}</span> {e(str(pv.value))} ")
        return "".join(parts)

    def page_records(self) -> str:
        c = self.ribosome
        rows = []
        for r in c.store.records()[:500]:
            if r.kind == "fact":
                content = self._render_fact(LocalFact.from_json(r.body))
            elif r.kind == "proposal":
                content = e(r.body.get("request", {}).get("params", {}).get(
                    "title", {}).get("v", "proposal"))
            else:
                content = e(", ".join(f"{k}" for k in r.body))
            actions = (self._form("/records/delete", {"id": r.id}, "Delete") + " " +
                       self._form("/records/pin", {"id": r.id}, "Unpin" if r.pinned else "Keep"))
            rows.append(f"<tr><td>{e(r.kind)}<br><span class='label'>{e(r.id)}</span></td>"
                        f"<td>{e(r.tier)}</td><td>{e(_ts(r.created_at))}<br>"
                        f"<span class='label'>expires {e(_ts(r.expires_at))}</span></td>"
                        f"<td>{content}</td><td>{actions}</td></tr>")
        body = ("<p>Everything this ribosome holds about your work. Deleting removes it from the "
                "encrypted store.</p><table><tr><th>Kind</th><th>Tier</th><th>When</th>"
                f"<th>Content</th><th></th></tr>{''.join(rows)}</table>")
        return self._page("Everything stored", body)

    def page_proposals(self) -> str:
        out = []
        reasons = "".join(f'<option value="{r}">{r}</option>'
                          for r in ("wrong", "not_now", "not_my_job", "already_done"))
        for r in self.ribosome.store.records("proposal"):
            req = r.body.get("request", {})
            params = req.get("params", {})
            title = params.get("title", {}).get("v", req.get("action_class", "proposal"))
            draft = params.get("draft", {}).get("v", "")
            status = r.body.get("status", "")
            buttons = ""
            if status == "open":
                buttons = (self._form("/proposals/decide", {"id": r.id, "decision": "accept"},
                                      "Accept") + " " +
                           self._form("/proposals/decide", {"id": r.id, "decision": "reject"},
                                      "Reject", f'<select name="reason">{reasons}</select>'))
            out.append(
                f"<h2>{e(str(title))}</h2><p>Status: <b>{e(status)}</b>. Expected effect: "
                f"{e(str(req.get('expected_effect', '')))}. Stated confidence: "
                f"{int(req.get('confidence_permille', 0)) / 10:.0f}%.</p>"
                + (f"<pre>{e(str(draft))}</pre>" if draft else "")
                + f"<p class='label'>Evidence: {e(', '.join(req.get('evidence', [])[:20]))}</p>"
                + buttons)
        return self._page("Proposals", "".join(out) or "<p>No proposals yet.</p>")

    def page_actions(self) -> str:
        out = []
        pp = '<input type="password" name="passphrase" placeholder="your passphrase" required>'
        for r in self.ribosome.store.records("action"):
            req = r.body.get("request", {})
            status = r.body.get("status", "")
            params = {k: v.get("v") for k, v in req.get("params", {}).items()}
            buttons = ""
            if status == "pending_approval":
                buttons = self._form("/actions/approve", {"id": r.id}, "Approve", pp)
            elif status == "executed":
                buttons = (self._form("/actions/undo", {"id": r.id}, "Undo") + " " +
                           self._form("/actions/incident", {"id": r.id}, "Flag as incident"))
            reasons = ", ".join(r.body.get("approval_reasons", []))
            out.append(f"<tr><td>{e(req.get('action_class', ''))}</td><td>{e(status)}<br>"
                       f"<span class='label'>{e(reasons)}</span></td><td>{e(str(params))}</td>"
                       f"<td>{e(_ts(r.body.get('executed_at')))}</td><td>{buttons}</td></tr>")
        body = ("<table><tr><th>Class</th><th>Status</th><th>Parameters</th><th>Executed</th>"
                f"<th></th></tr>{''.join(out)}</table>")
        return self._page("Actions and approvals", body)

    def page_trust(self) -> str:
        pp = '<input type="password" name="passphrase" placeholder="your passphrase" required>'
        rows = ""
        for name, rung in self.ribosome.state.rungs().items():
            form = self._form("/trust/promote", {"action_class": name, "rung": str(rung + 1)},
                              f"Promote to rung {rung + 1}", pp) if rung < 4 else ""
            rows += f"<tr><td>{e(name)}</td><td>{rung}</td><td>{form}</td></tr>"
        body = ("<p>Promotion needs your signature and, from rung 3, evidence that the "
                "governance plane checks. Rung 4 is only possible for reversible actions.</p>"
                f"<table><tr><th>Action class</th><th>Rung</th><th></th></tr>{rows}</table>")
        return self._page("Trust", body)

    # actions ---------------------------------------------------------------------------

    def act(self, path: str, form: dict[str, str]) -> tuple[str, str]:
        """Perform a POST action; returns (redirect path, message)."""
        c = self.ribosome
        with c.lock:
            if path == "/records/delete":
                c.store.delete(form["id"])
                c.audit.append("record_deleted_by_principal", record_id=form["id"])
                return "/records", "Deleted."
            if path == "/records/pin":
                rec = c.store.get(form["id"])
                c.store.pin(rec.id, not rec.pinned)
                return "/records", "Updated."
            if path == "/sight/lower":
                tier = form.get("tier", "remove")
                if tier != "remove" and tier not in TIERS:
                    raise ValueError("unknown tier")
                c.sight.lower(form["source_id"], None if tier == "remove" else tier)  # type: ignore[arg-type]
                return "/", "Sight lowered."
            if path == "/pause":
                c.state.set_paused(True)
                return "/", "Paused. The ribosome observes and does nothing until resumed."
            if path == "/unpause":
                c.state.set_paused(False)
                return "/", "Resumed."
            if path == "/proposals/decide":
                accepted = form.get("decision") == "accept"
                c.gateway.decide_proposal(form["id"], accepted, form.get("reason"))
                return "/proposals", "Recorded."
            if path == "/actions/undo":
                c.gateway.undo(form["id"])
                return "/actions", "Undone."
            if path == "/actions/incident":
                c.gateway.flag_incident(form["id"])
                return "/actions", "Flagged; trust in this class was lowered at once."
            if path == "/actions/approve":
                rec = c.store.get(form["id"])
                key = load_principal_key(c.home, form["passphrase"])
                c.refresh_orders()  # a halt published since the last cycle stops it
                approval = sign_action_approval(
                    key, c.ribosome_id, rec.id, rec.body["request"]["action_class"],
                    rec.body["params_digest"], c.clock())
                d = c.gateway.approve(rec.id, approval)
                return "/actions", f"Approval result: {d.status} {d.reason}".strip()
            if path == "/trust/promote":
                key = load_principal_key(c.home, form["passphrase"])
                approval = sign_promotion(key, c.ribosome_id, form["action_class"],
                                          int(form["rung"]), c.clock())
                c.gov.request("promote", {"approval": approval.to_json()})
                c.sync()
                return "/trust", "Promoted."
        raise RibosomeError("unknown action")

    # HTTP --------------------------------------------------------------------------------

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        mirror = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "ribosome-mirror"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send(self, status: int, text: str, location: str | None = None) -> None:
                data = text.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Security-Policy", CSP)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Cache-Control", "no-store")
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _host_ok(self) -> bool:
                return self.headers.get("Host", "") in mirror.allowed_hosts  # MIR-2

            def _authenticated(self) -> bool:
                jar = SimpleCookie()
                try:
                    jar.load(self.headers.get("Cookie", ""))
                except CookieError:
                    return False
                morsel = jar.get(SESSION_COOKIE)
                return morsel is not None and hmac.compare_digest(morsel.value, mirror.session)

            def do_GET(self) -> None:
                if not self._host_ok():
                    self._send(421, "misdirected request")
                    return
                url = urlparse(self.path)
                if url.path == "/login":
                    key = parse_qs(url.query).get("key", [""])[0]
                    if not hmac.compare_digest(key, mirror.login_secret):
                        self._send(401, "wrong login link")
                        return
                    self.send_response(303)
                    self.send_header("Set-Cookie", f"{SESSION_COOKIE}={mirror.session}; "
                                     "HttpOnly; SameSite=Strict; Path=/")
                    self.send_header("Location", "/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if not self._authenticated():
                    self._send(401, "Open the Mirror through the login link printed by "
                                    "'ribosome run'.")
                    return
                msg = parse_qs(url.query).get("msg", [""])[0][:300]
                pages = {"/": mirror.page_overview, "/records": mirror.page_records,
                         "/proposals": mirror.page_proposals, "/actions": mirror.page_actions,
                         "/trust": mirror.page_trust}
                page = pages.get(url.path)
                if page is None:
                    self._send(404, "not found")
                    return
                with mirror.ribosome.lock:
                    text = page()
                if msg:
                    text = text.replace("<nav>", f"<p class='msg'>{e(msg)}</p><nav>", 1)
                self._send(200, text)

            def do_POST(self) -> None:
                try:
                    n = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    n = -1
                if n < 0 or n > MAX_FORM:
                    self.close_connection = True
                    self._send(400, "bad request")
                    return
                body = self.rfile.read(n)  # drain before any reply (avoids TCP resets)
                if not self._host_ok():
                    self._send(421, "misdirected request")
                    return
                origin = self.headers.get("Origin")
                if origin and urlparse(origin).netloc not in mirror.allowed_hosts:
                    self._send(403, "cross-origin request refused")
                    return
                if not self._authenticated():
                    self._send(401, "not signed in")
                    return
                ctype = self.headers.get("Content-Type", "")
                if not ctype.startswith("application/x-www-form-urlencoded"):
                    self._send(400, "bad request")
                    return
                raw = parse_qs(body.decode("utf-8", errors="replace"))
                form = {k: v[0] for k, v in raw.items() if v}
                if not hmac.compare_digest(form.get("csrf", ""), mirror.csrf):
                    self._send(403, "missing or wrong CSRF token")
                    return
                try:
                    where, msg = mirror.act(urlparse(self.path).path, form)
                except (RibosomeError, KeyError, ValueError) as exc:
                    where, msg = "/", f"Refused: {exc}"
                self._send(303, "", location=f"{where}?msg={quote(msg)}")

        return Handler
