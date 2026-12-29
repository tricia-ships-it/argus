"""
VAPT Assessment & Remediation Tracker, offline Flask application.

Runs entirely on the internal network. No internet calls, no telemetry, no outbound data.
Data lives in a local SQLite file (vapt.db) next to this script.

Usage:
    pip install flask openpyxl   # one-time, on a machine that can reach PyPI,
                                 # or install from an offline wheel cache
    python app.py                # serves on http://127.0.0.1:5000 by default

Bind to the internal interface for team access, e.g.:
    python app.py --host 10.0.0.5 --port 8080
"""
import argparse
import base64
import hashlib
import io
import os
import re
import sqlite3
from datetime import date, datetime

from flask import (
    Flask, g, render_template, request, redirect, url_for,
    jsonify, send_file, abort, flash, session, Response,
)

import engine
import cvss as cvss_mod
import cred_audit
import notifications
from parsers import detect_and_parse
import scanner as scanner_mod
import auth
import compliance
import asset_classify
import threatintel
import phishing
import delivery
import sending
import snapshots
import zoho
import siem
import mfa
import engagement as engagement_mod
import roe_extract
import scanflow
import scanrunner
from siem_listener import listener as syslog_listener
import csv as _csv
import json as _json
import threading
import time
import uuid
from datetime import timedelta

APP_DIR = os.path.dirname(os.path.abspath(__file__))
# The database lives next to the app by default. ARGUS_DB can point it
# elsewhere, which the migration self-test uses to work on a temporary copy.
DB_PATH = os.environ.get("ARGUS_DB") or os.path.join(APP_DIR, "vapt.db")
APP_VERSION = "1.0"

app = Flask(__name__)
app.secret_key = auth.load_or_create_secret(APP_DIR)
app.permanent_session_lifetime = timedelta(hours=12)
auth.register_db_getter(lambda: get_db())

# --- session cookie hardening -------------------------------------------------
# HttpOnly keeps the cookie out of JS; SameSite=Lax blocks it on cross-site POSTs
# (a strong CSRF mitigation on its own); Secure is enabled when serving over
# HTTPS, set VAPT_HTTPS=1 behind a TLS reverse proxy.
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("VAPT_HTTPS", "") in ("1", "true", "yes"),
    MAX_CONTENT_LENGTH=64 * 1024 * 1024, # cap uploads at 64 MB
)

import secrets as _secrets

# --- CSRF protection ----------------------------------------------------------
# Session-bound token, required on every state-changing (non-GET) request.
# SameSite=Lax already blocks cross-site form POSTs; this token defends the
# JSON/fetch endpoints and gives defence-in-depth against same-site attacks.
CSRF_EXEMPT = {"siem_ingest"}  # machine-to-machine log ingest, gated by a key


def csrf_token():
    tok = session.get("_csrf")
    if not tok:
        tok = _secrets.token_urlsafe(32)
        session["_csrf"] = tok
    return tok


@app.before_request
def _csrf_protect():
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    if request.endpoint in CSRF_EXEMPT:
        return
    sent = (request.form.get("_csrf")
            or request.headers.get("X-CSRF-Token")
            or (request.get_json(silent=True) or {}).get("_csrf"))
    if not sent or sent != session.get("_csrf"):
        abort(400, description="Invalid or missing CSRF token. Reload the page and try again.")


@app.before_request
def _require_first_run_setup():
    # Until the first account exists, send everything to the setup page so the
    # admin can create their own profile. Static assets and the setup endpoint
    # itself are exempt.
    if request.endpoint in ("setup", "static") or request.endpoint is None:
        return
    if auth.needs_setup(get_db()):
        return redirect(url_for("setup"))


@app.before_request
def _require_password_change():
    # A teammate created by an admin must set their own password before using
    # anything else. This is checked on EVERY request, not just at login, so the
    # forced-change step cannot be skipped by navigating to another page.
    ep = request.endpoint
    if ep in ("change_password", "logout", "setup", "static") or ep is None:
        return
    # In a view-as session the admin has already authenticated; do not force the
    # viewed user's password change on them.
    if auth.is_impersonating():
        return
    u = auth.current_user(get_db())
    if u and u["must_change_pw"]:
        if request.method == "GET":
            return redirect(url_for("change_password"))
        # Block writes too, including API posts, until the password is set.
        return ("Password change required. Open Argus and set a new password.", 403)


def _mfa_required_for(db, role):
    level = get_setting(db, "mfa_required", "all")
    if level == "off":
        return False
    if level == "admins":
        return role == "admin"
    return True


@app.before_request
def _require_mfa_enrollment():
    # When MFA is required, a logged-in user who has not set up an authenticator
    # is sent to do so before anything else. A pending password change takes
    # priority (handled separately), and the MFA pages themselves are exempt.
    ep = request.endpoint
    if ep in ("mfa_setup", "mfa_login", "mfa_regen_backup", "logout",
              "setup", "change_password", "static") or ep is None:
        return
    # A view-as session rides on the admin's own authentication; the viewed
    # user's MFA enrollment is not required to inspect their view.
    if auth.is_impersonating():
        return
    u = auth.current_user(get_db())
    if not u or u["must_change_pw"] or u["mfa_enabled"]:
        return
    if _mfa_required_for(get_db(), u["role"]):
        if request.method == "GET":
            return redirect(url_for("mfa_setup"))
        return ("Multi-factor setup is required. Open Argus and set up your authenticator app.", 403)


@app.after_request
def _security_headers(resp):
    # The same headers the scanner flags when missing on a host, set them here.
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    # Self-only CSP: the UI uses only same-origin assets and inline scripts.
    resp.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    )
    return resp


@app.context_processor
def _inject_csrf():
    return {"csrf_token": csrf_token}


# Short descriptions shown when hovering a sidebar tab, so anyone can tell what
# each section is for without clicking into it.
NAV_TIPS = {
    "Dashboard": "Your live operations overview: posture, alerts and activity at a glance.",
    "Findings": "Every vulnerability found, with its risk, status and fix.",
    "Engagements": "Your tests and their Rules of Engagement, scope and findings.",
    "Assigned to me": "The findings and work assigned to you.",
    "Asset register": "Your inventory of systems, classified and tracked.",
    "Hosts at risk": "The assets carrying the most open or severe findings.",
    "Compliance": "How your findings map to the control frameworks you follow.",
    "Remediation": "Track fixes: what is due, overdue and done.",
    "Compare scans": "What changed between two scans: new, fixed and recurring.",
    "Threats": "Known-exploited vulnerabilities and advisories relevant to you.",
    "Phishing": "Plan and track phishing-awareness campaigns.",
    "SIEM overview": "What your security logs look like at a glance.",
    "SIEM alerts": "Alerts raised from your logs, worst first, with triage.",
    "Events": "The raw security log events Argus has collected.",
    "Detection rules": "The rules that turn events into alerts.",
    "Import results": "Load scan results from Nessus, Nmap and other tools.",
    "Scheduled scans": "Scans set to run automatically on a schedule.",
    "Asset owners": "The people responsible for each asset.",
    "Shared dashboards": "Read-only dashboards you can share outside Argus.",
    "Activity log": "A record of who did what in Argus.",
    "Users": "Manage accounts, roles and access.",
    "Settings": "Configure Argus: frameworks, log sources and more.",
}
app.jinja_env.globals["NAV_TIPS"] = NAV_TIPS

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
# Input columns are stored; derived columns (actual_risk, target_fix_date,
# time_to_fix, risk_tolerance_objective) are computed by engine.py on read,
# so the logic lives in exactly one place.
INPUT_COLUMNS = [
    "ip_hostname", "device", "asset_classification", "vulnerability",
    "synopsis", "definition", "cve", "risk_statement", "reported_risk",
    "exploit_available", "exploit_reference", "solution", "asset_owner",
    "detection_date", "remediation_status", "actual_fix_date",
    "exception_requested", "exception_approved_by", "revised_target_fix_date",
    "asset_owners_comment", "comment", "source_tool",
    "evidence_observed", "limitation",
]
DATE_COLUMNS = {"detection_date", "actual_fix_date", "revised_target_fix_date"}


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            scan_date TEXT,
            source_tool TEXT,
            imported_at TEXT
        );
        CREATE TABLE IF NOT EXISTS findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER,
            ip_hostname TEXT, device TEXT, asset_classification TEXT,
            vulnerability TEXT, synopsis TEXT, definition TEXT, cve TEXT,
            risk_statement TEXT, reported_risk TEXT, exploit_available TEXT,
            exploit_reference TEXT, solution TEXT, asset_owner TEXT,
            detection_date TEXT, remediation_status TEXT DEFAULT 'Pending',
            actual_fix_date TEXT, exception_requested TEXT DEFAULT 'No',
            exception_approved_by TEXT, revised_target_fix_date TEXT,
            asset_owners_comment TEXT, comment TEXT, source_tool TEXT,
            cvss_score REAL, cvss_vector TEXT,
            created_at TEXT, updated_at TEXT,
            FOREIGN KEY(scan_id) REFERENCES scans(id)
        );
        CREATE TABLE IF NOT EXISTS asset_owners (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE
        );
        -- Members of a team owner (asset_owners.kind='team').
        CREATE TABLE IF NOT EXISTS team_members (
            owner_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            PRIMARY KEY (owner_id, user_id),
            FOREIGN KEY(owner_id) REFERENCES asset_owners(id),
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        -- In-system notifications (assignment alerts, etc.).
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            kind TEXT, title TEXT, body TEXT, link TEXT,
            read INTEGER NOT NULL DEFAULT 0,
            created_at TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            finding_id INTEGER,
            filename TEXT, mime TEXT, size INTEGER,
            data BLOB, uploaded_by INTEGER, created_at TEXT,
            FOREIGN KEY(finding_id) REFERENCES findings(id)
        );
        CREATE TABLE IF NOT EXISTS assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT, hostname TEXT, description TEXT, owner TEXT,
            criticality TEXT, asset_type TEXT, scan_policy TEXT,
            scan_eligible INTEGER DEFAULT 1, classify_reason TEXT,
            authorized_by TEXT, authorized_at TEXT,
            source TEXT, created_at TEXT, updated_at TEXT
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY, value TEXT
        );
        CREATE TABLE IF NOT EXISTS threat_feed (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cve TEXT, title TEXT, products TEXT, severity TEXT, source TEXT,
            kev INTEGER, date TEXT, summary TEXT, imported_at TEXT
        );
        CREATE TABLE IF NOT EXISTS threat_source (
            id TEXT PRIMARY KEY, name TEXT, url TEXT, kind TEXT,
            enabled INTEGER DEFAULT 1, added_by TEXT, created_at TEXT
        );
        CREATE TABLE IF NOT EXISTS threat_source_health (
            source_id TEXT PRIMARY KEY, status TEXT, detail TEXT,
            records INTEGER DEFAULT 0, checked_at TEXT
        );
        CREATE TABLE IF NOT EXISTS comp_framework_pack (
            id TEXT PRIMARY KEY, name TEXT, descr TEXT, version TEXT,
            source TEXT, data TEXT NOT NULL, added_by TEXT, created_at TEXT
        );
        CREATE TABLE IF NOT EXISTS scan_schedule (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT, targets TEXT, profile TEXT DEFAULT 'standard', ports TEXT,
            interval_hours INTEGER DEFAULT 168,
            do_tls INTEGER DEFAULT 1, do_http INTEGER DEFAULT 1, assume_up INTEGER DEFAULT 0,
            default_owner TEXT, default_classification TEXT,
            enabled INTEGER DEFAULT 1,
            next_run TEXT, last_run TEXT, last_result TEXT,
            created_by TEXT, created_at TEXT
        );
        CREATE TABLE IF NOT EXISTS phish_campaign (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT, template_key TEXT, sender TEXT, subject TEXT,
            body TEXT, landing_note TEXT,
            channel TEXT DEFAULT 'email',
            authorized INTEGER DEFAULT 0, authorized_by TEXT, authorized_at TEXT,
            status TEXT DEFAULT 'Draft',
            created_by INTEGER, created_at TEXT,
            launched_at TEXT, closed_at TEXT
        );
        CREATE TABLE IF NOT EXISTS phish_recipient (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            campaign_id INTEGER,
            name TEXT, email TEXT, department TEXT,
            phone TEXT, handle TEXT, grp TEXT,
            token TEXT UNIQUE,
            clicked_at TEXT, reported_at TEXT, click_count INTEGER DEFAULT 0,
            sent_at TEXT, delivery_status TEXT, delivery_error TEXT,
            FOREIGN KEY(campaign_id) REFERENCES phish_campaign(id)
        );
        CREATE TABLE IF NOT EXISTS phish_event (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            recipient_id INTEGER, campaign_id INTEGER,
            kind TEXT, at TEXT, user_agent TEXT,
            FOREIGN KEY(recipient_id) REFERENCES phish_recipient(id)
        );
        -- Reusable recipient groups you maintain once and pull into campaigns.
        CREATE TABLE IF NOT EXISTS phish_group (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE, created_at TEXT
        );
        CREATE TABLE IF NOT EXISTS phish_group_member (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id INTEGER NOT NULL,
            name TEXT, email TEXT, phone TEXT, handle TEXT, department TEXT,
            created_at TEXT,
            FOREIGN KEY(group_id) REFERENCES phish_group(id)
        );
        CREATE TABLE IF NOT EXISTS shared_snapshot (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT, source TEXT, generated_at TEXT, generated_by TEXT,
            app_version TEXT, integrity_ok INTEGER, payload TEXT,
            imported_by TEXT, imported_at TEXT
        );
        CREATE TABLE IF NOT EXISTS phish_send_job (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            campaign_id INTEGER, channel TEXT, status TEXT,
            total INTEGER, processed INTEGER DEFAULT 0,
            ok_count INTEGER DEFAULT 0, fail_count INTEGER DEFAULT 0,
            rate_per_min INTEGER DEFAULT 30, scheduled_at TEXT,
            include_sent INTEGER DEFAULT 0, base_url TEXT, groups TEXT,
            created_by TEXT, created_at TEXT,
            started_at TEXT, finished_at TEXT, last_error TEXT,
            FOREIGN KEY(campaign_id) REFERENCES phish_campaign(id)
        );
        CREATE TABLE IF NOT EXISTS siem_event (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT, received_at TEXT,
            source_host TEXT, source_ip TEXT, username TEXT,
            dest TEXT, action TEXT, severity TEXT, event_type TEXT,
            message TEXT, raw TEXT, ingest_method TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_siem_event_ts ON siem_event(ts);
        CREATE INDEX IF NOT EXISTS idx_siem_event_type ON siem_event(event_type);
        CREATE INDEX IF NOT EXISTS idx_siem_event_src ON siem_event(source_ip);
        CREATE TABLE IF NOT EXISTS siem_alert (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule TEXT, title TEXT, severity TEXT,
            status TEXT DEFAULT 'New',
            source_host TEXT, dest TEXT,
            count INTEGER DEFAULT 1,
            first_seen TEXT, last_seen TEXT,
            owner_user_id INTEGER, notes TEXT,
            closed_by TEXT, closed_at TEXT,
            FOREIGN KEY(owner_user_id) REFERENCES users(id)
        );
        CREATE INDEX IF NOT EXISTS idx_siem_alert_status ON siem_alert(status);
        CREATE TABLE IF NOT EXISTS siem_alert_event (
            alert_id INTEGER, event_id INTEGER,
            FOREIGN KEY(alert_id) REFERENCES siem_alert(id),
            FOREIGN KEY(event_id) REFERENCES siem_event(id)
        );
        -- Response actions an analyst records against an alert. Argus only
        -- records them, it never changes anything on the network itself.
        CREATE TABLE IF NOT EXISTS siem_alert_action (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL,
            kind TEXT, note TEXT,
            done_by TEXT, done_at TEXT,
            FOREIGN KEY(alert_id) REFERENCES siem_alert(id)
        );
        -- The timeline of an alert: status changes, assignments, notes and
        -- actions, newest last.
        CREATE TABLE IF NOT EXISTS siem_alert_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL,
            kind TEXT, detail TEXT,
            who TEXT, at TEXT,
            FOREIGN KEY(alert_id) REFERENCES siem_alert(id)
        );
        CREATE TABLE IF NOT EXISTS siem_rule (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT, enabled INTEGER DEFAULT 1,
            field TEXT, op TEXT, value TEXT,
            min_count INTEGER DEFAULT 1, window_min INTEGER DEFAULT 10,
            severity TEXT DEFAULT 'Medium',
            created_by TEXT, created_at TEXT
        );
        -- An engagement carries the Rules of Engagement (RoE) for a test and
        -- groups the findings produced during it.
        CREATE TABLE IF NOT EXISTS engagement (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Planned',
            -- authorisation
            approved_by TEXT, approval_date TEXT, approval_ref TEXT,
            -- objective and scope
            goal TEXT,
            allowed_techniques TEXT, banned_techniques TEXT,
            -- conduct
            window_start TEXT, window_end TEXT,
            allowed_hours TEXT, blackout_windows TEXT,
            tester_ips TEXT, test_accounts TEXT,
            stop_condition TEXT, abort_procedure TEXT,
            critical_handling TEXT DEFAULT 'Report immediately',
            data_handling TEXT,
            -- closing
            closed_restored INTEGER DEFAULT 0, closed_at TEXT, closed_note TEXT,
            created_at TEXT, updated_at TEXT
        );
        -- In-scope and out-of-scope assets for an engagement. asset_id links to
        -- the inventory where possible; label keeps a readable copy or free text.
        CREATE TABLE IF NOT EXISTS engagement_scope (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id INTEGER NOT NULL,
            kind TEXT NOT NULL,
            asset_id INTEGER,
            label TEXT,
            FOREIGN KEY(engagement_id) REFERENCES engagement(id)
        );
        -- Emergency contacts on both sides of an engagement.
        CREATE TABLE IF NOT EXISTS engagement_contact (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id INTEGER NOT NULL,
            name TEXT, role TEXT, phone TEXT, side TEXT,
            FOREIGN KEY(engagement_id) REFERENCES engagement(id)
        );
        -- The signed RoE / authorisation document, stored locally in the database.
        CREATE TABLE IF NOT EXISTS engagement_doc (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id INTEGER NOT NULL,
            filename TEXT, mime TEXT, size INTEGER, data BLOB,
            uploaded_by INTEGER, created_at TEXT,
            FOREIGN KEY(engagement_id) REFERENCES engagement(id)
        );
        -- One row per scan stage run (or skip) against one target in an
        -- engagement. This is the guided-workflow checklist, stage by stage.
        CREATE TABLE IF NOT EXISTS scan_run (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            engagement_id INTEGER NOT NULL,
            target TEXT NOT NULL,
            asset_id INTEGER,
            stage INTEGER NOT NULL,
            stage_name TEXT,
            engine TEXT,                -- nmap | builtin | import
            status TEXT NOT NULL,       -- completed | skipped | blocked | error
            skip_reason TEXT,
            command TEXT,               -- the exact command used, where applicable
            tester_user_id INTEGER,
            tester_name TEXT,
            source_ip TEXT,
            summary TEXT,
            started_at TEXT, finished_at TEXT, created_at TEXT,
            FOREIGN KEY(engagement_id) REFERENCES engagement(id)
        );
        -- Raw evidence for a scan run: XML and normal-text output, banners.
        CREATE TABLE IF NOT EXISTS scan_artifact (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_run_id INTEGER NOT NULL,
            kind TEXT,                  -- xml | text | banner
            filename TEXT, mime TEXT, size INTEGER, data BLOB,
            created_at TEXT,
            FOREIGN KEY(scan_run_id) REFERENCES scan_run(id)
        );
        -- Parsed per-port results from a scan run.
        CREATE TABLE IF NOT EXISTS scan_port (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_run_id INTEGER NOT NULL,
            engagement_id INTEGER, target TEXT, asset_id INTEGER,
            protocol TEXT,              -- tcp | udp
            port INTEGER,
            state TEXT,                 -- open | closed | filtered | open|filtered
            service TEXT, product TEXT, version TEXT, banner TEXT,
            is_guess INTEGER DEFAULT 0, -- service name without -sV / from port map
            uncertain INTEGER DEFAULT 0,-- udp open|filtered and similar
            stage INTEGER, created_at TEXT,
            FOREIGN KEY(scan_run_id) REFERENCES scan_run(id)
        );
        -- Per-asset baseline: the ports and services expected to be open, with an
        -- optional minimum acceptable version for outdated-software flagging.
        CREATE TABLE IF NOT EXISTS asset_expected (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_id INTEGER NOT NULL,
            protocol TEXT DEFAULT 'tcp',
            port INTEGER,
            service TEXT,
            min_version TEXT,
            note TEXT,
            created_at TEXT,
            FOREIGN KEY(asset_id) REFERENCES assets(id)
        );
        """
    )
    # WAL lets the background send worker write progress while web requests
    # read, without 'database is locked' contention.
    try:
        db.execute("PRAGMA journal_mode=WAL")
    except sqlite3.Error:
        pass
    # lightweight migrations: add columns that newer versions introduced to
    # tables that already exist in an older deployment's database.
    def _ensure_cols(table, cols):
        have = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
        for name, ddl in cols.items():
            if name not in have:
                db.execute(f"ALTER TABLE {table} ADD COLUMN {ddl}")
    _ensure_cols("phish_campaign", {
        "channel": "channel TEXT DEFAULT 'email'",
        "authorized": "authorized INTEGER DEFAULT 0",
        "authorized_by": "authorized_by TEXT",
        "authorized_at": "authorized_at TEXT",
    })
    _ensure_cols("phish_recipient", {
        "phone": "phone TEXT", "handle": "handle TEXT",
        "sent_at": "sent_at TEXT", "delivery_status": "delivery_status TEXT",
        "delivery_error": "delivery_error TEXT", "grp": "grp TEXT",
    })
    _ensure_cols("phish_send_job", {"groups": "groups TEXT"})
    _ensure_cols("findings", {
        "cvss_score": "cvss_score REAL",
        "cvss_vector": "cvss_vector TEXT",
        # Five-part findings: the weakness is the existing 'vulnerability', the
        # impact is 'risk_statement' and the fix is 'solution'. These two add the
        # directly-observed evidence and the test's limitations. Existing
        # findings get them empty and read as incomplete until filled in.
        "evidence_observed": "evidence_observed TEXT",
        "limitation": "limitation TEXT",
        # Which engagement a finding belongs to (empty for older findings).
        "engagement_id": "engagement_id INTEGER",
    })
    # Structured RoE gates for the guided scan workflow. The free-text
    # allowed_techniques / allowed_hours fields stay for description; these make
    # the technique and timing rules machine-enforceable. test_days is a comma
    # list of weekday numbers (Mon=0 .. Sun=6); empty means any day.
    _ensure_cols("engagement", {
        "allow_udp": "allow_udp INTEGER DEFAULT 0",
        "allow_scripts": "allow_scripts INTEGER DEFAULT 0",
        "test_hours_start": "test_hours_start TEXT",
        "test_hours_end": "test_hours_end TEXT",
        "test_days": "test_days TEXT",
    })
    # Richer alert presentation: a plain description, split source, the affected
    # asset, a MITRE technique tag, a confidence score, an engagement link, and
    # the close/false-positive reasons. Older alerts get these empty.
    _ensure_cols("siem_alert", {
        "description": "description TEXT",
        "source_ip": "source_ip TEXT",
        "asset_id": "asset_id INTEGER",
        "mitre": "mitre TEXT",
        "confidence": "confidence INTEGER",
        "engagement_id": "engagement_id INTEGER",
        "resolution": "resolution TEXT",
        "fp_reason": "fp_reason TEXT",
    })
    # Migrate the old status words to the triage lifecycle, once. The two sets do
    # not overlap, so this is safe to run on every start.
    for old, new in (("new", "New"), ("ack", "Investigating"),
                     ("escalated", "Investigating"), ("closed", "Resolved")):
        db.execute("UPDATE siem_alert SET status=? WHERE status=?", (new, old))

    # Event triage: give every log event a state so events can be managed, not
    # just listed. New (untouched), Reviewed (looked at, no action), Noise (not
    # worth attention), Escalated (raised as an alert). auto marks a state that
    # Argus set automatically, so it can be told apart and reversed.
    _ensure_cols("siem_event", {
        "triage": "triage TEXT DEFAULT 'New'",
        "triage_reason": "triage_reason TEXT",
        "triage_by": "triage_by TEXT",
        "triage_at": "triage_at TEXT",
        "auto": "auto INTEGER DEFAULT 0",
    })
    db.execute("UPDATE siem_event SET triage='New' WHERE triage IS NULL OR triage=''")

    # Owners become either a user-backed owner or a team with members.
    _ensure_cols("asset_owners", {
        "kind": "kind TEXT DEFAULT 'team'",
        "user_id": "user_id INTEGER",
        "email": "email TEXT",
    })
    # seed a few default owners if empty
    cur = db.execute("SELECT COUNT(*) FROM asset_owners")
    if cur.fetchone()[0] == 0:
        for n in ["Network Team", "Systems Team", "Security Team", "Unassigned"]:
            db.execute("INSERT OR IGNORE INTO asset_owners(name) VALUES (?)", (n,))
    db.commit()
    # auth tables, the first administrator is created via first-run web setup
    auth.init_auth_schema(db)
    # multi-factor auth (TOTP) columns on the users table
    _ensure_cols("users", {
        "mfa_secret": "mfa_secret TEXT",
        "mfa_enabled": "mfa_enabled INTEGER DEFAULT 0",
        "mfa_backup": "mfa_backup TEXT",
    })
    setup_needed = auth.needs_setup(db)
    db.close()
    return setup_needed  # True on a brand-new install (no accounts yet)


@app.context_processor
def inject_user():
    """Make the current user and permission helpers available in every template."""
    try:
        u = auth.current_user(get_db())
    except Exception:
        u = None
    notif_items, notif_unread = [], 0
    if u:
        try:
            db = get_db()
            notif_items = notifications.recent(db, u["id"], limit=12)
            notif_unread = notifications.unread_count(db, u["id"])
        except Exception:
            notif_items, notif_unread = [], 0
    impersonating = False
    impersonator_name = ""
    try:
        if auth.is_impersonating():
            impersonating = True
            adm = auth.impersonator(get_db())
            impersonator_name = (adm["display_name"] or adm["username"]) if adm else ""
    except Exception:
        impersonating = False
    return {
        "current_user": u,
        "is_admin": auth.is_admin(u),
        "can_import_or_scan": auth.can_import_or_scan(u),
        "role_labels": auth.ROLE_LABELS,
        "notif_items": notif_items,
        "notif_unread": notif_unread,
        "impersonating": impersonating,
        "impersonator_name": impersonator_name,
    }


# ---------------------------------------------------------------------------
# Helpers: date parsing, row enrichment
# ---------------------------------------------------------------------------
def parse_date(s):
    if not s:
        return None
    if isinstance(s, (date, datetime)):
        return s.date() if isinstance(s, datetime) else s
    s = str(s).strip()
    for fmt in ("%Y-%m-%d", "%d/%m/%Y", "%m/%d/%Y", "%b %d, %Y", "%d-%b-%Y"):
        try:
            return datetime.strptime(s, fmt).date()
        except ValueError:
            continue
    return None


def iso(d):
    return d.isoformat() if d else None


def fmt_display(d):
    return d.strftime("%b %d, %Y") if d else ""


def enrich(row):
    """Row (sqlite Row) -> dict with derived fields computed by the engine."""
    r = dict(row)
    inp = {
        "asset_classification": r.get("asset_classification"),
        "reported_risk": r.get("reported_risk"),
        "exploit_available": r.get("exploit_available"),
        "detection_date": parse_date(r.get("detection_date")),
        "remediation_status": r.get("remediation_status"),
        "actual_fix_date": parse_date(r.get("actual_fix_date")),
        "revised_target_fix_date": parse_date(r.get("revised_target_fix_date")),
    }
    derived = engine.compute_row(inp)
    r["actual_risk_classification"] = derived["actual_risk_classification"] or ""
    r["target_fix_date"] = fmt_display(derived["target_fix_date"])
    r["target_fix_date_iso"] = iso(derived["target_fix_date"])
    r["time_to_fix_days"] = derived["time_to_fix_days"] if derived["time_to_fix_days"] is not None else ""
    r["risk_tolerance_objective"] = derived["risk_tolerance_objective"] or ""
    # display versions of stored dates
    r["detection_date_disp"] = fmt_display(parse_date(r.get("detection_date")))
    r["actual_fix_date_disp"] = fmt_display(parse_date(r.get("actual_fix_date")))
    r["revised_target_fix_date_disp"] = fmt_display(parse_date(r.get("revised_target_fix_date")))
    # CVSS display helpers (score may be absent for non-CVE findings)
    score = cvss_mod.clamp_score(r.get("cvss_score"))
    r["cvss_score"] = score
    r["cvss_score_disp"] = ("%.1f" % score) if score is not None else ""
    r["cvss_severity"] = cvss_mod.severity_band(score)
    r["cvss_breakdown"] = cvss_mod.parse_vector(r.get("cvss_vector") or "")
    # Five-part completeness (Finding, Evidence, Impact, Recommendation,
    # Limitation). Attachments are counted separately where they are known.
    missing = engagement_mod.finding_missing_parts(r)
    r["five_part_missing"] = missing
    r["five_part_incomplete"] = bool(missing)
    return r


def owner_list():
    db = get_db()
    return [row["name"] for row in db.execute("SELECT name FROM asset_owners ORDER BY name")]


def owner_directory():
    """Owners with their kind and (for user-owners) the linked user, and member
    counts for teams, for the owners management page and pickers."""
    db = get_db()
    rows = db.execute(
        "SELECT o.*, u.display_name AS u_name, u.username AS u_username, u.email AS u_email, "
        "(SELECT COUNT(*) FROM team_members tm WHERE tm.owner_id=o.id) AS members "
        "FROM asset_owners o LEFT JOIN users u ON u.id=o.user_id ORDER BY o.name"
    ).fetchall()
    return rows


def _flash_assignment(r, owner_name):
    """Surface the outcome of an assignment notification to the person who did it."""
    if not r or not r.get("in_app"):
        return
    bits = [f"Notified {owner_name}"]
    if r.get("emailed"):
        bits.append(f"{r['emailed']} email{'' if r['emailed'] == 1 else 's'} sent")
    if r.get("errors"):
        bits.append(f"{len(r['errors'])} email(s) couldn't send, check mail settings")
    flash(" · ".join(bits) + ".")


# ---------------------------------------------------------------------------
# Routes: authentication
# ---------------------------------------------------------------------------
# Simple in-memory login throttle: lock an IP for a spell after repeated misses.
_LOGIN_FAILS = {}  # ip -> [count, first_ts]
_LOGIN_MAX = 8
_LOGIN_WINDOW = 300  # seconds


def _safe_next(target):
    """Allow only same-site relative paths, never absolute/scheme-relative URLs."""
    if not target:
        return None
    if target.startswith("//") or "://" in target or "\\" in target:
        return None
    if not target.startswith("/"):
        return None
    return target


def _password_message(problems):
    """Turn password_problems() into one readable sentence."""
    if not problems:
        return ""
    if len(problems) == 1:
        return "Password must " + problems[0] + "."
    return "Password must " + ", ".join(problems[:-1]) + " and " + problems[-1] + "."


@app.route("/setup", methods=["GET", "POST"])
def setup():
    db = get_db()
    # Setup is only available before the first account exists.
    if not auth.needs_setup(db):
        return redirect(url_for("login"))
    if request.method == "POST":
        display = request.form.get("display_name", "").strip()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        pw = request.form.get("password", "")
        pw2 = request.form.get("confirm", "")
        err = None
        if not display or not username:
            err = "Please provide your name and a username."
        elif " " in username:
            err = "Username can't contain spaces."
        elif auth.password_problems(pw, username, email):
            err = _password_message(auth.password_problems(pw, username, email))
        elif pw != pw2:
            err = "The two passwords don't match."
        if err:
            flash(err)
            return render_template("setup.html", form=request.form)
        uid = auth.create_user(db, username, display, email, pw, "admin", must_change=False)
        u = auth.get_user(db, uid)
        auth.login_user(u)
        auth.log_activity(db, uid, None, "setup", "First-run administrator account created")
        flash("Welcome to Argus, your administrator account is ready.")
        return redirect(url_for("index"))
    return render_template("setup.html", form={})


@app.route("/login", methods=["GET", "POST"])
def login():
    db = get_db()
    if request.method == "POST":
        import time as _t
        ip = request.remote_addr or "?"
        rec = _LOGIN_FAILS.get(ip)
        if rec and rec[0] >= _LOGIN_MAX and (_t.time() - rec[1]) < _LOGIN_WINDOW:
            flash("Too many failed attempts. Wait a few minutes and try again.")
            return render_template("login.html", username="")
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        u = auth.verify_login(db, username, password)
        if not u:
            r = _LOGIN_FAILS.get(ip)
            if not r or (_t.time() - r[1]) >= _LOGIN_WINDOW:
                _LOGIN_FAILS[ip] = [1, _t.time()]
            else:
                r[0] += 1
            flash("Incorrect username or password, or the account is inactive.")
            return render_template("login.html", username=username)
        _LOGIN_FAILS.pop(ip, None)
        # If this account has MFA, hold the login pending a second factor.
        if u["mfa_enabled"] and u["mfa_secret"]:
            session["mfa_uid"] = u["id"]
            session["mfa_next"] = _safe_next(request.args.get("next")) or ""
            return redirect(url_for("mfa_login"))
        auth.login_user(u)
        auth.log_activity(db, u["id"], None, "login", "")
        if u["must_change_pw"]:
            return redirect(url_for("change_password"))
        nxt = _safe_next(request.args.get("next")) or url_for("index")
        return redirect(nxt)
    if auth.current_user(db):
        return redirect(url_for("index"))
    return render_template("login.html", username="")


@app.route("/logout")
def logout():
    auth.logout_user()
    return redirect(url_for("login"))


# --- multi-factor authentication (TOTP) ---
def _mfa_use_backup(db, u, code):
    """Spend a one-time backup code if it matches. Returns True on success."""
    norm = mfa.normalise_backup(code)
    if not norm or len(norm) < 6:
        return False
    try:
        codes = _json.loads(u["mfa_backup"] or "[]")
    except Exception:
        codes = []
    for h in list(codes):
        if auth.check_password_hash(h, norm):
            codes.remove(h)
            db.execute("UPDATE users SET mfa_backup=? WHERE id=?",
                       (_json.dumps(codes), u["id"]))
            db.commit()
            return True
    return False


@app.route("/mfa", methods=["GET", "POST"])
def mfa_login():
    """Second factor after a correct password, before the session is live."""
    db = get_db()
    uid = session.get("mfa_uid")
    if not uid:
        return redirect(url_for("login"))
    u = auth.get_user(db, uid)
    if not u or not u["mfa_enabled"] or not u["mfa_secret"]:
        session.pop("mfa_uid", None)
        return redirect(url_for("login"))
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        used_backup = False
        ok = mfa.verify(u["mfa_secret"], code)
        if not ok:
            ok = used_backup = _mfa_use_backup(db, u, code)
        if ok:
            session.pop("mfa_uid", None)
            nxt = session.pop("mfa_next", "") or ""
            auth.login_user(u)
            auth.log_activity(db, u["id"], None, "login", "mfa")
            if used_backup:
                flash("Backup code accepted. You can regenerate your backup codes in your account.")
            if u["must_change_pw"]:
                return redirect(url_for("change_password"))
            return redirect(_safe_next(nxt) or url_for("index"))
        flash("That code wasn't valid. Enter the current 6-digit code from your "
              "authenticator app, or one of your backup codes.")
    return render_template("mfa_login.html")


@app.route("/mfa/setup", methods=["GET", "POST"])
@auth.login_required
def mfa_setup():
    db = get_db()
    u = auth.current_user(db)
    if u["mfa_enabled"]:
        return render_template("mfa_setup.html", enrolled=True)
    secret = session.get("mfa_setup_secret")
    if not secret:
        secret = mfa.random_base32()
        session["mfa_setup_secret"] = secret
    if request.method == "POST":
        if mfa.verify(secret, request.form.get("code", "").strip()):
            codes = mfa.gen_backup_codes()
            hashed = [auth.generate_password_hash(mfa.normalise_backup(c)) for c in codes]
            db.execute("UPDATE users SET mfa_secret=?, mfa_enabled=1, mfa_backup=? WHERE id=?",
                       (secret, _json.dumps(hashed), u["id"]))
            db.commit()
            session.pop("mfa_setup_secret", None)
            auth.log_activity(db, u["id"], None, "mfa", "enrolled")
            return render_template("mfa_backup.html", codes=codes, fresh=True)
        flash("That code wasn't right. Check that your phone's clock is correct, "
              "then enter the current 6-digit code.")
    uri = mfa.otpauth_uri(secret, u["username"])
    return render_template(
        "mfa_setup.html", enrolled=False, secret=secret,
        secret_grouped=mfa.grouped(secret), uri=uri, qr=mfa.qr_svg(uri))


@app.route("/mfa/backup", methods=["POST"])
@auth.login_required
def mfa_regen_backup():
    db = get_db()
    u = auth.current_user(db)
    if not u["mfa_enabled"]:
        abort(404)
    if not mfa.verify(u["mfa_secret"], request.form.get("code", "").strip()):
        flash("Enter a current code from your authenticator to regenerate backup codes.")
        return redirect(url_for("mfa_setup"))
    codes = mfa.gen_backup_codes()
    hashed = [auth.generate_password_hash(mfa.normalise_backup(c)) for c in codes]
    db.execute("UPDATE users SET mfa_backup=? WHERE id=?", (_json.dumps(hashed), u["id"]))
    db.commit()
    auth.log_activity(db, u["id"], None, "mfa", "regenerated backup codes")
    return render_template("mfa_backup.html", codes=codes, fresh=False)


@app.route("/users/<int:uid>/mfa-reset", methods=["POST"])
@auth.role_required("admin")
def users_mfa_reset(uid):
    db = get_db()
    me = auth.current_user(db)
    db.execute("UPDATE users SET mfa_enabled=0, mfa_secret=NULL, mfa_backup=NULL WHERE id=?", (uid,))
    db.commit()
    auth.log_activity(db, me["id"], None, "mfa", f"reset MFA for user #{uid}")
    flash("MFA reset. That user will set up a new authenticator at next sign-in.")
    return redirect(url_for("users"))


@app.route("/users/<int:uid>/view-as", methods=["POST"])
@auth.role_required("admin")
def users_view_as(uid):
    """Start a view-as session: an admin inspects the app as a non-admin user.
    The admin's own identity is kept underneath for one-click return."""
    db = get_db()
    me = auth.current_user(db)
    if auth.is_impersonating():
        flash("Return to your admin account before viewing as another user.")
        return redirect(url_for("users"))
    target = auth.get_user(db, uid)
    if not target or not target["active"]:
        flash("That user was not found.")
        return redirect(url_for("users"))
    if target["role"] == "admin":
        flash("You can only view as a non-admin user.")
        return redirect(url_for("users"))
    if target["id"] == me["id"]:
        flash("That is already you.")
        return redirect(url_for("users"))
    auth.log_activity(db, me["id"], None, "view-as",
                      f'started viewing as {target["username"]} ({target["role"]})')
    auth.begin_impersonation(me, target)
    flash(f'Now viewing as {target["display_name"] or target["username"]}. Use the banner to return.')
    return redirect(url_for("index"))


@app.route("/return-to-admin", methods=["POST"])
@auth.login_required
def return_to_admin():
    db = get_db()
    if not auth.is_impersonating():
        return redirect(url_for("index"))
    viewed = auth.current_user(db)
    admin_id = auth.end_impersonation()
    if admin_id:
        auth.log_activity(db, admin_id, None, "view-as",
                          f'stopped viewing as {viewed["username"] if viewed else "user"}')
        flash("Back on your admin account.")
    return redirect(url_for("users"))


@app.route("/settings/security", methods=["POST"])
@auth.role_required("admin")
def settings_security():
    db = get_db()
    me = auth.current_user(db)
    level = request.form.get("mfa_required", "all")
    set_setting(db, "mfa_required", level if level in ("off", "admins", "all") else "all")
    db.commit()
    auth.log_activity(db, me["id"], None, "settings", "updated MFA requirement")
    flash("Security settings saved.")
    return redirect(url_for("settings_page", section="security"))


@app.route("/account/password", methods=["GET", "POST"])
@auth.login_required
def change_password():
    db = get_db()
    u = auth.current_user(db)
    if request.method == "POST":
        cur = request.form.get("current", "")
        new = request.form.get("new", "")
        confirm = request.form.get("confirm", "")
        if not auth.verify_login(db, u["username"], cur):
            flash("Your current password is incorrect.")
        elif auth.password_problems(new, u["username"], u["email"]):
            flash(_password_message(auth.password_problems(new, u["username"], u["email"])))
        elif new != confirm:
            flash("New passwords don't match.")
        else:
            was_forced = bool(u["must_change_pw"])
            auth.set_password(db, u["id"], new)
            if was_forced:
                # First-login password change: sign them out so they sign back
                # in with the new password themselves.
                auth.logout_user()
                flash("Password set. Please sign in with your new password.")
                return redirect(url_for("login"))
            flash("Password updated.")
            return redirect(url_for("index"))
    return render_template("change_password.html", must_change=bool(u["must_change_pw"]))


# ---------------------------------------------------------------------------
# Routes: user management (admin only)
# ---------------------------------------------------------------------------
@app.route("/users")
@auth.role_required("admin")
def users():
    db = get_db()
    rows = db.execute(
        "SELECT u.*, ("
        "  SELECT MAX(created_at) FROM activity a WHERE a.user_id = u.id"
        ") AS last_active FROM users u ORDER BY "
        "CASE role WHEN 'admin' THEN 0 WHEN 'editor' THEN 1 ELSE 2 END, username").fetchall()
    me = auth.current_user(db)
    stats = {
        "total": len(rows),
        "admins": sum(1 for r in rows if r["role"] == "admin"),
        "active": sum(1 for r in rows if r["active"]),
        "inactive": sum(1 for r in rows if not r["active"]),
    }
    return render_template("users.html", users=rows, roles=auth.ROLES,
                           role_labels=auth.ROLE_LABELS, stats=stats,
                           permissions=auth.PERMISSION_MATRIX, me_id=me["id"] if me else None)


@app.route("/users/<int:uid>/delete", methods=["POST"])
@auth.role_required("admin")
def users_delete(uid):
    db = get_db()
    me = auth.current_user(db)
    if me and me["id"] == uid:
        flash("You can't delete your own account.")
        return redirect(url_for("users"))
    target = db.execute("SELECT username, role FROM users WHERE id=?", (uid,)).fetchone()
    if not target:
        abort(404)
    # never remove the last admin, the system must keep at least one
    if target["role"] == "admin":
        n_admin = db.execute("SELECT COUNT(*) n FROM users WHERE role='admin' AND active=1").fetchone()["n"]
        if n_admin <= 1:
            flash("Can't delete the only admin account. Make another user an admin first.")
            return redirect(url_for("users"))
    db.execute("DELETE FROM users WHERE id=?", (uid,))
    db.commit()
    auth.log_activity(db, me["id"], None, "users", f"deleted account '{target['username']}'")
    flash(f"Account '{target['username']}' deleted.")
    return redirect(url_for("users"))


@app.route("/users/add", methods=["POST"])
@auth.role_required("admin")
def users_add():
    db = get_db()
    username = request.form.get("username", "").strip()
    display = request.form.get("display_name", "").strip()
    email = request.form.get("email", "").strip()
    role = request.form.get("role", "viewer")
    password = request.form.get("password", "")
    if not username or not password:
        flash("Username and an initial password are required.")
        return redirect(url_for("users"))
    if role not in auth.ROLES:
        role = "viewer"
    if auth.get_user_by_username(db, username):
        flash("That username already exists.")
        return redirect(url_for("users"))
    probs = auth.password_problems(password, username, email)
    if probs:
        flash(_password_message(probs))
        return redirect(url_for("users"))
    auth.create_user(db, username, display or username, email, password, role)
    flash(f"Account created for {username}. Share the initial password securely; they can change it after signing in.")
    return redirect(url_for("users"))


@app.route("/users/<int:uid>/role", methods=["POST"])
@auth.role_required("admin")
def users_role(uid):
    db = get_db()
    role = request.form.get("role", "viewer")
    if role in auth.ROLES:
        db.execute("UPDATE users SET role=? WHERE id=?", (role, uid))
        db.commit()
    return redirect(url_for("users"))


@app.route("/users/<int:uid>/active", methods=["POST"])
@auth.role_required("admin")
def users_active(uid):
    db = get_db()
    me = auth.current_user(db)
    if me and me["id"] == uid:
        flash("You can't deactivate your own account.")
        return redirect(url_for("users"))
    cur = db.execute("SELECT active FROM users WHERE id=?", (uid,)).fetchone()
    if cur is not None:
        db.execute("UPDATE users SET active=? WHERE id=?", (0 if cur["active"] else 1, uid))
        db.commit()
    return redirect(url_for("users"))


@app.route("/users/<int:uid>/reset", methods=["POST"])
@auth.role_required("admin")
def users_reset(uid):
    db = get_db()
    newpw = request.form.get("password", "").strip()
    probs = auth.password_problems(newpw)
    if probs:
        flash(_password_message(probs))
        return redirect(url_for("users"))
    auth.set_password(db, uid, newpw, clear_must_change=False)
    db.execute("UPDATE users SET must_change_pw=1 WHERE id=?", (uid,))
    db.commit()
    flash("Password reset. The user will be asked to set a new one at next sign-in.")
    return redirect(url_for("users"))


# ---------------------------------------------------------------------------
# Routes: dashboard & findings table
# ---------------------------------------------------------------------------
@app.route("/")
@auth.login_required
def index():
    db = get_db()
    q = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()
    risk = request.args.get("risk", "").strip()
    breach = request.args.get("breach", "").strip()
    mine = request.args.get("mine", "").strip()
    sql = "SELECT * FROM findings WHERE 1=1"
    params = []
    if q:
        sql += " AND (ip_hostname LIKE ? OR vulnerability LIKE ? OR cve LIKE ?)"
        params += [f"%{q}%", f"%{q}%", f"%{q}%"]
    if status:
        sql += " AND remediation_status = ?"
        params.append(status)
    sql += " ORDER BY id DESC"
    me = auth.current_user(db)
    raw_rows = db.execute(sql, params).fetchall()
    rows = []
    for raw in raw_rows:
        er = enrich(raw)
        er["can_edit"] = auth.can_edit_finding(me, raw, db)
        rows.append(er)
    if risk:
        rows = [r for r in rows if r["actual_risk_classification"] == risk]
    if breach:
        rows = [r for r in rows if r["risk_tolerance_objective"] == "Breached"]
    if mine:
        mine_names = _owner_names_for_user(db, me)
        rows = [r for r in rows if (r.get("asset_owner") or "").strip().lower() in mine_names]

    # stats
    all_rows = [enrich(r) for r in db.execute("SELECT * FROM findings")]
    stats = {
        "total": len(all_rows),
        "critical": sum(1 for r in all_rows if r["actual_risk_classification"] == "Critical"),
        "high": sum(1 for r in all_rows if r["actual_risk_classification"] == "High"),
        "medium": sum(1 for r in all_rows if r["actual_risk_classification"] == "Medium"),
        "low": sum(1 for r in all_rows if r["actual_risk_classification"] == "Low"),
        "information": sum(1 for r in all_rows if r["actual_risk_classification"] == "Information"),
        "open": sum(1 for r in all_rows if r["remediation_status"] not in ("Fixed", "Not Applicable")),
        "breached": sum(1 for r in all_rows if r["risk_tolerance_objective"] == "Breached"),
        "overdue": sum(1 for r in all_rows if _is_overdue(r)),
    }
    return render_template(
        "index.html", rows=rows, stats=stats, owners=owner_list(),
        statuses=engine.REMEDIATION_STATUSES, severities=engine.SEVERITIES,
        exploits=engine.EXPLOIT_OPTIONS, q=q, status=status, risk=risk, breach=breach,
        mine=mine, today_iso=date.today().isoformat(),
    )


def _is_overdue(r):
    if r["remediation_status"] in ("Fixed", "Not Applicable", "Risk Accepted", "Exception Approved"):
        return False
    tfd = r.get("revised_target_fix_date_iso") or r.get("target_fix_date_iso")
    if not tfd:
        return False
    return parse_date(tfd) < date.today()


# ---------------------------------------------------------------------------
# Routes: dashboard (charts & summary for presentation)
# ---------------------------------------------------------------------------
@app.route("/dashboard")
@auth.login_required
def dashboard():
    db = get_db()
    return render_template("dashboard.html", m=_overview_metrics(db), lo=_live_ops(db))


@app.route("/dashboard/data")
@auth.login_required
def dashboard_data():
    return jsonify(_dashboard_aggregates(get_db()))


# --- Shareable dashboard snapshots (export + import) -----------------------
@app.route("/dashboard/share")
@auth.login_required
def dashboard_share():
    """Export the current dashboard as a read-only snapshot file. Air-gap safe:
    plain data, no connection back, opens in another Argus or (later) a viewer."""
    db = get_db()
    me = auth.current_user(db)
    source = get_setting(db, "instance_label", "") or "Argus instance"
    title = (request.args.get("title") or f"{source}, dashboard").strip()[:160]
    js = snapshots.build(_dashboard_aggregates(db), title, source,
                         me["username"], APP_VERSION,
                         datetime.now().isoformat(timespec="seconds"))
    safe = re.sub(r"[^A-Za-z0-9_-]+", "_", source)[:40] or "argus"
    fname = f"argus-dashboard-{safe}-{date.today().isoformat()}.json"
    return send_file(io.BytesIO(js.encode("utf-8")), mimetype="application/json",
                     as_attachment=True, download_name=fname)


@app.route("/dashboard/shared")
@auth.login_required
def shared_list():
    db = get_db()
    rows = db.execute(
        "SELECT id, title, source, generated_at, generated_by, integrity_ok, "
        "imported_by, imported_at FROM shared_snapshot ORDER BY id DESC").fetchall()
    return render_template("shared_list.html", snapshots=rows,
                           can_manage=auth.can_import_or_scan(auth.current_user(db)))


@app.route("/dashboard/shared/import", methods=["POST"])
@auth.role_required("admin", "editor")
def shared_import():
    db = get_db()
    me = auth.current_user(db)
    f = request.files.get("snapshot")
    if not f or not f.filename:
        flash("Choose a snapshot file to open.")
        return redirect(url_for("shared_list"))
    raw = f.read(snapshots.MAX_BYTES + 1)   # bounded read
    try:
        snap = snapshots.parse(raw)
    except snapshots.SnapshotError as e:
        flash(f"Couldn't open that snapshot, {e}")
        return redirect(url_for("shared_list"))
    cur = db.execute(
        "INSERT INTO shared_snapshot(title, source, generated_at, generated_by, "
        "app_version, integrity_ok, payload, imported_by, imported_at) "
        "VALUES (?,?,?,?,?,?,?,?,?)",
        (snap["title"], snap["source"], snap["generated_at"], snap["generated_by"],
         snap["app_version"], 1 if snap["integrity_ok"] else 0,
         _json.dumps(snap["data"]), me["username"],
         datetime.now().isoformat(timespec="seconds")))
    db.commit()
    auth.log_activity(db, me["id"], None, "shared",
                      f"opened shared snapshot '{snap['title']}'")
    flash("Snapshot opened." + ("" if snap["integrity_ok"] else
          " Note: its checksum didn't match, so the numbers may have been changed in transit."))
    return redirect(url_for("shared_view", sid=cur.lastrowid))


@app.route("/dashboard/shared/<int:sid>")
@auth.login_required
def shared_view(sid):
    db = get_db()
    row = db.execute("SELECT * FROM shared_snapshot WHERE id=?", (sid,)).fetchone()
    if not row:
        abort(404)
    data = _json.loads(row["payload"])
    return render_template("shared_view.html", snap=row, data=data,
                           can_manage=auth.can_import_or_scan(auth.current_user(db)))


@app.route("/dashboard/shared/<int:sid>/delete", methods=["POST"])
@auth.role_required("admin", "editor")
def shared_delete(sid):
    db = get_db()
    me = auth.current_user(db)
    if not db.execute("SELECT 1 FROM shared_snapshot WHERE id=?", (sid,)).fetchone():
        abort(404)
    db.execute("DELETE FROM shared_snapshot WHERE id=?", (sid,))
    db.commit()
    auth.log_activity(db, me["id"], None, "shared", f"removed shared snapshot #{sid}")
    flash("Snapshot removed.")
    return redirect(url_for("shared_list"))


@app.route("/settings/instance", methods=["POST"])
@auth.role_required("admin")
def settings_instance():
    db = get_db()
    me = auth.current_user(db)
    set_setting(db, "instance_label", (request.form.get("instance_label") or "").strip()[:160])
    db.commit()
    auth.log_activity(db, me["id"], None, "settings", "updated instance label")
    flash("Instance label saved.")
    return redirect(url_for("settings_page"))


def _dashboard_aggregates(db):
    """Aggregations for the dashboard charts, computed from live findings."""
    rows = [enrich(r) for r in db.execute("SELECT * FROM findings")]
    today = date.today()

    def counter(order):
        return {k: 0 for k in order}

    sev_order = ["Critical", "High", "Medium", "Low", "Information"]
    status_order = engine.REMEDIATION_STATUSES
    rto_order = ["Met", "Breached", "Not Applicable", "Open"]

    by_actual_risk = counter(sev_order)
    by_reported = counter(sev_order)
    by_status = counter(status_order)
    by_rto = counter(rto_order)
    by_exploit = {"Yes": 0, "No": 0, "Unknown": 0}
    owners = {}
    open_vs_closed = {"Open": 0, "Fixed": 0, "Not Applicable": 0}
    overdue = 0

    for r in rows:
        ar = r["actual_risk_classification"]
        if ar in by_actual_risk:
            by_actual_risk[ar] += 1
        rr = r["reported_risk"]
        if rr in by_reported:
            by_reported[rr] += 1
        st = r["remediation_status"] or "Pending"
        # count every status, even one outside the canonical list, so the
        # remediation chart always reconciles with the total finding count
        by_status[st] = by_status.get(st, 0) + 1
        rto = r["risk_tolerance_objective"]
        if rto in ("Met", "Breached", "Not Applicable"):
            by_rto[rto] += 1
        else:
            by_rto["Open"] += 1
        ex = r["exploit_available"] or "Unknown"
        by_exploit[ex] = by_exploit.get(ex, 0) + 1
        owner = r["asset_owner"] or "Unassigned"
        owners[owner] = owners.get(owner, 0) + 1
        if st == "Fixed":
            open_vs_closed["Fixed"] += 1
        elif st == "Not Applicable":
            open_vs_closed["Not Applicable"] += 1
        else:
            open_vs_closed["Open"] += 1
        if _is_overdue(r):
            overdue += 1

    # top owners by finding count (max 8)
    top_owners = sorted(owners.items(), key=lambda kv: kv[1], reverse=True)[:8]

    total = len(rows)
    crit = by_actual_risk["Critical"]
    high = by_actual_risk["High"]
    open_count = open_vs_closed["Open"]
    fixed = open_vs_closed["Fixed"]
    breached = by_rto["Breached"]
    # remediation rate = resolved / total
    resolved = fixed + open_vs_closed["Not Applicable"]
    rem_rate = round(100 * resolved / total) if total else 0

    return {
        "totals": {
            "total": total, "critical": crit, "high": high,
            "open": open_count, "fixed": fixed, "breached": breached,
            "overdue": overdue, "remediation_rate": rem_rate,
        },
        "by_actual_risk": by_actual_risk,
        "by_reported": by_reported,
        "by_status": {k: v for k, v in by_status.items() if v > 0},
        "by_rto": by_rto,
        "by_exploit": by_exploit,
        "top_owners": top_owners,
        "open_vs_closed": open_vs_closed,
    }


def _overview_metrics(db):
    """Cross-domain numbers for the overview dashboard, not just findings but
    assets, threats, scans, phishing and recent activity."""
    agg = _dashboard_aggregates(db)
    t = agg["totals"]

    def scalar(sql, params=()):
        row = db.execute(sql, params).fetchone()
        return row[0] if row else 0

    a_total = scalar("SELECT COUNT(*) FROM assets")
    a_noscan = scalar("SELECT COUNT(*) FROM assets WHERE scan_eligible=0")
    assessed = scalar(
        "SELECT COUNT(*) FROM assets WHERE (ip != '' AND ip IN (SELECT ip_hostname FROM findings)) "
        "OR (hostname != '' AND hostname IN (SELECT ip_hostname FROM findings))")
    never_assessed = max(0, a_total - assessed)

    feed_total = scalar("SELECT COUNT(*) FROM threat_feed")
    kev_total = scalar("SELECT COUNT(*) FROM threat_feed WHERE kev=1")
    src_enabled = scalar("SELECT COUNT(*) FROM threat_source WHERE enabled=1")
    src_fail = scalar("SELECT COUNT(*) FROM threat_source_health WHERE status != 'ok' AND status IS NOT NULL")

    last_scan = db.execute("SELECT name, scan_date FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    sched_on = scalar("SELECT COUNT(*) FROM scan_schedule WHERE enabled=1")

    camp_total = scalar("SELECT COUNT(*) FROM phish_campaign")
    camp_active = scalar("SELECT COUNT(*) FROM phish_campaign WHERE status='Active'")
    last_camp = db.execute(
        "SELECT name, status, created_at FROM phish_campaign ORDER BY id DESC LIMIT 1").fetchone()

    acts = db.execute(
        "SELECT a.action, a.detail, a.created_at, u.display_name, u.username "
        "FROM activity a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 6").fetchall()

    siem_open = scalar("SELECT COUNT(*) FROM siem_alert WHERE status IN ('New','Investigating','Contained')")
    siem_crit = scalar("SELECT COUNT(*) FROM siem_alert WHERE status IN ('New','Investigating','Contained') "
                       "AND severity IN ('Critical','High')")
    siem_events = scalar("SELECT COUNT(*) FROM siem_event")

    return {
        "findings": t,
        "siem": {"open": siem_open, "urgent": siem_crit, "events": siem_events},
        "by_status": agg["by_status"],
        "assets": {"total": a_total, "do_not_scan": a_noscan, "never_assessed": never_assessed},
        "threats": {"feed": feed_total, "kev": kev_total, "sources": src_enabled, "failing": src_fail},
        "scans": {"last_name": last_scan["name"] if last_scan else None,
                  "last_date": last_scan["scan_date"] if last_scan else None,
                  "scheduled": sched_on},
        "phishing": {"total": camp_total, "active": camp_active,
                     "last_name": last_camp["name"] if last_camp else None,
                     "last_status": last_camp["status"] if last_camp else None},
        "activity": [dict(a) for a in acts],
    }


def _short_age(iso):
    """A compact 'how long ago' string for an ISO timestamp, or '' if unknown."""
    if not iso:
        return ""
    try:
        t = datetime.fromisoformat(iso)
    except (ValueError, TypeError):
        return ""
    secs = max(0, (datetime.now() - t).total_seconds())
    if secs < 90:
        return "just now"
    mins = int(secs // 60)
    if mins < 60:
        return f"{mins} min ago"
    hrs = mins // 60
    if hrs < 48:
        return f"{hrs} h ago"
    return f"{hrs // 24} d ago"


def _live_ops(db):
    """Everything the live operations overview shows, read straight from the
    database so the page is an honest picture of the current state: the four
    headline tiles, the attack-surface radar, the event stream and the priority
    alert queue. No live lookups, no invented numbers."""
    def scalar(sql, params=()):
        row = db.execute(sql, params).fetchone()
        return row[0] if row else 0

    now = datetime.now()
    day_ago = (now - timedelta(hours=24)).isoformat(timespec="seconds")
    two_day_ago = (now - timedelta(hours=48)).isoformat(timespec="seconds")
    hour_ago = (now - timedelta(hours=1)).isoformat(timespec="seconds")
    open_clause = "status IN ('New','Investigating','Contained')"
    sev_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0, "Information": 0}

    open_alerts = scalar(f"SELECT COUNT(*) FROM siem_alert WHERE {open_clause}")
    crit_now = scalar(f"SELECT COUNT(*) FROM siem_alert WHERE {open_clause} AND severity='Critical'")
    high_now = scalar(f"SELECT COUNT(*) FROM siem_alert WHERE {open_clause} AND severity='High'")
    new_24h = scalar("SELECT COUNT(*) FROM siem_alert WHERE first_seen >= ?", (day_ago,))

    events_total = scalar("SELECT COUNT(*) FROM siem_event")
    events_24h = scalar("SELECT COUNT(*) FROM siem_event WHERE ts >= ?", (day_ago,))
    events_prev = scalar("SELECT COUNT(*) FROM siem_event WHERE ts >= ? AND ts < ?",
                         (two_day_ago, day_ago))
    events_1h = scalar("SELECT COUNT(*) FROM siem_event WHERE ts >= ?", (hour_ago,))
    ev_delta = round(100 * (events_24h - events_prev) / events_prev) if events_prev else None
    ev_rate = round(events_1h / 60.0, 1) if events_1h else 0

    assets_total = scalar("SELECT COUNT(*) FROM assets")
    assets_at_risk = scalar(
        f"SELECT COUNT(DISTINCT asset_id) FROM siem_alert WHERE {open_clause} AND asset_id IS NOT NULL")
    oldest_crit = db.execute(
        f"SELECT first_seen FROM siem_alert WHERE {open_clause} AND severity='Critical' "
        "ORDER BY first_seen ASC LIMIT 1").fetchone()

    def day_series(sql, params=(), days=14):
        counts = {r[0]: r[1] for r in db.execute(sql, params).fetchall()}
        return [counts.get((now - timedelta(days=i)).date().isoformat(), 0)
                for i in range(days - 1, -1, -1)]

    sparks = {
        "open": day_series("SELECT substr(first_seen,1,10) d, COUNT(*) FROM siem_alert "
                           "WHERE first_seen != '' GROUP BY d"),
        "critical": day_series("SELECT substr(first_seen,1,10) d, COUNT(*) FROM siem_alert "
                               "WHERE severity='Critical' AND first_seen != '' GROUP BY d"),
        "events": day_series("SELECT substr(ts,1,10) d, COUNT(*) FROM siem_event "
                             "WHERE ts != '' GROUP BY d"),
        "assets": day_series("SELECT substr(first_seen,1,10) d, COUNT(DISTINCT asset_id) "
                             "FROM siem_alert WHERE asset_id IS NOT NULL AND first_seen != '' GROUP BY d"),
    }

    # worst open severity per asset, for colouring the live nodes on the radar
    worst = {}
    for aid, sev in db.execute(
            f"SELECT asset_id, severity FROM siem_alert WHERE {open_clause} AND asset_id IS NOT NULL"):
        if sev_rank.get(sev, 0) >= sev_rank.get(worst.get(aid), -1):
            worst[aid] = sev

    asset_rows = db.execute(
        "SELECT id, ip, hostname, criticality FROM assets ORDER BY id").fetchall()
    names = {}
    radar = []
    for r in asset_rows:
        nm = r["hostname"] or r["ip"] or f"asset {r['id']}"
        names[r["id"]] = nm
        crit = (r["criticality"] or "").strip().lower()
        radar.append({
            "name": nm,
            "tier": 0 if crit in ("critical", "high") else 1,
            "active": r["id"] in worst,
            "sev": worst.get(r["id"], ""),
        })
    # keep the radar legible: all live assets, plus quiet ones up to a ceiling
    if len(radar) > 90:
        live = [a for a in radar if a["active"]]
        quiet = [a for a in radar if not a["active"]][: max(0, 90 - len(live))]
        radar = live + quiet

    events = []
    for e in db.execute(
            "SELECT ts, source_host, source_ip, message, severity FROM siem_event "
            "ORDER BY id DESC LIMIT 14").fetchall():
        events.append({
            "time": (e["ts"] or "")[11:19],
            "host": e["source_host"] or e["source_ip"] or "unknown",
            "msg": e["message"] or "",
            "sev": e["severity"] or "Info",
        })

    priority = []
    for a in db.execute(
            f"SELECT id, title, severity, status, mitre, confidence, source_ip, source_host, "
            f"asset_id, count, last_seen FROM siem_alert WHERE {open_clause} "
            "ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 "
            "WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, last_seen DESC LIMIT 6").fetchall():
        src = a["source_ip"] or a["source_host"] or ""
        asset_nm = names.get(a["asset_id"], "")
        where = " · ".join([p for p in (src, asset_nm) if p])
        priority.append({
            "id": a["id"], "title": a["title"] or "Alert", "severity": a["severity"] or "Info",
            "status": a["status"], "mitre": (a["mitre"] or "").split(" ")[0],
            "confidence": a["confidence"], "where": where, "count": a["count"] or 1,
        })

    if crit_now >= 3:
        level = ("Critical", "crit")
    elif crit_now or high_now >= 2:
        level = ("Elevated", "high")
    elif open_alerts:
        level = ("Guarded", "med")
    else:
        level = ("Steady", "low")

    return {
        "tiles": {
            "open": open_alerts, "open_sub": f"{crit_now} critical · {high_now} high",
            "open_delta": new_24h,
            "critical": crit_now,
            "critical_sub": ("oldest " + _short_age(oldest_crit["first_seen"]))
            if oldest_crit else "none open",
            "events_24h": events_24h, "events_total": events_total, "events_delta": ev_delta,
            "at_risk": assets_at_risk, "assets_total": assets_total,
        },
        "rate": ev_rate,
        "level": level[0], "level_class": level[1],
        "sparks": sparks,
        "radar": radar,
        "events": events,
        "priority": priority,
        "has_data": bool(assets_total or open_alerts or events_total),
    }


def _engagement_options(db):
    """Engagements for the finding form's selector, newest first."""
    return db.execute("SELECT id, name, status FROM engagement ORDER BY id DESC").fetchall()


def _parse_engagement_id(raw):
    """Turn the finding form's engagement choice into an id or None (unassigned)."""
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


@app.route("/finding/new", methods=["GET", "POST"])
@auth.role_required("admin", "editor")
def finding_new():
    db = get_db()
    me = auth.current_user(db)
    if request.method == "POST":
        rec = _form_to_dict(request.form)
        rec.setdefault("source_tool", "Manual")
        _insert_finding(rec, scan_id=None)
        fid = db.execute("SELECT last_insert_rowid()").fetchone()[0]
        eid = _parse_engagement_id(request.form.get("engagement_id"))
        if eid is not None:
            db.execute("UPDATE findings SET engagement_id=? WHERE id=?", (eid, fid))
            db.commit()
        auth.log_activity(db, me["id"], fid, "created",
                          request.form.get("vulnerability", "")[:120])
        owner = (rec.get("asset_owner") or "").strip()
        if owner:
            fresh = db.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
            r = notifications.notify_assignment(
                db, owner, fresh, me["display_name"] or me["username"],
                base_url=request.url_root, exclude_user_id=me["id"])
            _flash_assignment(r, owner)
        flash("Finding added.")
        return redirect(url_for("index"))
    return render_template(
        "finding_form.html", finding={}, owners=owner_list(),
        statuses=engine.REMEDIATION_STATUSES, severities=engine.SEVERITIES,
        exploits=engine.EXPLOIT_OPTIONS, is_new=True, comments=[], can_edit=True,
        engagements=_engagement_options(db),
    )


@app.route("/finding/<int:fid>/edit", methods=["GET", "POST"])
@auth.login_required
def finding_edit(fid):
    db = get_db()
    me = auth.current_user(db)
    row = db.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    if not row:
        abort(404)
    editable = auth.can_edit_finding(me, row, db)
    if request.method == "POST":
        if not editable:
            flash("You can view and comment on this finding, but only the security team or the asset owner can edit it.")
            return redirect(url_for("finding_edit", fid=fid))
        prev_status = row["remediation_status"]
        prev_owner = (row["asset_owner"] or "").strip()
        form_data = _form_to_dict(request.form)
        # A non-editor asset owner may update remediation progress only, not the
        # finding's classification, ownership, or the vulnerability details.
        if me["role"] not in ("admin", "editor"):
            allowed = {"remediation_status", "actual_fix_date", "exception_requested",
                       "exception_approved_by", "revised_target_fix_date",
                       "asset_owners_comment", "comment"}
            form_data = {k: v for k, v in form_data.items() if k in allowed}
        else:
            # editors may also move the finding between engagements
            form_data["engagement_id"] = _parse_engagement_id(request.form.get("engagement_id"))
        _update_finding(fid, form_data)
        fresh = db.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
        if fresh["remediation_status"] != prev_status:
            auth.log_activity(db, me["id"], fid, "status",
                              f'{prev_status} → {fresh["remediation_status"]} on {row["ip_hostname"]}')
        else:
            auth.log_activity(db, me["id"], fid, "edited", row["ip_hostname"])
        # Notify the owner if ownership was just (re)assigned.
        new_owner = (fresh["asset_owner"] or "").strip()
        if new_owner and new_owner.lower() != prev_owner.lower():
            r = notifications.notify_assignment(
                db, new_owner, fresh, me["display_name"] or me["username"],
                base_url=request.url_root, exclude_user_id=me["id"])
            _flash_assignment(r, new_owner)
        flash("Finding updated.")
        return redirect(url_for("index"))
    comments = db.execute(
        "SELECT c.*, u.display_name, u.username, u.role FROM comments c "
        "JOIN users u ON u.id=c.user_id WHERE c.finding_id=? ORDER BY c.created_at", (fid,)
    ).fetchall()
    return render_template(
        "finding_form.html", finding=enrich(row), owners=owner_list(),
        statuses=engine.REMEDIATION_STATUSES, severities=engine.SEVERITIES,
        exploits=engine.EXPLOIT_OPTIONS, is_new=False, comments=comments, can_edit=editable,
        engagements=_engagement_options(db),
    )


def _owner_names_for_user(db, user):
    """Lowercased owner labels that belong to this user: their own name/username,
    any user-owner linked to them, and teams they are a member of."""
    names = set()
    for k in ("display_name", "username"):
        v = (user[k] or "").strip().lower()
        if v:
            names.add(v)
    rows = db.execute(
        "SELECT o.name FROM asset_owners o WHERE (o.kind='user' AND o.user_id=?) "
        "OR o.id IN (SELECT owner_id FROM team_members WHERE user_id=?)",
        (user["id"], user["id"])).fetchall()
    for r in rows:
        if r["name"]:
            names.add(r["name"].strip().lower())
    return names


@app.route("/assigned")
@auth.login_required
def assigned_to_me():
    db = get_db()
    me = auth.current_user(db)
    names = _owner_names_for_user(db, me)
    rows = []
    if names:
        placeholders = ",".join("?" for _ in names)
        rows = db.execute(
            f"SELECT * FROM findings WHERE LOWER(TRIM(asset_owner)) IN ({placeholders}) "
            "ORDER BY detection_date DESC, id DESC", list(names)).fetchall()
    findings = [enrich(r) for r in rows]
    open_n = sum(1 for f in findings if f.get("remediation_status") not in engine.CLOSING_STATUSES)
    return render_template("assigned.html", findings=findings, open_n=open_n)


@app.route("/notifications/open/<int:nid>")
@auth.login_required
def notification_open(nid):
    db = get_db()
    me = auth.current_user(db)
    row = db.execute("SELECT * FROM notifications WHERE id=? AND user_id=?", (nid, me["id"])).fetchone()
    notifications.mark_read(db, me["id"], nid)
    if row and row["link"]:
        from urllib.parse import urlparse
        path = urlparse(row["link"]).path or url_for("assigned_to_me")
        return redirect(path)
    return redirect(url_for("assigned_to_me"))


@app.route("/notifications/read-all", methods=["POST"])
@auth.login_required
def notifications_read_all():
    db = get_db()
    me = auth.current_user(db)
    notifications.mark_all_read(db, me["id"])
    return redirect(_safe_next(request.form.get("next")) or url_for("assigned_to_me"))


@app.route("/finding/<int:fid>/delete", methods=["POST"])
@auth.role_required("admin", "editor")
def finding_delete(fid):
    db = get_db()
    me = auth.current_user(db)
    row = db.execute("SELECT ip_hostname, vulnerability FROM findings WHERE id=?", (fid,)).fetchone()
    db.execute("DELETE FROM findings WHERE id=?", (fid,))
    db.execute("DELETE FROM comments WHERE finding_id=?", (fid,))
    db.commit()
    if row:
        auth.log_activity(db, me["id"], None, "deleted", f'{row["ip_hostname"]}: {row["vulnerability"][:80]}')
    flash("Finding deleted.")
    return redirect(url_for("index"))


@app.route("/findings/recheck-exploitation", methods=["POST"])
@auth.role_required("admin", "editor")
def findings_recheck_kev():
    """Re-cross-reference every finding's CVE against the current threat feed.

    Run this after refreshing feeds: a CVE that has since been added to the KEV
    catalogue gets flagged as actively exploited, which escalates its actual
    risk through the existing risk matrix. Existing findings aren't downgraded
    here, this only promotes newly-exploited ones."""
    db = get_db()
    me = auth.current_user(db)
    feed_count = db.execute("SELECT COUNT(*) FROM threat_feed").fetchone()[0]
    if not feed_count:
        flash("No threat feed is loaded yet, so there's nothing to cross-reference. "
              "Update your threat sources first, then re-check.")
        return redirect(url_for("index"))
    rows = db.execute(
        "SELECT id, cve, definition, exploit_available FROM findings "
        "WHERE cve IS NOT NULL AND cve != ''"
    ).fetchall()
    now = datetime.now().isoformat(timespec="seconds")
    promoted = annotated = 0
    for r in rows:
        d = {"cve": r["cve"], "definition": r["definition"] or "",
             "exploit_available": r["exploit_available"] or ""}
        before_exploit, before_def = d["exploit_available"], d["definition"]
        _kev_crossref(db, d)
        if d["exploit_available"] == before_exploit and d["definition"] == before_def:
            continue
        if d["exploit_available"] == "Yes" and before_exploit != "Yes":
            promoted += 1
        else:
            annotated += 1
        db.execute(
            "UPDATE findings SET exploit_available=?, definition=?, updated_at=? WHERE id=?",
            (d["exploit_available"], d["definition"], now, r["id"]),
        )
    db.commit()
    auth.log_activity(db, me["id"], None, "rechecked exploitation",
                      f"{promoted} promoted to actively-exploited, {annotated} annotated")
    if promoted or annotated:
        flash(f"Exploitation re-check complete: {promoted} finding(s) flagged as actively "
              f"exploited (risk escalated), {annotated} annotated from the feed.")
    else:
        flash("Exploitation re-check complete: no findings matched the current threat feed.")
    return redirect(url_for("index"))


# Inline status update (AJAX), auto-stamps actual_fix_date when closing.
@app.route("/finding/<int:fid>/status", methods=["POST"])
@auth.login_required
def finding_status(fid):
    db = get_db()
    me = auth.current_user(db)
    row = db.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    if not row:
        abort(404)
    if not auth.can_edit_finding(me, row, db):
        return jsonify({"ok": False, "error": "no_permission"}), 403
    new_status = request.json.get("status")
    updates = {"remediation_status": new_status,
               "updated_at": datetime.now().isoformat(timespec="seconds")}
    # Auto-stamp Actual Fix Date the moment status becomes Fixed/Not Applicable,
    # but only if it isn't already set (stays editable afterward).
    if new_status in engine.CLOSING_STATUSES and not row["actual_fix_date"]:
        updates["actual_fix_date"] = date.today().isoformat()
    sets = ", ".join(f"{k}=?" for k in updates)
    db.execute(f"UPDATE findings SET {sets} WHERE id=?", (*updates.values(), fid))
    db.commit()
    auth.log_activity(db, me["id"], fid, "status",
                      f'{row["remediation_status"]} → {new_status} on {row["ip_hostname"]}')
    fresh = enrich(db.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone())
    return jsonify({
        "ok": True,
        "actual_fix_date": fresh["actual_fix_date_disp"],
        "risk_tolerance_objective": fresh["risk_tolerance_objective"],
        "actual_risk_classification": fresh["actual_risk_classification"],
        "target_fix_date": fresh["target_fix_date"],
    })


# ---------------------------------------------------------------------------
# Routes: threaded comments + activity feed
# ---------------------------------------------------------------------------
@app.route("/finding/<int:fid>/comment", methods=["POST"])
@auth.login_required
def finding_comment(fid):
    db = get_db()
    me = auth.current_user(db)
    row = db.execute("SELECT ip_hostname FROM findings WHERE id=?", (fid,)).fetchone()
    if not row:
        abort(404)
    body = request.form.get("body", "").strip()
    if body:
        db.execute("INSERT INTO comments(finding_id, user_id, body, created_at) VALUES (?,?,?,?)",
                   (fid, me["id"], body, datetime.now().isoformat(timespec="seconds")))
        db.commit()
        auth.log_activity(db, me["id"], fid, "comment", f'on {row["ip_hostname"]}: {body[:80]}')
    return redirect(url_for("finding_edit", fid=fid) + "#discussion")


@app.route("/activity")
@auth.login_required
def activity_feed():
    db = get_db()
    rows = db.execute(
        "SELECT a.*, u.display_name, u.username, u.role, f.ip_hostname, f.vulnerability "
        "FROM activity a LEFT JOIN users u ON u.id=a.user_id "
        "LEFT JOIN findings f ON f.id=a.finding_id "
        "ORDER BY a.id DESC LIMIT 300"
    ).fetchall()
    return render_template("activity.html", rows=rows)


def _finding_key(row):
    """Stable identity for a finding across scans: host + CVE (or normalised vuln)."""
    vuln = (row["vulnerability"] or "").lower()
    vuln = re.sub(r"\s*\(\d+/tcp\)\s*$", "", vuln).strip()
    ip = (row["ip_hostname"] or "").lower().strip()
    cve = (row["cve"] or "").lower().strip()
    return (ip, cve or vuln)


@app.route("/finding/<int:fid>")
@auth.login_required
def finding_detail(fid):
    db = get_db()
    me = auth.current_user(db)
    row = db.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    if not row:
        abort(404)
    f = enrich(row)
    f["can_edit"] = auth.can_edit_finding(me, row, db)
    comments = db.execute(
        "SELECT c.*, u.display_name, u.username, u.role FROM comments c "
        "JOIN users u ON u.id=c.user_id WHERE c.finding_id=? ORDER BY c.created_at", (fid,)
    ).fetchall()
    acts = db.execute(
        "SELECT a.*, u.display_name, u.username, u.role FROM activity a "
        "LEFT JOIN users u ON u.id=a.user_id WHERE a.finding_id=? ORDER BY a.id DESC", (fid,)
    ).fetchall()
    evidence = db.execute(
        "SELECT e.id, e.filename, e.mime, e.size, e.created_at, u.display_name, u.username "
        "FROM evidence e LEFT JOIN users u ON u.id=e.uploaded_by "
        "WHERE e.finding_id=? ORDER BY e.id DESC", (fid,)
    ).fetchall()
    _packs = _installed_packs(db)
    controls = compliance.map_finding(f, _enabled_frameworks(db, _packs), packs=_packs)
    # Re-check five-part completeness counting any attached evidence file.
    f["five_part_missing"] = engagement_mod.finding_missing_parts(row, has_evidence_file=bool(evidence))
    f["five_part_incomplete"] = bool(f["five_part_missing"])
    # If the finding belongs to an engagement, warn when its host falls outside
    # the agreed scope.
    eng = None
    scope_status = None
    if row["engagement_id"]:
        eng = db.execute("SELECT id, name, status FROM engagement WHERE id=?",
                         (row["engagement_id"],)).fetchone()
        if eng:
            scope = [dict(s) for s in _scope_rows(db, eng["id"])]
            scope_status = engagement_mod.scope_host_status(row["ip_hostname"], scope)
    return render_template("finding_detail.html", f=f, comments=comments, activity=acts,
                           evidence=evidence, controls=controls,
                           statuses=engine.REMEDIATION_STATUSES,
                           engagement=eng, scope_status=scope_status)


MAX_EVIDENCE = 5 * 1024 * 1024  # 5 MB per file


@app.route("/finding/<int:fid>/evidence", methods=["POST"])
@auth.login_required
def evidence_upload(fid):
    db = get_db()
    me = auth.current_user(db)
    row = db.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    if not row:
        abort(404)
    if not auth.can_edit_finding(me, row, db):
        flash("Only the security team or the asset owner can add evidence to this finding.")
        return redirect(url_for("finding_detail", fid=fid))
    file = request.files.get("evidence")
    if not file or not file.filename:
        flash("No file selected.")
        return redirect(url_for("finding_detail", fid=fid) + "#evidence")
    data = file.read(MAX_EVIDENCE + 1)
    if len(data) > MAX_EVIDENCE:
        flash("File too large (max 5 MB).")
        return redirect(url_for("finding_detail", fid=fid) + "#evidence")
    fname = os.path.basename(file.filename)[:200]
    db.execute("INSERT INTO evidence(finding_id, filename, mime, size, data, uploaded_by, created_at)"
               " VALUES (?,?,?,?,?,?,?)",
               (fid, fname, file.mimetype or "application/octet-stream", len(data), data,
                me["id"], datetime.now().isoformat(timespec="seconds")))
    db.commit()
    auth.log_activity(db, me["id"], fid, "evidence", f'attached {fname} to {row["ip_hostname"]}')
    flash("Evidence attached.")
    return redirect(url_for("finding_detail", fid=fid) + "#evidence")


@app.route("/evidence/<int:eid>")
@auth.login_required
def evidence_download(eid):
    db = get_db()
    row = db.execute("SELECT * FROM evidence WHERE id=?", (eid,)).fetchone()
    if not row:
        abort(404)
    return send_file(io.BytesIO(row["data"]), mimetype=row["mime"] or "application/octet-stream",
                     as_attachment=True, download_name=row["filename"] or f"evidence-{eid}")


@app.route("/evidence/<int:eid>/delete", methods=["POST"])
@auth.login_required
def evidence_delete(eid):
    db = get_db()
    me = auth.current_user(db)
    row = db.execute("SELECT * FROM evidence WHERE id=?", (eid,)).fetchone()
    if not row:
        abort(404)
    finding = db.execute("SELECT * FROM findings WHERE id=?", (row["finding_id"],)).fetchone()
    if not (finding and auth.can_edit_finding(me, finding, db)):
        abort(403)
    db.execute("DELETE FROM evidence WHERE id=?", (eid,))
    db.commit()
    auth.log_activity(db, me["id"], row["finding_id"], "evidence", f'removed {row["filename"]}')
    flash("Evidence removed.")
    return redirect(url_for("finding_detail", fid=row["finding_id"]) + "#evidence")


# ===========================================================================
# Engagements: Rules of Engagement, scope and the testing lifecycle
# ===========================================================================
# The scalar RoE fields that the create/edit form carries. status, the closing
# confirmation and the child tables (scope, contacts, document) are handled
# separately.
ENGAGEMENT_FIELDS = [
    "name", "approved_by", "approval_date", "approval_ref", "goal",
    "allowed_techniques", "banned_techniques", "window_start", "window_end",
    "allowed_hours", "blackout_windows", "tester_ips", "test_accounts",
    "stop_condition", "abort_procedure", "critical_handling", "data_handling",
    # structured gates the guided scan workflow enforces
    "test_hours_start", "test_hours_end", "test_days",
]
# Checkbox gates handled separately (present/absent in the form).
ENGAGEMENT_FLAGS = ["allow_udp", "allow_scripts"]
MAX_ROE_DOC = 10 * 1024 * 1024  # 10 MB for the signed authorisation document


def _engagement_or_404(db, eid):
    row = db.execute("SELECT * FROM engagement WHERE id=?", (eid,)).fetchone()
    if not row:
        abort(404)
    return row


def _scope_rows(db, eid):
    """Scope entries joined to the inventory so each carries the asset's ip and
    hostname for the scope check and for display."""
    return db.execute(
        "SELECT s.*, a.ip AS asset_ip, a.hostname AS asset_hostname "
        "FROM engagement_scope s LEFT JOIN assets a ON a.id=s.asset_id "
        "WHERE s.engagement_id=? ORDER BY s.kind, s.id", (eid,)).fetchall()


def _engagement_contacts(db, eid):
    return db.execute(
        "SELECT * FROM engagement_contact WHERE engagement_id=? ORDER BY id", (eid,)).fetchall()


def _scope_lists(scope_rows):
    in_rows = [r for r in scope_rows if r["kind"] == "in"]
    out_rows = [r for r in scope_rows if r["kind"] == "out"]
    return in_rows, out_rows


def _engagement_findings(db, eid):
    """Findings assigned to this engagement, enriched, with each host's scope
    status so the detail page can warn on out-of-scope or unlisted assets."""
    rows = db.execute(
        "SELECT * FROM findings WHERE engagement_id=? ORDER BY id DESC", (eid,)).fetchall()
    scope = [dict(r) for r in _scope_rows(db, eid)]
    out = []
    for r in rows:
        f = enrich(r)
        # an attached evidence file also satisfies the Evidence part
        has_file = db.execute(
            "SELECT 1 FROM evidence WHERE finding_id=? LIMIT 1", (r["id"],)).fetchone() is not None
        f["five_part_missing"] = engagement_mod.finding_missing_parts(r, has_evidence_file=has_file)
        f["five_part_incomplete"] = bool(f["five_part_missing"])
        f["scope_status"] = engagement_mod.scope_host_status(r["ip_hostname"], scope)
        out.append(f)
    return out


@app.route("/engagements")
@auth.login_required
def engagements_list():
    db = get_db()
    rows = db.execute("SELECT * FROM engagement ORDER BY id DESC").fetchall()
    items = []
    for e in rows:
        contacts = _engagement_contacts(db, e["id"])
        in_rows, out_rows = _scope_lists(_scope_rows(db, e["id"]))
        gaps = engagement_mod.roe_gaps(dict(e), contacts, len(in_rows))
        nfind = db.execute("SELECT COUNT(*) FROM findings WHERE engagement_id=?", (e["id"],)).fetchone()[0]
        items.append({"e": e, "gaps": gaps, "in_n": len(in_rows),
                      "out_n": len(out_rows), "contacts": len(contacts), "findings": nfind})
    return render_template("engagements.html", items=items, statuses=engagement_mod.STATUSES)


def _roe_form_defaults():
    """Template variables the engagement form expects, at their neutral values.
    The prefill route overrides these with what it read from the document."""
    return {"prefill": False, "highlight": [], "scope_in_text": "", "scope_out_text": "",
            "contacts_text": "", "scope_missing": False, "contacts_missing": False}


def _asset_id_for(db, label):
    lab = (label or "").strip()
    if not lab:
        return None
    a = db.execute("SELECT id FROM assets WHERE ip=? OR lower(hostname)=lower(?) LIMIT 1",
                   (lab, lab)).fetchone()
    return a["id"] if a else None


def _persist_scope_contacts(db, eid):
    """Insert scope targets and contacts from the engagement form's optional
    textareas. Scope targets are matched to the inventory by IP or hostname so
    they link to an asset when one exists. Returns (scope_count, contact_count)."""
    n_scope = 0
    for kind, field in (("in", "scope_in"), ("out", "scope_out")):
        for label in engagement_mod.parse_targets_text(request.form.get(field, "")):
            db.execute("INSERT INTO engagement_scope(engagement_id, kind, asset_id, label) "
                       "VALUES (?,?,?,?)", (eid, kind, _asset_id_for(db, label), label))
            n_scope += 1
    n_contact = 0
    for c in engagement_mod.parse_contacts_text(request.form.get("contacts_text", "")):
        db.execute("INSERT INTO engagement_contact(engagement_id, name, role, phone, side) "
                   "VALUES (?,?,?,?,?)", (eid, c["name"], c["role"], c["phone"], c["side"]))
        n_contact += 1
    return n_scope, n_contact


@app.route("/engagements/new/prefill", methods=["POST"])
@auth.role_required("admin", "editor")
def engagement_prefill():
    """Read a signed RoE document (uploaded or pasted) and re-render the new
    engagement form with everything it could recognise filled in, and whatever
    is still missing highlighted for the person to complete. Nothing is saved."""
    source = "the pasted text"
    f = request.files.get("roe_file")
    text, note = "", ""
    if f and f.filename:
        text, note = roe_extract.extract_text(f.filename, f.read())
        source = f.filename
    else:
        text = request.form.get("roe_text", "").strip()
        if not text:
            flash("Upload a document or paste the text to read from.")
            return redirect(url_for("engagement_new"))
    if not text:
        flash(note or "Could not read any text from that document.")
        return redirect(url_for("engagement_new"))

    r = engagement_mod.parse_roe_text(text)
    e = dict(r["fields"])
    contacts_text = "\n".join(
        ", ".join(p for p in (c["name"], c["role"], c["phone"]) if p)
        + (" | tester" if c["side"] == "testing" else "")
        for c in r["contacts"])
    highlight = [m for m in r["missing"] if m in ENGAGEMENT_FIELDS or m == "name"]
    flash(f"Read {len(r['found'])} field(s) from {source}. "
          "Check the highlighted items, fill any blanks, then create the engagement.")
    return render_template(
        "engagement_form.html", e=e, is_new=True,
        critical_options=engagement_mod.CRITICAL_HANDLING,
        prefill=True, highlight=highlight,
        scope_in_text="\n".join(r["scope_in"]),
        scope_out_text="\n".join(r["scope_out"]),
        contacts_text=contacts_text,
        scope_missing=("scope_in" in r["missing"]),
        contacts_missing=("contacts" in r["missing"]))


@app.route("/engagements/new", methods=["GET", "POST"])
@auth.role_required("admin", "editor")
def engagement_new():
    db = get_db()
    me = auth.current_user(db)
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name:
            flash("Give the engagement a name.")
            return redirect(url_for("engagement_new"))
        now = datetime.now().isoformat(timespec="seconds")
        d = {k: request.form.get(k, "").strip() for k in ENGAGEMENT_FIELDS}
        for _flag in ENGAGEMENT_FLAGS:
            d[_flag] = 1 if request.form.get(_flag) else 0
        d["test_days"] = ",".join(request.form.getlist("test_days"))
        d["created_at"] = now
        d["updated_at"] = now
        cols = list(d.keys())
        db.execute(f"INSERT INTO engagement ({', '.join(cols)}) VALUES ({', '.join('?' for _ in cols)})",
                   [d[c] for c in cols])
        eid = db.execute("SELECT last_insert_rowid()").fetchone()[0]
        n_scope, n_contact = _persist_scope_contacts(db, eid)
        db.commit()
        auth.log_activity(db, me["id"], None, "created", f"engagement: {name}")
        if n_scope or n_contact:
            flash(f"Engagement created with {n_scope} scope item(s) and {n_contact} contact(s). "
                  "Review everything, then move it to In progress when ready.")
        else:
            flash("Engagement created. Add scope, contacts and the authorisation next.")
        return redirect(url_for("engagement_detail", eid=eid))
    return render_template("engagement_form.html", e={}, is_new=True,
                           critical_options=engagement_mod.CRITICAL_HANDLING,
                           **_roe_form_defaults())


@app.route("/engagement/<int:eid>")
@auth.login_required
def engagement_detail(eid):
    db = get_db()
    me = auth.current_user(db)
    e = _engagement_or_404(db, eid)
    scope = _scope_rows(db, eid)
    in_rows, out_rows = _scope_lists(scope)
    contacts = _engagement_contacts(db, eid)
    gaps = engagement_mod.roe_gaps(dict(e), contacts, len(in_rows))
    findings = _engagement_findings(db, eid)
    docs = db.execute(
        "SELECT d.id, d.filename, d.size, d.created_at, u.display_name, u.username "
        "FROM engagement_doc d LEFT JOIN users u ON u.id=d.uploaded_by "
        "WHERE d.engagement_id=? ORDER BY d.id DESC", (eid,)).fetchall()
    assets = db.execute("SELECT id, ip, hostname FROM assets ORDER BY hostname, ip").fetchall()
    can_edit = me["role"] in ("admin", "editor")
    return render_template(
        "engagement_detail.html", e=e, in_rows=in_rows, out_rows=out_rows,
        contacts=contacts, gaps=gaps, findings=findings, docs=docs, assets=assets,
        statuses=engagement_mod.STATUSES, can_edit=can_edit, today=date.today().isoformat())


@app.route("/engagement/<int:eid>/edit", methods=["GET", "POST"])
@auth.role_required("admin", "editor")
def engagement_edit(eid):
    db = get_db()
    me = auth.current_user(db)
    e = _engagement_or_404(db, eid)
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name:
            flash("The engagement needs a name.")
            return redirect(url_for("engagement_edit", eid=eid))
        d = {k: request.form.get(k, "").strip() for k in ENGAGEMENT_FIELDS}
        for _flag in ENGAGEMENT_FLAGS:
            d[_flag] = 1 if request.form.get(_flag) else 0
        d["test_days"] = ",".join(request.form.getlist("test_days"))
        d["updated_at"] = datetime.now().isoformat(timespec="seconds")
        sets = ", ".join(f"{k}=?" for k in d)
        db.execute(f"UPDATE engagement SET {sets} WHERE id=?", (*d.values(), eid))
        db.commit()
        auth.log_activity(db, me["id"], None, "edited", f"engagement: {name}")
        flash("Rules of Engagement saved.")
        return redirect(url_for("engagement_detail", eid=eid))
    return render_template("engagement_form.html", e=e, is_new=False,
                           critical_options=engagement_mod.CRITICAL_HANDLING,
                           **_roe_form_defaults())


@app.route("/engagement/<int:eid>/status", methods=["POST"])
@auth.role_required("admin", "editor")
def engagement_status(eid):
    db = get_db()
    me = auth.current_user(db)
    e = _engagement_or_404(db, eid)
    target = request.form.get("status", "").strip()
    if target not in engagement_mod.STATUSES:
        flash("Unknown status.")
        return redirect(url_for("engagement_detail", eid=eid))
    if target == "Closed":
        flash("Close an engagement from the closing section so the restore is recorded.")
        return redirect(url_for("engagement_detail", eid=eid) + "#closing")
    if target == "In progress":
        contacts = _engagement_contacts(db, eid)
        in_rows, _ = _scope_lists(_scope_rows(db, eid))
        gaps = engagement_mod.roe_gaps(dict(e), contacts, len(in_rows))
        if gaps:
            flash("Cannot start yet. Still needed: " + "; ".join(gaps))
            return redirect(url_for("engagement_detail", eid=eid))
    db.execute("UPDATE engagement SET status=?, updated_at=? WHERE id=?",
               (target, datetime.now().isoformat(timespec="seconds"), eid))
    db.commit()
    auth.log_activity(db, me["id"], None, "status", f'engagement "{e["name"]}" → {target}')
    flash(f"Engagement moved to {target}.")
    return redirect(url_for("engagement_detail", eid=eid))


@app.route("/engagement/<int:eid>/close", methods=["POST"])
@auth.role_required("admin", "editor")
def engagement_close(eid):
    db = get_db()
    me = auth.current_user(db)
    e = _engagement_or_404(db, eid)
    if not request.form.get("restored"):
        flash("Tick the confirmation that systems were restored and testing stopped.")
        return redirect(url_for("engagement_detail", eid=eid) + "#closing")
    note = request.form.get("closed_note", "").strip()
    closed_at = iso(parse_date(request.form.get("closed_at"))) or date.today().isoformat()
    db.execute(
        "UPDATE engagement SET status='Closed', closed_restored=1, closed_at=?, "
        "closed_note=?, updated_at=? WHERE id=?",
        (closed_at, note, datetime.now().isoformat(timespec="seconds"), eid))
    db.commit()
    auth.log_activity(db, me["id"], None, "status", f'engagement "{e["name"]}" closed')
    flash("Engagement closed. Systems restored and testing stopped is recorded.")
    return redirect(url_for("engagement_detail", eid=eid))


@app.route("/engagement/<int:eid>/scope/add", methods=["POST"])
@auth.role_required("admin", "editor")
def engagement_scope_add(eid):
    db = get_db()
    _engagement_or_404(db, eid)
    kind = request.form.get("kind", "").strip()
    if kind not in ("in", "out"):
        flash("Choose in-scope or out-of-scope.")
        return redirect(url_for("engagement_detail", eid=eid) + "#scope")
    asset_id = request.form.get("asset_id", "").strip()
    label = request.form.get("label", "").strip()
    aid = None
    if asset_id:
        a = db.execute("SELECT id, ip, hostname FROM assets WHERE id=?", (asset_id,)).fetchone()
        if a:
            aid = a["id"]
            if not label:
                label = a["hostname"] or a["ip"] or ""
    if not aid and not label:
        flash("Pick an asset from the inventory or type a host or description.")
        return redirect(url_for("engagement_detail", eid=eid) + "#scope")
    db.execute("INSERT INTO engagement_scope(engagement_id, kind, asset_id, label) VALUES (?,?,?,?)",
               (eid, kind, aid, label))
    db.commit()
    return redirect(url_for("engagement_detail", eid=eid) + "#scope")


@app.route("/engagement/<int:eid>/scope/<int:sid>/delete", methods=["POST"])
@auth.role_required("admin", "editor")
def engagement_scope_delete(eid, sid):
    db = get_db()
    _engagement_or_404(db, eid)
    db.execute("DELETE FROM engagement_scope WHERE id=? AND engagement_id=?", (sid, eid))
    db.commit()
    return redirect(url_for("engagement_detail", eid=eid) + "#scope")


@app.route("/engagement/<int:eid>/contact/add", methods=["POST"])
@auth.role_required("admin", "editor")
def engagement_contact_add(eid):
    db = get_db()
    _engagement_or_404(db, eid)
    name = request.form.get("name", "").strip()
    if not name:
        flash("A contact needs at least a name.")
        return redirect(url_for("engagement_detail", eid=eid) + "#contacts")
    db.execute("INSERT INTO engagement_contact(engagement_id, name, role, phone, side) VALUES (?,?,?,?,?)",
               (eid, name, request.form.get("role", "").strip(),
                request.form.get("phone", "").strip(), request.form.get("side", "").strip()))
    db.commit()
    return redirect(url_for("engagement_detail", eid=eid) + "#contacts")


@app.route("/engagement/<int:eid>/contact/<int:cid>/delete", methods=["POST"])
@auth.role_required("admin", "editor")
def engagement_contact_delete(eid, cid):
    db = get_db()
    _engagement_or_404(db, eid)
    db.execute("DELETE FROM engagement_contact WHERE id=? AND engagement_id=?", (cid, eid))
    db.commit()
    return redirect(url_for("engagement_detail", eid=eid) + "#contacts")


@app.route("/engagement/<int:eid>/doc", methods=["POST"])
@auth.role_required("admin", "editor")
def engagement_doc_upload(eid):
    db = get_db()
    me = auth.current_user(db)
    _engagement_or_404(db, eid)
    file = request.files.get("document")
    if not file or not file.filename:
        flash("No file selected.")
        return redirect(url_for("engagement_detail", eid=eid) + "#authorisation")
    data = file.read(MAX_ROE_DOC + 1)
    if len(data) > MAX_ROE_DOC:
        flash("File too large (max 10 MB).")
        return redirect(url_for("engagement_detail", eid=eid) + "#authorisation")
    fname = os.path.basename(file.filename)[:200]
    db.execute("INSERT INTO engagement_doc(engagement_id, filename, mime, size, data, uploaded_by, created_at)"
               " VALUES (?,?,?,?,?,?,?)",
               (eid, fname, file.mimetype or "application/octet-stream", len(data), data,
                me["id"], datetime.now().isoformat(timespec="seconds")))
    db.commit()
    auth.log_activity(db, me["id"], None, "evidence", f"attached RoE document {fname}")
    flash("Authorisation document stored.")
    return redirect(url_for("engagement_detail", eid=eid) + "#authorisation")


@app.route("/engagement/<int:eid>/doc/<int:did>")
@auth.login_required
def engagement_doc_download(eid, did):
    db = get_db()
    row = db.execute("SELECT * FROM engagement_doc WHERE id=? AND engagement_id=?", (did, eid)).fetchone()
    if not row:
        abort(404)
    return send_file(io.BytesIO(row["data"]), mimetype=row["mime"] or "application/octet-stream",
                     as_attachment=True, download_name=row["filename"] or f"roe-{did}")


@app.route("/engagement/<int:eid>/export/pdf")
@auth.login_required
def engagement_export_pdf(eid):
    from export_pdf import build_engagement_report
    db = get_db()
    e = _engagement_or_404(db, eid)
    in_rows, out_rows = _scope_lists(_scope_rows(db, eid))
    in_scope = [(r["label"] or r["asset_hostname"] or r["asset_ip"] or "") for r in in_rows]
    out_scope = [(r["label"] or r["asset_hostname"] or r["asset_ip"] or "") for r in out_rows]
    # Scan coverage: which stages ran, were skipped or blocked, per target.
    coverage = []
    for t in _engagement_targets(db, eid):
        by_stage = _latest_runs(db, eid, t["host"])
        stage_rows = []
        for s in scanflow.STAGES:
            r = by_stage.get(s["n"])
            stage_rows.append({
                "n": s["n"], "name": s["name"],
                "status": (r["status"] if r else "not run"),
                "engine": (r["engine"] if r else ""),
                "when": ((r["finished_at"] or r["created_at"] or "") if r else ""),
                "detail": (r["skip_reason"] if (r and r["skip_reason"]) else ""),
            })
        coverage.append({"target": t["host"], "stages": stage_rows})
    ctx = {
        "engagement": dict(e),
        "in_scope": [s for s in in_scope if s],
        "out_scope": [s for s in out_scope if s],
        "contacts": [dict(c) for c in _engagement_contacts(db, eid)],
        "findings": _engagement_findings(db, eid),
        "scan_coverage": coverage,
    }
    bio = build_engagement_report(ctx)
    safe = re.sub(r"[^A-Za-z0-9_-]+", "_", e["name"] or "engagement").strip("_") or "engagement"
    fname = f"Engagement_{safe}_{date.today().isoformat()}.html"
    return send_file(bio, as_attachment=True, download_name=fname, mimetype="text/html")


@app.route("/engagement/<int:eid>/doc/<int:did>/delete", methods=["POST"])
@auth.role_required("admin", "editor")
def engagement_doc_delete(eid, did):
    db = get_db()
    me = auth.current_user(db)
    _engagement_or_404(db, eid)
    row = db.execute("SELECT * FROM engagement_doc WHERE id=? AND engagement_id=?", (did, eid)).fetchone()
    if not row:
        abort(404)
    db.execute("DELETE FROM engagement_doc WHERE id=?", (did,))
    db.commit()
    auth.log_activity(db, me["id"], None, "evidence", f"removed RoE document {row['filename']}")
    flash("Document removed.")
    return redirect(url_for("engagement_detail", eid=eid) + "#authorisation")


# ===========================================================================
# Guided scan workflow: staged, in-scope, in-window scanning with evidence
# ===========================================================================
def _engagement_targets(db, eid):
    """One target per in-scope entry: its host string and linked asset, if any."""
    rows = db.execute(
        "SELECT s.*, a.ip AS asset_ip, a.hostname AS asset_hostname "
        "FROM engagement_scope s LEFT JOIN assets a ON a.id=s.asset_id "
        "WHERE s.engagement_id=? AND s.kind='in' ORDER BY s.id", (eid,)).fetchall()
    out = []
    for r in rows:
        # Prefer the IP for scanning (most reliable for nmap), then a typed
        # label, then the hostname.
        host = (r["asset_ip"] or r["label"] or r["asset_hostname"] or "").strip()
        if host:
            out.append({"host": host, "asset_id": r["asset_id"]})
    # de-dup by host
    seen, uniq = set(), []
    for t in out:
        if t["host"] not in seen:
            seen.add(t["host"])
            uniq.append(t)
    return uniq


def _latest_runs(db, eid, target):
    """The latest scan_run per stage for one target, as {stage: row}."""
    rows = db.execute(
        "SELECT * FROM scan_run WHERE engagement_id=? AND target=? ORDER BY id", (eid, target)).fetchall()
    by_stage = {}
    for r in rows:
        by_stage[r["stage"]] = r  # later id wins
    return by_stage


def _resolved_stages(by_stage):
    return {n for n, r in by_stage.items() if r["status"] in ("completed", "skipped")}


def _target_open_ports(db, eid, target, protocol="tcp"):
    """Open TCP ports for a target from the most recent full-TCP (stage 3) run,
    falling back to any run. Used to feed stages 4, 6 and 7."""
    run = db.execute(
        "SELECT id FROM scan_run WHERE engagement_id=? AND target=? AND stage=3 "
        "AND status='completed' ORDER BY id DESC LIMIT 1", (eid, target)).fetchone()
    if not run:
        run = db.execute(
            "SELECT id FROM scan_run WHERE engagement_id=? AND target=? AND status='completed' "
            "ORDER BY stage DESC, id DESC LIMIT 1", (eid, target)).fetchone()
    if not run:
        return []
    rows = db.execute(
        "SELECT DISTINCT port FROM scan_port WHERE scan_run_id=? AND protocol=? AND state='open' "
        "ORDER BY port", (run["id"], protocol)).fetchall()
    return [r["port"] for r in rows]


def _observed_ports(db, by_stage):
    """Merge parsed ports from a target's latest run of each stage into one view,
    keyed by (protocol, port); later stages (version detection) win so product
    and version are kept. Returns a list of dict rows."""
    merged = {}
    for stage_n in sorted(by_stage):
        run = by_stage[stage_n]
        if run["status"] != "completed":
            continue
        for p in db.execute("SELECT * FROM scan_port WHERE scan_run_id=? ORDER BY port", (run["id"],)):
            merged[(p["protocol"], p["port"])] = dict(p)
    return list(merged.values())


def _target_drift(db, eid, target, asset_id, by_stage):
    """Baseline comparison and filtered-only-in-full detection for a target."""
    observed = _observed_ports(db, by_stage)
    diff = None
    if asset_id:
        expected = [dict(r) for r in db.execute(
            "SELECT protocol, port, service, min_version FROM asset_expected WHERE asset_id=?", (asset_id,))]
        if expected:
            diff = scanflow.compare_baseline(expected, observed)
    # ports that are filtered and only appeared in the full (stage 3) scan
    filtered_only = []
    if 2 in by_stage and 3 in by_stage and by_stage[2]["status"] == "completed" and by_stage[3]["status"] == "completed":
        d2 = [(p["port"], p["state"]) for p in db.execute(
            "SELECT port, state FROM scan_port WHERE scan_run_id=? AND protocol='tcp'", (by_stage[2]["id"],))]
        d3 = [(p["port"], p["state"]) for p in db.execute(
            "SELECT port, state FROM scan_port WHERE scan_run_id=? AND protocol='tcp'", (by_stage[3]["id"],))]
        filtered_only = [ps for ps in scanflow.ports_only_in_full(d2, d3) if ps[1] == "filtered"]
    return {"observed": observed, "diff": diff, "filtered_only_full": filtered_only}


def _store_run_results(db, eid, target, asset_id, stage_n, result, me, status="completed",
                       command=None, source_ip=""):
    """Persist a scan_run, its raw artifacts and parsed ports. Returns run id."""
    now = datetime.now().isoformat(timespec="seconds")
    s = scanflow.stage(stage_n)
    db.execute(
        "INSERT INTO scan_run(engagement_id, target, asset_id, stage, stage_name, engine, status, "
        "command, tester_user_id, tester_name, source_ip, summary, started_at, finished_at, created_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (eid, target, asset_id, stage_n, s["name"], result.get("engine"), status,
         command or result.get("command"), me["id"], me["display_name"], source_ip,
         result.get("summary", ""), now, now, now))
    run_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
    # raw evidence
    for kind, blob, fname, mime in (
            ("xml", result.get("xml"), f"stage{stage_n}-{target}.xml", "application/xml"),
            ("text", result.get("text"), f"stage{stage_n}-{target}.txt", "text/plain")):
        if blob:
            db.execute("INSERT INTO scan_artifact(scan_run_id, kind, filename, mime, size, data, created_at) "
                       "VALUES (?,?,?,?,?,?,?)", (run_id, kind, fname, mime, len(blob), blob, now))
    # parsed ports
    for h in result.get("parsed", {}).get("hosts", []):
        for p in h.get("ports", []):
            db.execute(
                "INSERT INTO scan_port(scan_run_id, engagement_id, target, asset_id, protocol, port, "
                "state, service, product, version, banner, is_guess, uncertain, stage, created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (run_id, eid, target, asset_id, p.get("protocol", "tcp"), p.get("port"),
                 p.get("state", ""), p.get("service", ""), p.get("product", ""), p.get("version", ""),
                 (p.get("banner") or "; ".join(f"{sc['id']}: {sc['output']}" for sc in p.get("scripts", []) if sc.get("output")))[:2000],
                 1 if p.get("is_guess") else 0, 1 if p.get("uncertain") else 0, stage_n, now))
    db.commit()
    return run_id


@app.route("/engagement/<int:eid>/scan")
@auth.login_required
def engagement_scan(eid):
    db = get_db()
    me = auth.current_user(db)
    e = _engagement_or_404(db, eid)
    contacts = _engagement_contacts(db, eid)
    scope = _scope_rows(db, eid)
    targets = _engagement_targets(db, eid)
    now = datetime.now()
    view = []
    for t in targets:
        by_stage = _latest_runs(db, eid, t["host"])
        resolved = _resolved_stages(by_stage)
        stages = []
        for s in scanflow.STAGES:
            run = by_stage.get(s["n"])
            technique = s.get("technique")
            blocked = scanflow.prescan_checks(dict(e), contacts, [dict(r) for r in scope],
                                              t["host"], technique=technique, now=now)
            stages.append({
                "s": s, "run": run,
                "unlocked": scanflow.stage_unlocked(s["n"], resolved),
                "blocked": blocked,
                "gated": bool(technique),
            })
        drift = _target_drift(db, eid, t["host"], t["asset_id"], by_stage)
        view.append({"target": t, "stages": stages, "next": scanflow.next_stage(resolved),
                     "anchor": _anchor(t["host"]), "drift": drift})
    can_edit = me["role"] in ("admin", "editor")
    return render_template("engagement_scan.html", e=e, view=view,
                           nmap=bool(scanrunner.nmap_path()),
                           priv=scanrunner.can_run_privileged(), can_edit=can_edit)


@app.route("/engagement/<int:eid>/scan/stage", methods=["POST"])
@auth.role_required("admin", "editor")
def engagement_scan_stage(eid):
    db = get_db()
    me = auth.current_user(db)
    e = _engagement_or_404(db, eid)
    target = request.form.get("target", "").strip()
    stage_n = int(request.form.get("stage", "0") or 0)
    action = request.form.get("action", "")
    s = scanflow.stage(stage_n)
    if not target or not s:
        flash("Unknown target or stage.")
        return redirect(url_for("engagement_scan", eid=eid))

    contacts = _engagement_contacts(db, eid)
    scope = _scope_rows(db, eid)
    targets = {t["host"]: t for t in _engagement_targets(db, eid)}
    asset_id = targets.get(target, {}).get("asset_id")

    # ordering guard
    resolved = _resolved_stages(_latest_runs(db, eid, target))
    if action in ("run", "import") and not scanflow.stage_unlocked(stage_n, resolved):
        flash(f"Stage {stage_n} is locked until the earlier stages are done or skipped.")
        return redirect(url_for("engagement_scan", eid=eid) + f"#t-{_anchor(target)}")

    if action == "skip":
        reason = request.form.get("reason", "").strip()
        if not reason:
            flash("Give a reason to skip a stage.")
            return redirect(url_for("engagement_scan", eid=eid) + f"#t-{_anchor(target)}")
        now = datetime.now().isoformat(timespec="seconds")
        db.execute("INSERT INTO scan_run(engagement_id, target, asset_id, stage, stage_name, status, "
                   "skip_reason, tester_user_id, tester_name, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                   (eid, target, asset_id, stage_n, s["name"], "skipped", reason,
                    me["id"], me["display_name"], now))
        db.commit()
        flash(f"Stage {stage_n} skipped.")
        return redirect(url_for("engagement_scan", eid=eid) + f"#t-{_anchor(target)}")

    # both run and import need the pre-scan checks to pass
    technique = s.get("technique")
    blocked = scanflow.prescan_checks(dict(e), contacts, [dict(r) for r in scope],
                                      target, technique=technique)
    if blocked:
        now = datetime.now().isoformat(timespec="seconds")
        db.execute("INSERT INTO scan_run(engagement_id, target, asset_id, stage, stage_name, status, "
                   "skip_reason, tester_user_id, tester_name, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                   (eid, target, asset_id, stage_n, s["name"], "blocked", "; ".join(blocked),
                    me["id"], me["display_name"], now))
        db.commit()
        flash("Blocked: " + "; ".join(blocked))
        return redirect(url_for("engagement_scan", eid=eid) + f"#t-{_anchor(target)}")

    if action == "import":
        file = request.files.get("xml")
        if not file or not file.filename:
            flash("Choose an Nmap XML file to import.")
            return redirect(url_for("engagement_scan", eid=eid) + f"#t-{_anchor(target)}")
        raw = file.read(20 * 1024 * 1024)
        try:
            parsed = scanflow.parse_nmap_xml(raw)
        except Exception as ex:
            flash(f"Could not parse that file as Nmap XML: {ex}")
            return redirect(url_for("engagement_scan", eid=eid) + f"#t-{_anchor(target)}")
        result = {"engine": "import", "command": f"imported {os.path.basename(file.filename)}",
                  "xml": raw, "text": b"", "parsed": parsed, "summary": scanrunner._summarise(parsed)}
        _store_run_results(db, eid, target, asset_id, stage_n, result, me)
        flash(f"Stage {stage_n} imported.")
        return redirect(url_for("engagement_scan", eid=eid) + f"#t-{_anchor(target)}")

    # action == run
    open_ports = _target_open_ports(db, eid, target) if stage_n in (4, 6, 7) else None
    if stage_n == 4 and not open_ports:
        flash("Run the full TCP scan (stage 3) first so version detection uses the real open ports.")
        return redirect(url_for("engagement_scan", eid=eid) + f"#t-{_anchor(target)}")
    try:
        result = scanrunner.run_stage(stage_n, target, open_ports=open_ports)
    except scanrunner.StageNeedsImport as ex:
        flash(f"Run this command on an authorised host, then import the XML:  {ex.command}")
        return redirect(url_for("engagement_scan", eid=eid) + f"#t-{_anchor(target)}")
    except Exception as ex:
        now = datetime.now().isoformat(timespec="seconds")
        db.execute("INSERT INTO scan_run(engagement_id, target, asset_id, stage, stage_name, status, "
                   "skip_reason, tester_user_id, tester_name, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                   (eid, target, asset_id, stage_n, s["name"], "error", str(ex)[:300],
                    me["id"], me["display_name"], now))
        db.commit()
        flash(f"Scan error: {ex}")
        return redirect(url_for("engagement_scan", eid=eid) + f"#t-{_anchor(target)}")
    _store_run_results(db, eid, target, asset_id, stage_n, result, me,
                       source_ip=request.remote_addr or "")
    auth.log_activity(db, me["id"], None, "scan",
                      f'engagement "{e["name"]}" stage {stage_n} on {target}')
    flash(f"Stage {stage_n} completed: {result.get('summary','')}")
    return redirect(url_for("engagement_scan", eid=eid) + f"#t-{_anchor(target)}")


def _anchor(target):
    return re.sub(r"[^A-Za-z0-9]+", "-", target).strip("-")


@app.route("/engagement/<int:eid>/scan/run/<int:run_id>")
@auth.login_required
def scan_run_detail(eid, run_id):
    db = get_db()
    _engagement_or_404(db, eid)
    run = db.execute("SELECT * FROM scan_run WHERE id=? AND engagement_id=?", (run_id, eid)).fetchone()
    if not run:
        abort(404)
    ports = db.execute("SELECT * FROM scan_port WHERE scan_run_id=? ORDER BY protocol, port", (run_id,)).fetchall()
    arts = db.execute("SELECT id, kind, filename, size FROM scan_artifact WHERE scan_run_id=?", (run_id,)).fetchall()
    return render_template("scan_run.html", e=_engagement_or_404(db, eid), run=run, ports=ports, arts=arts)


@app.route("/engagement/<int:eid>/scan/artifact/<int:aid>")
@auth.login_required
def scan_artifact_download(eid, aid):
    db = get_db()
    row = db.execute(
        "SELECT a.* FROM scan_artifact a JOIN scan_run r ON r.id=a.scan_run_id "
        "WHERE a.id=? AND r.engagement_id=?", (aid, eid)).fetchone()
    if not row:
        abort(404)
    return send_file(io.BytesIO(row["data"]), mimetype=row["mime"] or "application/octet-stream",
                     as_attachment=True, download_name=row["filename"] or f"artifact-{aid}")


@app.route("/engagement/<int:eid>/scan/port/<int:port_id>/finding", methods=["POST"])
@auth.role_required("admin", "editor")
def scan_port_to_finding(eid, port_id):
    """Turn a scan result into a finding, pre-filled in the five-part format with
    the scan output attached as evidence."""
    db = get_db()
    me = auth.current_user(db)
    e = _engagement_or_404(db, eid)
    p = db.execute("SELECT * FROM scan_port WHERE id=? AND engagement_id=?", (port_id, eid)).fetchone()
    if not p:
        abort(404)
    svc = p["service"] or "service"
    ver = (" " + p["version"]) if p["version"] else ""
    guess = " (service name is a guess, no version detection)" if p["is_guess"] else ""
    vuln = f"{p['protocol'].upper()} {p['port']} open: {svc}{ver}"
    evidence = (f"Observed on {p['target']} during the guided scan (stage {p['stage']}).\n"
                f"Port {p['port']}/{p['protocol']} state={p['state']}{guess}.\n"
                f"Service: {svc}{ver}. Banner: {p['banner'] or '(none)'}")
    # Limitation auto-notes what was not covered (skipped or blocked stages).
    skipped = db.execute(
        "SELECT stage, stage_name, status, skip_reason FROM scan_run WHERE engagement_id=? AND target=? "
        "AND status IN ('skipped','blocked') ORDER BY stage", (eid, p["target"])).fetchall()
    udp_run = db.execute("SELECT 1 FROM scan_run WHERE engagement_id=? AND target=? AND stage=6 "
                         "AND status='completed' LIMIT 1", (eid, p["target"])).fetchone()
    lim_bits = []
    if not udp_run:
        lim_bits.append("UDP not scanned" + ("" if e["allow_udp"] else " (not allowed by RoE)"))
    for sk in skipped:
        lim_bits.append(f"Stage {sk['stage']} ({sk['stage_name']}) {sk['status']}: {sk['skip_reason'] or ''}".strip())
    limitation = "; ".join(lim_bits)

    now = datetime.now().isoformat(timespec="seconds")
    db.execute(
        "INSERT INTO findings(ip_hostname, vulnerability, synopsis, evidence_observed, limitation, "
        "reported_risk, remediation_status, engagement_id, source_tool, detection_date, created_at, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (p["target"], vuln, f"Open {svc} on {p['target']}:{p['port']}", evidence, limitation,
         "Information", "Pending", eid, "Guided scan", date.today().isoformat(), now, now))
    fid = db.execute("SELECT last_insert_rowid()").fetchone()[0]
    # attach the stage's raw output as evidence
    art = db.execute("SELECT * FROM scan_artifact WHERE scan_run_id=? ORDER BY kind LIMIT 1",
                     (p["scan_run_id"],)).fetchone()
    if art and art["data"]:
        db.execute("INSERT INTO evidence(finding_id, filename, mime, size, data, uploaded_by, created_at) "
                   "VALUES (?,?,?,?,?,?,?)",
                   (fid, art["filename"], art["mime"], art["size"], art["data"], me["id"], now))
    db.commit()
    auth.log_activity(db, me["id"], fid, "created", f"from scan result {vuln}")
    flash("Finding created from the scan result. Fill in the impact and recommendation.")
    return redirect(url_for("finding_edit", fid=fid))


@app.route("/asset/<int:aid>/baseline", methods=["GET", "POST"])
@auth.role_required("admin", "editor")
def asset_baseline(aid):
    db = get_db()
    a = db.execute("SELECT * FROM assets WHERE id=?", (aid,)).fetchone()
    if not a:
        abort(404)
    if request.method == "POST":
        action = request.form.get("action")
        if action == "add":
            port = request.form.get("port", "").strip()
            try:
                port_i = int(port)
            except ValueError:
                flash("Port must be a number.")
                return redirect(url_for("asset_baseline", aid=aid))
            db.execute("INSERT INTO asset_expected(asset_id, protocol, port, service, min_version, note, created_at) "
                       "VALUES (?,?,?,?,?,?,?)",
                       (aid, request.form.get("protocol", "tcp"), port_i,
                        request.form.get("service", "").strip(), request.form.get("min_version", "").strip(),
                        request.form.get("note", "").strip(), datetime.now().isoformat(timespec="seconds")))
            db.commit()
        elif action == "delete":
            db.execute("DELETE FROM asset_expected WHERE id=? AND asset_id=?",
                       (request.form.get("row_id"), aid))
            db.commit()
        return redirect(url_for("asset_baseline", aid=aid))
    rows = db.execute("SELECT * FROM asset_expected WHERE asset_id=? ORDER BY protocol, port", (aid,)).fetchall()
    return render_template("asset_baseline.html", a=a, rows=rows)


# ---------------------------------------------------------------------------
# Scan-to-scan diff (New / Resolved / Recurring between two scans)
# ---------------------------------------------------------------------------
@app.route("/diff")
@auth.login_required
def scan_diff():
    db = get_db()
    scans_sorted = db.execute(
        "SELECT * FROM scans ORDER BY COALESCE(scan_date, imported_at) DESC, id DESC"
    ).fetchall()
    latest = scans_sorted[0] if scans_sorted else None
    prev = scans_sorted[1] if len(scans_sorted) > 1 else None
    a = request.args.get("base", type=int)
    b = request.args.get("target", type=int)
    if a and b:
        prev = db.execute("SELECT * FROM scans WHERE id=?", (a,)).fetchone()
        latest = db.execute("SELECT * FROM scans WHERE id=?", (b,)).fetchone()

    result = None
    if latest and prev and latest["id"] != prev["id"]:
        latest_rows = db.execute("SELECT * FROM findings WHERE scan_id=?", (latest["id"],)).fetchall()
        prev_rows = db.execute("SELECT * FROM findings WHERE scan_id=?", (prev["id"],)).fetchall()
        latest_map, prev_map = {}, {}
        for r in latest_rows:
            latest_map.setdefault(_finding_key(r), r)
        for r in prev_rows:
            prev_map.setdefault(_finding_key(r), r)
        new = [enrich(latest_map[k]) for k in latest_map if k not in prev_map]
        resolved = [enrich(prev_map[k]) for k in prev_map if k not in latest_map]
        recurring = [enrich(latest_map[k]) for k in latest_map if k in prev_map]
        sev_sort = lambda L: sorted(L, key=lambda r: -compliance.SEV_RANK.get(r["actual_risk_classification"], 0))
        result = {"new": sev_sort(new), "resolved": sev_sort(resolved),
                  "recurring": sev_sort(recurring)}
    return render_template("diff.html", scans=scans_sorted, latest=latest, prev=prev, result=result)


# ---------------------------------------------------------------------------
# Asset inventory (findings grouped by host)
# ---------------------------------------------------------------------------
@app.route("/assets")
@auth.login_required
def assets():
    db = get_db()
    rows = [enrich(r) for r in db.execute("SELECT * FROM findings")]
    rank = compliance.SEV_RANK
    hosts = {}
    for r in rows:
        key = r["ip_hostname"] or "-"
        h = hosts.setdefault(key, {
            "ip": key, "device": r.get("device") or "", "owners": set(),
            "total": 0, "open": 0, "exposed": 0, "breached": 0,
            "sev": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Information": 0},
            "max_sev": "", "max_rank": -1,
        })
        if r.get("device"):
            h["device"] = r["device"]
        if r.get("asset_owner"):
            h["owners"].add(r["asset_owner"])
        h["total"] += 1
        ar = r["actual_risk_classification"] or "Information"
        if ar in h["sev"]:
            h["sev"][ar] += 1
        if rank.get(ar, 0) > h["max_rank"]:
            h["max_rank"] = rank.get(ar, 0)
            h["max_sev"] = ar
        if r["remediation_status"] not in ("Fixed", "Not Applicable"):
            h["open"] += 1
        vl = (r["vulnerability"] or "").lower()
        if "exposed" in vl or "open service" in vl:
            h["exposed"] += 1
        if r["risk_tolerance_objective"] == "Breached":
            h["breached"] += 1
    host_list = sorted(hosts.values(), key=lambda h: (-h["max_rank"], -h["open"], h["ip"]))
    for h in host_list:
        h["owners"] = sorted(h["owners"])
    return render_template("assets.html", hosts=host_list, total_hosts=len(host_list))


# ---------------------------------------------------------------------------
# Compliance coverage (ISO 27001 / PCI DSS control areas touched by findings)
# ---------------------------------------------------------------------------
@app.route("/compliance")
@auth.login_required
def compliance_view():
    db = get_db()
    packs = _installed_packs(db)
    enabled = set(_enabled_frameworks(db, packs))
    rows = [enrich(r) for r in db.execute("SELECT * FROM findings")]
    cov = compliance.coverage(rows, enabled, packs=packs)
    all_frameworks = [{**f, "checked": f["id"] in enabled}
                      for f in compliance.all_frameworks(packs)]
    # A lookup so the coverage page can list the actual findings behind each
    # control area and link each one to its detail page.
    fmap = {r["id"]: {
        "title": r.get("vulnerability") or r.get("synopsis") or f"Finding #{r['id']}",
        "sev": r.get("actual_risk_classification") or r.get("reported_risk") or "Information",
        "status": r.get("remediation_status") or "",
    } for r in rows}
    return render_template("compliance.html", coverage=cov, frameworks=list(cov.keys()),
                           all_frameworks=all_frameworks, total=len(rows), fmap=fmap)


# ===========================================================================
# Settings + threat intelligence (offline-first, fetch-only)
# ===========================================================================
def get_setting(db, key, default=None):
    r = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return r["value"] if r else default


def set_setting(db, key, value):
    db.execute("INSERT INTO settings(key, value) VALUES (?, ?) "
               "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))


def _enabled_sources(db):
    raw = get_setting(db, "ti_sources")
    if raw is None:
        return [s["id"] for s in threatintel.SOURCES]  # all checked by default
    try:
        return _json.loads(raw)
    except Exception:
        return []


def _custom_sources(db):
    return [dict(r) for r in db.execute(
        "SELECT * FROM threat_source ORDER BY created_at")]


def _all_sources(db):
    """Built-in + admin-added sources, each annotated with enabled state and
    last-fetch health, for the Settings list and the fetch loop."""
    enabled_builtin = set(_enabled_sources(db))
    health = {r["source_id"]: dict(r)
              for r in db.execute("SELECT * FROM threat_source_health")}
    out = []
    for s in threatintel.SOURCES:
        out.append({**s, "custom": False, "checked": s["id"] in enabled_builtin,
                    "health": health.get(s["id"])})
    for s in _custom_sources(db):
        out.append({"id": s["id"], "name": s["name"], "url": s["url"],
                    "kind": s["kind"], "custom": True, "checked": bool(s["enabled"]),
                    "desc": "Custom source" + (f" · added by {s['added_by']}" if s["added_by"] else ""),
                    "health": health.get(s["id"])})
    return out


def _effective_sources(db):
    """Only the enabled sources, what the update loop actually fetches."""
    return [s for s in _all_sources(db) if s["checked"]]


def _record_source_health(db, sid, status, detail="", records=0):
    db.execute(
        "INSERT INTO threat_source_health(source_id, status, detail, records, checked_at) "
        "VALUES (?,?,?,?,?) ON CONFLICT(source_id) DO UPDATE SET "
        "status=excluded.status, detail=excluded.detail, records=excluded.records, "
        "checked_at=excluded.checked_at",
        (sid, status, (detail or "")[:300], records,
         datetime.now().isoformat(timespec="seconds")))


def _unhealthy_sources(db):
    """Enabled sources whose last fetch failed, surfaced as notifications."""
    return [{"name": s["name"], "detail": (s["health"] or {}).get("detail", ""),
             "checked_at": (s["health"] or {}).get("checked_at", "")}
            for s in _effective_sources(db)
            if s.get("health") and s["health"]["status"] == "error"]


def _installed_packs(db):
    """Validated framework packs stored in the database (imported or pulled)."""
    out = []
    for r in db.execute("SELECT data FROM comp_framework_pack ORDER BY name"):
        try:
            ok, _e, norm = compliance.validate_pack(_json.loads(r["data"]))
            if ok:
                out.append(norm)
        except Exception:
            continue
    return out


def _pack_rows(db):
    """Raw pack rows for the Settings list (id, name, source, version)."""
    return [dict(r) for r in db.execute(
        "SELECT id, name, descr, version, source, added_by FROM comp_framework_pack ORDER BY name")]


def _enabled_frameworks(db, packs=None):
    valid = set(compliance.framework_by_id(packs if packs is not None else _installed_packs(db)))
    raw = get_setting(db, "comp_frameworks")
    if raw is None:
        return compliance.DEFAULT_ENABLED
    try:
        ids = _json.loads(raw)
        return [i for i in ids if i in valid]
    except Exception:
        return compliance.DEFAULT_ENABLED


@app.route("/settings")
@auth.login_required
@auth.role_required("admin")
def settings_page():
    db = get_db()
    section = request.args.get("section", "")
    if section not in ("", "feeds", "frameworks", "delivery", "instance", "zoho", "siem", "security"):
        section = ""
    if section == "siem":
        _siem_ingest_key(db)   # make sure a key exists to show
    sources = _all_sources(db)
    packs = _installed_packs(db)
    enabled_fw = set(_enabled_frameworks(db, packs))
    frameworks = [{**f, "checked": f["id"] in enabled_fw} for f in compliance.all_frameworks(packs)]
    return render_template(
        "settings.html", sources=sources, source_kinds=threatintel.SOURCE_KINDS,
        unhealthy=_unhealthy_sources(db), frameworks=frameworks, section=section,
        pack_rows=_pack_rows(db), fw_catalogue_url=compliance.CATALOGUE_URL,
        fw_catalogue_enabled=(get_setting(db, "fw_catalogue_enabled", "0") == "1"),
        instance_label=get_setting(db, "instance_label", ""),
        zoho_conn=_zoho_conn(db), zoho_mapping=_zoho_mapping(db),
        zoho_fields=zoho.MAP_FIELDS, zoho_dcs=zoho.DATA_CENTERS,
        zoho_secrets_ok=zoho.secrets_configured(),
        zoho_status={"status": get_setting(db, "zoho_last_status", ""),
                     "detail": get_setting(db, "zoho_last_detail", ""),
                     "at": get_setting(db, "zoho_last_at", "")},
        ti_enabled=(get_setting(db, "ti_enabled", "0") == "1"),
        ti_proxy=get_setting(db, "ti_proxy", "") or "",
        last_update=get_setting(db, "ti_last_update", ""),
        feed_count=db.execute("SELECT COUNT(*) c FROM threat_feed").fetchone()["c"],
        delivery_status=_provider_status(db),
        smtp=_db_smtp_config(db),
        smtp_pass_set=bool(get_setting(db, "smtp_pass_enc", "")),
        smtp_env=_mail_env_overrides(),
        siem=_siem_cfg(db),
        mfa_required=get_setting(db, "mfa_required", "all"),
        siem_events=db.execute("SELECT COUNT(*) c FROM siem_event").fetchone()["c"],
    )


@app.route("/settings/threatintel", methods=["POST"])
@auth.login_required
@auth.role_required("admin")
def settings_threatintel():
    db = get_db()
    me = auth.current_user(db)
    set_setting(db, "ti_enabled", "1" if request.form.get("ti_enabled") else "0")
    # only ids that actually exist in the hardcoded registry can be enabled
    chosen = [s["id"] for s in threatintel.SOURCES
              if request.form.get("src_" + s["id"])]
    set_setting(db, "ti_sources", _json.dumps(chosen))
    # enable/disable each admin-added source from its checkbox
    for s in _custom_sources(db):
        on = 1 if request.form.get("src_" + s["id"]) else 0
        db.execute("UPDATE threat_source SET enabled=? WHERE id=?", (on, s["id"]))
    set_setting(db, "ti_proxy", request.form.get("ti_proxy", "").strip())
    db.commit()
    auth.log_activity(db, me["id"], None, "settings", "updated threat-feed settings")
    flash("Threat-feed settings saved.")
    return redirect(url_for("settings_page"))


@app.route("/settings/sources/add", methods=["POST"])
@auth.role_required("admin")
def settings_source_add():
    db = get_db()
    me = auth.current_user(db)
    name = (request.form.get("name") or "").strip()[:120]
    url = (request.form.get("url") or "").strip()[:500]
    kind = (request.form.get("kind") or "").strip()
    if not name:
        flash("Give the source a name.")
        return redirect(url_for("settings_page"))
    if kind not in {k["id"] for k in threatintel.SOURCE_KINDS}:
        flash("Pick a feed format for the source.")
        return redirect(url_for("settings_page"))
    ok, reason = threatintel.validate_source_url(url)
    if not ok:
        flash(f"Source not added, {reason}")
        return redirect(url_for("settings_page"))
    # don't duplicate a URL already present (built-in or custom)
    existing_urls = {s["url"] for s in _all_sources(db)}
    if url in existing_urls:
        flash("That URL is already a source.")
        return redirect(url_for("settings_page"))
    sid = "custom_" + _secrets.token_hex(5)
    db.execute("INSERT INTO threat_source(id, name, url, kind, enabled, added_by, created_at) "
               "VALUES (?,?,?,?,1,?,?)",
               (sid, name, url, kind, me["username"],
                datetime.now().isoformat(timespec="seconds")))
    db.commit()
    auth.log_activity(db, me["id"], None, "settings", f"added threat source '{name}'")
    # test-fetch now (if online) so the admin learns immediately whether it works
    note = ""
    if get_setting(db, "ti_enabled", "0") == "1":
        proxy = get_setting(db, "ti_proxy", "") or None
        try:
            recs = threatintel.fetch_custom({"url": url, "kind": kind, "name": name}, proxy=proxy)
            _record_source_health(db, sid, "ok", f"{len(recs)} records", len(recs))
            note = f" Reachable, {len(recs)} records on a test fetch."
        except Exception as e:
            _record_source_health(db, sid, "error", str(e))
            note = f" ⚠ Added, but the test fetch failed: {e}"
        db.commit()
    flash(f"Source '{name}' added." + note)
    return redirect(url_for("settings_page"))


@app.route("/settings/sources/<sid>/delete", methods=["POST"])
@auth.role_required("admin")
def settings_source_delete(sid):
    db = get_db()
    me = auth.current_user(db)
    row = db.execute("SELECT name FROM threat_source WHERE id=?", (sid,)).fetchone()
    if not row:
        abort(404)
    db.execute("DELETE FROM threat_source WHERE id=?", (sid,))
    db.execute("DELETE FROM threat_source_health WHERE source_id=?", (sid,))
    db.commit()
    auth.log_activity(db, me["id"], None, "settings", f"removed threat source '{row['name']}'")
    flash(f"Source '{row['name']}' removed.")
    return redirect(url_for("settings_page"))


@app.route("/settings/frameworks", methods=["POST"])
@auth.login_required
@auth.role_required("admin")
def settings_frameworks():
    db = get_db()
    me = auth.current_user(db)
    packs = _installed_packs(db)
    chosen = [f["id"] for f in compliance.all_frameworks(packs)
              if request.form.get("fw_" + f["id"])]
    set_setting(db, "comp_frameworks", _json.dumps(chosen))
    db.commit()
    auth.log_activity(db, me["id"], None, "settings", "updated compliance frameworks")
    flash("Compliance frameworks updated.")
    # return to wherever the change was made from (Compliance page or Settings)
    if request.form.get("next") == "compliance":
        return redirect(url_for("compliance_view"))
    return redirect(url_for("settings_page", section="frameworks"))


@app.route("/settings/frameworks/import", methods=["POST"])
@auth.role_required("admin")
def settings_framework_import():
    """Import a framework pack (or a catalogue file) from disk, for offline use."""
    db = get_db()
    me = auth.current_user(db)
    file = request.files.get("file")
    if not file or not file.filename:
        flash("Choose a framework pack (.json) to import.")
        return redirect(url_for("settings_page", section="frameworks"))
    blob = file.read(1 * 1024 * 1024 + 1)   # 1 MB is ample for a pack
    if len(blob) > 1 * 1024 * 1024:
        flash("That file is too large for a framework pack (max 1 MB).")
        return redirect(url_for("settings_page", section="frameworks"))
    try:
        data = _json.loads(blob.decode("utf-8", "ignore"))
    except Exception as e:
        flash(f"Could not read that file as JSON: {e}")
        return redirect(url_for("settings_page", section="frameworks"))
    candidates = data["packs"] if isinstance(data, dict) and "packs" in data else [data]
    builtin = set(compliance.FRAMEWORK_BY_ID)
    existing = {r["id"] for r in db.execute("SELECT id FROM comp_framework_pack")}
    now = datetime.now().isoformat(timespec="seconds")
    added, bad = 0, []
    for cand in candidates:
        ok, errs, norm = compliance.validate_pack(cand)
        if not ok:
            cid = cand.get("id") if isinstance(cand, dict) else "?"
            bad.append((cid or "?", errs[0] if errs else "invalid"))
            continue
        if norm["id"] in builtin:
            bad.append((norm["id"], "clashes with a built-in framework"))
            continue
        d = _json.dumps(norm)
        if norm["id"] in existing:
            db.execute("UPDATE comp_framework_pack SET name=?, descr=?, version=?, "
                       "data=?, source=? WHERE id=?",
                       (norm["name"], norm.get("desc", ""), norm.get("version", ""),
                        d, "imported", norm["id"]))
        else:
            db.execute("INSERT INTO comp_framework_pack(id, name, descr, version, "
                       "source, data, added_by, created_at) VALUES (?,?,?,?,?,?,?,?)",
                       (norm["id"], norm["name"], norm.get("desc", ""),
                        norm.get("version", ""), "imported", d, me["username"], now))
        added += 1
    db.commit()
    if added:
        auth.log_activity(db, me["id"], None, "settings", f"imported {added} framework pack(s)")
    msg = f"Imported {added} framework pack(s)." if added else "No packs imported."
    if bad:
        msg += f" {len(bad)} rejected (e.g. {bad[0][0]}: {bad[0][1]})."
    flash(msg)
    return redirect(url_for("settings_page", section="frameworks"))


@app.route("/settings/frameworks/pull", methods=["POST"])
@auth.role_required("admin")
def settings_framework_pull():
    """Save the catalogue-pull setting and, when asked, pull packs from the single
    allow-listed catalogue URL (same fetch-only channel as the threat feeds)."""
    db = get_db()
    me = auth.current_user(db)
    set_setting(db, "fw_catalogue_enabled",
                "1" if request.form.get("fw_catalogue_enabled") else "0")
    db.commit()
    if request.form.get("action") != "pull":
        flash("Catalogue setting saved.")
        return redirect(url_for("settings_page", section="frameworks"))
    if get_setting(db, "fw_catalogue_enabled", "0") != "1":
        flash("Turn on catalogue pulls first, then pull.")
        return redirect(url_for("settings_page", section="frameworks"))
    proxy = get_setting(db, "ti_proxy", "") or None
    try:
        packs = compliance.fetch_catalogue(proxy=proxy)
    except Exception as e:
        flash(f"Could not pull the catalogue: {e} "
              "You can also import a pack file instead.")
        return redirect(url_for("settings_page", section="frameworks"))
    builtin = set(compliance.FRAMEWORK_BY_ID)
    existing = {r["id"] for r in db.execute("SELECT id FROM comp_framework_pack")}
    now = datetime.now().isoformat(timespec="seconds")
    added = updated = 0
    for p in packs:
        if p["id"] in builtin:
            continue
        d = _json.dumps(p)
        if p["id"] in existing:
            db.execute("UPDATE comp_framework_pack SET name=?, descr=?, version=?, "
                       "data=?, source=? WHERE id=?",
                       (p["name"], p.get("desc", ""), p.get("version", ""),
                        d, "pulled", p["id"]))
            updated += 1
        else:
            db.execute("INSERT INTO comp_framework_pack(id, name, descr, version, "
                       "source, data, added_by, created_at) VALUES (?,?,?,?,?,?,?,?)",
                       (p["id"], p["name"], p.get("desc", ""), p.get("version", ""),
                        "pulled", d, me["username"], now))
            added += 1
    db.commit()
    auth.log_activity(db, me["id"], None, "settings",
                      f"pulled compliance catalogue (+{added}, ~{updated})")
    flash(f"Catalogue pulled. {added} new framework(s) added, {updated} updated. "
          "Tick the ones you want to use above, then save.")
    return redirect(url_for("settings_page", section="frameworks"))


@app.route("/settings/frameworks/<fid>/delete", methods=["POST"])
@auth.role_required("admin")
def settings_framework_delete(fid):
    db = get_db()
    me = auth.current_user(db)
    row = db.execute("SELECT name FROM comp_framework_pack WHERE id=?", (fid,)).fetchone()
    if not row:
        abort(404)
    db.execute("DELETE FROM comp_framework_pack WHERE id=?", (fid,))
    db.commit()
    auth.log_activity(db, me["id"], None, "settings", f"removed framework pack '{row['name']}'")
    flash(f"Framework '{row['name']}' removed.")
    return redirect(url_for("settings_page", section="frameworks"))


@app.route("/settings/frameworks/<fid>/export")
@auth.role_required("admin")
def settings_framework_export(fid):
    """Download any framework (built-in or installed pack) as a shareable pack."""
    db = get_db()
    pack = compliance.export_framework_pack(fid, _installed_packs(db))
    if not pack:
        abort(404)
    return Response(
        _json.dumps(pack, indent=2), mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename=argus-framework-{fid}.json"})


@app.route("/threatintel/update", methods=["POST"])
@auth.login_required
@auth.role_required("editor", "admin")
def threatintel_update():
    db = get_db()
    me = auth.current_user(db)
    if get_setting(db, "ti_enabled", "0") != "1":
        flash("Online threat-feed updates are turned off. Turn them on here first, "
              "or import a feed file for air-gapped use.")
        return redirect(url_for("settings_page", section="feeds"))
    proxy = get_setting(db, "ti_proxy", "") or None
    sources = _effective_sources(db)
    records, errors = [], []
    for s in sources:
        try:
            recs = (threatintel.fetch_custom(s, proxy=proxy) if s["custom"]
                    else threatintel.fetch_source(s["id"], proxy=proxy))
            records.extend(recs)
            _record_source_health(db, s["id"], "ok", f"{len(recs)} records", len(recs))
        except Exception as e:
            _record_source_health(db, s["id"], "error", str(e))
            errors.append(f"{s['name']}: {e}")
            auth.log_activity(db, me["id"], None, "threatintel",
                              f"source '{s['name']}' failed: {str(e)[:120]}")
    if records:
        _store_feed(db, records)
        set_setting(db, "ti_last_update", datetime.now().isoformat(timespec="seconds"))
        auth.log_activity(db, me["id"], None, "threatintel", f"updated feed ({len(records)} records)")
    db.commit()
    msg = f"Fetched {len(records)} feed records from {len(sources)} source(s)."
    if errors:
        msg += f" ⚠ {len(errors)} source(s) had problems, see the alert on this page."
    flash(msg)
    return redirect(url_for("threatintel_view"))


@app.route("/threatintel/import", methods=["POST"])
@auth.login_required
@auth.role_required("editor", "admin")
def threatintel_import():
    db = get_db()
    me = auth.current_user(db)
    file = request.files.get("file")
    if not file or not file.filename:
        flash("Choose a feed file (produced by feedsync.py) to import.")
        return redirect(url_for("settings_page"))
    MAX_FEED = 128 * 1024 * 1024  # 128 MB
    blob = file.read(MAX_FEED + 1)
    if len(blob) > MAX_FEED:
        flash("Feed file too large (max 128 MB).")
        return redirect(url_for("settings_page"))
    try:
        payload = _json.loads(blob.decode("utf-8", "ignore"))
        records = payload.get("records") if isinstance(payload, dict) else payload
        assert isinstance(records, list)
    except Exception as e:
        flash(f"Could not read that feed file: {e}")
        return redirect(url_for("settings_page"))
    _store_feed(db, records)
    set_setting(db, "ti_last_update", datetime.now().isoformat(timespec="seconds") + " (imported)")
    db.commit()
    auth.log_activity(db, me["id"], None, "threatintel", f"imported feed ({len(records)} records)")
    flash(f"Imported {len(records)} feed records.")
    return redirect(url_for("threatintel_view"))


def _store_feed(db, records):
    db.execute("DELETE FROM threat_feed")
    now = datetime.now().isoformat(timespec="seconds")
    for r in records:
        db.execute(
            "INSERT INTO threat_feed(cve, title, products, severity, source, kev, date, summary, imported_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            ((r.get("cve") or "").upper(), r.get("title") or "",
             _json.dumps(r.get("products") or []), r.get("severity") or "",
             r.get("source") or "", 1 if r.get("kev") else 0,
             r.get("date") or "", r.get("summary") or "", now))


@app.route("/threatintel")
@auth.login_required
def threatintel_view():
    db = get_db()
    feed = []
    for r in db.execute("SELECT * FROM threat_feed"):
        d = dict(r)
        try:
            d["products"] = _json.loads(d["products"] or "[]")
        except Exception:
            d["products"] = []
        d["kev"] = bool(d["kev"])
        feed.append(d)
    findings = [enrich(r) for r in db.execute("SELECT * FROM findings")]
    assets = [dict(r) for r in db.execute("SELECT * FROM assets")]
    alerts = threatintel.match(feed, findings, assets) if feed else []
    kev_count = sum(1 for a in alerts if a["kev"])
    # feed records for the "Feed records loaded" view: KEV first, then by date
    feed_records = sorted(feed, key=lambda r: ((0 if r["kev"] else 1), (r.get("date") or "")))[:1000]
    return render_template("threat_alerts.html", alerts=alerts, feed_count=len(feed),
                           kev_count=kev_count, last_update=get_setting(db, "ti_last_update", ""),
                           unhealthy=_unhealthy_sources(db), feed_records=feed_records,
                           enabled=(get_setting(db, "ti_enabled", "0") == "1"))


# ===========================================================================
# Phishing-awareness simulation (responsible scope)
#   * No credential capture anywhere, the link leads to a teachable page.
#   * Argus does not send mail; it mints per-recipient tracking links and the
#     team sends them through their own authorised relay.
#   * Tracking tokens are opaque; no PII is encoded in the URL.
# ===========================================================================
def _new_token():
    return _secrets.token_urlsafe(24)


def _csv_safe(v):
    """Neutralise spreadsheet formula-injection in exported cells."""
    s = "" if v is None else str(v)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


_PHONE_RE = re.compile(r"^\+?[\d][\d\s()\-]{5,}$")


def _classify_recipient_fields(parts):
    """Sort free-form comma fields into name/email/phone/handle/dept.
    Accepts, in any order: an email (has @ and a dot), a phone (+ / digits),
    a social handle (@name), and plain words (first = name, next = dept)."""
    out = {"name": "", "email": "", "phone": "", "handle": "", "dept": ""}
    plain = []
    for p in parts:
        if not p:
            continue
        if p.startswith("@"):                       # social handle, e.g. @ama.b
            if not out["handle"]:
                out["handle"] = p
        elif "@" in p and "." in p.split("@", 1)[1]:
            if not out["email"]:
                out["email"] = p
        elif _PHONE_RE.match(p):
            if not out["phone"]:
                out["phone"] = p
        else:
            plain.append(p)
    if plain:
        out["name"] = plain[0]
    if len(plain) > 1:
        out["dept"] = plain[1]
    return out


# --- mail server settings, stored in the database with the password encrypted ---
# New users set the mail server from the Settings page. The password is kept
# encrypted at rest with a key derived from the app secret, so a database file
# or backup never exposes it in the clear. Environment variables still work and
# take precedence, for anyone who prefers a secrets manager.
def _mail_fernet():
    from cryptography.fernet import Fernet
    key = app.secret_key
    if isinstance(key, str):
        key = key.encode()
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(key).digest()))


def _mail_encrypt(plain):
    if not plain:
        return ""
    return _mail_fernet().encrypt(plain.encode()).decode()


def _mail_decrypt(token):
    if not token:
        return ""
    try:
        return _mail_fernet().decrypt(token.encode()).decode()
    except Exception:
        return ""


def _db_smtp_config(db):
    """The effective SMTP config: database settings, with any ARGUS_SMTP_* env
    var overriding its field."""
    def s(key, default=""):
        v = get_setting(db, key, None)
        return v if v not in (None, "") else default

    host = os.environ.get("ARGUS_SMTP_HOST") or s("smtp_host")
    user = os.environ.get("ARGUS_SMTP_USER") or s("smtp_user")
    from_addr = (os.environ.get("ARGUS_SMTP_FROM") or os.environ.get("ARGUS_SMTP_USER")
                 or s("smtp_from") or user)
    pw = os.environ.get("ARGUS_SMTP_PASS") or _mail_decrypt(s("smtp_pass_enc"))
    try:
        port = int(os.environ.get("ARGUS_SMTP_PORT") or s("smtp_port", "587") or 587)
    except ValueError:
        port = 587
    from_name = os.environ.get("ARGUS_SMTP_FROM_NAME") or s("smtp_from_name") or "IT Service Desk"
    tls_env = os.environ.get("ARGUS_SMTP_STARTTLS")
    if tls_env is not None:
        starttls = tls_env not in ("0", "false", "no")
    else:
        starttls = s("smtp_starttls", "1") not in ("0", "false", "no")
    return {"host": host, "port": port, "user": user, "password": pw,
            "from_addr": from_addr, "from_name": from_name, "starttls": starttls}


def _mail_env_overrides():
    """Which SMTP fields are currently pinned by environment variables."""
    return {k for k in ("host", "user", "from", "pass", "port", "from_name", "starttls")
            if os.environ.get("ARGUS_SMTP_" + k.upper())}


def _provider_status(db):
    """Provider readiness: email from the database-or-env config, SMS and
    WhatsApp from Twilio env settings as before."""
    st = delivery.provider_status()
    cfg = _db_smtp_config(db)
    st["email"] = bool(cfg["host"] and cfg["from_addr"])
    return st


def _delivery_providers():
    """Build the send providers used by the background worker. Email uses the
    effective SMTP config (database settings plus any env overrides); the worker
    runs in its own thread, so it reads the database on its own connection."""
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    try:
        cfg = _db_smtp_config(db)
    finally:
        db.close()
    return {"email": delivery.EmailProvider(config=cfg), "twilio": delivery.TwilioProvider()}


def _ensure_send_worker():
    """Start the background send worker on first use (idempotent)."""
    sending.start_worker(DB_PATH, _delivery_providers)


# --- Zoho Creator inventory sync -------------------------------------------
def _zoho_conn(db):
    return {
        "dc": get_setting(db, "zoho_dc", "com") or "com",
        "owner": get_setting(db, "zoho_owner", ""),
        "app": get_setting(db, "zoho_app", ""),
        "report": get_setting(db, "zoho_report", ""),
    }


def _zoho_mapping(db):
    raw = get_setting(db, "zoho_mapping", "")
    try:
        m = _json.loads(raw) if raw else {}
    except Exception:
        m = {}
    return {k: (m.get(k) or "") for k, _ in zoho.MAP_FIELDS}


def _upsert_assets(db, assets, source):
    """Insert new assets, update existing ones (matched by IP then hostname).
    Classification (type / scan policy / eligibility) is always refreshed, but a
    manually-set criticality, owner or description is kept when the incoming
    value is empty, so a sync never wipes hand-entered context."""
    added = updated = 0
    now = datetime.now().isoformat(timespec="seconds")
    for a in assets:
        existing = None
        if a["ip"]:
            existing = db.execute("SELECT * FROM assets WHERE ip=? AND ip!=''",
                                  (a["ip"],)).fetchone()
        if not existing and a["hostname"]:
            existing = db.execute("SELECT * FROM assets WHERE hostname=? AND hostname!=''",
                                  (a["hostname"],)).fetchone()
        if existing:
            db.execute(
                "UPDATE assets SET ip=?, hostname=?, description=?, owner=?, "
                "criticality=?, asset_type=?, scan_policy=?, scan_eligible=?, "
                "classify_reason=?, source=?, updated_at=? WHERE id=?",
                (a["ip"] or existing["ip"], a["hostname"] or existing["hostname"],
                 a["description"] or existing["description"],
                 a["owner"] or existing["owner"],
                 a["criticality"] or existing["criticality"],
                 a["asset_type"], a["scan_policy"], a["scan_eligible"],
                 a["classify_reason"], source, now, existing["id"]))
            updated += 1
        else:
            db.execute(
                "INSERT INTO assets(ip, hostname, description, owner, criticality, "
                "asset_type, scan_policy, scan_eligible, classify_reason, source, "
                "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (a["ip"], a["hostname"], a["description"], a["owner"], a["criticality"],
                 a["asset_type"], a["scan_policy"], a["scan_eligible"],
                 a["classify_reason"], source, now, now))
            added += 1
    db.commit()
    return added, updated


@app.route("/inventory/sync", methods=["POST"])
@auth.role_required("admin", "editor")
def inventory_sync():
    db = get_db()
    me = auth.current_user(db)
    if not zoho.secrets_configured():
        flash("Zoho credentials aren't set in the server environment, see Settings → Zoho sync.")
        return redirect(url_for("inventory"))
    conn = _zoho_conn(db)
    mapping = _zoho_mapping(db)
    if not (conn["owner"] and conn["app"] and conn["report"]):
        flash("Set the Zoho app owner, app and report in Settings → Zoho sync first.")
        return redirect(url_for("inventory"))
    if not (mapping.get("ip") or mapping.get("hostname")):
        flash("Map at least the IP or hostname field in Settings → Zoho sync.")
        return redirect(url_for("inventory"))
    try:
        records = zoho.fetch_records(conn)
        assets = zoho.map_records(records, mapping)
    except zoho.ZohoError as e:
        set_setting(db, "zoho_last_status", "error")
        set_setting(db, "zoho_last_detail", str(e)[:300])
        set_setting(db, "zoho_last_at", datetime.now().isoformat(timespec="seconds"))
        db.commit()
        auth.log_activity(db, me["id"], None, "inventory", f"Zoho sync failed: {str(e)[:120]}")
        flash(f"Zoho sync failed, {e}")
        return redirect(url_for("inventory"))
    added, upd = _upsert_assets(db, assets, "zoho")
    set_setting(db, "zoho_last_status", "ok")
    set_setting(db, "zoho_last_detail", f"{len(assets)} pulled · {added} new, {upd} updated")
    set_setting(db, "zoho_last_at", datetime.now().isoformat(timespec="seconds"))
    db.commit()
    auth.log_activity(db, me["id"], None, "inventory",
                      f"Zoho sync: {len(assets)} assets ({added} new, {upd} updated)")
    flash(f"Synced {len(assets)} asset(s) from Zoho, {added} new, {upd} updated.")
    return redirect(url_for("inventory"))


@app.route("/settings/zoho", methods=["POST"])
@auth.role_required("admin")
def settings_zoho():
    db = get_db()
    me = auth.current_user(db)
    dc = (request.form.get("zoho_dc") or "com").strip()
    if dc not in zoho.DATA_CENTERS:
        dc = "com"
    set_setting(db, "zoho_dc", dc)
    set_setting(db, "zoho_owner", (request.form.get("zoho_owner") or "").strip()[:120])
    set_setting(db, "zoho_app", (request.form.get("zoho_app") or "").strip()[:120])
    set_setting(db, "zoho_report", (request.form.get("zoho_report") or "").strip()[:120])
    mapping = {k: (request.form.get("map_" + k) or "").strip()[:120]
               for k, _ in zoho.MAP_FIELDS}
    set_setting(db, "zoho_mapping", _json.dumps(mapping))
    db.commit()
    auth.log_activity(db, me["id"], None, "settings", "updated Zoho sync settings")
    flash("Zoho sync settings saved.")
    return redirect(url_for("settings_page", section="zoho"))


def _recipients_for(db, campaign_id):
    return db.execute(
        "SELECT * FROM phish_recipient WHERE campaign_id=? ORDER BY id",
        (campaign_id,)).fetchall()


def _campaign_stats(recips):
    n = len(recips)
    clicked = sum(1 for r in recips if r["clicked_at"])
    reported = sum(1 for r in recips if r["reported_at"])
    return {
        "recipients": n,
        "clicked": clicked,
        "reported": reported,
        "not_clicked": n - clicked,
        "click_rate": round(clicked / n * 100) if n else 0,
        "report_rate": round(reported / n * 100) if n else 0,
    }


@app.route("/phishing")
@auth.login_required
def phishing_view():
    db = get_db()
    campaigns = db.execute(
        "SELECT * FROM phish_campaign ORDER BY id DESC").fetchall()
    rbyc, enriched = {}, []
    for c in campaigns:
        rs = _recipients_for(db, c["id"])
        rbyc[c["id"]] = rs
        d = dict(c)
        d["stats"] = _campaign_stats(rs)
        enriched.append(d)
    prog = phishing.program_stats(campaigns, rbyc)
    return render_template("phishing.html", campaigns=enriched, prog=prog)


@app.route("/phishing/new", methods=["GET", "POST"])
@auth.role_required("admin", "editor")
def phishing_new():
    db = get_db()
    me = auth.current_user(db)
    if request.method == "POST":
        key = request.form.get("template_key", "")
        tpl = phishing.TEMPLATE_BY_KEY.get(key)
        if not tpl:
            flash("Pick a template to start from.")
            return redirect(url_for("phishing_new"))
        name = (request.form.get("name") or tpl["name"]).strip()[:160]
        sender = (request.form.get("sender") or tpl["sender"]).strip()[:200]
        subject = (request.form.get("subject") or tpl["subject"]).strip()[:200]
        body = (request.form.get("body") or tpl["body"])[:8000]
        landing = (request.form.get("landing_note") or "").strip()[:2000]
        channel = request.form.get("channel", "email")
        if channel not in (delivery.CHANNELS + delivery.MANUAL_CHANNELS):
            channel = "email"
        now = datetime.now().isoformat(timespec="seconds")
        cur = db.execute(
            "INSERT INTO phish_campaign(name, template_key, sender, subject, "
            "body, landing_note, channel, status, created_by, created_at) "
            "VALUES (?,?,?,?,?,?,?,'Draft',?,?)",
            (name, key, sender, subject, body, landing, channel, me["id"], now))
        new_cid = cur.lastrowid
        # Optionally pre-load people from saved recipient groups.
        pulled = 0
        for gid in request.form.getlist("group_ids"):
            try:
                pulled += _import_group_into_campaign(db, new_cid, int(gid))
            except (ValueError, TypeError):
                continue
        db.commit()
        auth.log_activity(db, me["id"], None, "phishing",
                          f"created simulation campaign '{name}'")
        if pulled:
            flash(f"Campaign created and {pulled} recipient(s) pulled in from your groups.")
        return redirect(url_for("phishing_campaign", cid=new_cid))
    saved_groups = db.execute(
        "SELECT g.id, g.name, (SELECT COUNT(*) FROM phish_group_member m WHERE m.group_id=g.id) AS n "
        "FROM phish_group g ORDER BY g.name").fetchall()
    return render_template("phishing_new.html", templates=phishing.TEMPLATES, saved_groups=saved_groups)


@app.route("/phishing/<int:cid>")
@auth.login_required
def phishing_campaign(cid):
    db = get_db()
    c = db.execute("SELECT * FROM phish_campaign WHERE id=?", (cid,)).fetchone()
    if not c:
        abort(404)
    recips = _recipients_for(db, cid)
    tpl = phishing.TEMPLATE_BY_KEY.get(c["template_key"], {})
    # a sample rendered email for the first recipient (or a placeholder)
    sample_link = url_for("phish_land", token="SAMPLE-TOKEN", _external=True)
    sample = phishing.render_body(c["body"],
                                  recips[0]["name"] if recips else "Alex Mensah",
                                  sample_link)
    pstatus = _provider_status(db)
    channel = c["channel"] or "email"
    job = sending.active_job(db, cid)
    saved_groups = db.execute(
        "SELECT g.id, g.name, (SELECT COUNT(*) FROM phish_group_member m WHERE m.group_id=g.id) AS n "
        "FROM phish_group g ORDER BY g.name").fetchall()
    # members of each saved group, so selecting one previews who it will add
    sg_members = {}
    for g in saved_groups:
        sg_members[g["id"]] = [
            {"name": m["name"], "contact": m["email"] or m["phone"] or m["handle"]}
            for m in db.execute("SELECT name, email, phone, handle FROM phish_group_member WHERE group_id=?",
                                (g["id"],))]
    # who is in each campaign group, for the "see members before sending" preview
    group_members = {}
    for r in recips:
        group_members.setdefault(r["grp"] or "Ungrouped", []).append(r)
    return render_template(
        "phishing_campaign.html", c=c, recips=recips,
        stats=_campaign_stats(recips), flags=tpl.get("flags", []),
        sample=sample, can_manage=auth.can_import_or_scan(auth.current_user(db)),
        channel=channel, provider_ready=pstatus.get(channel, False),
        is_manual=(channel in delivery.MANUAL_CHANNELS),
        job=job, pending=sending.pending_count(db, cid),
        groups=sending.campaign_groups(db, cid),
        saved_groups=saved_groups, saved_group_members=sg_members,
        group_members=group_members,
        ext_base=url_for("phish_land", token="", _external=True))


@app.route("/phishing/<int:cid>/recipients", methods=["POST"])
@auth.role_required("admin", "editor")
def phishing_recipients(cid):
    db = get_db()
    me = auth.current_user(db)
    c = db.execute("SELECT * FROM phish_campaign WHERE id=?", (cid,)).fetchone()
    if not c:
        abort(404)
    if c["status"] == "Closed":
        flash("This campaign is closed, reopen a new one to add recipients.")
        return redirect(url_for("phishing_campaign", cid=cid))
    raw = request.form.get("recipients", "")
    grp = (request.form.get("group") or "").strip()[:60]
    added, skipped = 0, 0
    existing = set()
    for r in _recipients_for(db, cid):
        for v in (r["email"], r["phone"], r["handle"]):
            if v:
                existing.add(v.lower())
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        rec = _classify_recipient_fields([p.strip() for p in line.split(",")])
        # a recipient needs at least one contactable address
        key = (rec["email"] or rec["phone"] or rec["handle"]).lower()
        if not key:
            skipped += 1
            continue
        if key in existing:
            skipped += 1
            continue
        existing.add(key)
        db.execute(
            "INSERT INTO phish_recipient(campaign_id, name, email, department, "
            "phone, handle, grp, token, click_count) VALUES (?,?,?,?,?,?,?,?,0)",
            (cid, rec["name"][:120], rec["email"][:254], rec["dept"][:120],
             rec["phone"][:40], rec["handle"][:120], grp, _new_token()))
        added += 1
    db.commit()
    auth.log_activity(db, me["id"], None, "phishing",
                      f"added {added} recipients to campaign #{cid}")
    flash(f"Added {added} recipient(s)." + (f" Skipped {skipped}." if skipped else ""))
    return redirect(url_for("phishing_campaign", cid=cid))


def _add_members_from_text(db, group_id, raw):
    """Parse pasted lines into group members, de-duplicating within the group."""
    existing = set()
    for m in db.execute("SELECT email, phone, handle FROM phish_group_member WHERE group_id=?", (group_id,)):
        for v in (m["email"], m["phone"], m["handle"]):
            if v:
                existing.add(v.lower())
    now = datetime.now().isoformat(timespec="seconds")
    added = skipped = 0
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line:
            continue
        rec = _classify_recipient_fields([p.strip() for p in line.split(",")])
        key = (rec["email"] or rec["phone"] or rec["handle"]).lower()
        if not key or key in existing:
            skipped += 1
            continue
        existing.add(key)
        db.execute(
            "INSERT INTO phish_group_member(group_id, name, email, phone, handle, department, created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (group_id, rec["name"][:120], rec["email"][:254], rec["phone"][:40],
             rec["handle"][:120], rec["dept"][:120], now))
        added += 1
    return added, skipped


def _import_group_into_campaign(db, cid, group_id):
    """Copy a saved group's members into a campaign's recipients, tagged with the
    group name, skipping anyone already on the campaign."""
    g = db.execute("SELECT name FROM phish_group WHERE id=?", (group_id,)).fetchone()
    if not g:
        return 0
    gname = g["name"]
    existing = set()
    for r in _recipients_for(db, cid):
        for v in (r["email"], r["phone"], r["handle"]):
            if v:
                existing.add(v.lower())
    added = 0
    for m in db.execute("SELECT * FROM phish_group_member WHERE group_id=?", (group_id,)):
        key = (m["email"] or m["phone"] or m["handle"] or "").lower()
        if not key or key in existing:
            continue
        existing.add(key)
        db.execute(
            "INSERT INTO phish_recipient(campaign_id, name, email, department, phone, handle, grp, token, click_count) "
            "VALUES (?,?,?,?,?,?,?,?,0)",
            (cid, m["name"] or "", m["email"] or "", m["department"] or "",
             m["phone"] or "", m["handle"] or "", gname, _new_token()))
        added += 1
    return added


@app.route("/phishing/groups")
@auth.role_required("admin", "editor")
def phishing_groups():
    db = get_db()
    groups = []
    for g in db.execute("SELECT * FROM phish_group ORDER BY name"):
        members = db.execute(
            "SELECT * FROM phish_group_member WHERE group_id=? ORDER BY name, email", (g["id"],)).fetchall()
        groups.append({"g": g, "members": members})
    return render_template("phishing_groups.html", groups=groups)


@app.route("/phishing/groups/add", methods=["POST"])
@auth.role_required("admin", "editor")
def phishing_group_add():
    db = get_db()
    name = (request.form.get("name") or "").strip()[:60]
    if not name:
        flash("Give the group a name.")
        return redirect(url_for("phishing_groups"))
    try:
        db.execute("INSERT INTO phish_group(name, created_at) VALUES (?,?)",
                   (name, datetime.now().isoformat(timespec="seconds")))
        db.commit()
        flash(f"Group '{name}' created. Add people to it below.")
    except sqlite3.IntegrityError:
        flash(f"A group called '{name}' already exists.")
    return redirect(url_for("phishing_groups"))


@app.route("/phishing/groups/<int:gid>/members/add", methods=["POST"])
@auth.role_required("admin", "editor")
def phishing_group_member_add(gid):
    db = get_db()
    if not db.execute("SELECT 1 FROM phish_group WHERE id=?", (gid,)).fetchone():
        abort(404)
    added, skipped = _add_members_from_text(db, gid, request.form.get("members", ""))
    db.commit()
    flash(f"Added {added} to the group." + (f" Skipped {skipped}." if skipped else ""))
    return redirect(url_for("phishing_groups"))


@app.route("/phishing/groups/<int:gid>/members/<int:mid>/remove", methods=["POST"])
@auth.role_required("admin", "editor")
def phishing_group_member_remove(gid, mid):
    db = get_db()
    db.execute("DELETE FROM phish_group_member WHERE id=? AND group_id=?", (mid, gid))
    db.commit()
    return redirect(url_for("phishing_groups"))


@app.route("/phishing/groups/<int:gid>/delete", methods=["POST"])
@auth.role_required("admin", "editor")
def phishing_group_delete(gid):
    db = get_db()
    db.execute("DELETE FROM phish_group_member WHERE group_id=?", (gid,))
    db.execute("DELETE FROM phish_group WHERE id=?", (gid,))
    db.commit()
    flash("Group deleted.")
    return redirect(url_for("phishing_groups"))


@app.route("/phishing/<int:cid>/add-group", methods=["POST"])
@auth.role_required("admin", "editor")
def phishing_add_group(cid):
    db = get_db()
    me = auth.current_user(db)
    c = db.execute("SELECT * FROM phish_campaign WHERE id=?", (cid,)).fetchone()
    if not c:
        abort(404)
    if c["status"] == "Closed":
        flash("This campaign is closed.")
        return redirect(url_for("phishing_campaign", cid=cid))
    gid = request.form.get("group_id", "")
    g = db.execute("SELECT * FROM phish_group WHERE id=?", (gid,)).fetchone() if gid else None
    if not g:
        flash("Pick a saved group to add.")
        return redirect(url_for("phishing_campaign", cid=cid))
    added = _import_group_into_campaign(db, cid, g["id"])
    db.commit()
    auth.log_activity(db, me["id"], None, "phishing",
                      f"added group '{g['name']}' ({added}) to campaign #{cid}")
    flash(f"Added {added} people from '{g['name']}'.")
    return redirect(url_for("phishing_campaign", cid=cid))


@app.route("/phishing/<int:cid>/recipient/<int:rid>/remove", methods=["POST"])
@auth.role_required("admin", "editor")
def phishing_recipient_remove(cid, rid):
    db = get_db()
    c = db.execute("SELECT status FROM phish_campaign WHERE id=?", (cid,)).fetchone()
    if not c:
        abort(404)
    db.execute("DELETE FROM phish_event WHERE recipient_id=? AND campaign_id=?", (rid, cid))
    db.execute("DELETE FROM phish_recipient WHERE id=? AND campaign_id=?", (rid, cid))
    db.commit()
    return redirect(url_for("phishing_campaign", cid=cid))


@app.route("/phishing/<int:cid>/edit", methods=["POST"])
@auth.role_required("admin", "editor")
def phishing_edit(cid):
    """Change a draft campaign's wording and settings in place, so you can keep
    tweaking the one you're building instead of starting a new campaign."""
    db = get_db()
    me = auth.current_user(db)
    c = db.execute("SELECT * FROM phish_campaign WHERE id=?", (cid,)).fetchone()
    if not c:
        abort(404)
    if c["status"] != "Draft":
        flash("Only draft campaigns can be edited. This one is already "
              f"{c['status'].lower()}.")
        return redirect(url_for("phishing_campaign", cid=cid))
    tpl = phishing.TEMPLATE_BY_KEY.get(c["template_key"], {})
    name = (request.form.get("name") or tpl.get("name") or c["name"]).strip()[:160]
    sender = (request.form.get("sender") or tpl.get("sender") or "").strip()[:200]
    subject = (request.form.get("subject") or tpl.get("subject") or "").strip()[:200]
    body = (request.form.get("body") or c["body"])[:8000]
    landing = (request.form.get("landing_note") or "").strip()[:2000]
    channel = request.form.get("channel", c["channel"] or "email")
    if channel not in (delivery.CHANNELS + delivery.MANUAL_CHANNELS):
        channel = c["channel"] or "email"
    db.execute(
        "UPDATE phish_campaign SET name=?, sender=?, subject=?, body=?, "
        "landing_note=?, channel=? WHERE id=?",
        (name, sender, subject, body, landing, channel, cid))
    db.commit()
    auth.log_activity(db, me["id"], None, "phishing",
                      f"edited draft campaign '{name}'")
    flash("Changes saved. Add or adjust recipients, then launch when ready.")
    return redirect(url_for("phishing_campaign", cid=cid))


@app.route("/phishing/<int:cid>/launch", methods=["POST"])
@auth.role_required("admin", "editor")
def phishing_launch(cid):
    db = get_db()
    me = auth.current_user(db)
    c = db.execute("SELECT * FROM phish_campaign WHERE id=?", (cid,)).fetchone()
    if not c:
        abort(404)
    n = db.execute("SELECT COUNT(*) n FROM phish_recipient WHERE campaign_id=?",
                   (cid,)).fetchone()["n"]
    if not n:
        flash("Add at least one recipient before launching.")
        return redirect(url_for("phishing_campaign", cid=cid))
    db.execute("UPDATE phish_campaign SET status='Active', launched_at=? WHERE id=?",
               (datetime.now().isoformat(timespec="seconds"), cid))
    db.commit()
    auth.log_activity(db, me["id"], None, "phishing",
                      f"launched campaign #{cid} ({n} recipients)")
    flash("Campaign is Active. Record your authorisation, then use Send to "
          "deliver the emails. A mail server must be configured first.")
    return redirect(url_for("phishing_campaign", cid=cid))


@app.route("/phishing/<int:cid>/close", methods=["POST"])
@auth.role_required("admin", "editor")
def phishing_close(cid):
    db = get_db()
    me = auth.current_user(db)
    if not db.execute("SELECT 1 FROM phish_campaign WHERE id=?", (cid,)).fetchone():
        abort(404)
    db.execute("UPDATE phish_campaign SET status='Closed', closed_at=? WHERE id=?",
               (datetime.now().isoformat(timespec="seconds"), cid))
    db.commit()
    auth.log_activity(db, me["id"], None, "phishing", f"closed campaign #{cid}")
    flash("Campaign closed. Tracking links no longer record new clicks.")
    return redirect(url_for("phishing_campaign", cid=cid))


@app.route("/phishing/<int:cid>/delete", methods=["POST"])
@auth.role_required("admin", "editor")
def phishing_delete(cid):
    db = get_db()
    me = auth.current_user(db)
    if not db.execute("SELECT 1 FROM phish_campaign WHERE id=?", (cid,)).fetchone():
        abort(404)
    db.execute("DELETE FROM phish_event WHERE campaign_id=?", (cid,))
    db.execute("DELETE FROM phish_recipient WHERE campaign_id=?", (cid,))
    db.execute("DELETE FROM phish_campaign WHERE id=?", (cid,))
    db.commit()
    auth.log_activity(db, me["id"], None, "phishing", f"deleted campaign #{cid}")
    flash("Campaign deleted.")
    return redirect(url_for("phishing_view"))


@app.route("/phishing/<int:cid>/export")
@auth.role_required("admin", "editor")
def phishing_export(cid):
    db = get_db()
    c = db.execute("SELECT * FROM phish_campaign WHERE id=?", (cid,)).fetchone()
    if not c:
        abort(404)
    out = io.StringIO()
    w = _csv.writer(out)
    w.writerow(["name", "email", "department", "tracking_link"])
    for r in _recipients_for(db, cid):
        link = url_for("phish_land", token=r["token"], _external=True)
        w.writerow([_csv_safe(r["name"]), _csv_safe(r["email"]),
                    _csv_safe(r["department"]), link])
    data = out.getvalue().encode("utf-8")
    safe = re.sub(r"[^A-Za-z0-9_-]+", "_", c["name"] or f"campaign_{cid}")[:60]
    return send_file(io.BytesIO(data), mimetype="text/csv", as_attachment=True,
                     download_name=f"phish_{safe}_links.csv")


@app.route("/phishing/<int:cid>/authorize", methods=["POST"])
@auth.role_required("admin", "editor")
def phishing_authorize(cid):
    db = get_db()
    me = auth.current_user(db)
    c = db.execute("SELECT * FROM phish_campaign WHERE id=?", (cid,)).fetchone()
    if not c:
        abort(404)
    # the gate that keeps this an awareness tool: an explicit human attestation
    # that the recipients are people/systems the operator is allowed to test.
    if not request.form.get("confirm"):
        flash("Tick the authorisation box to confirm you may test these recipients.")
        return redirect(url_for("phishing_campaign", cid=cid))
    db.execute("UPDATE phish_campaign SET authorized=1, authorized_by=?, "
               "authorized_at=? WHERE id=?",
               (me["username"], datetime.now().isoformat(timespec="seconds"), cid))
    db.commit()
    auth.log_activity(db, me["id"], None, "phishing",
                      f"authorised sending for campaign #{cid}")
    flash("Authorisation recorded. You can now send to this campaign.")
    return redirect(url_for("phishing_campaign", cid=cid))


@app.route("/phishing/<int:cid>/testsend", methods=["POST"])
@auth.role_required("admin", "editor")
def phishing_testsend(cid):
    """Send a single message to an address the operator controls, so they can
    preview the real thing before any recipient is touched. Uses a SAMPLE link
    that records nothing."""
    db = get_db()
    me = auth.current_user(db)
    c = db.execute("SELECT * FROM phish_campaign WHERE id=?", (cid,)).fetchone()
    if not c:
        abort(404)
    channel = c["channel"] or "email"
    if channel in delivery.MANUAL_CHANNELS:
        flash("This channel is manual, use the copy buttons, there is nothing to test-send.")
        return redirect(url_for("phishing_campaign", cid=cid))
    target = (request.form.get("target") or "").strip()
    if not target:
        flash("Enter your own email or phone to send the test to.")
        return redirect(url_for("phishing_campaign", cid=cid))
    link = url_for("phish_land", token="SAMPLE-TOKEN", _external=True)
    recip = {"name": me["display_name"] or "",
             "email": target if channel == "email" else "",
             "phone": "" if channel == "email" else target}
    ok, err = delivery.dispatch(channel, recip, dict(c), link,
                                providers=_delivery_providers())
    if ok:
        flash(f"Test {channel} sent to {target}.")
    else:
        flash(f"Test send failed: {err}")
    auth.log_activity(db, me["id"], None, "phishing",
                      f"test-send ({channel}) for campaign #{cid}: {'ok' if ok else err}")
    return redirect(url_for("phishing_campaign", cid=cid))


@app.route("/phishing/<int:cid>/send", methods=["POST"])
@auth.role_required("admin", "editor")
def phishing_send(cid):
    """Queue a paced, background send for this campaign. Gated: the campaign
    must be Active, explicitly authorised, and the channel's provider ready.
    Only recipients attached to THIS campaign are ever contacted."""
    db = get_db()
    me = auth.current_user(db)
    c = db.execute("SELECT * FROM phish_campaign WHERE id=?", (cid,)).fetchone()
    if not c:
        abort(404)
    channel = c["channel"] or "email"
    if channel in delivery.MANUAL_CHANNELS:
        flash("This is a manual channel, copy each person's message and link by hand.")
        return redirect(url_for("phishing_campaign", cid=cid))
    if c["status"] != "Active":
        flash("Launch the campaign before sending.")
        return redirect(url_for("phishing_campaign", cid=cid))
    if not c["authorized"]:
        flash("Record your authorisation to test these recipients first.")
        return redirect(url_for("phishing_campaign", cid=cid))
    if not _provider_status(db).get(channel):
        flash(f"The {channel} provider isn't configured yet. "
              f"Set the mail server under Settings, delivery, and retry.")
        return redirect(url_for("phishing_campaign", cid=cid))
    if sending.has_live_job(db, cid):
        flash("A send is already queued or running for this campaign.")
        return redirect(url_for("phishing_campaign", cid=cid))

    include_sent = request.form.get("resend") == "1"
    # optional group filter: which recipient groups this send targets. The form
    # sends one value per selected group (ungrouped is the empty-string value).
    all_groups = [g["name"] for g in sending.campaign_groups(db, cid)]
    picked_groups = request.form.getlist("group")
    groups = [g for g in picked_groups if g in all_groups] or None
    # treat "all groups selected" as no filter
    if groups and set(groups) == set(all_groups):
        groups = None
    if not include_sent and sending.pending_count(db, cid, groups) == 0:
        flash("No one pending in the selected group(s). Tick 're-send' or widen the selection.")
        return redirect(url_for("phishing_campaign", cid=cid))
    try:
        rate = int(request.form.get("rate") or 30)
    except ValueError:
        rate = 30
    scheduled_at = (request.form.get("scheduled_at") or "").strip() or None
    if scheduled_at:
        scheduled_at = scheduled_at.replace("T", " ")[:19]
    # Prefer a pinned base URL over the client-controlled Host header, so the
    # tracked links in sent messages can't be bent by a spoofed Host.
    base_url = os.environ.get("ARGUS_BASE_URL") or request.host_url
    jid = sending.create_job(db, cid, channel, base_url, me["username"],
                             rate_per_min=rate, scheduled_at=scheduled_at,
                             include_sent=include_sent, groups=groups)
    _ensure_send_worker()
    auth.log_activity(db, me["id"], None, "phishing",
                      f"queued send job #{jid} for campaign #{cid} via {channel}")
    flash("Send queued." if not scheduled_at else f"Send scheduled for {scheduled_at}.")
    return redirect(url_for("phishing_campaign", cid=cid))


@app.route("/phishing/<int:cid>/job")
@auth.login_required
def phishing_job(cid):
    """Live progress for the campaign's latest send job (polled by the UI)."""
    db = get_db()
    j = sending.active_job(db, cid)
    if not j:
        return jsonify({"exists": False})
    d = dict(j)
    d["exists"] = True
    d["pct"] = round(d["processed"] / d["total"] * 100) if d["total"] else 0
    return jsonify(d)


@app.route("/phishing/<int:cid>/job/cancel", methods=["POST"])
@auth.role_required("admin", "editor")
def phishing_job_cancel(cid):
    db = get_db()
    me = auth.current_user(db)
    j = sending.active_job(db, cid)
    if j and j["status"] in ("scheduled", "queued", "running"):
        sending.cancel_job(db, j["id"])
        auth.log_activity(db, me["id"], None, "phishing",
                          f"cancelled send job #{j['id']} for campaign #{cid}")
        flash("Send cancelled.")
    return redirect(url_for("phishing_campaign", cid=cid))


# --- PUBLIC tracking + teachable landing (no login, NO credential capture) ---
@app.route("/p/<token>")
def phish_land(token):
    """A simulated-phish click lands here. We record the click and teach.
    There is deliberately no form, no password field, nothing to submit."""
    db = get_db()
    r = db.execute("SELECT * FROM phish_recipient WHERE token=?",
                   (token,)).fetchone()
    campaign = None
    if r:
        campaign = db.execute("SELECT * FROM phish_campaign WHERE id=?",
                              (r["campaign_id"],)).fetchone()
        # only Active campaigns record clicks; SAMPLE-TOKEN never matches a row
        if campaign and campaign["status"] == "Active":
            ua = (request.headers.get("User-Agent", "") or "")[:300]
            now = datetime.now().isoformat(timespec="seconds")
            if not r["clicked_at"]:
                db.execute("UPDATE phish_recipient SET clicked_at=?, "
                           "click_count=click_count+1 WHERE id=?", (now, r["id"]))
            else:
                db.execute("UPDATE phish_recipient SET click_count=click_count+1 "
                           "WHERE id=?", (r["id"],))
            db.execute("INSERT INTO phish_event(recipient_id, campaign_id, kind, "
                       "at, user_agent) VALUES (?,?,'click',?,?)",
                       (r["id"], r["campaign_id"], now, ua))
            db.commit()
    tpl = phishing.TEMPLATE_BY_KEY.get(campaign["template_key"], {}) if campaign else {}
    note = campaign["landing_note"] if campaign else ""
    reported = bool(r["reported_at"]) if r else False
    return render_template("phishing_landing.html",
                           flags=tpl.get("flags", []), note=note,
                           token=token, known=bool(r), reported=reported,
                           active=bool(campaign and campaign["status"] == "Active"))


@app.route("/p/<token>/reported")
def phish_reported(token):
    """The teachable 'I would report this' acknowledgement. Idempotent,
    records no credentials, just that the person recognised the simulation."""
    db = get_db()
    r = db.execute("SELECT * FROM phish_recipient WHERE token=?",
                   (token,)).fetchone()
    if r and not r["reported_at"]:
        now = datetime.now().isoformat(timespec="seconds")
        db.execute("UPDATE phish_recipient SET reported_at=? WHERE id=?",
                   (now, r["id"]))
        db.execute("INSERT INTO phish_event(recipient_id, campaign_id, kind, at, "
                   "user_agent) VALUES (?,?,'report',?,?)",
                   (r["id"], r["campaign_id"], now,
                    (request.headers.get("User-Agent", "") or "")[:300]))
        db.commit()
    return redirect(url_for("phish_land", token=token))


# ===========================================================================
# Asset inventory register, import, classify, govern scanning
# ===========================================================================
def _read_asset_rows(file):
    """Return (headers, list-of-row-lists) from an uploaded .xlsx or .csv."""
    name = (file.filename or "").lower()
    MAX_IMPORT = 12 * 1024 * 1024  # 12 MB, asset sheets are small
    raw = file.read(MAX_IMPORT + 1)
    if len(raw) > MAX_IMPORT:
        raise ValueError("file too large (max 12 MB)")
    if name.endswith(".csv") or name.endswith(".tsv"):
        text = raw.decode("utf-8-sig", "ignore")
        delim = "\t" if name.endswith(".tsv") else ","
        reader = _csv.reader(io.StringIO(text), delimiter=delim)
        rows = [r for r in reader if any(str(c).strip() for c in r)]
        if not rows:
            return [], []
        return rows[0], rows[1:]
    # default: xlsx
    import openpyxl
    wb = openpyxl.load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
    ws = wb.active
    data = [list(row) for row in ws.iter_rows(values_only=True)]
    data = [r for r in data if any(c is not None and str(c).strip() for c in r)]
    if not data:
        return [], []
    return data[0], data[1:]


def _assessed_keys(db):
    """IPs/hostnames that already appear in findings (proxy for 'assessed')."""
    keys = set()
    for r in db.execute("SELECT DISTINCT ip_hostname FROM findings"):
        v = (r["ip_hostname"] or "").strip().lower()
        if v:
            keys.add(v)
    return keys


@app.route("/inventory")
@auth.login_required
def inventory():
    db = get_db()
    rows = db.execute("SELECT * FROM assets ORDER BY "
                      "CASE criticality WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 "
                      "WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, hostname, ip").fetchall()
    assessed = _assessed_keys(db)
    assets = []
    counts = {"total": 0, "ot": 0, "do_not_scan": 0, "never_assessed": 0, "unclassified": 0}
    for r in rows:
        a = dict(r)
        ipk = (a.get("ip") or "").strip().lower()
        hnk = (a.get("hostname") or "").strip().lower()
        a["assessed"] = (ipk in assessed) or (hnk in assessed)
        assets.append(a)
        counts["total"] += 1
        if a["asset_type"] == "OT":
            counts["ot"] += 1
        if not a["scan_eligible"]:
            counts["do_not_scan"] += 1
        if not a["assessed"]:
            counts["never_assessed"] += 1
        if not a["criticality"] or a["asset_type"] == "Unknown":
            counts["unclassified"] += 1
    conn = _zoho_conn(db)
    zoho_ready = (zoho.secrets_configured() and conn["owner"] and conn["app"]
                  and conn["report"])
    return render_template("inventory.html", assets=assets, counts=counts,
                           types=asset_classify.TYPES, crits=asset_classify.CRITICALITY,
                           policies=sorted(set(asset_classify.SCAN_POLICY.values())),
                           zoho_ready=zoho_ready,
                           zoho_status={"status": get_setting(db, "zoho_last_status", ""),
                                        "detail": get_setting(db, "zoho_last_detail", ""),
                                        "at": get_setting(db, "zoho_last_at", "")},
                           can_manage=auth.can_import_or_scan(auth.current_user(db)))


@app.route("/inventory/import", methods=["GET", "POST"])
@auth.login_required
@auth.role_required("editor", "admin")
def inventory_import():
    if request.method == "GET":
        return render_template("inventory_import.html")
    db = get_db()
    me = auth.current_user(db)
    file = request.files.get("file")
    if not file or not file.filename:
        flash("Choose an Excel (.xlsx) or CSV file to import.")
        return redirect(url_for("inventory_import"))
    try:
        headers, data_rows = _read_asset_rows(file)
    except Exception as e:
        flash(f"Could not read that file: {e}")
        return redirect(url_for("inventory_import"))
    if not headers:
        flash("That file appears to be empty.")
        return redirect(url_for("inventory_import"))
    mapping = asset_classify.map_headers(headers)
    if "ip" not in mapping and "hostname" not in mapping:
        flash("Couldn't find an IP or hostname column. Expected a header like "
              "'IP Address' or 'Hostname'. You can download the template for the layout.")
        return redirect(url_for("inventory_import"))
    now = datetime.now().isoformat(timespec="seconds")
    added = 0
    for raw in data_rows:
        rowdict = {}
        for canon, idx in mapping.items():
            if idx < len(raw):
                rowdict[canon] = raw[idx]
        if not (str(rowdict.get("ip") or "").strip() or str(rowdict.get("hostname") or "").strip()):
            continue
        a = asset_classify.classify(rowdict)
        db.execute(
            "INSERT INTO assets(ip, hostname, description, owner, criticality, asset_type,"
            " scan_policy, scan_eligible, classify_reason, source, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (a["ip"], a["hostname"], a["description"], a["owner"], a["criticality"],
             a["asset_type"], a["scan_policy"], a["scan_eligible"], a["classify_reason"],
             f"import:{os.path.basename(file.filename)[:80]}", now, now))
        added += 1
    db.commit()
    auth.log_activity(db, me["id"], None, "inventory", f"imported {added} assets")
    flash(f"Imported {added} assets. Review the classifications below, OT is marked do-not-scan.")
    return redirect(url_for("inventory"))


@app.route("/inventory/add", methods=["POST"])
@auth.login_required
@auth.role_required("editor", "admin")
def inventory_add():
    db = get_db()
    me = auth.current_user(db)
    rowdict = {
        "ip": (request.form.get("ip") or "").strip(),
        "hostname": (request.form.get("hostname") or "").strip(),
        "description": (request.form.get("description") or "").strip(),
        "owner": (request.form.get("owner") or "").strip(),
        "criticality": (request.form.get("criticality") or "").strip(),
        "type": (request.form.get("asset_type") or "").strip(),
    }
    if not (rowdict["ip"] or rowdict["hostname"]):
        flash("An asset needs at least an IP or a hostname.")
        return redirect(url_for("inventory"))
    a = asset_classify.classify(rowdict)
    now = datetime.now().isoformat(timespec="seconds")
    db.execute(
        "INSERT INTO assets(ip, hostname, description, owner, criticality, asset_type,"
        " scan_policy, scan_eligible, classify_reason, source, created_at, updated_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (a["ip"], a["hostname"], a["description"], a["owner"], a["criticality"],
         a["asset_type"], a["scan_policy"], a["scan_eligible"], a["classify_reason"],
         "added manually", now, now))
    db.commit()
    auth.log_activity(db, me["id"], None, "inventory",
                      f'added asset {a["hostname"] or a["ip"]}')
    flash(f'Added {a["hostname"] or a["ip"]}.'
          + (" Marked do-not-scan (OT)." if not a["scan_eligible"] else ""))
    return redirect(url_for("inventory"))


@app.route("/inventory/template")
@auth.login_required
def inventory_template():
    import openpyxl
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Assets"
    ws.append(["IP Address", "Hostname", "Description", "Criticality", "Type", "Owner"])
    ws.append(["10.20.4.11", "core-sw-01", "Core switch", "Critical", "Network", "Network Team"])
    ws.append(["10.20.8.23", "db-prod-02", "Production database", "Critical", "IT", "Database Team"])
    ws.append(["10.30.1.5", "plc-line3", "Siemens S7 PLC (do not scan)", "High", "OT", "Plant"])
    ws.append(["10.40.2.7", "jdoe-laptop", "Employee laptop", "Low", "BYOD", "IT"])
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return send_file(buf, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                     as_attachment=True, download_name="asset_inventory_template.xlsx")


@app.route("/inventory/<int:aid>/edit", methods=["POST"])
@auth.login_required
@auth.role_required("editor", "admin")
def inventory_edit(aid):
    db = get_db()
    me = auth.current_user(db)
    row = db.execute("SELECT * FROM assets WHERE id=?", (aid,)).fetchone()
    if not row:
        abort(404)
    crit = request.form.get("criticality", "").strip()
    atype = request.form.get("asset_type", "").strip() or row["asset_type"]
    policy = asset_classify.SCAN_POLICY.get(atype, "Review before scanning")
    scan_eligible = 0 if policy == "Do not actively scan" else 1
    authorized_by = request.form.get("authorized_by", "").strip()
    now = datetime.now().isoformat(timespec="seconds")
    authorized_at = row["authorized_at"]
    if authorized_by and not authorized_at:
        authorized_at = now
    if not authorized_by:
        authorized_at = None
    db.execute("UPDATE assets SET criticality=?, asset_type=?, scan_policy=?, scan_eligible=?,"
               " authorized_by=?, authorized_at=?, classify_reason=?, updated_at=? WHERE id=?",
               (crit, atype, policy, scan_eligible, authorized_by or None, authorized_at,
                "edited by " + (me["display_name"] or me["username"]), now, aid))
    db.commit()
    auth.log_activity(db, me["id"], None, "inventory", f'updated asset {row["hostname"] or row["ip"]}')
    flash("Asset updated.")
    return redirect(url_for("inventory"))


@app.route("/inventory/<int:aid>/delete", methods=["POST"])
@auth.login_required
@auth.role_required("editor", "admin")
def inventory_delete(aid):
    db = get_db()
    me = auth.current_user(db)
    db.execute("DELETE FROM assets WHERE id=?", (aid,))
    db.commit()
    auth.log_activity(db, me["id"], None, "inventory", "removed an asset")
    flash("Asset removed.")
    return redirect(url_for("inventory"))


def _form_to_dict(form):
    d = {}
    for col in INPUT_COLUMNS:
        if col == "source_tool":
            continue
        d[col] = form.get(col, "").strip()
    # normalise dates to ISO for storage
    for dc in DATE_COLUMNS:
        pd = parse_date(d.get(dc))
        d[dc] = iso(pd)
    # Only set source_tool when the form actually carries it (the edit form does
    # not), so editing a finding never clobbers its real origin (Nessus, etc.).
    if form.get("source_tool"):
        d["source_tool"] = form.get("source_tool")
    # CVSS: capture only when the field is present on the form, so unrelated
    # posts never blank a stored score. Normalised so score and vector are valid.
    if "cvss_score" in form or "cvss_vector" in form:
        score, vector, _band = cvss_mod.normalize(
            form.get("cvss_score", "").strip(), form.get("cvss_vector", "").strip())
        d["cvss_score"] = score
        d["cvss_vector"] = vector
    return d


_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
_KEV_NOTE = ("Actively exploited in the wild, this CVE is listed in the loaded threat feed's "
             "Known Exploited Vulnerabilities (KEV) catalogue. Treat as an urgent priority.")
_FEED_NOTE = "This CVE appears in the loaded threat feed."


def _kev_crossref(db, d):
    """Cross-reference a finding's CVE(s) against the threat_feed table.

    If any referenced CVE is flagged KEV (actively exploited), set
    exploit_available='Yes' so the risk engine auto-escalates the actual risk,
    and annotate the finding. If a CVE is merely present in the feed, add a
    lighter note. Mutates d in place. No-op when the feed is empty or the
    finding carries no CVE id (so it never invents exploitation).
    """
    ids = [m.upper() for m in _CVE_RE.findall(d.get("cve") or "")]
    if not ids:
        return
    seen = set()
    uniq = [i for i in ids if not (i in seen or seen.add(i))]
    rows = db.execute(
        "SELECT cve, kev FROM threat_feed WHERE UPPER(cve) IN (%s)"
        % ",".join("?" for _ in uniq),
        uniq,
    ).fetchall()
    if not rows:
        return
    kev = any(r["kev"] for r in rows)
    note = _KEV_NOTE if kev else _FEED_NOTE
    if kev:
        d["exploit_available"] = "Yes"
    existing = (d.get("definition") or "").strip()
    if note not in existing:
        d["definition"] = (existing + " " + note).strip()


def _insert_finding_db(db, d, scan_id=None):
    """Insert one finding using an explicit db connection. Shared by the request
    path and the background scan scheduler (which has no request context)."""
    now = datetime.now().isoformat(timespec="seconds")
    # Normalise any CVSS the finding carries, then cross-reference exploitation
    # against the threat feed before storing (so stored exploit_available feeds
    # the risk engine on every read).
    score, vector, _band = cvss_mod.normalize(d.get("cvss_score"), d.get("cvss_vector") or "")
    _kev_crossref(db, d)
    cols = INPUT_COLUMNS + ["cvss_score", "cvss_vector", "scan_id", "created_at", "updated_at"]
    vals = [d.get(c, "") for c in INPUT_COLUMNS] + [score, vector, scan_id, now, now]
    placeholders = ", ".join("?" for _ in cols)
    db.execute(f"INSERT INTO findings ({', '.join(cols)}) VALUES ({placeholders})", vals)
    db.commit()


def _insert_finding(d, scan_id=None):
    _insert_finding_db(get_db(), d, scan_id)


def _update_finding(fid, d):
    db = get_db()
    row = db.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    # If status is being set to closing and no actual fix date provided, stamp today.
    if (d.get("remediation_status") in engine.CLOSING_STATUSES
            and not d.get("actual_fix_date") and not row["actual_fix_date"]):
        d["actual_fix_date"] = date.today().isoformat()
    d["updated_at"] = datetime.now().isoformat(timespec="seconds")
    sets = ", ".join(f"{k}=?" for k in d)
    db.execute(f"UPDATE findings SET {sets} WHERE id=?", (*d.values(), fid))
    db.commit()


# ---------------------------------------------------------------------------
# Routes: import scans
# ---------------------------------------------------------------------------
@app.route("/import", methods=["GET", "POST"])
@auth.role_required("admin", "editor")
def import_scan():
    if request.method == "POST":
        files = request.files.getlist("scanfile")
        detection = request.form.get("detection_date", "").strip()
        detection_iso = iso(parse_date(detection)) or date.today().isoformat()
        default_owner = request.form.get("default_owner", "").strip()
        default_class = request.form.get("default_classification", "").strip()
        total = 0
        errors = []
        for f in files:
            if not f or not f.filename:
                continue
            raw = f.read()
            try:
                label, findings = detect_and_parse(raw, f.filename)
            except ValueError as e:
                errors.append(f"{f.filename}: {e}")
                continue
            db = get_db()
            db.execute(
                "INSERT INTO scans(name, scan_date, source_tool, imported_at) VALUES (?,?,?,?)",
                (f.filename, detection_iso, label, datetime.now().isoformat(timespec="seconds")),
            )
            scan_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
            for fx in findings:
                rec = {c: "" for c in INPUT_COLUMNS}
                rec.update({
                    "ip_hostname": fx.get("ip_hostname", ""),
                    "device": fx.get("device", ""),
                    "asset_classification": default_class, # analyst sets per-asset criticality
                    "vulnerability": fx.get("vulnerability", ""),
                    "synopsis": fx.get("synopsis", ""),
                    "definition": fx.get("definition", ""),
                    "cve": fx.get("cve", ""),
                    "reported_risk": fx.get("reported_risk", ""),
                    "exploit_available": fx.get("exploit_available", "Unknown"),
                    "exploit_reference": fx.get("exploit_reference", ""),
                    "solution": fx.get("solution", ""),
                    "asset_owner": default_owner,
                    "detection_date": detection_iso,
                    "remediation_status": "Pending",
                    "exception_requested": "No",
                    "source_tool": fx.get("source_tool", label),
                    "cvss_score": fx.get("cvss_score"),
                    "cvss_vector": fx.get("cvss_vector", ""),
                })
                _insert_finding(rec, scan_id=scan_id)
                total += 1
        if errors:
            flash("Some files could not be read: " + "; ".join(errors))
        me = auth.current_user(get_db())
        auth.log_activity(get_db(), me["id"], None, "import", f"Imported {total} findings")
        flash(f"Imported {total} findings.")
        return redirect(url_for("index"))
    return render_template(
        "import.html", owners=owner_list(), severities=engine.SEVERITIES,
        today=date.today().isoformat(),
    )


# ---------------------------------------------------------------------------
# Routes: built-in scanner
# ---------------------------------------------------------------------------
# In-memory registry of running scans. Keyed by job id. Each job holds progress
# lines, status, and (when done) the findings awaiting review.
SCAN_JOBS = {}


@app.route("/scan", methods=["GET"])
@auth.role_required("admin", "editor")
def scan_page():
    db = get_db()
    # scan-eligible assets from the register (OT / protected assets are excluded
    # by scan_eligible=0, so they can never be ticked here)
    eligible = db.execute(
        "SELECT ip, hostname, criticality, asset_type FROM assets "
        "WHERE scan_eligible=1 AND ip IS NOT NULL AND ip != '' "
        "ORDER BY CASE criticality WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 "
        "WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, hostname, ip").fetchall()
    protected = db.execute(
        "SELECT COUNT(*) n FROM assets WHERE scan_eligible=0").fetchone()["n"]
    return render_template(
        "scan.html", owners=owner_list(), severities=engine.SEVERITIES,
        today=date.today().isoformat(), eligible=[dict(r) for r in eligible],
        protected_count=protected,
        default_ports=",".join(str(p) for p in scanner_mod.DEFAULT_PORTS),
        scan_profiles=scanner_mod.SCAN_PROFILES,
    )


def _safe_port(raw, default=22):
    try:
        p = int(str(raw).strip())
        return p if 1 <= p <= 65535 else default
    except (TypeError, ValueError):
        return default


@app.route("/scan/start", methods=["POST"])
@auth.role_required("admin", "editor")
def scan_start():
    # targets come from two places: assets ticked from the register, plus any
    # free-text IPs/ranges typed in. We union them.
    picked = request.form.getlist("asset_ip")
    typed = request.form.get("targets", "").strip()
    parts = [p for p in picked if p.strip()]
    if typed:
        parts.append(typed)
    targets = "\n".join(parts).strip()
    if not targets:
        flash("Tick at least one asset to scan, or type a target IP, range or CIDR.")
        return redirect(url_for("scan_page"))
    # Port scope: a named profile, or a custom typed list that overrides it.
    profile = request.form.get("profile", "standard").strip().lower()
    ports_raw = request.form.get("ports", "").strip()
    ports = None
    if profile == "custom" and ports_raw:
        try:
            ports = [int(p) for p in ports_raw.replace(",", " ").split()]
        except ValueError:
            ports = None
    elif profile != "custom":
        ports = scanner_mod.profile_ports(profile)  # None -> scanner default
        # a custom list typed alongside a profile still refines it, if valid
        if ports_raw:
            try:
                ports = [int(p) for p in ports_raw.replace(",", " ").split()]
            except ValueError:
                pass
    # Governance: assets the register marks do-not-actively-scan (OT/protected)
    db = get_db()
    blocklist = [r["ip"] for r in db.execute(
        "SELECT ip FROM assets WHERE scan_eligible=0 AND ip IS NOT NULL AND ip != ''")]
    job_id = uuid.uuid4().hex[:12]
    job = {
        "id": job_id,
        "status": "running",
        "progress": (["Scan queued…"] +
                     ([f"Governance: {len(blocklist)} protected (do-not-scan) asset(s) "
                       "will be skipped."] if blocklist else [])),
        "findings": [],
        "targets": targets,
        "detection_date": request.form.get("detection_date", "").strip() or date.today().isoformat(),
        "default_owner": request.form.get("default_owner", "").strip(),
        "default_classification": request.form.get("default_classification", "").strip(),
        "assume_up": request.form.get("assume_up") == "on",
        "do_tls": request.form.get("do_tls", "on") == "on",
        "do_http": request.form.get("do_http", "on") == "on",
        "ips": [],
        "committed": False,
        "authenticated": request.form.get("auth_enable") == "on",
    }
    SCAN_JOBS[job_id] = job

    # Credentials for the optional authenticated audit live ONLY in this local
    # variable for the lifetime of the run, never stored on the job dict that
    # the status endpoint reads, never written to the database or disk.
    creds = None
    if job["authenticated"]:
        creds = {
            "username": request.form.get("ssh_username", "").strip(),
            "password": request.form.get("ssh_password", ""),
            "key_data": request.form.get("ssh_key", ""),
            "port": _safe_port(request.form.get("ssh_port", "22")),
        }

    def run():
        def progress(msg):
            job["progress"].append(msg)
            # keep last 200 lines
            if len(job["progress"]) > 200:
                job["progress"] = job["progress"][-200:]
        try:
            ips, findings = scanner_mod.scan_targets(
                targets, ports=ports, do_tls=job["do_tls"], do_http=job["do_http"],
                progress=progress, assume_up=job["assume_up"], blocklist=blocklist,
            )
            job["ips"] = ips
            job["findings"] = findings
            job["progress"].append(f"Network scan done. {len(ips)} host(s) probed, {len(findings)} finding(s).")
            # ---- optional read-only credentialed audit (SSH) ----
            if creds and ips:
                if not cred_audit.paramiko_available():
                    job["progress"].append(
                        "Authenticated audit skipped: the 'paramiko' package isn't installed on "
                        "this Argus host. Install it (pip install paramiko) to enable SSH audits.")
                elif not creds["username"] or not (creds["password"] or creds["key_data"]):
                    job["progress"].append(
                        "Authenticated audit skipped: an SSH username and a password or key are required.")
                else:
                    job["progress"].append(f"Starting read-only credentialed audit on {len(ips)} host(s)…")
                    ok = fail = 0
                    for ip in ips:
                        try:
                            run_cmd, close = cred_audit.make_ssh_runner(
                                ip, port=creds["port"], username=creds["username"],
                                password=creds["password"], key_data=creds["key_data"])
                        except cred_audit.CredAuditUnavailable as e:
                            fail += 1
                            progress(f"{ip}: credentialed audit unavailable, {e}")
                            continue
                        try:
                            hf = cred_audit.audit_host(ip, run_cmd)
                            job["findings"].extend(hf)
                            ok += 1
                            progress(f"{ip}: credentialed audit added {len(hf)} finding(s).")
                        finally:
                            close()
                    job["progress"].append(
                        f"Credentialed audit done: {ok} host(s) audited, {fail} unreachable/auth-failed.")
            job["progress"].append(f"Done. {len(job['findings'])} finding(s) total.")
            job["status"] = "done"
        except Exception as e:
            job["progress"].append(f"Scan error: {e}")
            job["status"] = "error"
        finally:
            # scrub credentials from memory as soon as the run ends
            if creds is not None:
                for k in list(creds):
                    creds[k] = None

    threading.Thread(target=run, daemon=True).start()
    return redirect(url_for("scan_progress", job_id=job_id))


@app.route("/scan/<job_id>")
@auth.role_required("admin", "editor")
def scan_progress(job_id):
    job = SCAN_JOBS.get(job_id)
    if not job:
        abort(404)
    return render_template("scan_progress.html", job=job)


@app.route("/scan/<job_id>/status")
@auth.role_required("admin", "editor")
def scan_status(job_id):
    job = SCAN_JOBS.get(job_id)
    if not job:
        return jsonify({"status": "missing"}), 404
    return jsonify({
        "status": job["status"],
        "progress": job["progress"][-40:],
        "finding_count": len(job["findings"]),
        "host_count": len(job["ips"]),
    })


@app.route("/scan/<job_id>/commit", methods=["POST"])
@auth.role_required("admin", "editor")
def scan_commit(job_id):
    job = SCAN_JOBS.get(job_id)
    if not job:
        abort(404)
    if job["committed"]:
        flash("These results were already added.")
        return redirect(url_for("index"))
    db = get_db()
    me = auth.current_user(db)
    db.execute(
        "INSERT INTO scans(name, scan_date, source_tool, imported_at) VALUES (?,?,?,?)",
        (f"Built-in scan: {job['targets'][:60]}", job["detection_date"],
         "Built-in scanner", datetime.now().isoformat(timespec="seconds")),
    )
    scan_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
    for fx in job["findings"]:
        rec = {c: "" for c in INPUT_COLUMNS}
        rec.update({
            "ip_hostname": fx.get("ip_hostname", ""),
            "device": fx.get("device", ""),
            "asset_classification": job["default_classification"],
            "vulnerability": fx.get("vulnerability", ""),
            "synopsis": fx.get("synopsis", ""),
            "definition": fx.get("definition", ""),
            "cve": fx.get("cve", ""),
            "reported_risk": fx.get("reported_risk", ""),
            "exploit_available": fx.get("exploit_available", "Unknown"),
            "exploit_reference": fx.get("exploit_reference", ""),
            "solution": fx.get("solution", ""),
            "asset_owner": job["default_owner"],
            "detection_date": job["detection_date"],
            "remediation_status": "Pending",
            "exception_requested": "No",
            "source_tool": fx.get("source_tool", "Built-in scanner"),
            "cvss_score": fx.get("cvss_score"),
            "cvss_vector": fx.get("cvss_vector", ""),
        })
        _insert_finding(rec, scan_id=scan_id)
    job["committed"] = True
    auth.log_activity(db, me["id"], None, "scan",
                      f"Added {len(job['findings'])} findings from scan of {job['targets'][:60]}")
    flash(f"Added {len(job['findings'])} findings from the scan.")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Scheduled scans, recurring, unattended, NETWORK-ONLY.
#
# Scheduled runs are deliberately network-only: credentialed audits need
# credentials, which Argus never stores, so they are run interactively only.
# A single daemon thread wakes once a minute, runs any due schedule and
# auto-commits its findings as a new scan. It uses its own sqlite connection
# (no request/g context) and the shared _insert_finding_db core.
# ---------------------------------------------------------------------------
INTERVAL_PRESETS = [
    (6, "Every 6 hours"), (12, "Every 12 hours"), (24, "Daily"),
    (72, "Every 3 days"), (168, "Weekly"), (336, "Every 2 weeks"), (720, "Monthly"),
]


def _schedule_ports(s):
    prof = (s["profile"] or "standard").strip().lower()
    raw = (s["ports"] or "").strip()
    if prof == "custom" and raw:
        try:
            return [int(p) for p in raw.replace(",", " ").split()]
        except ValueError:
            return None
    if prof != "custom":
        return scanner_mod.profile_ports(prof)
    return None


def _run_one_schedule(db, s):
    """Execute one schedule row against its targets and auto-commit findings.
    Returns a short human-readable result string."""
    blocklist = [r["ip"] for r in db.execute(
        "SELECT ip FROM assets WHERE scan_eligible=0 AND ip IS NOT NULL AND ip != ''")]
    ips, findings = scanner_mod.scan_targets(
        s["targets"], ports=_schedule_ports(s),
        do_tls=bool(s["do_tls"]), do_http=bool(s["do_http"]),
        assume_up=bool(s["assume_up"]), blocklist=blocklist,
    )
    today = date.today().isoformat()
    db.execute(
        "INSERT INTO scans(name, scan_date, source_tool, imported_at) VALUES (?,?,?,?)",
        (f"Scheduled: {s['name']}", today, "Built-in scanner (scheduled)",
         datetime.now().isoformat(timespec="seconds")),
    )
    scan_id = db.execute("SELECT last_insert_rowid()").fetchone()[0]
    for fx in findings:
        rec = {c: "" for c in INPUT_COLUMNS}
        rec.update({
            "ip_hostname": fx.get("ip_hostname", ""), "device": fx.get("device", ""),
            "asset_classification": s["default_classification"] or "",
            "vulnerability": fx.get("vulnerability", ""), "synopsis": fx.get("synopsis", ""),
            "definition": fx.get("definition", ""), "cve": fx.get("cve", ""),
            "reported_risk": fx.get("reported_risk", ""),
            "exploit_available": fx.get("exploit_available", "Unknown"),
            "exploit_reference": fx.get("exploit_reference", ""),
            "solution": fx.get("solution", ""),
            "asset_owner": s["default_owner"] or "", "detection_date": today,
            "remediation_status": "Pending", "exception_requested": "No",
            "source_tool": fx.get("source_tool", "Built-in scanner (scheduled)"),
            "cvss_score": fx.get("cvss_score"), "cvss_vector": fx.get("cvss_vector", ""),
        })
        _insert_finding_db(db, rec, scan_id=scan_id)
    return f"{len(ips)} host(s) probed, {len(findings)} finding(s) added"


def _scheduler_tick():
    """Run all schedules that are due. Separate connection; safe to call from a
    thread. Each schedule's failure is isolated so one bad row can't stall others."""
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    try:
        now = datetime.now()
        now_iso = now.isoformat(timespec="seconds")
        due = db.execute(
            "SELECT * FROM scan_schedule WHERE enabled=1 AND (next_run IS NULL OR next_run<=?)",
            (now_iso,)).fetchall()
        for s in due:
            try:
                res = _run_one_schedule(db, s)
                stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
                result = f"{stamp}: {res}"
            except Exception as e:
                stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
                result = f"{stamp}: error, {e}"
            hrs = max(1, int(s["interval_hours"] or 168))
            nxt = (datetime.now() + timedelta(hours=hrs)).isoformat(timespec="seconds")
            db.execute(
                "UPDATE scan_schedule SET last_run=?, next_run=?, last_result=? WHERE id=?",
                (now_iso, nxt, result, s["id"]))
            db.commit()
    finally:
        db.close()


_SCHEDULER_STARTED = False
_SCHEDULER_LOCK = threading.Lock()


def _scheduler_loop():
    while True:
        try:
            _scheduler_tick()
        except Exception:
            pass
        try:
            _siem_tick()   # SIEM window detections + log retention
        except Exception:
            pass
        time.sleep(60)


def _ensure_scan_scheduler():
    """Start the scan scheduler thread once (idempotent). Single-process servers
    only, like the send worker."""
    global _SCHEDULER_STARTED
    with _SCHEDULER_LOCK:
        if _SCHEDULER_STARTED:
            return
        _SCHEDULER_STARTED = True
        threading.Thread(target=_scheduler_loop, daemon=True).start()


def _next_run_for(hours):
    return (datetime.now() + timedelta(hours=max(1, int(hours or 168)))).isoformat(timespec="seconds")


@app.route("/schedules")
@auth.role_required("admin", "editor")
def schedules():
    db = get_db()
    rows = [dict(r) for r in db.execute("SELECT * FROM scan_schedule ORDER BY name")]
    eligible = db.execute(
        "SELECT COUNT(*) n FROM assets WHERE scan_eligible=1 AND ip IS NOT NULL AND ip != ''"
    ).fetchone()["n"]
    return render_template(
        "schedules.html", schedules=rows, owners=owner_list(),
        severities=engine.SEVERITIES, scan_profiles=scanner_mod.SCAN_PROFILES,
        intervals=INTERVAL_PRESETS, eligible_count=eligible,
    )


@app.route("/schedules/add", methods=["POST"])
@auth.role_required("admin", "editor")
def schedule_add():
    db = get_db()
    me = auth.current_user(db)
    name = request.form.get("name", "").strip()
    targets = request.form.get("targets", "").strip()
    if not name or not targets:
        flash("A schedule needs a name and at least one target.")
        return redirect(url_for("schedules"))
    hrs = _safe_port(request.form.get("interval_hours", "168"), default=168)
    db.execute(
        "INSERT INTO scan_schedule(name, targets, profile, ports, interval_hours, "
        "do_tls, do_http, assume_up, default_owner, default_classification, enabled, "
        "next_run, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,1,?,?,?)",
        (name, targets, request.form.get("profile", "standard").strip().lower(),
         request.form.get("ports", "").strip(), hrs,
         1 if request.form.get("do_tls", "on") == "on" else 0,
         1 if request.form.get("do_http", "on") == "on" else 0,
         1 if request.form.get("assume_up") == "on" else 0,
         request.form.get("default_owner", "").strip(),
         request.form.get("default_classification", "").strip(),
         _next_run_for(hrs), me["username"], datetime.now().isoformat(timespec="seconds")),
    )
    db.commit()
    _ensure_scan_scheduler()
    flash(f"Schedule '{name}' created. First run is due {_next_run_for(hrs)[:16].replace('T',' ')}.")
    return redirect(url_for("schedules"))


@app.route("/schedules/<int:sid>/toggle", methods=["POST"])
@auth.role_required("admin", "editor")
def schedule_toggle(sid):
    db = get_db()
    row = db.execute("SELECT enabled FROM scan_schedule WHERE id=?", (sid,)).fetchone()
    if row:
        db.execute("UPDATE scan_schedule SET enabled=? WHERE id=?",
                   (0 if row["enabled"] else 1, sid))
        db.commit()
    return redirect(url_for("schedules"))


@app.route("/schedules/<int:sid>/run", methods=["POST"])
@auth.role_required("admin", "editor")
def schedule_run_now(sid):
    db = get_db()
    s = db.execute("SELECT * FROM scan_schedule WHERE id=?", (sid,)).fetchone()
    if not s:
        abort(404)

    def runner():
        rdb = sqlite3.connect(DB_PATH)
        rdb.row_factory = sqlite3.Row
        try:
            try:
                res = _run_one_schedule(rdb, s)
                result = f"{datetime.now().strftime('%Y-%m-%d %H:%M')}: {res} (manual run)"
            except Exception as e:
                result = f"{datetime.now().strftime('%Y-%m-%d %H:%M')}: error, {e}"
            rdb.execute("UPDATE scan_schedule SET last_run=?, last_result=? WHERE id=?",
                        (datetime.now().isoformat(timespec="seconds"), result, sid))
            rdb.commit()
        finally:
            rdb.close()

    threading.Thread(target=runner, daemon=True).start()
    flash("Running that schedule now, its findings will appear in the register shortly.")
    return redirect(url_for("schedules"))


@app.route("/schedules/<int:sid>/delete", methods=["POST"])
@auth.role_required("admin", "editor")
def schedule_delete(sid):
    db = get_db()
    db.execute("DELETE FROM scan_schedule WHERE id=?", (sid,))
    db.commit()
    flash("Schedule removed.")
    return redirect(url_for("schedules"))


# ---------------------------------------------------------------------------
# Remediation report, group open findings by the fix that resolves them.
# ---------------------------------------------------------------------------
@app.route("/remediation")
@auth.login_required
def remediation():
    db = get_db()
    rows = [enrich(r) for r in db.execute("SELECT * FROM findings")]
    open_rows = [r for r in rows
                 if r.get("remediation_status") not in engine.CLOSING_STATUSES]
    groups = {}
    for r in open_rows:
        key = (r.get("solution") or "").strip() or "(no remediation step recorded)"
        g = groups.setdefault(key, {
            "solution": key, "count": 0, "hosts": set(), "cves": set(),
            "vulns": set(), "max_rank": -1, "max_sev": ""})
        g["count"] += 1
        if r.get("ip_hostname"):
            g["hosts"].add(r["ip_hostname"])
        for c in re.findall(r"CVE-\d{4}-\d{4,7}", r.get("cve") or "", re.I):
            g["cves"].add(c.upper())
        if r.get("vulnerability"):
            g["vulns"].add(r["vulnerability"])
        rank = compliance.SEV_RANK.get(r.get("actual_risk_classification"), 0)
        if rank > g["max_rank"]:
            g["max_rank"] = rank
            g["max_sev"] = r.get("actual_risk_classification") or ""
    group_list = []
    for g in groups.values():
        g["host_count"] = len(g["hosts"])
        g["hosts"] = sorted(g["hosts"])
        g["cves"] = sorted(g["cves"])
        g["vulns"] = sorted(g["vulns"])
        group_list.append(g)
    group_list.sort(key=lambda g: (-g["max_rank"], -g["count"]))
    return render_template(
        "remediation.html", groups=group_list,
        total_open=len(open_rows), action_count=len(group_list),
    )


# ---------------------------------------------------------------------------
# Routes: asset owners management
# ---------------------------------------------------------------------------
@app.route("/owners", methods=["GET", "POST"])
@auth.role_required("admin", "editor")
def owners():
    db = get_db()
    if request.method == "POST":
        # Create a team owner (a plain name). User-owners are created from the
        # "link a user" form below, which carries kind=user.
        name = request.form.get("name", "").strip()
        if name:
            db.execute("INSERT OR IGNORE INTO asset_owners(name, kind) VALUES (?, 'team')", (name,))
            db.commit()
        return redirect(url_for("owners"))
    owners_rows = owner_directory()
    # users not yet linked as a user-owner, offered in the "add a person" picker
    linked = {r["user_id"] for r in owners_rows if r["user_id"]}
    users = db.execute("SELECT id, display_name, username, email FROM users WHERE active=1 "
                       "ORDER BY display_name, username").fetchall()
    free_users = [u for u in users if u["id"] not in linked]
    # members for each team, for the expandable rows
    members = {}
    for o in owners_rows:
        if (o["kind"] or "team") == "team":
            members[o["id"]] = db.execute(
                "SELECT u.id, u.display_name, u.username FROM team_members tm "
                "JOIN users u ON u.id=tm.user_id WHERE tm.owner_id=? ORDER BY u.display_name",
                (o["id"],)).fetchall()
    return render_template("owners.html", owners=owners_rows, all_users=users,
                           free_users=free_users, members=members)


@app.route("/owners/add_person", methods=["POST"])
@auth.role_required("admin", "editor")
def owners_add_person():
    db = get_db()
    uid = request.form.get("user_id", "")
    u = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() if uid else None
    if not u:
        flash("Pick a user to add as an owner.")
        return redirect(url_for("owners"))
    name = (u["display_name"] or u["username"]).strip()
    # avoid a name clash with an existing owner
    existing = db.execute("SELECT id FROM asset_owners WHERE name=? COLLATE NOCASE", (name,)).fetchone()
    if existing:
        db.execute("UPDATE asset_owners SET kind='user', user_id=?, email=? WHERE id=?",
                   (u["id"], u["email"], existing["id"]))
    else:
        db.execute("INSERT INTO asset_owners(name, kind, user_id, email) VALUES (?, 'user', ?, ?)",
                   (name, u["id"], u["email"]))
    db.commit()
    flash(f"{name} can now be assigned assets and will be notified.")
    return redirect(url_for("owners"))


@app.route("/owners/<int:oid>/members/add", methods=["POST"])
@auth.role_required("admin", "editor")
def owners_member_add(oid):
    db = get_db()
    uid = request.form.get("user_id", "")
    owner = db.execute("SELECT * FROM asset_owners WHERE id=?", (oid,)).fetchone()
    if owner and (owner["kind"] or "team") == "team" and uid:
        db.execute("INSERT OR IGNORE INTO team_members(owner_id, user_id) VALUES (?, ?)", (oid, uid))
        db.commit()
    return redirect(url_for("owners"))


@app.route("/owners/<int:oid>/members/<int:uid>/remove", methods=["POST"])
@auth.role_required("admin", "editor")
def owners_member_remove(oid, uid):
    db = get_db()
    db.execute("DELETE FROM team_members WHERE owner_id=? AND user_id=?", (oid, uid))
    db.commit()
    return redirect(url_for("owners"))


@app.route("/owners/add_ajax", methods=["POST"])
@auth.role_required("admin", "editor")
def owners_add_ajax():
    db = get_db()
    name = request.json.get("name", "").strip()
    if name:
        db.execute("INSERT OR IGNORE INTO asset_owners(name, kind) VALUES (?, 'team')", (name,))
        db.commit()
    return jsonify({"ok": True, "owners": owner_list()})


@app.route("/owners/<int:oid>/delete", methods=["POST"])
@auth.role_required("admin", "editor")
def owners_delete(oid):
    db = get_db()
    db.execute("DELETE FROM asset_owners WHERE id=?", (oid,))
    db.execute("DELETE FROM team_members WHERE owner_id=?", (oid,))
    db.commit()
    return redirect(url_for("owners"))


# ---------------------------------------------------------------------------
# Routes: exports
# ---------------------------------------------------------------------------
@app.route("/export/excel")
@auth.login_required
def export_excel():
    from export_excel import build_excel
    db = get_db()
    rows = [enrich(r) for r in db.execute("SELECT * FROM findings ORDER BY id")]
    bio = build_excel(rows)
    fname = f"VAPT_Report_{date.today().isoformat()}.xlsx"
    return send_file(bio, as_attachment=True, download_name=fname,
                     mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


@app.route("/export/pdf")
@auth.login_required
def export_pdf():
    from export_pdf import build_pdf
    db = get_db()
    rows = [enrich(r) for r in db.execute("SELECT * FROM findings ORDER BY id")]
    stats = {
        "total": len(rows),
        "critical": sum(1 for r in rows if r["actual_risk_classification"] == "Critical"),
        "high": sum(1 for r in rows if r["actual_risk_classification"] == "High"),
        "breached": sum(1 for r in rows if r["risk_tolerance_objective"] == "Breached"),
    }
    bio = build_pdf(rows, stats)
    fname = f"VAPT_Report_{date.today().isoformat()}.pdf"
    return send_file(bio, as_attachment=True, download_name=fname, mimetype="application/pdf")


# ===========================================================================
# SIEM, central log collection, detection and alert triage
# ---------------------------------------------------------------------------
# Fully defensive: Argus receives and classifies logs and raises alerts for an
# analyst to work. It never acts on a host. Logs arrive four ways, all funnelled
# through siem.normalise: a syslog listener, the /api/ingest HTTP endpoint, a
# file or CSV import, and the host forwarder (which posts to /api/ingest).
# ---------------------------------------------------------------------------
def _siem_approved_set(db):
    raw = get_setting(db, "siem_approved_dests", "") or ""
    return {x.strip() for x in re.split(r"[,\n\r]+", raw) if x.strip()}


def _siem_indicators(db):
    """Known-bad values (IPs, domains, hashes) an admin maintains, lower-cased."""
    raw = get_setting(db, "siem_indicators", "") or ""
    return {x.strip().lower() for x in re.split(r"[,\n\r]+", raw) if x.strip()}


def _siem_kev_set(db):
    """CVE ids the threat feed marks as actively exploited (KEV)."""
    return {r["cve"].upper() for r in
            db.execute("SELECT cve FROM threat_feed WHERE kev=1 AND cve IS NOT NULL")}


def _siem_custom_rules(db, enabled_only=True):
    """Admin-defined detection rules."""
    sql = "SELECT * FROM siem_rule"
    if enabled_only:
        sql += " WHERE enabled=1"
    sql += " ORDER BY id"
    return [dict(r) for r in db.execute(sql)]


def _siem_custom_windowed(db, rules):
    """Evaluate the custom rules that need a count within a time window, against
    the stored events. Raises an alert per source that crosses the threshold."""
    now = datetime.now()
    for r in rules:
        mc = int(r.get("min_count", 1) or 1)
        if mc <= 1:
            continue
        col = r.get("field")
        if col not in siem.CUSTOM_FIELDS:
            continue
        op = r.get("op")
        val = r.get("value") or ""
        win = int(r.get("window_min", 10) or 10)
        since = (now - timedelta(minutes=win)).isoformat(timespec="seconds")
        if op == "equals":
            cond, params = f"{col}=?", [val]
        elif op == "not_equals":
            cond, params = f"{col}!=?", [val]
        elif col == "message":
            cond, params = "(message LIKE ? OR raw LIKE ?)", [f"%{val}%", f"%{val}%"]
        else:
            cond, params = f"{col} LIKE ?", [f"%{val}%"]
        rows = db.execute(
            "SELECT COALESCE(NULLIF(source_ip,''), source_host) AS src, COUNT(*) AS n "
            f"FROM siem_event WHERE received_at>=? AND {cond} "
            "GROUP BY src HAVING n>=?", [since] + params + [mc]).fetchall()
        for row in rows:
            _siem_raise_alert(
                db, f"custom:{r['id']}",
                f"{r.get('name') or 'Custom rule'}: {row['n']} matches from {row['src'] or 'a source'}",
                siem.clamp_severity(r.get("severity"), "Medium"),
                row["src"] or "", "", None, window_hours=1, source_ip=row["src"] or "")


def _siem_notify_new_alert(db, aid, severity, title):
    """When a new alert is raised, tell the team. In-app always; email when a
    mail server is set up. Gated by the notify level, and only for new alerts so
    folded repeats stay quiet."""
    level = get_setting(db, "siem_notify_level", "high")
    if level == "off":
        return
    if level == "high" and severity not in ("High", "Critical"):
        return
    recips = db.execute(
        "SELECT id, email FROM users WHERE active=1 AND role IN ('admin','editor')").fetchall()
    if not recips:
        return
    link = "/siem/alert/%d" % aid
    body = f"A {severity.lower()} alert was raised in Argus: {title}"
    prov = delivery.EmailProvider()
    try:
        ready = prov.ready()
    except Exception:
        ready = False
    for u in recips:
        try:
            notifications.create(db, u["id"], "New SIEM alert", body, link, "siem")
        except Exception:
            pass
        email = (u["email"] or "").strip()
        if email and ready:
            try:
                prov.send(email, f"[Argus] {severity} SIEM alert", body)
            except Exception:
                pass


def _siem_ingest_key(db, create=True):
    key = get_setting(db, "siem_ingest_key", "")
    if not key and create:
        key = _secrets.token_urlsafe(24)
        set_setting(db, "siem_ingest_key", key)
        db.commit()
    return key


def _siem_cfg(db):
    return {
        "enabled": get_setting(db, "siem_enabled", "0") == "1",
        "host": get_setting(db, "siem_host", "0.0.0.0"),
        "port": _safe_port(get_setting(db, "siem_port", "5514"), default=5514),
        "key": get_setting(db, "siem_ingest_key", ""),
        "retention_days": _safe_port(get_setting(db, "siem_retention_days", "30"), default=30),
        "threshold": _safe_port(get_setting(db, "siem_threshold", "5"), default=5),
        "window_min": _safe_port(get_setting(db, "siem_window_min", "10"), default=10),
        "approved": get_setting(db, "siem_approved_dests", "") or "",
        "indicators": get_setting(db, "siem_indicators", "") or "",
        "notify_level": get_setting(db, "siem_notify_level", "high"),
        "kev_count": db.execute("SELECT COUNT(*) FROM threat_feed WHERE kev=1").fetchone()[0],
        "listener": syslog_listener.status(),
    }


def _siem_insert_event(db, ev):
    cur = db.execute(
        "INSERT INTO siem_event(ts, received_at, source_host, source_ip, username, "
        "dest, action, severity, event_type, message, raw, ingest_method) "
        "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (ev["ts"], datetime.now().isoformat(timespec="seconds"), ev["source_host"],
         ev["source_ip"], ev["username"], ev["dest"], ev["action"], ev["severity"],
         ev["event_type"], ev["message"], ev["raw"], ev.get("ingest_method", "")))
    return cur.lastrowid


def _siem_resolve_asset(db, *candidates):
    """Match a source or destination to an asset in the inventory by ip or
    hostname, so an alert can link to the affected asset. Returns an id or None."""
    for c in candidates:
        c = (c or "").strip()
        if not c:
            continue
        row = db.execute(
            "SELECT id FROM assets WHERE ip=? OR hostname=? COLLATE NOCASE LIMIT 1",
            (c, c)).fetchone()
        if row:
            return row["id"]
    return None


def _siem_log(db, alert_id, kind, detail, who=""):
    db.execute("INSERT INTO siem_alert_log(alert_id, kind, detail, who, at) VALUES (?,?,?,?,?)",
               (alert_id, kind, detail, who, datetime.now().isoformat(timespec="seconds")))


def _siem_raise_alert(db, rule, title, severity, source_host, dest, event_id=None,
                      window_hours=24, source_ip=""):
    """Fold repeats into one open alert, keyed by rule+source+dest within a
    window; otherwise start a new one. Keeps the queue readable. A new alert is
    enriched with its description, MITRE technique, confidence and affected
    asset from local mappings."""
    now = datetime.now()
    since = (now - timedelta(hours=window_hours)).isoformat(timespec="seconds")
    nowiso = now.isoformat(timespec="seconds")
    row = db.execute(
        "SELECT id FROM siem_alert WHERE rule=? AND IFNULL(source_host,'')=? "
        "AND IFNULL(dest,'')=? AND status IN ('New','Investigating','Contained') "
        "AND last_seen>=? ORDER BY id DESC LIMIT 1",
        (rule, source_host or "", dest or "", since)).fetchone()
    if row:
        db.execute("UPDATE siem_alert SET count=count+1, last_seen=?, severity=? WHERE id=?",
                   (nowiso, severity, row["id"]))
        aid = row["id"]
    else:
        mitre = siem.rule_mitre(rule)
        mitre_str = f"{mitre[0]} {mitre[1]}" if mitre else ""
        asset_id = _siem_resolve_asset(db, source_ip, source_host, dest)
        cur = db.execute(
            "INSERT INTO siem_alert(rule, title, severity, status, source_host, source_ip, "
            "dest, asset_id, description, mitre, confidence, count, first_seen, last_seen) "
            "VALUES (?,?,?,'New',?,?,?,?,?,?,?,1,?,?)",
            (rule, title, severity, source_host or "", source_ip or "", dest or "", asset_id,
             siem.rule_description(rule), mitre_str, siem.rule_confidence(rule), nowiso, nowiso))
        aid = cur.lastrowid
        _siem_log(db, aid, "created", f"Alert raised: {title}")
        _siem_notify_new_alert(db, aid, severity, title)   # tell the team, once
    if event_id:
        db.execute("INSERT INTO siem_alert_event(alert_id, event_id) VALUES (?,?)",
                   (aid, event_id))
    return aid


def _siem_store_events(db, events, approved=None):
    # Build the enrichment context once per batch, not per event.
    if approved is None:
        approved = _siem_approved_set(db)
    kev = _siem_kev_set(db)
    indicators = _siem_indicators(db)
    custom = _siem_custom_rules(db)
    n_ev = n_al = 0
    for ev in events:
        eid = _siem_insert_event(db, ev)
        n_ev += 1
        alerts = siem.event_alerts(ev, approved_dests=approved,
                                   kev_cves=kev, indicators=indicators)
        alerts += siem.custom_event_alerts(ev, custom)
        for a in alerts:
            _siem_raise_alert(db, a["rule"], a["title"], a["severity"],
                              ev.get("source_host"), ev.get("dest"), eid,
                              source_ip=ev.get("source_ip", ""))
            n_al += 1
    db.commit()
    return n_ev, n_al


def _siem_listener_store(lines, peer_ip):
    """Callback for the syslog listener. Runs in a listener thread, so it uses
    its own database connection, like the scan scheduler."""
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    try:
        approved = _siem_approved_set(db)
        evs = [siem.normalise(ln, source_ip=peer_ip, ingest_method="syslog") for ln in lines]
        _siem_store_events(db, evs, approved)
    finally:
        db.close()


def _ensure_syslog_listener(db=None):
    """Start or stop the syslog listener to match the saved setting."""
    own = db is None
    if own:
        db = sqlite3.connect(DB_PATH)
        db.row_factory = sqlite3.Row
    try:
        if get_setting(db, "siem_enabled", "0") == "1":
            host = get_setting(db, "siem_host", "0.0.0.0")
            port = _safe_port(get_setting(db, "siem_port", "5514"), default=5514)
            ok, msg = syslog_listener.start(_siem_listener_store, host=host, port=port)
            if not ok:
                print(f"[siem] {msg}", flush=True)
        else:
            syslog_listener.stop()
    finally:
        if own:
            db.close()


def _siem_tick():
    """Window detections and retention pruning. Own connection; thread-safe."""
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    try:
        threshold = _safe_port(get_setting(db, "siem_threshold", "5"), default=5)
        window = _safe_port(get_setting(db, "siem_window_min", "10"), default=10)
        since = (datetime.now() - timedelta(minutes=window)).isoformat(timespec="seconds")
        rows = db.execute(
            "SELECT source_ip, source_host, COUNT(*) n FROM siem_event "
            "WHERE event_type='auth_failure' AND received_at>=? "
            "GROUP BY source_ip, source_host HAVING n>=?", (since, threshold)).fetchall()
        for r in rows:
            src = r["source_ip"] or r["source_host"] or "unknown"
            _siem_raise_alert(db, "failed_login_burst",
                              f"{r['n']} failed logins from {src}", "High",
                              r["source_host"] or src, "", None, window_hours=1,
                              source_ip=r["source_ip"] or "")
        _siem_custom_windowed(db, _siem_custom_rules(db))   # user-defined correlation
        db.commit()
        _siem_auto_triage(db)   # mark routine events as noise (reversible)
        days = _safe_port(get_setting(db, "siem_retention_days", "30"), default=30)
        if days > 0:
            cutoff = (datetime.now() - timedelta(days=days)).isoformat(timespec="seconds")
            db.execute("DELETE FROM siem_alert_event WHERE event_id IN "
                       "(SELECT id FROM siem_event WHERE received_at<?)", (cutoff,))
            db.execute("DELETE FROM siem_event WHERE received_at<?", (cutoff,))
            db.execute("DELETE FROM siem_alert WHERE status IN ('Resolved','False positive') AND last_seen<?", (cutoff,))
            db.commit()
    except Exception:
        pass
    finally:
        db.close()


@app.route("/api/ingest", methods=["POST"])
def siem_ingest():
    """Machine-to-machine log ingest. Gated by the ingest key (header
    X-Argus-Key or ?key=), not a session, so forwarders and scripts can post."""
    db = get_db()
    key = get_setting(db, "siem_ingest_key", "")
    sent = request.headers.get("X-Argus-Key") or request.args.get("key", "")
    if not key or sent != key:
        return jsonify({"ok": False, "error": "invalid or missing ingest key"}), 401
    approved = _siem_approved_set(db)
    events = []
    ctype = request.headers.get("Content-Type", "")
    if "application/json" in ctype:
        body = request.get_json(silent=True)
        if isinstance(body, list):
            recs = body
        elif isinstance(body, dict) and isinstance(body.get("events"), list):
            recs = body["events"]
        elif isinstance(body, dict):
            recs = [body]
        else:
            recs = []
        for r in recs:
            events.append(siem.normalise(r, source_ip=request.remote_addr or "",
                                         ingest_method="http"))
    else:
        for ln in (request.get_data(as_text=True) or "").splitlines():
            if ln.strip():
                events.append(siem.normalise(ln, source_ip=request.remote_addr or "",
                                             ingest_method="http"))
    if not events:
        return jsonify({"ok": True, "events": 0, "alerts": 0})
    n_ev, n_al = _siem_store_events(db, events, approved)
    return jsonify({"ok": True, "events": n_ev, "alerts": n_al})


@app.route("/siem")
@auth.login_required
def siem_alerts():
    db = get_db()
    status = request.args.get("status", "open")
    sev = request.args.get("severity", "")
    q = (request.args.get("q", "") or "").strip()
    where, params = [], []
    owner = (request.args.get("owner", "") or "").strip()
    asset = (request.args.get("asset", "") or "").strip()
    date_from = (request.args.get("from", "") or "").strip()
    date_to = (request.args.get("to", "") or "").strip()
    if status == "open":
        where.append("status IN ('New','Investigating','Contained')")
    elif status in siem.ALERT_STATUSES:
        where.append("a.status=?")
        params.append(status)
    if sev in siem.SEVERITIES:
        where.append("a.severity=?")
        params.append(sev)
    if owner.isdigit():
        where.append("a.owner_user_id=?")
        params.append(int(owner))
    elif owner == "none":
        where.append("a.owner_user_id IS NULL")
    if asset.isdigit():
        where.append("a.asset_id=?")
        params.append(int(asset))
    if date_from:
        where.append("a.last_seen>=?")
        params.append(date_from)
    if date_to:
        where.append("a.last_seen<=?")
        params.append(date_to + "T23:59:59")
    if q:
        where.append("(a.title LIKE ? OR a.source_host LIKE ? OR a.source_ip LIKE ? OR a.dest LIKE ?)")
        params += [f"%{q}%"] * 4
    sql = ("SELECT a.*, u.display_name AS owner_name, "
           "ast.hostname AS asset_hostname, ast.ip AS asset_ip "
           "FROM siem_alert a LEFT JOIN users u ON u.id=a.owner_user_id "
           "LEFT JOIN assets ast ON ast.id=a.asset_id")
    if where:
        sql += " WHERE " + " AND ".join(where)
    # Sort by severity, then newest, as the triage default.
    sql += (" ORDER BY CASE a.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 "
            "WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, a.last_seen DESC LIMIT 500")
    alerts = [dict(r) for r in db.execute(sql, params)]
    counts = {k: db.execute("SELECT COUNT(*) FROM siem_alert WHERE status=?", (k,)).fetchone()[0]
              for k in siem.ALERT_STATUSES}
    counts["open"] = counts["New"] + counts["Investigating"] + counts["Contained"]
    ev_total = db.execute("SELECT COUNT(*) FROM siem_event").fetchone()[0]
    users = db.execute("SELECT id, display_name, username FROM users WHERE active=1 "
                       "ORDER BY display_name").fetchall()
    assets = db.execute("SELECT id, ip, hostname FROM assets ORDER BY hostname, ip").fetchall()
    return render_template(
        "siem_alerts.html", alerts=alerts, status=status, sev=sev, q=q, counts=counts,
        owner=owner, asset=asset, date_from=date_from, date_to=date_to,
        severities=siem.SEVERITIES, statuses=siem.ALERT_STATUSES,
        rule_labels=siem.RULE_LABELS, cfg=_siem_cfg(db), users=users, assets=assets,
        ev_total=ev_total, can_manage=auth.can_import_or_scan(auth.current_user(db)))


def _event_outcome(ev):
    """Classify an event as success, failure or other for the Investigate view."""
    et = (ev.get("event_type") or "")
    act = (ev.get("action") or "").lower()
    if et == "auth_success" or any(w in act for w in ("success", "accept", "allow", "ok")):
        return "success"
    if et == "auth_failure" or any(w in act for w in ("fail", "deny", "denied", "block", "reject", "invalid")):
        return "failure"
    return "other"


def _alert_attempts(events):
    """Summarise what the source attempted: group the events by target (the
    destination, or the username for auth), with counts, outcomes and the last
    time seen. The most recent target is flagged."""
    groups = {}
    order = []
    for e in events:  # events arrive newest-first
        label = e.get("dest") or e.get("username") or e.get("source_host") or e.get("source_ip") or "-"
        g = groups.get(label)
        if not g:
            g = {"label": label, "count": 0, "success": 0, "failure": 0, "other": 0,
                 "last": e.get("ts") or e.get("received_at") or "", "action": e.get("action") or ""}
            groups[label] = g
            order.append(label)
        g["count"] += 1
        g[_event_outcome(e)] += 1
    rows = [groups[l] for l in order]
    rows.sort(key=lambda g: g["count"], reverse=True)
    most_recent = order[0] if order else None
    totals = {"success": sum(g["success"] for g in rows),
              "failure": sum(g["failure"] for g in rows),
              "other": sum(g["other"] for g in rows)}
    return rows, most_recent, totals


@app.route("/siem/alert/<int:aid>")
@auth.login_required
def siem_alert_detail(aid):
    db = get_db()
    a = db.execute(
        "SELECT a.*, u.display_name AS owner_name, ast.hostname AS asset_hostname, "
        "ast.ip AS asset_ip, e.name AS engagement_name "
        "FROM siem_alert a LEFT JOIN users u ON u.id=a.owner_user_id "
        "LEFT JOIN assets ast ON ast.id=a.asset_id "
        "LEFT JOIN engagement e ON e.id=a.engagement_id WHERE a.id=?", (aid,)).fetchone()
    if not a:
        abort(404)
    events = [dict(r) for r in db.execute(
        "SELECT e.* FROM siem_event e JOIN siem_alert_event ae ON ae.event_id=e.id "
        "WHERE ae.alert_id=? ORDER BY e.id DESC LIMIT 200", (aid,))]
    attempts, most_recent, totals = _alert_attempts(events)
    actions = db.execute("SELECT * FROM siem_alert_action WHERE alert_id=? ORDER BY id", (aid,)).fetchall()
    done_kinds = {r["kind"] for r in actions}
    timeline = db.execute("SELECT * FROM siem_alert_log WHERE alert_id=? ORDER BY id", (aid,)).fetchall()
    users = db.execute(
        "SELECT id, display_name, username FROM users WHERE active=1 ORDER BY display_name").fetchall()
    engagements = db.execute("SELECT id, name, status FROM engagement ORDER BY id DESC").fetchall()
    return render_template(
        "siem_alert_detail.html", a=dict(a), events=events, users=users,
        attempts=attempts, most_recent=most_recent, totals=totals,
        actions=actions, done_kinds=done_kinds, timeline=timeline,
        response_actions=siem.RESPONSE_ACTIONS, statuses=siem.ALERT_STATUSES,
        open_statuses=siem.ALERT_OPEN, engagements=engagements,
        rule_labels=siem.RULE_LABELS, mitre_url="https://attack.mitre.org/techniques/",
        can_manage=auth.can_import_or_scan(auth.current_user(db)))


@app.route("/siem/alert/<int:aid>/action", methods=["POST"])
@auth.role_required("admin", "editor")
def siem_alert_action(aid):
    db = get_db()
    me = auth.current_user(db)
    a = db.execute("SELECT * FROM siem_alert WHERE id=?", (aid,)).fetchone()
    if not a:
        abort(404)
    act = request.form.get("action", "")
    who = me["display_name"] or me["username"]
    nowiso = datetime.now().isoformat(timespec="seconds")
    if act == "status":
        st = request.form.get("status", "")
        if st not in siem.ALERT_STATUSES:
            flash("Unknown status.")
            return redirect(url_for("siem_alert_detail", aid=aid))
        # Closing needs a resolution note; a false positive needs a reason.
        if st == "Resolved":
            note = (request.form.get("resolution", "") or "").strip()
            if not note:
                flash("Add a resolution note before resolving the alert.")
                return redirect(url_for("siem_alert_detail", aid=aid) + "#respond")
            db.execute("UPDATE siem_alert SET status=?, resolution=?, closed_by=?, closed_at=? WHERE id=?",
                       (st, note[:4000], me["username"], nowiso, aid))
            _siem_log(db, aid, "status", f"Resolved: {note[:200]}", who)
        elif st == "False positive":
            reason = (request.form.get("fp_reason", "") or "").strip()
            if not reason:
                flash("Give a reason before marking it a false positive.")
                return redirect(url_for("siem_alert_detail", aid=aid) + "#respond")
            db.execute("UPDATE siem_alert SET status=?, fp_reason=?, closed_by=?, closed_at=? WHERE id=?",
                       (st, reason[:4000], me["username"], nowiso, aid))
            _siem_log(db, aid, "status", f"Marked false positive: {reason[:200]}", who)
        else:
            db.execute("UPDATE siem_alert SET status=?, closed_by=NULL, closed_at=NULL WHERE id=?",
                       (st, aid))
            _siem_log(db, aid, "status", f"Status set to {st}", who)
        auth.log_activity(db, me["id"], None, "siem", f"alert #{aid} set to {st}")
    elif act == "assign":
        uid = request.form.get("owner_user_id") or ""
        uid = int(uid) if uid.isdigit() else None
        db.execute("UPDATE siem_alert SET owner_user_id=? WHERE id=?", (uid, aid))
        if uid and uid != me["id"]:
            try:
                notifications.create(db, uid, "SIEM alert assigned to you",
                                     a["title"], url_for("siem_alert_detail", aid=aid), "siem")
            except Exception:
                pass
        target = db.execute("SELECT display_name FROM users WHERE id=?", (uid,)).fetchone() if uid else None
        _siem_log(db, aid, "assign", f"Owner set to {target['display_name'] if target else 'unassigned'}", who)
        auth.log_activity(db, me["id"], None, "siem", f"alert #{aid} reassigned")
    elif act == "note":
        note = (request.form.get("notes", "") or "").strip()[:4000]
        db.execute("UPDATE siem_alert SET notes=? WHERE id=?", (note, aid))
        _siem_log(db, aid, "note", "Notes updated", who)
    elif act == "respond":
        kind = request.form.get("kind", "")
        if kind not in siem.RESPONSE_ACTION_LABELS:
            flash("Choose a response action.")
            return redirect(url_for("siem_alert_detail", aid=aid) + "#respond")
        note = (request.form.get("note", "") or "").strip()[:1000]
        db.execute("INSERT INTO siem_alert_action(alert_id, kind, note, done_by, done_at) "
                   "VALUES (?,?,?,?,?)", (aid, kind, note, who, nowiso))
        _siem_log(db, aid, "action", f"{siem.RESPONSE_ACTION_LABELS[kind]}"
                  + (f": {note}" if note else ""), who)
        auth.log_activity(db, me["id"], None, "siem", f"alert #{aid}: {kind}")
    elif act == "engagement":
        eid = request.form.get("engagement_id") or ""
        eid = int(eid) if eid.isdigit() else None
        db.execute("UPDATE siem_alert SET engagement_id=? WHERE id=?", (eid, aid))
        _siem_log(db, aid, "link", "Linked to an engagement" if eid else "Unlinked from engagement", who)
    db.commit()
    flash("Alert updated.")
    return redirect(url_for("siem_alert_detail", aid=aid))


@app.route("/siem/alert/<int:aid>/finding", methods=["POST"])
@auth.role_required("admin", "editor")
def siem_alert_to_finding(aid):
    """Turn an alert into a finding, pre-filled in the five-part format with the
    alert's evidence attached."""
    db = get_db()
    me = auth.current_user(db)
    a = db.execute("SELECT * FROM siem_alert WHERE id=?", (aid,)).fetchone()
    if not a:
        abort(404)
    host = a["source_host"] or a["source_ip"] or a["dest"] or "unknown"
    events = db.execute(
        "SELECT e.* FROM siem_event e JOIN siem_alert_event ae ON ae.event_id=e.id "
        "WHERE ae.alert_id=? ORDER BY e.id DESC LIMIT 50", (aid,)).fetchall()
    ev_lines = "\n".join(
        f"{(e['ts'] or e['received_at'] or '')[:19]}  {e['source_host'] or e['source_ip'] or '-'}  "
        f"{e['action'] or '-'}  {e['message'] or ''}".strip() for e in events)
    evidence = (f"SIEM alert: {a['title']}\n{a['description'] or ''}\n"
                f"Seen {a['count']} time(s) between {a['first_seen']} and {a['last_seen']}.\n"
                f"Source {a['source_ip'] or a['source_host'] or '-'}"
                + (f", destination {a['dest']}" if a["dest"] else "")
                + (f"\nMITRE ATT&CK: {a['mitre']}" if a["mitre"] else "")
                + (f"\n\nEvents:\n{ev_lines}" if ev_lines else ""))
    now = datetime.now().isoformat(timespec="seconds")
    db.execute(
        "INSERT INTO findings(ip_hostname, vulnerability, synopsis, evidence_observed, "
        "reported_risk, remediation_status, engagement_id, source_tool, detection_date, "
        "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (host, a["title"], a["description"] or "", evidence,
         a["severity"], "Pending", a["engagement_id"], "SIEM alert",
         date.today().isoformat(), now, now))
    fid = db.execute("SELECT last_insert_rowid()").fetchone()[0]
    _siem_log(db, aid, "finding", f"Created finding #{fid}", me["display_name"] or me["username"])
    db.commit()
    auth.log_activity(db, me["id"], fid, "created", f"from SIEM alert #{aid}")
    flash("Finding created from the alert. Fill in the impact, recommendation and limitation.")
    return redirect(url_for("finding_edit", fid=fid))


EVENT_TRIAGE = ["New", "Reviewed", "Noise", "Escalated"]


def _siem_events_filter(args):
    """Build the WHERE clause and params shared by the events list and the bulk
    triage action, so the two always agree on which events a filter covers."""
    where, params = [], []
    et = args.get("type", "")
    sev = args.get("severity", "")
    tri = args.get("triage", "")
    q = (args.get("q", "") or "").strip()
    if et in siem.EVENT_TYPES:
        where.append("event_type=?")
        params.append(et)
    if sev in siem.SEVERITIES:
        where.append("severity=?")
        params.append(sev)
    if tri in EVENT_TRIAGE:
        where.append("triage=?")
        params.append(tri)
    if q:
        where.append("(message LIKE ? OR source_host LIKE ? OR source_ip LIKE ? "
                     "OR username LIKE ? OR dest LIKE ?)")
        params += [f"%{q}%"] * 5
    return where, params


def _event_set_triage(db, eid, state, reason, who, auto=0):
    db.execute("UPDATE siem_event SET triage=?, triage_reason=?, triage_by=?, triage_at=?, auto=? "
               "WHERE id=?", (state, reason, who, datetime.now().isoformat(timespec="seconds"),
                              1 if auto else 0, eid))


def _siem_auto_triage(db):
    """Mark plainly routine, low-severity events as noise so the analyst sees a
    shorter list. Only touches events still New, never High or Critical, and
    never an event that raised an alert. Every mark is reversible and records the
    rule and reason. Returns how many it marked."""
    rows = db.execute(
        "SELECT * FROM siem_event WHERE triage='New' "
        "AND severity NOT IN ('High','Critical') "
        "AND id NOT IN (SELECT event_id FROM siem_alert_event)").fetchall()
    n = 0
    for ev in rows:
        hit = siem.noise_rule(dict(ev))
        if hit:
            _event_set_triage(db, ev["id"], "Noise", f"Auto: {hit[1]}", f"auto:{hit[0]}", auto=1)
            n += 1
    if n:
        db.commit()
    return n


@app.route("/siem/events")
@auth.login_required
def siem_events():
    db = get_db()
    where, params = _siem_events_filter(request.args)
    sql = "SELECT * FROM siem_event"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC LIMIT 300"
    events = [dict(r) for r in db.execute(sql, params)]
    total = db.execute("SELECT COUNT(*) FROM siem_event").fetchone()[0]
    counts = {r[0]: r[1] for r in
              db.execute("SELECT triage, COUNT(*) FROM siem_event GROUP BY triage")}
    auto_noise = db.execute(
        "SELECT COUNT(*) FROM siem_event WHERE auto=1 AND triage='Noise'").fetchone()[0]
    auto_reasons = db.execute(
        "SELECT triage_reason, COUNT(*) n FROM siem_event WHERE auto=1 AND triage='Noise' "
        "GROUP BY triage_reason ORDER BY n DESC").fetchall()
    return render_template(
        "siem_events.html", events=events, total=total,
        et=request.args.get("type", ""), sev=request.args.get("severity", ""),
        q=(request.args.get("q", "") or "").strip(), tri=request.args.get("triage", ""),
        triage_states=EVENT_TRIAGE, triage_counts=counts,
        auto_noise_count=auto_noise, auto_reasons=auto_reasons,
        event_types=siem.EVENT_TYPES, severities=siem.SEVERITIES,
        can_manage=auth.can_import_or_scan(auth.current_user(db)))


@app.route("/siem/event/<int:eid>/triage", methods=["POST"])
@auth.role_required("admin", "editor")
def siem_event_triage(eid):
    db = get_db()
    me = auth.current_user(db)
    ev = db.execute("SELECT * FROM siem_event WHERE id=?", (eid,)).fetchone()
    if not ev:
        abort(404)
    state = request.form.get("state", "").strip()
    note = request.form.get("note", "").strip()
    if state not in EVENT_TRIAGE:
        flash("Unknown triage action.")
        return redirect(request.referrer or url_for("siem_events"))
    who = f"user:{me['id']}"
    if state == "Escalated":
        _siem_raise_alert(db, "manual_flag", ev["message"] or "Flagged event",
                          ev["severity"] or "Medium", ev["source_host"], ev["dest"], eid,
                          source_ip=ev["source_ip"] or "")
        _event_set_triage(db, eid, "Escalated", note or "Flagged as an alert by an analyst", who)
    elif state == "New":
        _event_set_triage(db, eid, "New", "", who)
    else:
        _event_set_triage(db, eid, state, note or f"Marked {state} by an analyst", who)
    db.commit()
    auth.log_activity(db, me["id"], None, "siem", f"event {eid} marked {state}")
    return redirect(request.referrer or url_for("siem_events"))


@app.route("/siem/events/triage-bulk", methods=["POST"])
@auth.role_required("admin", "editor")
def siem_events_triage_bulk():
    db = get_db()
    me = auth.current_user(db)
    state = request.form.get("state", "").strip()
    if state not in ("Reviewed", "Noise", "New"):
        flash("Pick a triage action to apply.")
        return redirect(url_for("siem_events"))
    where, params = _siem_events_filter(request.form)
    where.append("triage != 'Escalated'")  # never silently undo an escalation
    sql = "SELECT id FROM siem_event WHERE " + " AND ".join(where)
    ids = [r[0] for r in db.execute(sql, params)]
    who = f"user:{me['id']}"
    reason = "" if state == "New" else f"Bulk marked {state} by an analyst"
    for eid in ids:
        _event_set_triage(db, eid, state, reason, who)
    db.commit()
    auth.log_activity(db, me["id"], None, "siem", f"bulk marked {len(ids)} events {state}")
    flash(f"{len(ids)} event(s) marked {state}.")
    keep = {k: request.form.get(k, "") for k in ("q", "type", "severity", "triage")}
    return redirect(url_for("siem_events", **{k: v for k, v in keep.items() if v}))


@app.route("/siem/import", methods=["POST"])
@auth.role_required("admin", "editor")
def siem_import():
    db = get_db()
    me = auth.current_user(db)
    f = request.files.get("file")
    if not f or not f.filename:
        flash("Choose a log, JSON or CSV file to import.")
        return redirect(url_for("siem_events"))
    blob = f.read(8 * 1024 * 1024 + 1)
    if len(blob) > 8 * 1024 * 1024:
        flash("That file is too large to import here (max 8 MB).")
        return redirect(url_for("siem_events"))
    text = blob.decode("utf-8", "replace")
    approved = _siem_approved_set(db)
    if f.filename.lower().endswith(".csv"):
        events = siem.rows_from_csv(text)
    else:
        events = [siem.normalise(ln, ingest_method="import")
                  for ln in text.splitlines() if ln.strip()]
    if not events:
        flash("No events found in that file.")
        return redirect(url_for("siem_events"))
    before = db.execute("SELECT COUNT(*) FROM siem_alert").fetchone()[0]
    before_noise = db.execute("SELECT COUNT(*) FROM siem_event WHERE auto=1").fetchone()[0]
    n_ev, _ = _siem_store_events(db, events, approved)
    # Correlate the batch we just imported right away, so windowed rules such as
    # a burst of failed logins raise their alert now instead of on the next
    # background tick, and routine events get auto-marked as noise straight away.
    # This matches how live ingestion gets correlated.
    _siem_tick()
    raised = max(0, db.execute("SELECT COUNT(*) FROM siem_alert").fetchone()[0] - before)
    noise_n = max(0, db.execute("SELECT COUNT(*) FROM siem_event WHERE auto=1").fetchone()[0] - before_noise)
    auth.log_activity(db, me["id"], None, "siem",
                      f"imported {n_ev} events from {f.filename}")
    msg = f"Imported {n_ev} event(s). {raised} alert(s) raised."
    if noise_n:
        msg += f" {noise_n} routine event(s) auto-marked as noise (reversible)."
    flash(msg)
    return redirect(url_for("siem_events"))


@app.route("/settings/delivery", methods=["POST"])
@auth.role_required("admin")
def settings_delivery():
    db = get_db()
    me = auth.current_user(db)
    set_setting(db, "smtp_host", (request.form.get("smtp_host", "") or "").strip()[:200])
    set_setting(db, "smtp_port", str(_safe_port(request.form.get("smtp_port", "587"), default=587)))
    set_setting(db, "smtp_user", (request.form.get("smtp_user", "") or "").strip()[:200])
    set_setting(db, "smtp_from", (request.form.get("smtp_from", "") or "").strip()[:200])
    set_setting(db, "smtp_from_name", (request.form.get("smtp_from_name", "") or "").strip()[:120])
    set_setting(db, "smtp_starttls", "1" if request.form.get("smtp_starttls") else "0")
    # Password: a blank field leaves the stored one untouched; "clear" removes it.
    if request.form.get("clear_pass"):
        set_setting(db, "smtp_pass_enc", "")
    else:
        pw = request.form.get("smtp_pass", "")
        if pw:
            set_setting(db, "smtp_pass_enc", _mail_encrypt(pw))
    db.commit()
    auth.log_activity(db, me["id"], None, "settings", "updated mail server settings")
    flash("Mail server settings saved. Send a test to check they work.")
    return redirect(url_for("settings_page", section="delivery"))


@app.route("/settings/delivery/test", methods=["POST"])
@auth.role_required("admin")
def settings_delivery_test():
    db = get_db()
    me = auth.current_user(db)
    to = (request.form.get("to", "") or (me["email"] or "")).strip()
    if not to:
        flash("Enter an address to send the test to.")
        return redirect(url_for("settings_page", section="delivery"))
    cfg = _db_smtp_config(db)
    if not (cfg["host"] and cfg["from_addr"]):
        flash("Set the mail server first, then send a test.")
        return redirect(url_for("settings_page", section="delivery"))
    prov = delivery.EmailProvider(config=cfg)
    ok, err = prov.send(
        to, "Argus test email",
        "This is a test from Argus. If you received this, your mail server is "
        "set up correctly and phishing-awareness campaigns can send.")
    auth.log_activity(db, me["id"], None, "settings",
                      f"sent a test email to {to} ({'ok' if ok else 'failed'})")
    flash(f"Test email sent to {to}." if ok else f"Test failed: {err}")
    return redirect(url_for("settings_page", section="delivery"))


@app.route("/settings/siem", methods=["POST"])
@auth.role_required("admin")
def settings_siem():
    db = get_db()
    me = auth.current_user(db)
    set_setting(db, "siem_enabled", "1" if request.form.get("siem_enabled") else "0")
    set_setting(db, "siem_host", (request.form.get("siem_host", "0.0.0.0") or "0.0.0.0").strip())
    set_setting(db, "siem_port", str(_safe_port(request.form.get("siem_port", "5514"), default=5514)))
    set_setting(db, "siem_retention_days", str(_safe_port(request.form.get("siem_retention_days", "30"), default=30)))
    set_setting(db, "siem_threshold", str(_safe_port(request.form.get("siem_threshold", "5"), default=5)))
    set_setting(db, "siem_window_min", str(_safe_port(request.form.get("siem_window_min", "10"), default=10)))
    set_setting(db, "siem_approved_dests", (request.form.get("siem_approved_dests", "") or "").strip()[:4000])
    set_setting(db, "siem_indicators", (request.form.get("siem_indicators", "") or "").strip()[:8000])
    level = request.form.get("siem_notify_level", "high")
    set_setting(db, "siem_notify_level", level if level in ("off", "high", "all") else "high")
    db.commit()
    _ensure_syslog_listener(db)
    auth.log_activity(db, me["id"], None, "settings", "updated SIEM settings")
    flash("SIEM settings saved.")
    return redirect(url_for("settings_page", section="siem"))


@app.route("/settings/siem/key", methods=["POST"])
@auth.role_required("admin")
def settings_siem_key():
    db = get_db()
    me = auth.current_user(db)
    set_setting(db, "siem_ingest_key", _secrets.token_urlsafe(24))
    db.commit()
    auth.log_activity(db, me["id"], None, "settings", "rotated the SIEM ingest key")
    flash("New ingest key generated.")
    return redirect(url_for("settings_page", section="siem"))


@app.route("/siem/rules")
@auth.role_required("admin", "editor")
def siem_rules():
    db = get_db()
    rules = _siem_custom_rules(db, enabled_only=False)
    return render_template(
        "siem_rules.html", rules=rules, fields=siem.CUSTOM_FIELDS,
        ops=siem.CUSTOM_OPS, severities=siem.SEVERITIES, builtin=siem.RULE_LABELS)


@app.route("/siem/rules/add", methods=["POST"])
@auth.role_required("admin", "editor")
def siem_rules_add():
    db = get_db()
    me = auth.current_user(db)
    name = (request.form.get("name", "") or "").strip()[:160]
    field = request.form.get("field", "")
    op = request.form.get("op", "contains")
    value = (request.form.get("value", "") or "").strip()[:200]
    sev = siem.clamp_severity(request.form.get("severity"), "Medium")
    mc = _safe_port(request.form.get("min_count", "1"), default=1)
    win = _safe_port(request.form.get("window_min", "10"), default=10)
    if field not in siem.CUSTOM_FIELDS or op not in siem.CUSTOM_OPS or not value or not name:
        flash("Give the rule a name, a field, a match type and a value.")
        return redirect(url_for("siem_rules"))
    db.execute(
        "INSERT INTO siem_rule(name, enabled, field, op, value, min_count, "
        "window_min, severity, created_by, created_at) VALUES (?,1,?,?,?,?,?,?,?,?)",
        (name, field, op, value, mc, win, sev, me["username"],
         datetime.now().isoformat(timespec="seconds")))
    db.commit()
    auth.log_activity(db, me["id"], None, "siem", f"added detection rule '{name}'")
    flash("Rule added. It applies to new events from now on.")
    return redirect(url_for("siem_rules"))


@app.route("/siem/rules/<int:rid>/toggle", methods=["POST"])
@auth.role_required("admin", "editor")
def siem_rules_toggle(rid):
    db = get_db()
    db.execute("UPDATE siem_rule SET enabled=1-enabled WHERE id=?", (rid,))
    db.commit()
    return redirect(url_for("siem_rules"))


@app.route("/siem/rules/<int:rid>/delete", methods=["POST"])
@auth.role_required("admin", "editor")
def siem_rules_delete(rid):
    db = get_db()
    me = auth.current_user(db)
    db.execute("DELETE FROM siem_rule WHERE id=?", (rid,))
    db.commit()
    auth.log_activity(db, me["id"], None, "siem", f"deleted detection rule #{rid}")
    flash("Rule deleted.")
    return redirect(url_for("siem_rules"))


def _siem_dashboard_metrics(db):
    def rows(q, *p):
        return [dict(r) for r in db.execute(q, p)]

    def scalar(q, *p):
        return db.execute(q, p).fetchone()[0]

    since24 = (datetime.now() - timedelta(hours=24)).isoformat(timespec="seconds")
    sev_order = {s: i for i, s in enumerate(siem.SEVERITIES)}
    by_sev = rows("SELECT severity, COUNT(*) n FROM siem_event GROUP BY severity")
    by_sev.sort(key=lambda d: sev_order.get(d["severity"], 99))
    open_by_sev = rows("SELECT severity, COUNT(*) n FROM siem_alert "
                       "WHERE status IN ('New','Investigating','Contained') GROUP BY severity")
    open_by_sev.sort(key=lambda d: sev_order.get(d["severity"], 99))
    vol = {r["hr"]: r["n"] for r in db.execute(
        "SELECT substr(received_at,1,13) hr, COUNT(*) n FROM siem_event "
        "WHERE received_at>=? GROUP BY hr", (since24,))}
    now = datetime.now().replace(minute=0, second=0, microsecond=0)
    buckets = []
    for i in range(23, -1, -1):
        h = now - timedelta(hours=i)
        buckets.append({"label": h.strftime("%H"), "n": vol.get(h.isoformat(timespec="hours")[:13], 0)})
    return dict(
        total=scalar("SELECT COUNT(*) FROM siem_event"),
        last24=scalar("SELECT COUNT(*) FROM siem_event WHERE received_at>=?", since24),
        open=scalar("SELECT COUNT(*) FROM siem_alert WHERE status IN ('New','Investigating','Contained')"),
        urgent=scalar("SELECT COUNT(*) FROM siem_alert WHERE status IN ('New','Investigating','Contained') "
                      "AND severity IN ('Critical','High')"),
        by_sev=by_sev, open_by_sev=open_by_sev,
        by_type=rows("SELECT event_type, COUNT(*) n FROM siem_event GROUP BY event_type ORDER BY n DESC"),
        top_src=rows("SELECT source_host, COUNT(*) n FROM siem_event WHERE source_host!='' "
                     "GROUP BY source_host ORDER BY n DESC LIMIT 8"),
        top_dst=rows("SELECT dest, COUNT(*) n FROM siem_event WHERE dest!='' "
                     "GROUP BY dest ORDER BY n DESC LIMIT 8"),
        buckets=buckets, maxv=max([b["n"] for b in buckets] + [1]))


@app.route("/siem/dashboard")
@auth.login_required
def siem_dashboard():
    db = get_db()
    return render_template("siem_dashboard.html", m=_siem_dashboard_metrics(db))


# ---------------------------------------------------------------------------
if __name__ == "__main__":
    setup_needed = init_db()
    _ensure_send_worker()   # resume scheduled / interrupted send jobs
    _ensure_scan_scheduler()  # recurring network-only scans
    _ensure_syslog_listener()  # SIEM syslog receiver, if enabled in Settings
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--debug", action="store_true")
    args = ap.parse_args()
    if setup_needed:
        print("\n" + "=" * 64)
        print("  FIRST RUN, no accounts exist yet.")
        print(f"  Open  http://{args.host}:{args.port}/  in your browser and")
        print("  create your administrator account to get started.")
        print("  After that, add your team under 'Users', each teammate sets")
        print("  their own password at first sign-in.")
        print("=" * 64 + "\n")
    print(f"Argus running at http://{args.host}:{args.port}  (DB: {DB_PATH})")
    app.run(host=args.host, port=args.port, debug=args.debug)
