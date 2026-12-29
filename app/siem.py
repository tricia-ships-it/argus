"""
siem.py, log normalisation and detection for the Argus SIEM.

Pure logic: no Flask, no database. Every way logs get into Argus (the syslog
listener, the HTTP ingest endpoint, a file or CSV import, the host forwarder)
funnels its raw data through normalise() to produce one common event shape.
A small rule engine then turns the noteworthy events into alerts.

This is fully defensive. It reads and classifies logs. It never touches or acts
on a host. That keeps the SIEM inside the same assessment-only boundary as the
rest of Argus.

Common event shape (strings unless noted):
  ts            ISO-8601 event time, best effort, falls back to now
  source_host   host the event came from
  source_ip     IP the event came from (may be "")
  username      account named in the event (may be "")
  dest          destination host, IP or domain the event refers to (may be "")
  action        allowed / denied / success / failure / ... (may be "")
  severity      one of SEVERITIES
  event_type    coarse class: auth_failure, auth_success, connection, dns,
                malware, service_stop, generic
  message       short human-readable text
  raw           the original line or record
"""
import json
import re
import csv
import io
from collections import Counter
from datetime import datetime

SEVERITIES = ["Info", "Low", "Medium", "High", "Critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

EVENT_TYPES = ["auth_failure", "auth_success", "connection", "dns",
               "malware", "service_stop", "generic"]

# syslog PRI severity (the low 3 bits of the priority) mapped to our bands
_SYSLOG_SEV = {0: "Critical", 1: "Critical", 2: "Critical", 3: "High",
               4: "Medium", 5: "Low", 6: "Info", 7: "Info"}

_FAIL_RE = re.compile(
    r"\b(fail(ed|ure)?|invalid|denied|unauthori[sz]ed|incorrect|"
    r"bad password|authentication failure|access denied|login failed)\b", re.I)
_SUCCESS_RE = re.compile(
    r"\b(accepted|success(ful)?|logged in|session opened|login succeeded|"
    r"authentication succeeded)\b", re.I)
_MALWARE_RE = re.compile(
    r"\b(malware|ransomware|troj(an)?|virus|worm|c2|beacon|"
    r"cobalt ?strike|known bad|blocklist|blacklist)\b", re.I)
_DNS_RE = re.compile(r"\b(dns|named|resolver?|query for|a\?|aaaa\?)\b", re.I)
_CONN_RE = re.compile(
    r"\b(connection|connect|session|traffic|flow|accepted|allowed|"
    r"denied|dropped|blocked)\b", re.I)
_SERVICESTOP_RE = re.compile(
    r"\b(service stopped|stopped reporting|heartbeat (lost|stopped|missed)|"
    r"went (quiet|offline|dark)|shutting down|agent offline|no signal)\b", re.I)

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
# tokens worth matching against an indicator list: IPs, domains, hashes
_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:\-]{3,}")
_USER_RE = re.compile(
    r"(?:\buser(?:name)?|\baccount|\bfor user|\blogon)\s*[=:]?\s*"
    r"['\"]?([A-Za-z0-9._\\\-]{2,64})", re.I)
_KV_RE = re.compile(r"(\w[\w.\-]*)=(\"[^\"]*\"|'[^']*'|\S+)")
# RFC3164: <PRI>Mon dd hh:mm:ss host app[pid]: message
_SYSLOG3164_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>"
    r"(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<rest>.*)$")
# RFC5424: <PRI>1 timestamp host app pid msgid [sd] message
_SYSLOG5424_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>\d\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+"
    r"(?P<pid>\S+)\s+(?P<msgid>\S+)\s+(?P<rest>.*)$")

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def clamp_severity(s, default="Info"):
    """Map many severity spellings onto our five bands."""
    if s is None or s == "":
        return default
    s = str(s).strip().title()
    aliases = {
        "Warn": "Medium", "Warning": "Medium", "Err": "High", "Error": "High",
        "Crit": "Critical", "Emergency": "Critical", "Emerg": "Critical",
        "Alert": "Critical", "Fatal": "Critical", "Notice": "Low",
        "Debug": "Info", "Trace": "Info", "Informational": "Info", "Information": "Info",
        "Medium ": "Medium", "Moderate": "Medium",
    }
    s = aliases.get(s, s)
    return s if s in SEVERITIES else default


def _now_iso():
    return datetime.now().isoformat(timespec="seconds")


def classify(message, action=""):
    """Decide a coarse event_type from the text."""
    t = f"{message} {action}".strip()
    if not t:
        return "generic"
    if _MALWARE_RE.search(t):
        return "malware"
    if _SERVICESTOP_RE.search(t):
        return "service_stop"
    if _FAIL_RE.search(t) and re.search(r"\b(login|logon|auth|password|ssh|user|session|sign)\b", t, re.I):
        return "auth_failure"
    if _SUCCESS_RE.search(t) and re.search(r"\b(login|logon|auth|session|sign)\b", t, re.I):
        return "auth_success"
    if _DNS_RE.search(t):
        return "dns"
    if _CONN_RE.search(t):
        return "connection"
    return "generic"


# ---------------------------------------------------------------------------
# parsing raw lines
# ---------------------------------------------------------------------------
def _parse_syslog(line):
    """Return a dict for a syslog line, or None if it is not syslog."""
    m = _SYSLOG5424_RE.match(line)
    if m:
        pri = int(m.group("pri"))
        return {"severity": _SYSLOG_SEV.get(pri & 7, "Info"),
                "source_host": m.group("host"),
                "ts": _iso_or_now(m.group("ts")),
                "message": m.group("rest").strip(), "app": m.group("app")}
    m = _SYSLOG3164_RE.match(line)
    if m:
        pri = int(m.group("pri"))
        try:
            dt = datetime.now().replace(
                month=_MONTHS.get(m.group("mon"), datetime.now().month),
                day=int(m.group("day")),
                hour=int(m.group("time")[0:2]), minute=int(m.group("time")[3:5]),
                second=int(m.group("time")[6:8]), microsecond=0)
            ts = dt.isoformat(timespec="seconds")
        except ValueError:
            ts = _now_iso()
        return {"severity": _SYSLOG_SEV.get(pri & 7, "Info"),
                "source_host": m.group("host"), "ts": ts,
                "message": m.group("rest").strip()}
    return None


def _iso_or_now(s):
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).isoformat(timespec="seconds")
    except (ValueError, AttributeError):
        return _now_iso()


def _parse_kv(line):
    """Pull key=value pairs out of a line, if there are at least two."""
    pairs = _KV_RE.findall(line)
    if len(pairs) < 2:
        return None
    d = {}
    for k, v in pairs:
        d[k.lower()] = v.strip("'\"")
    return d


def parse_line(line):
    """Best-effort structure for one raw log line. Always returns a dict."""
    line = (line or "").strip()
    if not line:
        return {"message": "", "raw": line}
    if line[0] in "{[":
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                obj["raw"] = line
                return obj
        except ValueError:
            pass
    sl = _parse_syslog(line)
    if sl:
        inner = _parse_kv(sl.get("message", ""))
        if inner:
            sl.update({k: v for k, v in inner.items() if k not in sl})
        sl["raw"] = line
        return sl
    kv = _parse_kv(line)
    if kv:
        kv["raw"] = line
        return kv
    return {"message": line, "raw": line}


# ---------------------------------------------------------------------------
# normalisation to the common event shape
# ---------------------------------------------------------------------------
_FIELD_ALIASES = {
    "source_host": ["source_host", "host", "hostname", "source", "src_host",
                    "computer", "device", "machine", "sender"],
    "source_ip": ["source_ip", "src_ip", "src", "ip", "client_ip", "remote_ip",
                  "srcip", "clientip"],
    "username": ["username", "user", "account", "usr", "user_name", "logon",
                 "subject", "sam_account"],
    "dest": ["dest", "destination", "dst", "dst_host", "target", "dest_host",
             "remote_host", "url", "domain", "query", "dstip", "dst_ip"],
    "action": ["action", "result", "outcome", "status", "disposition", "verdict"],
    "severity": ["severity", "level", "sev", "priority", "loglevel", "pri"],
    "ts": ["ts", "time", "timestamp", "@timestamp", "datetime", "date", "eventtime"],
    "message": ["message", "msg", "text", "description", "detail", "summary", "event"],
    "event_type": ["event_type", "type", "category", "eventtype", "class"],
}


def _first(d, keys):
    for k in keys:
        if k in d and d[k] not in (None, ""):
            return str(d[k])
    return ""


def normalise(record, source_ip="", ingest_method=""):
    """Turn a raw line (str) or an already-structured record (dict) into one
    common event. source_ip is the network peer, used when the record omits it."""
    if isinstance(record, str):
        raw = record
        d = parse_line(record)
    elif isinstance(record, dict):
        d = dict(record)
        raw = d.get("raw") or json.dumps(record, default=str)
    else:
        raw = str(record)
        d = {"message": raw}

    low = {str(k).lower(): v for k, v in d.items()}
    msg = _first(low, _FIELD_ALIASES["message"]) or (raw if isinstance(record, str) else "")
    action = _first(low, _FIELD_ALIASES["action"])
    ev = {
        "ts": _iso_or_now(_first(low, _FIELD_ALIASES["ts"])) if _first(low, _FIELD_ALIASES["ts"]) else _now_iso(),
        "source_host": _first(low, _FIELD_ALIASES["source_host"]),
        "source_ip": _first(low, _FIELD_ALIASES["source_ip"]) or source_ip,
        "username": _first(low, _FIELD_ALIASES["username"]),
        "dest": _first(low, _FIELD_ALIASES["dest"]),
        "action": action,
        "severity": clamp_severity(_first(low, _FIELD_ALIASES["severity"])),
        "event_type": (_first(low, _FIELD_ALIASES["event_type"]) or "").lower(),
        "message": msg[:1000],
        "raw": raw[:4000],
        "ingest_method": ingest_method,
    }
    # fill gaps from the free text
    if not ev["source_ip"]:
        m = _IP_RE.search(raw)
        if m:
            ev["source_ip"] = m.group(1)
    if not ev["username"]:
        m = _USER_RE.search(raw)
        if m:
            ev["username"] = m.group(1)
    if not ev["source_host"]:
        ev["source_host"] = ev["source_ip"] or "unknown"
    if ev["event_type"] not in EVENT_TYPES:
        ev["event_type"] = classify(ev["message"], action)
    # a failure action nudges the type even when wording is terse
    if ev["event_type"] == "generic" and action and _FAIL_RE.search(action):
        ev["event_type"] = "auth_failure" if re.search(r"log|auth|sign|user", raw, re.I) else "connection"
    return ev


def rows_from_csv(text, mapping=None):
    """Parse CSV text into events. mapping is an optional {our_field: csv_column}.
    Without a mapping, column names are matched against the known aliases."""
    events = []
    reader = csv.DictReader(io.StringIO(text))
    cols = [c for c in (reader.fieldnames or [])]
    if mapping:
        resolved = {ours: mapping[ours] for ours in mapping if mapping[ours] in cols}
    else:
        resolved = {}
        lowcols = {c.lower().strip(): c for c in cols}
        for ours, aliases in _FIELD_ALIASES.items():
            for a in aliases:
                if a in lowcols:
                    resolved[ours] = lowcols[a]
                    break
    for row in reader:
        rec = {}
        for ours, col in resolved.items():
            rec[ours] = row.get(col, "")
        if not rec.get("message"):
            rec["message"] = " ".join(f"{k}={v}" for k, v in row.items() if v)
        rec["raw"] = json.dumps(row, default=str)
        events.append(normalise(rec, ingest_method="import"))
    return events


# ---------------------------------------------------------------------------
# detection
# ---------------------------------------------------------------------------
def _dest_approved(dest, approved):
    """True when dest equals, or is a sub-domain of, something approved."""
    d = dest.lower().strip().rstrip(".")
    for a in approved:
        a = a.lower().strip().rstrip(".")
        if not a:
            continue
        if d == a or d.endswith("." + a):
            return True
    return False


def extract_cves(text):
    """CVE ids mentioned in some text, upper-cased, de-duplicated."""
    return {m.group(0).upper() for m in _CVE_RE.finditer(text or "")}


def event_alerts(ev, approved_dests=None, kev_cves=None, indicators=None):
    """Per-event detections. Returns a list of {rule, title, severity}.

    kev_cves  : set of CVE ids known to be actively exploited (from the KEV feed)
    indicators: set of known-bad values (IPs, domains, hashes), lower-cased
    """
    out = []
    host = ev.get("source_host") or "a host"
    sev = ev.get("severity", "Info")
    et = ev.get("event_type", "generic")
    text = f"{ev.get('message','')} {ev.get('raw','')}"

    if SEV_RANK.get(sev, 0) >= SEV_RANK["High"]:
        out.append({"rule": "high_severity_event",
                    "title": f"{sev} event on {host}", "severity": sev})
    if et == "malware" or _MALWARE_RE.search(text):
        out.append({"rule": "malware_indicator",
                    "title": f"Malware indicator on {host}", "severity": "Critical"})
    if et == "service_stop":
        out.append({"rule": "service_stopped",
                    "title": f"Service or host stopped reporting on {host}",
                    "severity": "High"})
    dest = ev.get("dest", "")
    if dest and approved_dests:
        if not _dest_approved(dest, approved_dests):
            out.append({"rule": "unapproved_destination",
                        "title": f"Connection to unapproved destination {dest}",
                        "severity": "Medium"})
    # enrichment: a CVE in this event that the KEV feed lists as actively exploited
    if kev_cves:
        for cve in extract_cves(text):
            if cve in kev_cves:
                out.append({"rule": "known_exploited_cve",
                            "title": f"Actively exploited {cve} referenced on {host}",
                            "severity": "Critical"})
                break
    # enrichment: a value in this event that matches a known-bad indicator
    if indicators:
        hit = _match_indicator(ev, text, indicators)
        if hit:
            out.append({"rule": "threat_indicator",
                        "title": f"Known-bad indicator {hit} on {host}",
                        "severity": "High"})
    return out


def _match_indicator(ev, text, indicators):
    """Return the first known-bad value present in the event, or None."""
    for field in ("source_ip", "dest", "username"):
        v = (ev.get(field) or "").lower().strip()
        if v and v in indicators:
            return v
    for tok in _TOKEN_RE.findall(text.lower()):
        if tok in indicators:
            return tok
    return None


def bruteforce_alerts(events, threshold=5):
    """Window rule: many auth failures from one source become one alert.
    events: dicts carrying event_type and source_ip/source_host."""
    counts = Counter()
    for ev in events:
        if ev.get("event_type") == "auth_failure":
            key = ev.get("source_ip") or ev.get("source_host") or "unknown"
            counts[key] += 1
    out = []
    for src, n in counts.items():
        if n >= threshold:
            out.append({"rule": "failed_login_burst",
                        "title": f"{n} failed logins from {src}",
                        "severity": "High", "source": src, "count": n})
    return out


# --- user-defined rules --------------------------------------------------
# Admins can add their own rules from the UI. A rule is a condition on one
# field plus, optionally, a count within a time window (correlation). The
# matching here is pure; the windowed part is evaluated against the database.
CUSTOM_FIELDS = ["event_type", "severity", "source_host", "source_ip",
                 "username", "dest", "action", "message"]
CUSTOM_OPS = {"equals": "equals", "contains": "contains", "not_equals": "does not equal"}


def rule_matches(ev, field, op, value):
    """True when one event matches a custom rule's single condition."""
    if field not in CUSTOM_FIELDS:
        return False
    val = str(value or "").lower().strip()
    if field == "message":
        hay = f"{ev.get('message','')} {ev.get('raw','')}".lower()
    else:
        hay = str(ev.get(field, "") or "").lower()
    if op == "equals":
        return hay == val
    if op == "not_equals":
        return bool(hay) and hay != val
    return val in hay   # contains


def custom_event_alerts(ev, rules):
    """Per-event custom rules (those with no count threshold). `rules` is a list
    of dicts with id, name, field, op, value, severity, min_count."""
    out = []
    for r in rules:
        if int(r.get("min_count", 1) or 1) > 1:
            continue   # windowed rules are handled against the database
        if rule_matches(ev, r.get("field"), r.get("op"), r.get("value")):
            host = ev.get("source_host") or "a host"
            out.append({"rule": f"custom:{r['id']}",
                        "title": r.get("name") or f"Custom rule matched on {host}",
                        "severity": clamp_severity(r.get("severity"), "Medium")})
    return out


RULE_LABELS = {
    "high_severity_event": "High or critical severity event",
    "malware_indicator": "Malware or known-bad indicator",
    "service_stopped": "Service or host stopped reporting",
    "unapproved_destination": "Connection to an unapproved destination",
    "failed_login_burst": "Burst of failed logins (possible brute force)",
    "known_exploited_cve": "Actively exploited vulnerability (KEV match)",
    "threat_indicator": "Known-bad indicator (threat intel match)",
}

# A plain-language, one-line description of what each rule means and why it
# matters, shown on the alert card so an analyst does not need to know the rule.
RULE_DESCRIPTIONS = {
    "high_severity_event": "A log source reported a high or critical event. Check what happened on the host.",
    "malware_indicator": "Something on this host looks like malware or a known-bad tool. Treat the host as suspect.",
    "service_stopped": "A host or service stopped sending logs. It may be down, or logging was turned off to hide activity.",
    "unapproved_destination": "A host connected somewhere outside your approved list. It could be data leaving or command-and-control.",
    "failed_login_burst": "Many failed logins from one source in a short time. Someone may be guessing passwords.",
    "known_exploited_cve": "A vulnerability that attackers are actively exploiting in the wild was seen here. Patch it urgently.",
    "threat_indicator": "This matched an address or domain on your threat-intel list. Known-bad, worth a close look.",
}

# MITRE ATT&CK technique for each rule, where one clearly applies. Stored locally,
# no live lookups. Rules with no confident mapping are left out on purpose.
RULE_MITRE = {
    "failed_login_burst": ("T1110", "Brute Force"),
    "known_exploited_cve": ("T1190", "Exploit Public-Facing Application"),
    "unapproved_destination": ("T1071", "Application Layer Protocol"),
    "service_stopped": ("T1489", "Service Stop"),
    "malware_indicator": ("T1105", "Ingress Tool Transfer"),
}

# A starting confidence (0 to 100) per rule. Higher means the detection is less
# likely to be noise. Analysts refine it as they triage.
RULE_CONFIDENCE = {
    "known_exploited_cve": 90,
    "malware_indicator": 85,
    "threat_indicator": 80,
    "failed_login_burst": 70,
    "service_stopped": 60,
    "unapproved_destination": 50,
    "high_severity_event": 40,
}

# Alert triage lifecycle. New and Investigating and Contained are open; Resolved
# and False positive are closed. Kept as display strings so they read plainly
# everywhere.
ALERT_STATUSES = ["New", "Investigating", "Contained", "Resolved", "False positive"]
ALERT_OPEN = ["New", "Investigating", "Contained"]
ALERT_CLOSED = ["Resolved", "False positive"]

# Response actions an analyst can record. Argus only records them; it never makes
# a network change itself.
RESPONSE_ACTIONS = [
    ("block_source", "Block the source"),
    ("rate_limit", "Rate-limit or slow down the source"),
    ("update_rule", "Enable or update a protection rule"),
    ("reset_credentials", "Reset affected credentials"),
    ("isolate_asset", "Isolate the affected asset"),
    ("other", "Other action"),
]
RESPONSE_ACTION_LABELS = dict(RESPONSE_ACTIONS)


def rule_description(rule):
    if rule and rule.startswith("custom:"):
        return "A custom detection rule you defined matched this activity."
    return RULE_DESCRIPTIONS.get(rule, "")


def rule_mitre(rule):
    """Return (technique_id, technique_name) for a rule, or None."""
    return RULE_MITRE.get(rule)


def rule_confidence(rule, default=50):
    if rule and rule.startswith("custom:"):
        return default
    return RULE_CONFIDENCE.get(rule, default)


# ---------------------------------------------------------------------------
# Noise classification for automatic triage.
#
# These rules decide which events are routine enough that Argus can mark them as
# noise for the analyst, to cut the pile of events down to what matters. They are
# deliberately conservative: each only matches plainly benign, low-severity
# activity. The caller never applies them to a High or Critical event, nor to an
# event that raised an alert, and every automatic mark is reversible. So the
# worst case of a false match is a routine event sitting under Noise instead of
# New, which the analyst can reset in one click.
# ---------------------------------------------------------------------------
NOISE_RULES = [
    {"id": "routine_dns", "label": "Routine DNS resolution",
     "types": ("dns",), "pattern": None},
    {"id": "routine_auth_success", "label": "Routine successful login",
     "types": ("auth_success",), "pattern": None},
    {"id": "heartbeat", "label": "Routine heartbeat or health check",
     "types": (), "pattern": re.compile(
         r"\b(heartbeat|health[\s-]?check|keep[\s-]?alive|firmware update check|"
         r"is alive|poll(?:ed)? ok|status ok)\b", re.I)},
    {"id": "device_status", "label": "Routine device or interface status",
     "types": (), "pattern": re.compile(
         r"(changed state to (?:up|down)|link (?:up|down)|interface \S+ (?:up|down)|"
         r"replication completed|backup .*complete|setpoint within normal)", re.I)},
]
_NOISE_SEVERITIES = {"info", "information", "low", ""}


def noise_rule(event):
    """Return (id, label) of the first noise rule that matches this event, or
    None. Only low-severity events are ever considered; the caller also enforces
    this, but it is checked here too so the rule set is safe on its own."""
    sev = (event.get("severity") or "").strip().lower()
    if sev not in _NOISE_SEVERITIES:
        return None
    etype = (event.get("event_type") or "").strip().lower()
    message = event.get("message") or ""
    for rule in NOISE_RULES:
        if rule["types"] and etype in rule["types"]:
            return (rule["id"], rule["label"])
        if rule["pattern"] and rule["pattern"].search(message):
            return (rule["id"], rule["label"])
    return None


# ---------------------------------------------------------------------------
# self-test
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    # noise classification: benign low-severity events match, anything serious does not
    assert noise_rule({"event_type": "dns", "severity": "Info", "message": "query x"})[0] == "routine_dns"
    assert noise_rule({"event_type": "auth_success", "severity": "Info", "message": "ok"})[0] == "routine_auth_success"
    assert noise_rule({"event_type": "generic", "severity": "Info",
                       "message": "Camera cam-lobby-01 heartbeat received"})[0] == "heartbeat"
    assert noise_rule({"event_type": "generic", "severity": "Info",
                       "message": "Interface Gi0/3 changed state to up"})[0] == "device_status"
    # a successful login that is High (a burst success) is never noise
    assert noise_rule({"event_type": "auth_success", "severity": "High", "message": "Accepted"}) is None
    # a medium or higher event is never noise
    assert noise_rule({"event_type": "dns", "severity": "Medium", "message": "query"}) is None
    assert noise_rule({"event_type": "generic", "severity": "Info", "message": "SQL injection attempt"}) is None
    # syslog RFC3164
    e = normalise("<34>Oct 11 22:14:15 mymachine sshd[1234]: Failed password for invalid user admin from 10.0.0.9 port 4242")
    assert e["source_host"] == "mymachine", e
    assert e["event_type"] == "auth_failure", e
    assert e["source_ip"] == "10.0.0.9", e
    assert e["severity"] == "Critical", e  # PRI 34 -> sev 2

    # JSON record with explicit fields
    e = normalise('{"hostname":"BANK-SERVER-01","user":"jdoe","action":"Allowed","severity":"info","dst":"school.wareville.local","msg":"file access"}')
    assert e["source_host"] == "BANK-SERVER-01" and e["username"] == "jdoe", e
    assert e["dest"] == "school.wareville.local", e

    # key=value firewall style
    e = normalise('src_ip=192.168.1.5 dst=evil.example action=denied msg="blocked outbound"')
    assert e["source_ip"] == "192.168.1.5" and e["dest"] == "evil.example", e

    # classification
    assert classify("Failed password for user bob over ssh") == "auth_failure"
    assert classify("Accepted password for user bob session opened") == "auth_success"
    assert classify("Ransomware signature matched") == "malware"
    assert classify("controller heartbeat lost, went quiet") == "service_stop"

    # per-event detections
    hi = event_alerts({"severity": "Critical", "event_type": "generic",
                       "source_host": "web01", "message": "disk error"})
    assert any(a["rule"] == "high_severity_event" for a in hi), hi
    mal = event_alerts({"severity": "Info", "event_type": "malware",
                        "source_host": "pc1", "message": "cobalt strike beacon"})
    assert any(a["rule"] == "malware_indicator" and a["severity"] == "Critical" for a in mal), mal
    und = event_alerts({"severity": "Info", "event_type": "connection", "dest": "evil.example",
                        "message": "conn"}, approved_dests={"wareville.local", "updates.microsoft.com"})
    assert any(a["rule"] == "unapproved_destination" for a in und), und
    ok = event_alerts({"severity": "Info", "event_type": "connection", "dest": "soc.wareville.local",
                       "message": "conn"}, approved_dests={"wareville.local"})
    assert not any(a["rule"] == "unapproved_destination" for a in ok), ok

    # enrichment: KEV match on a CVE referenced in the event
    kev = event_alerts({"severity": "Info", "event_type": "generic", "source_host": "web01",
                        "message": "scanner noted CVE-2021-44228 on this host"},
                       kev_cves={"CVE-2021-44228"})
    assert any(a["rule"] == "known_exploited_cve" and a["severity"] == "Critical" for a in kev), kev
    nokev = event_alerts({"severity": "Info", "event_type": "generic", "source_host": "web01",
                         "message": "CVE-2019-0001 mentioned"}, kev_cves={"CVE-2021-44228"})
    assert not any(a["rule"] == "known_exploited_cve" for a in nokev), nokev

    # enrichment: known-bad indicator match (IP in the dest field and a hash token)
    ind = event_alerts({"severity": "Info", "event_type": "connection", "source_host": "pc9",
                        "dest": "185.0.0.7", "message": "outbound"},
                       indicators={"185.0.0.7"})
    assert any(a["rule"] == "threat_indicator" for a in ind), ind
    tok = event_alerts({"severity": "Info", "event_type": "generic", "source_host": "pc9",
                        "message": "hash d41d8cd98f00b204e9800998ecf8427e seen"},
                       indicators={"d41d8cd98f00b204e9800998ecf8427e"})
    assert any(a["rule"] == "threat_indicator" for a in tok), tok

    # custom per-event rule matching
    assert rule_matches({"dest": "payroll.local"}, "dest", "equals", "payroll.local")
    assert rule_matches({"message": "USB device inserted", "raw": ""}, "message", "contains", "usb")
    assert not rule_matches({"severity": "Low"}, "severity", "equals", "High")
    assert rule_matches({"action": "allowed"}, "action", "not_equals", "denied")
    ce = custom_event_alerts({"event_type": "dns", "dest": "payroll.local", "source_host": "h1"},
                             [{"id": 3, "name": "Payroll access", "field": "dest",
                               "op": "equals", "value": "payroll.local",
                               "severity": "Medium", "min_count": 1}])
    assert ce and ce[0]["rule"] == "custom:3" and ce[0]["severity"] == "Medium", ce
    # a windowed rule is skipped at per-event time
    assert custom_event_alerts({"event_type": "dns"},
                               [{"id": 4, "name": "x", "field": "event_type", "op": "equals",
                                 "value": "dns", "severity": "Low", "min_count": 10}]) == []

    # brute-force window rule
    evs = [{"event_type": "auth_failure", "source_ip": "10.0.0.9"} for _ in range(6)]
    evs += [{"event_type": "auth_failure", "source_ip": "10.0.0.2"}]
    bf = bruteforce_alerts(evs, threshold=5)
    assert len(bf) == 1 and bf[0]["source"] == "10.0.0.9" and bf[0]["count"] == 6, bf

    # CSV import with header auto-mapping
    csv_text = "time,host,user,action,message\n2026-12-14T08:02:00,SCHOOL-LAPTOP-03,alice,Allowed,sign-in ok\n"
    rows = rows_from_csv(csv_text)
    assert len(rows) == 1 and rows[0]["source_host"] == "SCHOOL-LAPTOP-03", rows
    assert rows[0]["username"] == "alice", rows

    # rule metadata helpers
    assert rule_mitre("failed_login_burst") == ("T1110", "Brute Force")
    assert rule_mitre("high_severity_event") is None
    assert rule_confidence("known_exploited_cve") == 90
    assert rule_confidence("custom:3") == 50
    assert "guessing passwords" in rule_description("failed_login_burst")
    assert rule_description("custom:3").startswith("A custom")
    assert set(ALERT_OPEN) | set(ALERT_CLOSED) == set(ALERT_STATUSES)
    assert "block_source" in RESPONSE_ACTION_LABELS

    print("siem self-tests passed")
