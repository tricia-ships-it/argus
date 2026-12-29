"""Rules of Engagement, scope and structured-finding logic for Argus.

Pure helpers with no Flask or database dependency, so they can be unit tested
on their own. The app layer handles storage, routing and rendering and calls
into these functions for validation and scope checks.
"""

import re
from datetime import datetime

# Engagement lifecycle. An engagement starts Planned, moves to In progress once
# the Rules of Engagement are complete, and ends Closed.
STATUSES = ["Planned", "In progress", "Closed"]

# How a critical finding should be handled during the test.
CRITICAL_HANDLING = ["Report immediately", "Include in the final report"]

# The five parts every finding should carry. The label is what the tester sees,
# the field is where it is stored on the finding row.
FIVE_PARTS = [
    ("Finding", "vulnerability"),
    ("Evidence", "evidence_observed"),
    ("Impact", "risk_statement"),
    ("Recommendation", "solution"),
    ("Limitation", "limitation"),
]


def _filled(value):
    return bool((value or "").strip())


def _get(mapping, key):
    """Read a field from a dict or a sqlite3.Row, returning None if absent."""
    if hasattr(mapping, "get"):
        return mapping.get(key)
    try:
        return mapping[key]
    except (KeyError, IndexError):
        return None


def roe_gaps(engagement, contacts, in_scope_count):
    """Return the list of things still missing before an engagement may move to
    In progress. An empty list means it is ready.

    engagement: a mapping with the RoE fields.
    contacts: the list of emergency-contact rows (any iterable).
    in_scope_count: how many in-scope assets are listed.
    """
    gaps = []
    if not _filled(_get(engagement, "approved_by")):
        gaps.append("Authorisation: who approved the test")
    if not _filled(_get(engagement, "approval_date")):
        gaps.append("Authorisation: approval date")
    if not _filled(_get(engagement, "goal")):
        gaps.append("Goal: the question the test must answer")
    if in_scope_count < 1:
        gaps.append("At least one in-scope asset")
    if not _filled(_get(engagement, "window_start")) or not _filled(_get(engagement, "window_end")):
        gaps.append("Test window: start and end date/time")
    if not _filled(_get(engagement, "stop_condition")):
        gaps.append("Stop condition")
    if not contacts or len(list(contacts)) < 1:
        gaps.append("At least one emergency contact")
    return gaps


def can_start(engagement, contacts, in_scope_count):
    """True when the Rules of Engagement are complete enough to begin testing."""
    return not roe_gaps(engagement, contacts, in_scope_count)


def finding_missing_parts(finding, has_evidence_file=False):
    """Return the labels of the five parts a finding has not filled in yet.

    An attached evidence file counts as evidence even when the written evidence
    box is empty, so a screenshot alone satisfies that part.
    """
    missing = []
    for label, field in FIVE_PARTS:
        if field == "evidence_observed" and has_evidence_file:
            continue
        if not _filled(_get(finding, field)):
            missing.append(label)
    return missing


def finding_is_complete(finding, has_evidence_file=False):
    return not finding_missing_parts(finding, has_evidence_file)


def _norm(value):
    return (value or "").strip().lower()


def scope_host_status(host, scope_rows):
    """Classify a finding's host against the engagement scope.

    Returns 'out' if the host matches an out-of-scope entry, 'in' if it matches
    an in-scope entry, otherwise 'unknown'. Out-of-scope wins when a host
    somehow matches both, so the tester always sees the stronger warning.

    scope_rows: an iterable of mappings with 'kind' ('in' or 'out') and any of
    'label', 'asset_ip', 'asset_hostname' to match against.
    """
    h = _norm(host)
    if not h:
        return "unknown"
    # The host field can hold several tokens, e.g. "10.0.0.5 web01". Match on
    # whole tokens so 10.0.0.5 never matches 10.0.0.50.
    host_tokens = set(h.replace(",", " ").split())
    matched_in = False
    matched_out = False
    for row in scope_rows:
        scope_tokens = set()
        for v in (row.get("label"), row.get("asset_ip"), row.get("asset_hostname")):
            v = _norm(v)
            if v:
                scope_tokens.update(v.replace(",", " ").split())
        if not host_tokens & scope_tokens:
            continue
        if row.get("kind") == "out":
            matched_out = True
        elif row.get("kind") == "in":
            matched_in = True
    if matched_out:
        return "out"
    if matched_in:
        return "in"
    return "unknown"


# --- Rules of Engagement document parsing ---------------------------------
#
# parse_roe_text reads the plain text of a signed RoE document and fills in as
# many engagement fields as it can recognise, so the person does not retype the
# whole thing. It understands two common layouts: "Label: value" lines, and
# headings followed by a block of lines. Anything it cannot find is reported as
# missing so the form can highlight it. No network, no database, just text in
# and a structured result out.

# Field label synonyms. Matching picks the field whose longest synonym appears
# in the text before the colon, so "start date" wins over a bare "date". All
# lowercase; keep the more specific phrases first for readability.
_ROE_LABELS = {
    "name": ["engagement name", "engagement title", "project name", "assessment name", "project title"],
    "approved_by": ["authorised by", "authorized by", "approved by", "signed off by", "sign-off by",
                    "authorising officer", "sponsor", "owner"],
    "approval_date": ["approval date", "date approved", "authorisation date", "authorization date",
                      "date of authorisation", "date signed", "signed on", "dated", "date"],
    "approval_ref": ["approval reference", "authorisation reference", "document reference", "reference number",
                     "contract number", "contract no", "po number", "reference", "ticket"],
    "goal": ["objective", "goal", "purpose", "aim"],
    "allowed_techniques": ["allowed techniques", "permitted techniques", "techniques allowed",
                           "permitted activities", "allowed activities", "methods permitted"],
    "banned_techniques": ["banned techniques", "prohibited techniques", "forbidden techniques",
                          "excluded techniques", "prohibited activities", "restrictions", "constraints"],
    "window_start": ["test window start", "testing start", "window start", "start date/time",
                     "start date", "commencement date", "from date", "starts", "start"],
    "window_end": ["test window end", "testing end", "window end", "end date/time",
                   "end date", "completion date", "to date", "ends", "end"],
    "allowed_hours": ["testing hours", "allowed hours", "hours of testing", "permitted hours",
                      "test hours", "time window"],
    "blackout_windows": ["blackout windows", "blackout", "change freeze", "freeze window",
                         "exclusion window", "do not test during"],
    "tester_ips": ["tester source ips", "tester ips", "source ips", "testing ips",
                   "originating ips", "scanning ips", "source addresses", "source address"],
    "test_accounts": ["test accounts", "testing accounts", "provided accounts",
                      "test credentials", "provided credentials"],
    "stop_condition": ["stop condition", "stop conditions", "stop criteria", "when to stop"],
    "abort_procedure": ["abort procedure", "abort process", "escalation procedure", "incident procedure"],
    "data_handling": ["data handling", "handling of data", "data protection", "evidence handling"],
    "critical_handling": ["critical finding handling", "critical findings", "critical handling"],
}

# Headings that introduce a block of lines.
_HEAD_SCALAR = {
    "objective": "goal", "goal": "goal", "purpose": "goal",
    "allowed techniques": "allowed_techniques", "permitted techniques": "allowed_techniques",
    "banned techniques": "banned_techniques", "prohibited techniques": "banned_techniques",
    "restrictions": "banned_techniques", "constraints": "banned_techniques",
    "stop condition": "stop_condition", "stop conditions": "stop_condition",
    "abort procedure": "abort_procedure", "data handling": "data_handling",
    "allowed testing hours": "allowed_hours", "testing hours": "allowed_hours",
    "tester source ips": "tester_ips", "tester ips": "tester_ips",
    "test accounts": "test_accounts",
}
_HEAD_SCOPE_IN = ["in scope", "in-scope", "in scope targets", "in-scope targets", "scope",
                  "targets", "target systems", "systems in scope", "assets in scope", "scope of work"]
_HEAD_SCOPE_OUT = ["out of scope", "out-of-scope", "out of scope targets", "excluded", "exclusions",
                   "not in scope", "systems out of scope", "do not test"]
_HEAD_CONTACTS = ["emergency contacts", "contacts", "points of contact", "point of contact",
                  "poc", "escalation contacts", "key contacts"]

# Required for a complete RoE, mirroring roe_gaps. Used to report what is still
# missing after a parse so the form can highlight it.
ROE_REQUIRED = ["name", "approved_by", "approval_date", "goal",
                "window_start", "window_end", "stop_condition"]

_PHONE_RE = re.compile(r"\+?\d[\d\s().\-]{6,}\d")
_DATE_WHOLE = ["%Y-%m-%d", "%d/%m/%Y", "%d-%m-%Y", "%d.%m.%Y", "%d %B %Y", "%d %b %Y",
               "%B %d, %Y", "%b %d, %Y", "%d %B, %Y"]


def _roe_clean(v):
    return re.sub(r"\s+", " ", (v or "").strip()).strip(" .;,")


def _norm_head(line):
    """Normalise a line to compare against heading words: lowercase, trimmed,
    without a trailing colon or bullet."""
    s = line.strip().lstrip("-*\u2022\u25cf ").strip()
    s = s.rstrip(":").strip()
    return re.sub(r"\s+", " ", s.lower())


def _split_label(line):
    """For a 'Label: value' line return (label_lower, value); else (None, None)."""
    if ":" not in line:
        return None, None
    lab, _, val = line.partition(":")
    lab = re.sub(r"\s+", " ", lab.strip().lower())
    if 2 <= len(lab) <= 60:
        return lab, val.strip()
    return None, None


def _best_field(label_lower):
    """Return the engagement field whose longest synonym occurs in the label."""
    best, best_len = None, 0
    for field, syns in _ROE_LABELS.items():
        for s in syns:
            if s in label_lower and len(s) > best_len:
                best, best_len = field, len(s)
    return best


def _heading_kind(norm):
    """Map a normalised heading to a block kind, or None."""
    if norm in _HEAD_SCALAR:
        return ("scalar", _HEAD_SCALAR[norm])
    if norm in _HEAD_SCOPE_OUT:
        return ("scope_out", None)
    if norm in _HEAD_SCOPE_IN:
        return ("scope_in", None)
    if norm in _HEAD_CONTACTS:
        return ("contacts", None)
    return None


def _parse_date(text):
    """Return an ISO date (YYYY-MM-DD) found in the text, or ''."""
    t = _roe_clean(text)
    if not t:
        return ""
    for f in _DATE_WHOLE:
        try:
            return datetime.strptime(t, f).strftime("%Y-%m-%d")
        except ValueError:
            pass
    m = re.search(r"\b(\d{4})-(\d{1,2})-(\d{1,2})\b", t)
    if m:
        try:
            return datetime(int(m[1]), int(m[2]), int(m[3])).strftime("%Y-%m-%d")
        except ValueError:
            pass
    m = re.search(r"\b(\d{1,2})[/.\-](\d{1,2})[/.\-](\d{2,4})\b", t)
    if m:
        d_, mo, y = int(m[1]), int(m[2]), int(m[3])
        if y < 100:
            y += 2000
        for a, b in ((d_, mo), (mo, d_)):  # day-first, then month-first
            try:
                return datetime(y, b, a).strftime("%Y-%m-%d")
            except ValueError:
                continue
    m = re.search(r"\b(\d{1,2})\s+([A-Za-z]{3,9})\.?,?\s+(\d{4})\b", t)
    if m:
        for f in ("%d %B %Y", "%d %b %Y"):
            try:
                return datetime.strptime(f"{m[1]} {m[2]} {m[3]}", f).strftime("%Y-%m-%d")
            except ValueError:
                pass
    m = re.search(r"\b([A-Za-z]{3,9})\.?\s+(\d{1,2}),?\s+(\d{4})\b", t)
    if m:
        for f in ("%B %d %Y", "%b %d %Y"):
            try:
                return datetime.strptime(f"{m[1]} {m[2]} {m[3]}", f).strftime("%Y-%m-%d")
            except ValueError:
                pass
    return ""


def _parse_datetime_local(text):
    """Return a YYYY-MM-DDTHH:MM value for a datetime-local input, or ''.
    If no time is present the time part is left at 09:00 for the person to
    confirm."""
    d = _parse_date(text)
    if not d:
        return ""
    tm = re.search(r"\b([01]?\d|2[0-3]):([0-5]\d)\b", text)
    hh, mm = (tm.group(1).zfill(2), tm.group(2)) if tm else ("09", "00")
    return f"{d}T{hh}:{mm}"


def _normalise_critical(text):
    low = (text or "").lower()
    if "immediate" in low:
        return "Report immediately"
    if "final report" in low or "end of" in low or "in the report" in low:
        return "Include in the final report"
    return ""


def _targets_from_block(block):
    out, seen = [], set()
    for ln in block:
        for part in re.split(r"[;,]", ln):
            p = re.sub(r"\s+", " ", part.strip().lstrip("-*\u2022\u25cf ").strip())
            if not p or p.lower() in ("none", "n/a", "na"):
                continue
            if p.lower() not in seen:
                seen.add(p.lower())
                out.append(p)
    return out[:100]


def _contacts_from_block(block):
    res = []
    for ln in block:
        s = ln.strip().lstrip("-*\u2022\u25cf ").strip()
        if not s:
            continue
        m = _PHONE_RE.search(s)
        phone = _roe_clean(m.group()) if m else ""
        rest = (s[:m.start()] + s[m.end():]) if m else s
        parts = [p.strip() for p in re.split(r"[|,/]|\s-\s|\u2013", rest) if p.strip()]
        name = parts[0] if parts else ""
        role = parts[1] if len(parts) > 1 else ""
        low = s.lower()
        side = "testing" if any(w in low for w in
                                ("tester", "testing", "consultant", "pentest", "vendor", "assessor")) else "client"
        if not name and not phone:
            continue
        res.append({"name": _roe_clean(name), "role": _roe_clean(role), "phone": phone, "side": side})
    return res[:50]


def parse_roe_text(text):
    """Parse the plain text of a signed RoE document into engagement fields,
    scope lists and contacts. Returns a dict:

        fields:   engagement scalar fields that were recognised
        scope_in / scope_out: lists of target strings
        contacts: list of {name, role, phone, side}
        missing:  required field names that were not found
        found:    field names that were filled
    """
    text = text or ""
    lines = text.splitlines()
    fields = {}
    scope_in, scope_out, contacts = [], [], []

    # Pass A: headings that introduce a block of lines (and inline "Heading: x").
    i = 0
    n = len(lines)
    while i < n:
        lab, inline = _split_label(lines[i])
        norm = lab if lab is not None else _norm_head(lines[i])
        kind = _heading_kind(norm)
        if not kind:
            i += 1
            continue
        block = []
        if inline:
            block.append(inline)
        j = i + 1
        while j < n and lines[j].strip():
            nlab, _nv = _split_label(lines[j])
            nnorm = nlab if nlab is not None else _norm_head(lines[j])
            # stop at the next heading, or at a recognised scalar label line
            if _heading_kind(nnorm) or (nlab is not None and _best_field(nlab)):
                break
            block.append(lines[j].strip())
            j += 1
        if kind[0] == "scalar":
            val = _roe_clean(" ".join(block))
            if val and not fields.get(kind[1]):
                fields[kind[1]] = val
        elif kind[0] == "scope_in":
            scope_in = _targets_from_block(block) or scope_in
        elif kind[0] == "scope_out":
            scope_out = _targets_from_block(block) or scope_out
        elif kind[0] == "contacts":
            contacts = _contacts_from_block(block) or contacts
        i = j

    # Pass B: remaining "Label: value" scalar fields.
    for line in lines:
        lab, val = _split_label(line)
        if not lab or not val:
            continue
        field = _best_field(lab)
        if field and not fields.get(field):
            fields[field] = _roe_clean(val)

    # Normalise the typed fields.
    if fields.get("approval_date"):
        fields["approval_date"] = _parse_date(fields["approval_date"]) or ""
    for wf in ("window_start", "window_end"):
        if fields.get(wf):
            fields[wf] = _parse_datetime_local(fields[wf]) or ""
    if fields.get("critical_handling"):
        fields["critical_handling"] = _normalise_critical(fields["critical_handling"])
    # Drop any that normalised to empty.
    fields = {k: v for k, v in fields.items() if v}

    found = sorted(fields.keys())
    missing = [f for f in ROE_REQUIRED if not fields.get(f)]
    if not scope_in:
        missing.append("scope_in")
    if not contacts:
        missing.append("contacts")

    return {
        "fields": fields,
        "scope_in": scope_in,
        "scope_out": scope_out,
        "contacts": contacts,
        "found": found,
        "missing": missing,
    }


def parse_targets_text(text):
    """One target per line (or comma separated) into a clean list. Used to read
    the scope textareas back when the engagement is created."""
    return _targets_from_block((text or "").splitlines())


def parse_contacts_text(text):
    """One contact per line ('Name, role, phone') into contact dicts."""
    return _contacts_from_block((text or "").splitlines())


if __name__ == "__main__":
    # Lifecycle gate: an empty engagement is not ready, a complete one is.
    empty = {}
    gaps = roe_gaps(empty, [], 0)
    assert "Goal: the question the test must answer" in gaps
    assert "At least one emergency contact" in gaps
    assert not can_start(empty, [], 0)

    ready = {
        "approved_by": "CISO", "approval_date": "2026-12-20",
        "goal": "Can an outsider reach the billing database?",
        "window_start": "2026-12-22T09:00", "window_end": "2026-12-24T17:00",
        "stop_condition": "Stop on any outage.",
    }
    assert roe_gaps(ready, [{"name": "Ava"}], 1) == [], roe_gaps(ready, [{"name": "Ava"}], 1)
    assert can_start(ready, [{"name": "Ava"}], 1)
    # Missing just the contact and the scope.
    assert roe_gaps(ready, [], 0) == ["At least one in-scope asset",
                                      "At least one emergency contact"]

    # Five-part completeness.
    full = {"vulnerability": "Weak TLS", "evidence_observed": "Observed TLS 1.0",
            "risk_statement": "Traffic could be read", "solution": "Disable TLS 1.0",
            "limitation": "Only the web tier was tested"}
    assert finding_missing_parts(full) == []
    assert finding_is_complete(full)
    bare = {"vulnerability": "Weak TLS"}
    assert finding_missing_parts(bare) == ["Evidence", "Impact", "Recommendation", "Limitation"]
    # An attached file satisfies Evidence.
    assert "Evidence" not in finding_missing_parts(bare, has_evidence_file=True)

    # Scope checks.
    scope = [
        {"kind": "in", "label": "", "asset_ip": "10.0.0.5", "asset_hostname": "web01"},
        {"kind": "out", "label": "dc01", "asset_ip": "10.0.0.9", "asset_hostname": "dc01"},
    ]
    assert scope_host_status("10.0.0.5", scope) == "in"
    assert scope_host_status("web01", scope) == "in"
    assert scope_host_status("10.0.0.9", scope) == "out"
    assert scope_host_status("dc01", scope) == "out"
    assert scope_host_status("10.0.0.250", scope) == "unknown"
    # Out-of-scope wins over in-scope on a double match.
    both = [{"kind": "in", "asset_ip": "10.0.0.9"}, {"kind": "out", "asset_ip": "10.0.0.9"}]
    assert scope_host_status("10.0.0.9", both) == "out"

    # RoE parsing: a label-style document.
    doc_labels = (
        "Rules of Engagement\n"
        "Engagement name: Q1 External Network Test\n"
        "Authorised by: Kwame Mensah, CISO\n"
        "Approval date: 12/01/2026\n"
        "Reference: ROE-2026-014\n"
        "Objective: Confirm the perimeter cannot be breached from the internet.\n"
        "Test window start: 2026-02-01 20:00\n"
        "Test window end: 2026-02-07 06:00\n"
        "Stop condition: Stop on any sign of service disruption.\n"
        "Banned techniques: Denial of service, social engineering\n"
        "Tester source IPs: 203.0.113.10, 203.0.113.11\n"
    )
    r = parse_roe_text(doc_labels)
    assert r["fields"]["name"] == "Q1 External Network Test", r["fields"].get("name")
    assert r["fields"]["approved_by"].startswith("Kwame"), r["fields"].get("approved_by")
    assert r["fields"]["approval_date"] == "2026-01-12", r["fields"].get("approval_date")
    assert r["fields"]["approval_ref"] == "ROE-2026-014", r["fields"].get("approval_ref")
    assert r["fields"]["window_start"] == "2026-02-01T20:00", r["fields"].get("window_start")
    assert r["fields"]["window_end"] == "2026-02-07T06:00", r["fields"].get("window_end")
    assert "denial of service" in r["fields"]["banned_techniques"].lower()
    assert r["fields"]["goal"].startswith("Confirm")
    # scope and contacts are absent here, so they are reported missing
    assert "scope_in" in r["missing"] and "contacts" in r["missing"]

    # RoE parsing: a heading/block document.
    doc_blocks = (
        "Project name: Core Banking Review\n\n"
        "In scope\n10.10.1.0/24\nweb01.bank.local\nhttps://portal.bank.local\n\n"
        "Out of scope\n10.10.2.0/24 (facility OT)\n\n"
        "Objective\nValidate segmentation between the DMZ and the core.\n\n"
        "Emergency contacts\n"
        "Ama Owusu, SOC Lead, +233 20 123 4567\n"
        "Tunde Bello (tester), +234 80 9988 7766\n"
    )
    r2 = parse_roe_text(doc_blocks)
    assert r2["fields"]["name"] == "Core Banking Review"
    assert "10.10.1.0/24" in r2["scope_in"] and "web01.bank.local" in r2["scope_in"]
    assert any("10.10.2.0/24" in s for s in r2["scope_out"])
    assert r2["fields"]["goal"].startswith("Validate")
    assert len(r2["contacts"]) == 2
    assert r2["contacts"][0]["name"] == "Ama Owusu" and r2["contacts"][0]["phone"]
    assert r2["contacts"][1]["side"] == "testing"
    # nothing invented from an empty document
    assert parse_roe_text("")["fields"] == {}

    print("engagement self-tests passed")
