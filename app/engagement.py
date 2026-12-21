"""Rules of Engagement, scope and structured-finding logic for Argus.

Pure helpers with no Flask or database dependency, so they can be unit tested
on their own. The app layer handles storage, routing and rendering and calls
into these functions for validation and scope checks.
"""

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

    print("engagement self-tests passed")
