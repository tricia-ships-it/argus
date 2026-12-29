"""Integration self-test for the SIEM alert presentation and triage.

Covers the enriched fields on creation, repeat-grouping, the list filters, the
status rules (resolve needs a note, false positive needs a reason), response
actions, the alert-to-finding step and the status migration. Offline, on a
throwaway database.

Run directly: python test_alerts.py
"""
import os
import re
import tempfile

_tmp = tempfile.mkdtemp(prefix="argus_alerts_")
os.environ["ARGUS_DB"] = os.path.join(_tmp, "a.db")

import app as A  # noqa: E402
import auth  # noqa: E402
import mfa  # noqa: E402


def tok(h):
    return re.search(r'name="_csrf" value="([^"]+)"', h).group(1)


def main():
    with A.app.app_context():
        A.init_db()
        db = A.get_db()
        admin = auth.create_user(db, "tricia", "Patricia", "a@x.e", "Argus-Admin-1!", "admin", must_change=False)
        db.execute("UPDATE users SET mfa_secret=?, mfa_enabled=1 WHERE id=?", (mfa.random_base32(), admin))
        db.execute("INSERT INTO assets(ip,hostname) VALUES('10.0.0.9','dc01')")
        db.commit()
        web = db.execute("SELECT id FROM assets WHERE hostname='dc01'").fetchone()["id"]

        # creation enriches fields, and repeats fold into one alert with a count
        a1 = A._siem_raise_alert(db, "failed_login_burst", "5 failed logins from 10.0.0.9",
                                 "High", "dc01", "", None, source_ip="10.0.0.9")
        a1b = A._siem_raise_alert(db, "failed_login_burst", "6 failed logins from 10.0.0.9",
                                  "High", "dc01", "", None, source_ip="10.0.0.9")
        assert a1 == a1b, "repeats did not fold into one alert"
        row = db.execute("SELECT * FROM siem_alert WHERE id=?", (a1,)).fetchone()
        assert row["count"] == 2, "count did not increment"
        assert row["status"] == "New"
        assert row["mitre"] == "T1110 Brute Force" and row["confidence"] == 70
        assert row["asset_id"] == web, "asset not resolved"
        assert row["description"], "no description set"
        # a second, lower-severity alert for sort/filter checks
        a2 = A._siem_raise_alert(db, "unapproved_destination", "Connection to unapproved 8.8.8.8",
                                 "Medium", "web01", "8.8.8.8", None, source_ip="10.0.0.50")
        db.commit()

    c = A.app.test_client()
    with c.session_transaction() as s:
        s["uid"] = admin

    # list: default sort is severity then newest -> High alert before Medium
    body = c.get("/siem").get_data(as_text=True)
    assert body.index("10.0.0.9") < body.index("8.8.8.8"), "not sorted severity-first"
    # filter by severity
    assert "8.8.8.8" not in c.get("/siem?severity=High").get_data(as_text=True)
    # filter by asset
    only = c.get(f"/siem?asset={web}").get_data(as_text=True)
    assert "10.0.0.9" in only and "8.8.8.8" not in only, "asset filter failed"
    # the row shows MITRE and confidence
    assert "T1110" in body and "70%" in body, "MITRE/confidence not shown"

    # detail renders the three sections
    d = c.get(f"/siem/alert/{a1}").get_data(as_text=True)
    for sec in ("Detect", "Investigate", "Respond", "Timeline", 'id="detect"',
                'id="investigate"', 'id="respond"'):
        assert sec in d, f"missing section {sec}"

    # status rule: resolve without a note is blocked
    t = tok(d)
    c.post(f"/siem/alert/{a1}/action", data={"_csrf": t, "action": "status",
           "status": "Resolved", "resolution": ""}, follow_redirects=True)
    with A.app.app_context():
        assert A.get_db().execute("SELECT status FROM siem_alert WHERE id=?", (a1,)).fetchone()["status"] != "Resolved", "resolved without a note"
    # with a note it resolves
    t = tok(c.get(f"/siem/alert/{a1}").get_data(as_text=True))
    c.post(f"/siem/alert/{a1}/action", data={"_csrf": t, "action": "status",
           "status": "Resolved", "resolution": "Blocked the source at the firewall."}, follow_redirects=True)
    with A.app.app_context():
        r = A.get_db().execute("SELECT * FROM siem_alert WHERE id=?", (a1,)).fetchone()
        assert r["status"] == "Resolved" and "firewall" in (r["resolution"] or ""), "resolve note not stored"

    # false positive needs a reason
    t = tok(c.get(f"/siem/alert/{a2}").get_data(as_text=True))
    c.post(f"/siem/alert/{a2}/action", data={"_csrf": t, "action": "status",
           "status": "False positive", "fp_reason": ""}, follow_redirects=True)
    with A.app.app_context():
        assert A.get_db().execute("SELECT status FROM siem_alert WHERE id=?", (a2,)).fetchone()["status"] != "False positive"
    t = tok(c.get(f"/siem/alert/{a2}").get_data(as_text=True))
    c.post(f"/siem/alert/{a2}/action", data={"_csrf": t, "action": "status",
           "status": "False positive", "fp_reason": "Known backup job."}, follow_redirects=True)
    with A.app.app_context():
        r = A.get_db().execute("SELECT * FROM siem_alert WHERE id=?", (a2,)).fetchone()
        assert r["status"] == "False positive" and "backup" in (r["fp_reason"] or "")

    # record a response action
    t = tok(c.get(f"/siem/alert/{a1}").get_data(as_text=True))
    c.post(f"/siem/alert/{a1}/action", data={"_csrf": t, "action": "respond",
           "kind": "block_source", "note": "Blocked 10.0.0.9 on the edge ACL."}, follow_redirects=True)
    with A.app.app_context():
        ac = A.get_db().execute("SELECT * FROM siem_alert_action WHERE alert_id=?", (a1,)).fetchone()
        assert ac and ac["kind"] == "block_source", "response action not recorded"
        assert A.get_db().execute("SELECT COUNT(*) FROM siem_alert_log WHERE alert_id=? AND kind='action'", (a1,)).fetchone()[0] >= 1

    # turn the alert into a finding
    t = tok(c.get(f"/siem/alert/{a1}").get_data(as_text=True))
    c.post(f"/siem/alert/{a1}/finding", data={"_csrf": t}, follow_redirects=True)
    with A.app.app_context():
        f = A.get_db().execute("SELECT * FROM findings WHERE source_tool='SIEM alert' ORDER BY id DESC LIMIT 1").fetchone()
        assert f and f["evidence_observed"] and "10.0.0.9" in (f["evidence_observed"] or ""), "finding not prefilled from alert"

    # migration: an old-vocabulary status is rewritten on init
    with A.app.app_context():
        db = A.get_db()
        db.execute("INSERT INTO siem_alert(rule, title, severity, status, count, first_seen, last_seen) "
                   "VALUES ('x','legacy','Low','ack',1,'2026-01-01','2026-01-01')")
        db.commit()
        A.init_db()
        got = A.get_db().execute("SELECT status FROM siem_alert WHERE title='legacy'").fetchone()["status"]
        assert got == "Investigating", f"status not migrated: {got}"

    print("alert presentation tests passed")


if __name__ == "__main__":
    try:
        main()
    finally:
        import shutil
        shutil.rmtree(_tmp, ignore_errors=True)
