"""Integration self-test for SIEM event triage: per-event states, flagging an
event as an alert, bulk triage over a filter, and reversibility. Throwaway DB.

Run directly: python test_event_triage.py
"""
import os
import re
import tempfile

os.environ["ARGUS_DB"] = os.path.join(tempfile.mkdtemp(prefix="argus_tri_"), "a.db")

import app as A  # noqa: E402
import auth  # noqa: E402


def tok(c, path):
    m = re.search(r'name="_csrf" value="([^"]+)"', c.get(path).get_data(as_text=True))
    return m.group(1) if m else ""


def main():
    with A.app.app_context():
        A.init_db()
        db = A.get_db()
        A.set_setting(db, "mfa_required", "off")
        admin = auth.create_user(db, "t", "P", "a@x.e", "Argus-Admin-1!", "admin", must_change=False)
        for i in range(5):
            sev = "Info" if i < 3 else "High"
            db.execute("INSERT INTO siem_event(ts, source_host, message, severity, event_type) "
                       "VALUES(?,?,?,?,?)", ("2026-12-29T01:00:0%d" % i, "gw01",
                                            "event %d" % i, sev, "generic"))
        db.commit()
        ids = [r[0] for r in db.execute("SELECT id FROM siem_event ORDER BY id")]

    c = A.app.test_client()
    with c.session_transaction() as s:
        s["uid"] = admin

    page = c.get("/siem/events").get_data(as_text=True)
    assert "tri-summary" in page and "Triage" in page, "triage UI not rendered"
    assert "trichip t-new" in page, "events do not default to New"

    def triage(eid, state):
        return c.post(f"/siem/event/{eid}/triage",
                      data={"_csrf": tok(c, "/siem/events"), "state": state}, follow_redirects=False)

    # mark one as noise, then reset it
    triage(ids[0], "Noise")
    with A.app.app_context():
        db = A.get_db()
        r = db.execute("SELECT triage, triage_reason, auto FROM siem_event WHERE id=?", (ids[0],)).fetchone()
        assert r["triage"] == "Noise" and r["triage_reason"] and r["auto"] == 0, dict(r)
    triage(ids[0], "New")
    with A.app.app_context():
        db = A.get_db()
        assert db.execute("SELECT triage FROM siem_event WHERE id=?", (ids[0],)).fetchone()[0] == "New"

    # flag one as an alert: event becomes Escalated and an alert is created
    before = None
    with A.app.app_context():
        before = A.get_db().execute("SELECT COUNT(*) FROM siem_alert").fetchone()[0]
    triage(ids[4], "Escalated")
    with A.app.app_context():
        db = A.get_db()
        assert db.execute("SELECT triage FROM siem_event WHERE id=?", (ids[4],)).fetchone()[0] == "Escalated"
        after = db.execute("SELECT COUNT(*) FROM siem_alert").fetchone()[0]
        assert after == before + 1, "flagging did not raise an alert"

    # bulk mark all Info events as Noise; the escalated High event is untouched
    c.post("/siem/events/triage-bulk", data={"_csrf": tok(c, "/siem/events"),
           "state": "Noise", "severity": "Info"}, follow_redirects=True)
    with A.app.app_context():
        db = A.get_db()
        noise = db.execute("SELECT COUNT(*) FROM siem_event WHERE triage='Noise' AND severity='Info'").fetchone()[0]
        assert noise == 3, f"expected 3 Info events marked noise, got {noise}"
        esc = db.execute("SELECT triage FROM siem_event WHERE id=?", (ids[4],)).fetchone()[0]
        assert esc == "Escalated", "bulk action should not override an escalation"

    print("test_event_triage: PASS")


if __name__ == "__main__":
    main()
