"""Integration self-test for automatic noise triage: routine low-severity events
get marked as noise on import, serious or alert-raising events do not, and the
marks are reversible. Throwaway DB.

Run directly: python test_auto_triage.py
"""
import io
import os
import re
import tempfile

os.environ["ARGUS_DB"] = os.path.join(tempfile.mkdtemp(prefix="argus_auto_"), "a.db")

import app as A  # noqa: E402
import auth  # noqa: E402

# A small log file: routine noise, plus a brute-force burst that must stay New.
CSV = "host,source_ip,username,dest,action,severity,event_type,message\n" + \
    "".join("dc01,203.0.113.5,admin,,failure,Medium,auth_failure,Failed password for admin\n"
            for _ in range(6)) + \
    "dns01,10.0.0.2,,update.windows.com,allowed,Info,dns,DNS query update.windows.com resolved\n" \
    "cctv01,10.0.0.3,,,info,Info,generic,Camera cam-lobby-01 heartbeat received\n" \
    "core-sw,10.0.0.4,,,info,Info,generic,Interface Gi0/3 changed state to up\n" \
    "web01,10.0.0.5,jdoe,,success,Info,auth_success,Mailbox login succeeded for jdoe\n" \
    "web01,203.0.113.9,,/login,alert,High,generic,SQL injection attempt on /login\n"


def tok(c, path):
    m = re.search(r'name="_csrf" value="([^"]+)"', c.get(path).get_data(as_text=True))
    return m.group(1) if m else ""


def main():
    with A.app.app_context():
        A.init_db()
        db = A.get_db()
        A.set_setting(db, "mfa_required", "off")
        admin = auth.create_user(db, "t", "P", "a@x.e", "Argus-Admin-1!", "admin", must_change=False)
    c = A.app.test_client()
    with c.session_transaction() as s:
        s["uid"] = admin

    r = c.post("/siem/import", data={"_csrf": tok(c, "/siem/events"),
               "file": (io.BytesIO(CSV.encode()), "log.csv")},
               content_type="multipart/form-data", follow_redirects=True)
    assert r.status_code == 200

    with A.app.app_context():
        db = A.get_db()

        def one(sql, *p):
            return db.execute(sql, p).fetchone()[0]

        # the four routine events are auto-noised
        noise = one("SELECT COUNT(*) FROM siem_event WHERE triage='Noise' AND auto=1")
        assert noise == 4, f"expected 4 auto-noised events, got {noise}"
        # the DNS one carries its reason
        reason = one("SELECT triage_reason FROM siem_event WHERE event_type='dns'")
        assert "Routine DNS" in reason, reason
        # the High SQLi event is never noise
        sqli = one("SELECT triage FROM siem_event WHERE message LIKE 'SQL injection%'")
        assert sqli == "New", sqli
        # the failed-login events that fed the burst alert are not noised
        linked_noise = one("SELECT COUNT(*) FROM siem_event WHERE event_type='auth_failure' AND triage='Noise'")
        assert linked_noise == 0, "events behind an alert must not be auto-noised"
        # a brute-force alert was raised
        assert one("SELECT COUNT(*) FROM siem_alert WHERE rule='failed_login_burst'") >= 1

        noise_id = one("SELECT id FROM siem_event WHERE event_type='dns'")

    # the events page shows the reviewable summary, and the mark is reversible
    page = c.get("/siem/events").get_data(as_text=True)
    assert "auto-marked" in page and "Review them" in page, "auto-noise summary missing"

    c.post(f"/siem/event/{noise_id}/triage", data={"_csrf": tok(c, "/siem/events"), "state": "New"},
           follow_redirects=True)
    with A.app.app_context():
        db = A.get_db()
        row = db.execute("SELECT triage, auto FROM siem_event WHERE id=?", (noise_id,)).fetchone()
        assert row["triage"] == "New" and row["auto"] == 0, "auto-noise was not reversible"

    print("test_auto_triage: PASS")


if __name__ == "__main__":
    main()
