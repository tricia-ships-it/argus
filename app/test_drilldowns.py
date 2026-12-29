"""Integration self-test for click-through drill-downs.

Checks that the compliance coverage page lists its findings as links to the
finding detail page, and that the SIEM overview's severity, type, source and
destination rows link to the matching filtered views. Offline, throwaway DB.

Run directly: python test_drilldowns.py
"""
import os
import re
import tempfile

os.environ["ARGUS_DB"] = os.path.join(tempfile.mkdtemp(prefix="argus_drill_"), "a.db")

import app as A  # noqa: E402
import auth  # noqa: E402


def main():
    with A.app.app_context():
        A.init_db()
        db = A.get_db()
        A.set_setting(db, "mfa_required", "off")
        admin = auth.create_user(db, "t", "P", "a@x.e", "Argus-Admin-1!", "admin", must_change=False)
        # a finding with a CVE maps to the vulnerability-management control area
        db.execute("INSERT INTO findings(vulnerability, cve, reported_risk, remediation_status, "
                   "ip_hostname) VALUES(?,?,?,?,?)",
                   ("PAN-OS command injection (CVE-2024-3400)", "CVE-2024-3400", "Critical",
                    "Pending", "10.10.0.1"))
        fid = db.execute("SELECT last_insert_rowid()").fetchone()[0]
        # a couple of SIEM events so the overview has rows
        for i in range(4):
            db.execute("INSERT INTO siem_event(ts, source_host, source_ip, dest, message, severity, "
                       "event_type) VALUES(?,?,?,?,?,?,?)",
                       ("2026-12-29T01:00:0%d" % i, "gw01", "9.9.9.9", "8.8.8.8",
                        "probe", "High", "ids"))
        db.commit()
        A._siem_raise_alert(db, "high_severity_event", "High severity event on gw01", "High",
                            "gw01", "", None, source_ip="9.9.9.9")
        db.commit()

    c = A.app.test_client()
    with c.session_transaction() as s:
        s["uid"] = admin

    comp = c.get("/compliance").get_data(as_text=True)
    assert f'href="/finding/{fid}"' in comp, "compliance finding is not a link to its detail page"
    assert "comp-findings" in comp, "compliance findings list not rendered"
    assert "PAN-OS command injection" in comp, "finding title missing"

    ov = c.get("/siem/dashboard").get_data(as_text=True)
    assert "/siem/events?severity=High" in ov, "events-by-severity not linked"
    assert "/siem?severity=High" in ov, "alerts-by-severity not linked to the queue"
    assert "/siem/events?type=ids" in ov, "events-by-type not linked"
    assert "q=gw01" in ov, "top-source not linked"
    assert "q=8.8.8.8" in ov, "top-destination not linked"

    # the main dashboard builds href-carrying chart data
    dash = c.get("/dashboard").get_data(as_text=True)
    assert "?risk=" in dash and "?status=" in dash, "dashboard charts not wired to drill-down"

    print("test_drilldowns: PASS")


if __name__ == "__main__":
    main()
