"""Integration self-test for the live operations overview.

Checks that _live_ops reads real data into the tiles, radar, event stream and
priority queue, and that the overview page renders with those pieces in place.
Offline, on a throwaway database.

Run directly: python test_liveops.py
"""
import os
import re
import tempfile
from datetime import datetime, timedelta

_tmp = tempfile.mkdtemp(prefix="argus_liveops_")
os.environ["ARGUS_DB"] = os.path.join(_tmp, "a.db")

import app as A  # noqa: E402
import auth  # noqa: E402


def main():
    with A.app.app_context():
        A.init_db()
        db = A.get_db()
        A.set_setting(db, "mfa_required", "off")
        admin = auth.create_user(db, "tricia", "Patricia", "a@x.e",
                                 "Argus-Admin-1!", "admin", must_change=False)
        for ip, host, crit in [("10.0.0.1", "gw01", "Critical"),
                               ("10.0.0.2", "dc01", "High"),
                               ("10.0.0.3", "web01", "Medium"),
                               ("10.0.0.4", "bkp01", "Low")]:
            db.execute("INSERT INTO assets(ip,hostname,criticality) VALUES(?,?,?)", (ip, host, crit))
        now = datetime.now()
        for i in range(10):
            ts = (now - timedelta(minutes=i * 20)).isoformat(timespec="seconds")
            db.execute("INSERT INTO siem_event(ts,source_host,source_ip,message,severity,event_type) "
                       "VALUES(?,?,?,?,?,?)", (ts, "gw01", "9.9.9.9", "probe seen", "High", "ids"))
        db.commit()
        A._siem_raise_alert(db, "known_exploited_cve", "Exploited CVE on gw01", "Critical",
                            "gw01", "", None, source_ip="9.9.9.9")
        A._siem_raise_alert(db, "unapproved_destination", "Unapproved egress", "Medium",
                            "web01", "8.8.8.8", None, source_ip="10.0.0.3")
        db.commit()

        lo = A._live_ops(db)
        assert lo["tiles"]["open"] == 2, "open alert tile wrong"
        assert lo["tiles"]["critical"] == 1, "critical tile wrong"
        assert lo["tiles"]["events_24h"] == 10, "events-24h tile wrong"
        assert lo["tiles"]["assets_total"] == 4, "asset total wrong"
        assert lo["tiles"]["at_risk"] >= 1, "assets-at-risk not counted"
        assert len(lo["sparks"]["events"]) == 14, "spark series length wrong"
        assert any(a["active"] for a in lo["radar"]), "no active asset on radar"
        assert any(not a["active"] for a in lo["radar"]), "no quiet asset on radar"
        # severity drives order: the critical alert leads the priority queue
        assert lo["priority"][0]["severity"] == "Critical", "priority not worst-first"
        assert lo["priority"][0]["mitre"].startswith("T"), "mitre tag missing"
        assert lo["events"], "event stream empty"
        assert lo["level"] in ("Steady", "Guarded", "Elevated", "Critical"), "bad threat level"

    c = A.app.test_client()
    with c.session_transaction() as s:
        s["uid"] = admin
    body = c.get("/dashboard").get_data(as_text=True)
    assert 'id="loRadar"' in body, "radar canvas missing from page"
    assert "lo-tiles" in body, "tiles missing from page"
    assert "Priority alerts" in body, "priority panel missing"
    assert "Event stream" in body, "event stream missing"
    assert "Exploited CVE on gw01" in body, "priority alert not rendered"

    print("test_liveops: PASS")


if __name__ == "__main__":
    main()
