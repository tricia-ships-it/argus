"""Integration self-test for the guided scan workflow.

Exercises the pre-scan checks, stage ordering, scope blocking, Nmap XML import
and baseline comparison through the app, on a throwaway database. The run-nmap
path needs a network and an nmap binary, so it is covered by scanrunner's own
checks and by mocks elsewhere; here we drive the fully offline import path.

Run directly: python test_scan.py
"""
import io
import os
import re
import tempfile

_tmp = tempfile.mkdtemp(prefix="argus_scan_")
os.environ["ARGUS_DB"] = os.path.join(_tmp, "scan.db")

import app as A  # noqa: E402
import auth  # noqa: E402
import mfa  # noqa: E402


def xml_host_up():
    return b"""<?xml version="1.0"?><nmaprun><host><status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/></host></nmaprun>"""


def xml_default():
    return b"""<?xml version="1.0"?><nmaprun><host><status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/><ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="table"/></port>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" method="table"/></port>
    </ports></host></nmaprun>"""


def xml_full():
    return b"""<?xml version="1.0"?><nmaprun><host><status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/><ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="table"/></port>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" method="table"/></port>
      <port protocol="tcp" portid="445"><state state="filtered"/><service name="microsoft-ds" method="table"/></port>
    </ports></host></nmaprun>"""


def xml_version():
    return b"""<?xml version="1.0"?><nmaprun><host><status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/><ports>
      <port protocol="tcp" portid="22"><state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.2p1" method="probed matched"/></port>
    </ports></host></nmaprun>"""


def tok(h):
    return re.search(r'name="_csrf" value="([^"]+)"', h).group(1)


def imp(client, eid, target, stage, xml, action="import"):
    t = tok(client.get(f"/engagement/{eid}/scan").get_data(as_text=True))
    data = {"_csrf": t, "target": target, "stage": str(stage), "action": action}
    files = {}
    if action == "import":
        data["xml"] = (io.BytesIO(xml), f"stage{stage}.xml")
    return client.post(f"/engagement/{eid}/scan/stage", data=data,
                       content_type="multipart/form-data", follow_redirects=True)


def main():
    with A.app.app_context():
        A.init_db()
        db = A.get_db()
        admin = auth.create_user(db, "tricia", "Tricia", "t@x.e", "Argus-Admin-1!", "admin", must_change=False)
        db.execute("UPDATE users SET mfa_secret=?, mfa_enabled=1 WHERE id=?", (mfa.random_base32(), admin))
        db.execute("INSERT INTO assets(ip,hostname) VALUES('10.0.0.5','web01')")
        db.execute("INSERT INTO assets(ip,hostname) VALUES('10.0.0.9','dc01')")
        db.commit()
        web = db.execute("SELECT id FROM assets WHERE hostname='web01'").fetchone()["id"]

    c = A.app.test_client()
    with c.session_transaction() as s:
        s["uid"] = admin

    # engagement with complete RoE, in window now, structured hours wide open
    import datetime
    y = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
    tmr = (datetime.date.today() + datetime.timedelta(days=1)).isoformat()
    t = tok(c.get("/engagements/new").get_data(as_text=True))
    c.post("/engagements/new", data={"_csrf": t, "name": "Scan Test", "critical_handling": "Report immediately"},
           follow_redirects=True)
    with A.app.app_context():
        eid = A.get_db().execute("SELECT id FROM engagement WHERE name='Scan Test'").fetchone()["id"]
    t = tok(c.get(f"/engagement/{eid}/edit").get_data(as_text=True))
    c.post(f"/engagement/{eid}/edit", data={
        "_csrf": t, "name": "Scan Test", "approved_by": "CISO", "approval_date": y,
        "goal": "reachability", "window_start": f"{y}T00:00", "window_end": f"{tmr}T23:59",
        "stop_condition": "stop", "critical_handling": "Report immediately"}, follow_redirects=True)
    # in-scope web01, out-of-scope dc01, one contact
    t = tok(c.get(f"/engagement/{eid}").get_data(as_text=True))
    c.post(f"/engagement/{eid}/scope/add", data={"_csrf": t, "kind": "in", "asset_id": str(web)}, follow_redirects=True)
    t = tok(c.get(f"/engagement/{eid}").get_data(as_text=True))
    c.post(f"/engagement/{eid}/scope/add", data={"_csrf": t, "kind": "out", "label": "10.0.0.9"}, follow_redirects=True)
    t = tok(c.get(f"/engagement/{eid}").get_data(as_text=True))
    c.post(f"/engagement/{eid}/contact/add", data={"_csrf": t, "name": "Ava"}, follow_redirects=True)

    # ordering guard: stage 3 before stage 1/2 must not store a completed run
    imp(c, eid, "10.0.0.5", 3, xml_full())
    with A.app.app_context():
        r = A.get_db().execute("SELECT * FROM scan_run WHERE engagement_id=? AND stage=3", (eid,)).fetchall()
        assert all(x["status"] != "completed" for x in r), "stage 3 ran before unlock"

    # proper order: 1,2,3,4 via import
    imp(c, eid, "10.0.0.5", 1, xml_host_up())
    imp(c, eid, "10.0.0.5", 2, xml_default())
    imp(c, eid, "10.0.0.5", 3, xml_full())
    imp(c, eid, "10.0.0.5", 4, xml_version())
    with A.app.app_context():
        db = A.get_db()
        done = db.execute("SELECT stage FROM scan_run WHERE engagement_id=? AND status='completed'", (eid,)).fetchall()
        stages_done = {x["stage"] for x in done}
        assert {1, 2, 3, 4} <= stages_done, f"stages missing: {stages_done}"
        # filtered 445 recorded from the full scan
        assert db.execute("SELECT 1 FROM scan_port WHERE engagement_id=? AND port=445 AND state='filtered'", (eid,)).fetchone()
        # version detection recorded OpenSSH 8.2p1 on 22
        assert db.execute("SELECT 1 FROM scan_port WHERE engagement_id=? AND port=22 AND version='8.2p1'", (eid,)).fetchone()

    # scope blocking: out-of-scope target records a blocked run
    imp(c, eid, "10.0.0.9", 1, xml_host_up())
    with A.app.app_context():
        b = A.get_db().execute("SELECT * FROM scan_run WHERE engagement_id=? AND target='10.0.0.9'", (eid,)).fetchone()
        assert b and b["status"] == "blocked" and "out-of-scope" in (b["skip_reason"] or ""), "out-of-scope not blocked"

    # baseline: expect ssh 22 min 9.0 and https 443; drift should flag outdated 22 and missing 443
    t = tok(c.get(f"/asset/{web}/baseline").get_data(as_text=True))
    c.post(f"/asset/{web}/baseline", data={"_csrf": t, "action": "add", "port": "22", "protocol": "tcp",
           "service": "ssh", "min_version": "9.0"}, follow_redirects=True)
    t = tok(c.get(f"/asset/{web}/baseline").get_data(as_text=True))
    c.post(f"/asset/{web}/baseline", data={"_csrf": t, "action": "add", "port": "443", "protocol": "tcp",
           "service": "https"}, follow_redirects=True)
    page = c.get(f"/engagement/{eid}/scan").get_data(as_text=True)
    assert "Baseline drift" in page, "baseline drift not shown"
    assert "Filtered ports seen only in the full scan" in page, "filtered-only-in-full not flagged"

    # window blocking on a second engagement whose window is in the past
    t = tok(c.get("/engagements/new").get_data(as_text=True))
    c.post("/engagements/new", data={"_csrf": t, "name": "Past Window", "critical_handling": "Report immediately"},
           follow_redirects=True)
    with A.app.app_context():
        eid2 = A.get_db().execute("SELECT id FROM engagement WHERE name='Past Window'").fetchone()["id"]
    past1 = (datetime.date.today() - datetime.timedelta(days=10)).isoformat()
    past2 = (datetime.date.today() - datetime.timedelta(days=5)).isoformat()
    t = tok(c.get(f"/engagement/{eid2}/edit").get_data(as_text=True))
    c.post(f"/engagement/{eid2}/edit", data={"_csrf": t, "name": "Past Window", "approved_by": "CISO",
           "approval_date": past1, "goal": "g", "window_start": f"{past1}T00:00", "window_end": f"{past2}T00:00",
           "stop_condition": "stop", "critical_handling": "Report immediately"}, follow_redirects=True)
    t = tok(c.get(f"/engagement/{eid2}").get_data(as_text=True))
    c.post(f"/engagement/{eid2}/scope/add", data={"_csrf": t, "kind": "in", "asset_id": str(web)}, follow_redirects=True)
    t = tok(c.get(f"/engagement/{eid2}").get_data(as_text=True))
    c.post(f"/engagement/{eid2}/contact/add", data={"_csrf": t, "name": "Ava"}, follow_redirects=True)
    imp(c, eid2, "10.0.0.5", 1, xml_host_up())
    with A.app.app_context():
        b = A.get_db().execute("SELECT * FROM scan_run WHERE engagement_id=? ORDER BY id DESC LIMIT 1", (eid2,)).fetchone()
        assert b["status"] == "blocked" and "test window" in (b["skip_reason"] or ""), "past window not blocked"

    # create a finding from a scan result (port 22 on web01)
    with A.app.app_context():
        pid = A.get_db().execute("SELECT id FROM scan_port WHERE engagement_id=? AND port=22 AND version='8.2p1' LIMIT 1", (eid,)).fetchone()["id"]
    t = tok(c.get(f"/engagement/{eid}/scan").get_data(as_text=True))
    c.post(f"/engagement/{eid}/scan/port/{pid}/finding", data={"_csrf": t}, follow_redirects=True)
    with A.app.app_context():
        f = A.get_db().execute("SELECT * FROM findings WHERE engagement_id=? AND source_tool='Guided scan' ORDER BY id DESC LIMIT 1", (eid,)).fetchone()
        assert f, "finding not created from scan result"
        assert f["evidence_observed"] and "22" in f["vulnerability"], "finding not prefilled"
        assert "UDP not scanned" in (f["limitation"] or ""), "limitation did not note skipped UDP"
        assert A.get_db().execute("SELECT 1 FROM evidence WHERE finding_id=?", (f["id"],)).fetchone(), "scan output not attached"

    # report carries a scan coverage section
    rep = c.get(f"/engagement/{eid}/export/pdf").get_data(as_text=True)
    assert "Scan coverage" in rep and "Full TCP scan" in rep, "coverage missing from report"

    print("scan integration tests passed")


if __name__ == "__main__":
    try:
        main()
    finally:
        import shutil
        shutil.rmtree(_tmp, ignore_errors=True)
