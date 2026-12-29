"""Integration self-test for prefilling Rules of Engagement from a document.

Covers: reading pasted text and a .docx upload into the form, highlighting what
is missing, and creating an engagement with the parsed scope and contacts,
including linking a scope target to an inventory asset. Offline, throwaway DB.

Run directly: python test_roe_prefill.py
"""
import io
import os
import re
import tempfile
import zipfile

os.environ["ARGUS_DB"] = os.path.join(tempfile.mkdtemp(prefix="argus_roe_"), "a.db")

import app as A  # noqa: E402
import auth  # noqa: E402

ROE_TEXT = (
    "Rules of Engagement\n"
    "Engagement name: Q1 External Network Test\n"
    "Authorised by: Kwame Mensah, CISO\n"
    "Approval date: 12/01/2026\n"
    "Objective: Confirm the perimeter holds from the internet.\n"
    "Test window start: 2026-02-01 20:00\n"
    "Test window end: 2026-02-07 06:00\n"
    "Stop condition: Stop on any service disruption.\n\n"
    "In scope\n10.10.1.40\nweb01.example.local\n\n"
    "Emergency contacts\nAma Owusu, SOC Lead, +233 20 123 4567\n"
)


def tok(c, path):
    m = re.search(r'name="_csrf" value="([^"]+)"', c.get(path).get_data(as_text=True))
    return m.group(1) if m else ""


def main():
    with A.app.app_context():
        A.init_db()
        db = A.get_db()
        A.set_setting(db, "mfa_required", "off")
        admin = auth.create_user(db, "t", "P", "a@x.e", "Argus-Admin-1!", "admin", must_change=False)
        db.execute("INSERT INTO assets(ip, hostname, criticality) VALUES('10.10.1.40','web01','High')")
        db.commit()
    c = A.app.test_client()
    with c.session_transaction() as s:
        s["uid"] = admin

    # the new page offers the prefill box
    assert "Prefill from a signed document" in c.get("/engagements/new").get_data(as_text=True)

    # prefill from pasted text
    r = c.post("/engagements/new/prefill", data={"_csrf": tok(c, "/engagements/new"),
               "roe_text": ROE_TEXT}, follow_redirects=True)
    body = r.get_data(as_text=True)
    assert 'value="Q1 External Network Test"' in body, "name not prefilled"
    assert 'value="2026-01-12"' in body, "approval date not normalised/prefilled"
    assert 'value="2026-02-01T20:00"' in body, "window start not prefilled"
    assert "10.10.1.40" in body and "web01.example.local" in body, "scope not prefilled"
    assert "Ama Owusu" in body, "contact not prefilled"
    # this document is complete, so nothing should be flagged
    assert "needs-review" not in body, "a complete document should not highlight anything"

    # a sparse document highlights the required fields it is missing
    sparse = c.post("/engagements/new/prefill", data={"_csrf": tok(c, "/engagements/new"),
             "roe_text": "Engagement name: Bare Minimum\n"}, follow_redirects=True).get_data(as_text=True)
    assert "needs-review" in sparse, "missing required fields were not highlighted"

    # prefill from a .docx upload
    doc_xml = ('<?xml version="1.0"?><w:document xmlns:w="x"><w:body>'
               '<w:p><w:r><w:t>Engagement name: Doc Upload Test</w:t></w:r></w:p>'
               '<w:p><w:r><w:t>Approved by: Ada Lovelace</w:t></w:r></w:p>'
               '</w:body></w:document>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", doc_xml)
    r = c.post("/engagements/new/prefill", data={"_csrf": tok(c, "/engagements/new"),
               "roe_file": (io.BytesIO(buf.getvalue()), "roe.docx")},
               content_type="multipart/form-data", follow_redirects=True)
    assert 'value="Doc Upload Test"' in r.get_data(as_text=True), "docx name not prefilled"

    # create the engagement with parsed fields, scope and contacts
    r = c.post("/engagements/new", data={
        "_csrf": tok(c, "/engagements/new"),
        "name": "Q1 External Network Test",
        "approved_by": "Kwame Mensah, CISO",
        "approval_date": "2026-01-12",
        "goal": "Confirm the perimeter holds.",
        "window_start": "2026-02-01T20:00", "window_end": "2026-02-07T06:00",
        "stop_condition": "Stop on any service disruption.",
        "critical_handling": "Report immediately",
        "scope_in": "10.10.1.40\nweb01.example.local",
        "scope_out": "10.10.2.0/24",
        "contacts_text": "Ama Owusu, SOC Lead, +233 20 123 4567\nTunde Bello, Lead Tester, +234 80 9988 7766 | tester",
    }, follow_redirects=False)
    assert r.status_code in (302, 303), r.status_code

    with A.app.app_context():
        db = A.get_db()
        e = db.execute("SELECT * FROM engagement WHERE name='Q1 External Network Test'").fetchone()
        assert e, "engagement not created"
        assert e["approved_by"].startswith("Kwame")
        assert e["window_start"] == "2026-02-01T20:00"
        eid = e["id"]
        scope = db.execute("SELECT * FROM engagement_scope WHERE engagement_id=?", (eid,)).fetchall()
        kinds = sorted(s["kind"] for s in scope)
        assert kinds.count("in") == 2 and kinds.count("out") == 1, kinds
        linked = [s for s in scope if s["asset_id"]]
        assert any(s["label"] == "10.10.1.40" for s in linked), "scope target not linked to asset"
        contacts = db.execute("SELECT * FROM engagement_contact WHERE engagement_id=?", (eid,)).fetchall()
        assert len(contacts) == 2, len(contacts)
        assert any(ct["side"] == "testing" for ct in contacts), "tester side not detected"

    print("test_roe_prefill: PASS")


if __name__ == "__main__":
    main()
