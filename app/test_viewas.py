"""Integration self-test for the admin view-as (impersonation) feature.

Covers starting and ending a view-as session, that the password-change and MFA
gates are bypassed for the viewed user, that an admin cannot view as another
admin, that a non-admin cannot start one, and that both switches are logged.

Run directly: python test_viewas.py
"""
import os
import re
import tempfile

_tmp = tempfile.mkdtemp(prefix="argus_viewas_")
os.environ["ARGUS_DB"] = os.path.join(_tmp, "v.db")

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
        # a viewer who has NOT set a password or MFA yet, to prove the gates are bypassed
        viewer = auth.create_user(db, "kwame", "Kwame", "v@x.e", "temp-Pass-1!", "viewer", must_change=True)
        admin2 = auth.create_user(db, "ama", "Ama", "a2@x.e", "Argus-Admin-2!", "admin", must_change=False)
        # a fully set-up viewer, to test that a legit non-admin still cannot start view-as
        viewer2 = auth.create_user(db, "yaw", "Yaw", "v2@x.e", "Viewer-Pass-1!", "viewer", must_change=False)
        db.execute("UPDATE users SET mfa_secret=?, mfa_enabled=1 WHERE id=?", (mfa.random_base32(), viewer2))
        db.commit()

    c = A.app.test_client()
    with c.session_transaction() as s:
        s["uid"] = admin

    # start view-as the viewer
    t = tok(c.get("/users").get_data(as_text=True))
    r = c.post(f"/users/{viewer}/view-as", data={"_csrf": t}, follow_redirects=False)
    assert r.status_code == 302 and "/mfa" not in r.headers.get("Location", ""), "view-as did not land cleanly"
    with c.session_transaction() as s:
        assert s.get("impersonator_id") == admin and s.get("uid") == viewer, "session not switched"

    # the dashboard loads as the viewer even though the viewer must_change_pw and has no MFA
    assert c.get("/dashboard").status_code == 200, "gates not bypassed during view-as"
    # the banner shows on a normal page
    body = c.get("/dashboard").get_data(as_text=True)
    assert "Viewing as" in body and "Return to admin" in body, "banner missing"
    # the viewer cannot reach an admin-only area
    assert c.get("/users").status_code in (302, 403), "viewer reached admin-only page during view-as"

    # return to admin
    t = re.search(r'name="_csrf" value="([^"]+)"', c.get("/dashboard").get_data(as_text=True)).group(1)
    c.post("/return-to-admin", data={"_csrf": t}, follow_redirects=True)
    with c.session_transaction() as s:
        assert not s.get("impersonator_id") and s.get("uid") == admin, "did not return to admin"
    assert c.get("/users").status_code == 200, "admin not restored"

    # cannot view as another admin
    t = tok(c.get("/users").get_data(as_text=True))
    c.post(f"/users/{admin2}/view-as", data={"_csrf": t}, follow_redirects=True)
    with c.session_transaction() as s:
        assert not s.get("impersonator_id"), "started view-as of an admin"

    # a non-admin cannot start a view-as (role_required blocks it)
    c2 = A.app.test_client()
    with c2.session_transaction() as s:
        s["uid"] = viewer2
        s["_csrf"] = "tok123"
    r = c2.post(f"/users/{admin}/view-as", data={"_csrf": "tok123"}, follow_redirects=False)
    assert r.status_code == 302 and r.headers.get("Location", "").endswith("/"), "non-admin not blocked"
    with c2.session_transaction() as s:
        assert not s.get("impersonator_id"), "non-admin impersonation leaked"

    # both switches were logged
    with A.app.app_context():
        logs = A.get_db().execute("SELECT detail FROM activity WHERE action='view-as' ORDER BY id").fetchall()
        joined = " ".join(l["detail"] for l in logs)
        assert "started viewing as kwame" in joined and "stopped viewing as kwame" in joined, joined

    print("view-as integration tests passed")


if __name__ == "__main__":
    try:
        main()
    finally:
        import shutil
        shutil.rmtree(_tmp, ignore_errors=True)
