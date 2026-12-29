"""Integration self-test for navigation and understanding helpers: sidebar tab
descriptions, the back button, and the SIEM explainer. Offline, throwaway DB.

Run directly: python test_nav.py
"""
import os
import tempfile

os.environ["ARGUS_DB"] = os.path.join(tempfile.mkdtemp(prefix="argus_nav_"), "a.db")

import app as A  # noqa: E402
import auth  # noqa: E402


def main():
    with A.app.app_context():
        A.init_db()
        db = A.get_db()
        A.set_setting(db, "mfa_required", "off")
        admin = auth.create_user(db, "t", "P", "a@x.e", "Argus-Admin-1!", "admin", must_change=False)
    c = A.app.test_client()
    with c.session_transaction() as s:
        s["uid"] = admin

    page = c.get("/dashboard").get_data(as_text=True)
    assert 'id="backBtn"' in page, "back button missing"
    assert 'data-tip="' in page, "sidebar tabs carry no description"
    # a couple of specific descriptions come through
    assert "worth your attention" in page or "raised from your logs" in page, "SIEM alerts tip missing"
    assert "control frameworks you follow" in page, "Compliance tip missing"

    ov = c.get("/siem/dashboard").get_data(as_text=True)
    assert "How the SIEM works" in ov, "SIEM explainer missing"
    assert "class=\"explainer\"" in ov, "explainer panel not rendered"
    assert "Collect." in ov and "Detect." in ov and "Respond." in ov, "explainer steps missing"

    print("test_nav: PASS")


if __name__ == "__main__":
    main()
