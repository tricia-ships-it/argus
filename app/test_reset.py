"""Self-test for the account recovery tool (reset_admin.py).

Checks that a reset writes a password the app can verify, clears MFA and the
forced-change flag, that promotion to admin works, and that a fresh admin can
be created when none exists. Offline, on a throwaway database.

Run directly: python test_reset.py
"""
import os
import sqlite3
import tempfile

_tmp = tempfile.mkdtemp(prefix="argus_reset_")
os.environ["ARGUS_DB"] = os.path.join(_tmp, "r.db")

import app as A  # noqa: E402  (builds the schema the same way the app does)
import auth  # noqa: E402
import mfa  # noqa: E402
import reset_admin  # noqa: E402


def main():
    with A.app.app_context():
        A.init_db()
        db = A.get_db()
        admin = auth.create_user(db, "tricia", "Patricia", "a@x.e", "Old-Pass-1!", "admin", must_change=False)
        db.execute("UPDATE users SET mfa_secret=?, mfa_enabled=1 WHERE id=?", (mfa.random_base32(), admin))
        viewer = auth.create_user(db, "kwame", "Kwame", "v@x.e", "temp-Pass-1!", "viewer", must_change=True)
        db.commit()

    # reset the admin password and clear MFA
    db = reset_admin.connect()
    n = reset_admin.reset_password(db, "tricia", "Fresh-Pass-9!")
    assert n == 1, "reset did not update one row"
    row = reset_admin.get_user(db, "tricia")
    assert auth.check_password_hash(row["password_hash"], "Fresh-Pass-9!"), "new password does not verify"
    assert not auth.check_password_hash(row["password_hash"], "Old-Pass-1!"), "old password still works"
    assert row["mfa_enabled"] == 0 and row["mfa_secret"] is None, "MFA not cleared"
    assert row["must_change_pw"] == 0, "forced change not lifted"

    # promote a viewer to admin while resetting (recovery when all admins lost)
    reset_admin.reset_password(db, "kwame", "Kwame-Admin-1!", make_admin=True)
    row = reset_admin.get_user(db, "kwame")
    assert row["role"] == "admin" and row["must_change_pw"] == 0, "promotion failed"
    assert auth.check_password_hash(row["password_hash"], "Kwame-Admin-1!")

    # create a brand-new admin when the username does not exist
    new_id = reset_admin.create_admin(db, "ama", "Ama", "ama@x.e", "Ama-Admin-1!")
    assert new_id, "create_admin returned no id"
    row = reset_admin.get_user(db, "ama")
    assert row["role"] == "admin" and auth.check_password_hash(row["password_hash"], "Ama-Admin-1!")

    # the policy check the prompt uses rejects weak passwords
    assert reset_admin.password_problems("abc", "ama", "ama@x.e"), "weak password not rejected"
    assert reset_admin.password_problems("Ama-Admin-1!", "ama", "ama@x.e") == [], "strong password wrongly rejected"

    print("reset-admin self-tests passed")


if __name__ == "__main__":
    try:
        main()
    finally:
        import shutil
        shutil.rmtree(_tmp, ignore_errors=True)
