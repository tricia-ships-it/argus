"""Argus account recovery, run from the command line on the machine that holds
the database.

This is the supported way to recover when an administrator has forgotten their
own password and no other admin can reset it. It works only for whoever already
has access to the server and the database file, which is the real security
boundary for a self-hosted, offline tool. There is deliberately no self-service
reset in the web app itself.

Usage, from the app folder:

  python reset_admin.py --list          show every account and its role
  python reset_admin.py                 interactive: pick an account and reset it
  python reset_admin.py --username NAME  reset that account (prompts for the password)
  python reset_admin.py --username NAME --make-admin   reset and promote to admin

The new password is typed at a hidden prompt, never passed on the command line,
so it does not end up in your shell history. Resetting also clears that
account's MFA, so the person sets up their authenticator again at next sign-in.
If the username does not exist (for example every admin was lost), the tool
offers to create a fresh admin with that name.
"""
import argparse
import getpass
import os
import sqlite3
import sys
from datetime import datetime

# Import the app's own hashing and password policy so a recovered password is
# stored and judged exactly as the web app would.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from auth import generate_password_hash, password_problems  # noqa: E402

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("ARGUS_DB") or os.path.join(APP_DIR, "vapt.db")


def connect(db_path=DB_PATH):
    if not os.path.exists(db_path):
        raise SystemExit(f"No database found at {db_path}. Start Argus once first, "
                         "or set ARGUS_DB to the right path.")
    db = sqlite3.connect(db_path)
    db.row_factory = sqlite3.Row
    return db


def user_columns(db):
    return {r[1] for r in db.execute("PRAGMA table_info(users)")}


def list_users(db):
    return db.execute("SELECT id, username, display_name, email, role, active FROM users "
                      "ORDER BY role, username").fetchall()


def get_user(db, username):
    return db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()


def reset_password(db, username, password, make_admin=False):
    """Reset a user's password, clear any MFA, and lift a forced password change.
    Optionally promote the account to admin. Returns the number of rows changed.
    """
    cols = user_columns(db)
    sets = ["password_hash=?"]
    args = [generate_password_hash(password)]
    if "must_change_pw" in cols:
        sets.append("must_change_pw=0")
    for c in ("mfa_enabled", "mfa_secret", "mfa_backup"):
        if c in cols:
            sets.append(f"{c}={'0' if c == 'mfa_enabled' else 'NULL'}")
    if make_admin:
        sets.append("role='admin'")
        sets.append("active=1")
    n = db.execute(f"UPDATE users SET {', '.join(sets)} WHERE username=?", (*args, username)).rowcount
    db.commit()
    return n


def create_admin(db, username, display_name, email, password):
    cols = user_columns(db)
    base_cols = ["username", "display_name", "email", "password_hash", "role", "active"]
    vals = [username, display_name or username, email or "", generate_password_hash(password), "admin", 1]
    if "must_change_pw" in cols:
        base_cols.append("must_change_pw")
        vals.append(0)
    if "created_at" in cols:
        base_cols.append("created_at")
        vals.append(datetime.now().isoformat(timespec="seconds"))
    db.execute(f"INSERT INTO users({', '.join(base_cols)}) VALUES ({', '.join('?' for _ in base_cols)})", vals)
    db.commit()
    return db.execute("SELECT last_insert_rowid()").fetchone()[0]


def _prompt_password(username, email):
    """Ask for a new password at a hidden prompt, checking it against the same
    policy the app enforces. Blank input generates a strong one and shows it."""
    import secrets
    import string
    while True:
        pw = getpass.getpass("New password (leave blank to generate one): ")
        if not pw:
            alphabet = string.ascii_letters + string.digits + "-_!@#$%"
            pw = "".join(secrets.choice(alphabet) for _ in range(16))
            # make sure a generated one satisfies the policy
            if password_problems(pw, username, email):
                pw = "Ag-" + pw
            print(f"Generated password: {pw}")
            return pw
        problems = password_problems(pw, username, email)
        if problems:
            print("That password will not meet the policy:")
            for p in problems:
                print(f"  - {p}")
            continue
        again = getpass.getpass("Confirm password: ")
        if again != pw:
            print("The two entries did not match. Try again.")
            continue
        return pw


def _print_users(rows):
    if not rows:
        print("No accounts exist yet.")
        return
    print(f"{'id':>3}  {'username':<20} {'role':<8} {'active':<6} name")
    for r in rows:
        print(f"{r['id']:>3}  {r['username']:<20} {r['role']:<8} "
              f"{'yes' if r['active'] else 'no':<6} {r['display_name'] or ''}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Recover an Argus account.")
    ap.add_argument("--list", action="store_true", help="list accounts and exit")
    ap.add_argument("--username", help="account to reset")
    ap.add_argument("--make-admin", action="store_true", help="also promote the account to admin")
    args = ap.parse_args(argv)

    db = connect()
    rows = list_users(db)

    if args.list:
        _print_users(rows)
        return 0

    _print_users(rows)
    print()
    username = args.username or input("Username to reset (or a new name to create an admin): ").strip()
    if not username:
        print("Nothing to do.")
        return 1

    existing = get_user(db, username)
    if existing:
        print(f"Resetting '{username}' ({existing['role']}). This clears its password and MFA.")
        pw = _prompt_password(username, existing["email"] or "")
        reset_password(db, username, pw, make_admin=args.make_admin)
        print(f"\nDone. Sign in as '{username}' with the new password.")
        print("MFA was cleared, so you will set up your authenticator again at first sign-in.")
        return 0

    # No such user: offer to create an admin (covers a lost-every-admin recovery).
    print(f"No account called '{username}' exists.")
    if input("Create it as a new admin? [y/N] ").strip().lower() not in ("y", "yes"):
        print("Nothing changed.")
        return 1
    display = input("Display name: ").strip() or username
    email = input("Email (optional): ").strip()
    pw = _prompt_password(username, email)
    create_admin(db, username, display, email, pw)
    print(f"\nCreated admin '{username}'. Sign in with the new password and set up MFA when prompted.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
