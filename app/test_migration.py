"""Self-test for the engagement / RoE database migration.

Builds a database the way an older Argus deployment would have it, with a
findings table that predates the five-part and engagement columns, then runs
the app's init_db and checks the migration adds the new columns without losing
or breaking the existing findings.

Run directly: python test_migration.py
"""
import os
import sqlite3
import tempfile

# Point the app at a throwaway database before importing it.
_tmp = tempfile.mkdtemp(prefix="argus_mig_")
os.environ["ARGUS_DB"] = os.path.join(_tmp, "legacy.db")

# An older findings table: no evidence_observed, limitation or engagement_id.
LEGACY_FINDINGS = """
CREATE TABLE findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER,
    ip_hostname TEXT, device TEXT, asset_classification TEXT,
    vulnerability TEXT, synopsis TEXT, definition TEXT, cve TEXT,
    risk_statement TEXT, reported_risk TEXT, exploit_available TEXT,
    solution TEXT, asset_owner TEXT,
    detection_date TEXT, remediation_status TEXT DEFAULT 'Pending',
    actual_fix_date TEXT, source_tool TEXT,
    created_at TEXT, updated_at TEXT
);
"""


def main():
    con = sqlite3.connect(os.environ["ARGUS_DB"])
    con.executescript(LEGACY_FINDINGS)
    con.execute(
        "INSERT INTO findings(ip_hostname, vulnerability, risk_statement, solution, "
        "reported_risk, remediation_status) VALUES (?,?,?,?,?,?)",
        ("10.0.0.5", "Legacy weak cipher", "Could be read", "Disable it", "High", "Pending"))
    con.commit()
    con.close()

    # Importing app and running init_db should migrate the old table in place.
    import app
    assert app.DB_PATH == os.environ["ARGUS_DB"], "app did not pick up the test database"
    with app.app.app_context():
        app.init_db()
        db = app.get_db()
        cols = {r[1] for r in db.execute("PRAGMA table_info(findings)")}
        for c in ("evidence_observed", "limitation", "engagement_id"):
            assert c in cols, f"migration did not add {c}"
        # the new engagement tables exist
        for t in ("engagement", "engagement_scope", "engagement_contact", "engagement_doc"):
            db.execute(f"SELECT COUNT(*) FROM {t}")

        # the old finding still loads and reads as incomplete (missing evidence
        # and limitation), not an error
        row = db.execute("SELECT * FROM findings WHERE vulnerability='Legacy weak cipher'").fetchone()
        assert row is not None, "legacy finding lost in migration"
        f = app.enrich(row)
        assert f["five_part_incomplete"] is True, "legacy finding should read as incomplete"
        assert "Evidence" in f["five_part_missing"] and "Limitation" in f["five_part_missing"]
        # the parts it did have are not flagged as missing
        assert "Finding" not in f["five_part_missing"]
        assert "Impact" not in f["five_part_missing"]
        assert "Recommendation" not in f["five_part_missing"]
        # new columns default to empty / null, writable
        assert row["engagement_id"] is None

    print("migration self-tests passed")


if __name__ == "__main__":
    try:
        main()
    finally:
        import shutil
        shutil.rmtree(_tmp, ignore_errors=True)
