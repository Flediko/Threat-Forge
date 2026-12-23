"""
Saved Views & Server-Side History Filter Tests
==============================================
Verifies saved views CRUD, default view auto-loading, RBAC for admin views,
and server-side SQL filtering/sorting/density/pagination on /history/
without embedding full report JSON.

Run with:
    python tests/test_saved_views.py
"""

import json
import os
from pathlib import Path
import re
import sys
import tempfile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

_TMPDIR = tempfile.TemporaryDirectory()
_TEST_DB = Path(_TMPDIR.name) / "saved_views_test.db"
os.environ["USE_SQLITE"] = "1"
os.environ["THREATFORGE_DB_PATH"] = str(_TEST_DB)
os.environ["TF_DISABLE_DOTENV"] = "1"
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "threatforge.settings")

import django

django.setup()

from django.test import Client, override_settings

from services.auth import hash_password, register_user
from services.db import create_user, init_db, insert_scan


def run_test(name: str, fn) -> bool:
    try:
        fn()
        print(f"[PASS] {name}")
        return True
    except AssertionError as exc:
        print(f"[FAIL] {name}: Assertion failed - {exc}")
        return False
    except Exception as exc:
        print(f"[FAIL] {name}: Unexpected error - {type(exc).__name__}: {exc}")
        return False


def test_saved_views_and_history_filters():
    init_db(_TEST_DB)
    reg_u = register_user("sv_user", "svu@example.com", "StrongPass123", db_path=_TEST_DB)
    uid = reg_u["user_id"]
    ph, salt = hash_password("AdminPass123")
    aid = create_user("sv_admin", "sva@example.com", ph, salt, role="admin", db_path=_TEST_DB)

    # Seed scans with distinct targets, grades, risk scores & high counts
    samples = [
        ("https://alpha.example/", "2026-12-01T10:00:00Z", 90, "F", 3, 2, 1),
        ("https://beta.example/", "2026-12-02T10:00:00Z", 15, "A", 0, 1, 0),
        ("https://alpha-staging.example/", "2026-12-03T10:00:00Z", 65, "D", 1, 2, 0),
        ("https://gamma.example/", "2026-12-04T10:00:00Z", 45, "C", 0, 2, 1),
    ]
    for idx, (target, started_at, score, grade, hi, med, lo) in enumerate(samples):
        insert_scan(
            user_id=uid,
            target=target,
            started_at=started_at,
            duration_sec=1.0,
            risk_score=score,
            grade=grade,
            total_findings=hi + med + lo,
            high_count=hi,
            medium_count=med,
            low_count=lo,
            report_json=json.dumps({"target": target, "secret_blob": f"SV_SENTINEL_{idx}"}),
            authorized_confirmed=1,
            db_path=_TEST_DB,
        )

    with override_settings(ALLOWED_HOSTS=["*"], SESSION_ENGINE="django.contrib.sessions.backends.cache"):
        # 1. Unauthenticated -> 401
        anon = Client()
        assert anon.get("/api/user/saved-views/?scope=history").status_code == 401
        assert anon.post(
            "/api/user/saved-views/",
            data=json.dumps({"scope": "history", "name": "Test"}),
            content_type="application/json",
        ).status_code == 401

        # 2. Regular user
        client = Client()
        sess = client.session
        sess["auth_user_id"] = uid
        sess.save()

        # Invalid scope & blank name -> 400
        assert client.get("/api/user/saved-views/?scope=bogus").status_code == 400
        assert client.post(
            "/api/user/saved-views/",
            data=json.dumps({"scope": "history", "action": "save", "name": "   "}),
            content_type="application/json",
        ).status_code == 400

        # Non-admin accessing admin scope -> 403
        assert client.get("/api/user/saved-views/?scope=admin").status_code == 403
        assert client.post(
            "/api/user/saved-views/",
            data=json.dumps({"scope": "admin", "action": "save", "name": "Hack"}),
            content_type="application/json",
        ).status_code == 403

        # Save default history view (q='alpha', min_high=1, sort='risk_desc', density='compact', page_size=10)
        r_save = client.post(
            "/api/user/saved-views/",
            data=json.dumps({
                "scope": "history",
                "action": "save",
                "name": "Alpha High Risk",
                "is_default": True,
                "state": {
                    "q": "alpha",
                    "min_high": 1,
                    "sort": "risk_desc",
                    "density": "compact",
                    "page_size": 10,
                },
            }),
            content_type="application/json",
        )
        assert r_save.status_code == 200, r_save.content
        sv_id = r_save.json()["saved_view"]["id"]

        # GET /history/ auto-applies default saved view
        r_def = client.get("/history/")
        assert r_def.status_code == 200
        html_def = r_def.content.decode("utf-8")
        tbody_match = re.search(r'<table id="history-scans-table".*?<tbody>(.*?)</tbody>', html_def, re.S)
        assert tbody_match, "Missing history table tbody"
        tbody_def = tbody_match.group(1)
        assert "Alpha High Risk" in html_def, "Saved view chip missing"
        assert "https://alpha.example/" in tbody_def, "alpha.example missing from table"
        assert "https://alpha-staging.example/" in tbody_def, "alpha-staging.example missing from table"
        assert "https://beta.example/" not in tbody_def, "beta.example should be filtered out"
        assert "https://gamma.example/" not in tbody_def, "gamma.example should be filtered out"
        assert "is-compact" in html_def, "compact density class missing"
        assert "SV_SENTINEL_" not in html_def, "report_json leaked into HTML"
        # Sorted by risk_desc: 90/100 (alpha.example) must appear before 65/100 (alpha-staging.example)
        assert tbody_def.index("https://alpha.example/") < tbody_def.index("https://alpha-staging.example/"), (
            "risk_desc sort order wrong"
        )

        # GET /history/?reset=1 bypasses default view and shows all 4 scans
        r_reset = client.get("/history/?reset=1")
        html_reset = r_reset.content.decode("utf-8")
        assert len(re.findall(r'<tr id="scan-row-\d+"', html_reset)) == 4
        assert "SV_SENTINEL_" not in html_reset

        # Explicit grade filter
        r_grade = client.get("/history/?grade=A")
        html_grade = r_grade.content.decode("utf-8")
        assert len(re.findall(r'<tr id="scan-row-\d+"', html_grade)) == 1
        assert "https://beta.example/" in html_grade

        # Clear default and delete saved view
        r_unset = client.post(
            "/api/user/saved-views/",
            data=json.dumps({"scope": "history", "action": "set_default", "id": ""}),
            content_type="application/json",
        )
        assert r_unset.status_code == 200
        assert all(not v["is_default"] for v in r_unset.json()["views"])

        r_del = client.post(
            "/api/user/saved-views/",
            data=json.dumps({"scope": "history", "action": "delete", "id": sv_id}),
            content_type="application/json",
        )
        assert r_del.status_code == 200 and r_del.json()["views"] == []

        # 3. Admin saved views
        admin_client = Client()
        asess = admin_client.session
        asess["auth_user_id"] = aid
        asess.save()

        r_admin_sv = admin_client.post(
            "/api/user/saved-views/",
            data=json.dumps({
                "scope": "admin",
                "action": "save",
                "name": "Users Compact",
                "is_default": True,
                "state": {"view": "users", "search": "sv_user", "density": "compact"},
            }),
            content_type="application/json",
        )
        assert r_admin_sv.status_code == 200, r_admin_sv.content
        html_admin = admin_client.get("/admin-panel/").content.decode("utf-8")
        assert "Users Compact" in html_admin
        assert 'data-saved-views="admin"' in html_admin


if __name__ == "__main__":
    print("Running ThreatForge saved views tests...\n")
    ok = run_test("Saved views CRUD, RBAC, default view & History SQL filtering", test_saved_views_and_history_filters)
    _TMPDIR.cleanup()
    print("\n" + "=" * 50)
    if ok:
        print("ALL 1 SAVED VIEWS CHECK PASSED")
        sys.exit(0)
    else:
        print("SAVED VIEWS CHECK FAILED")
        sys.exit(1)
