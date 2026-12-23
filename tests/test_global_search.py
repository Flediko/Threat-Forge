"""
Global Search API & Command Palette Tests
===========================================
Verifies role-based access control, user isolation, credential safety,
and command palette rendering for /api/search/.

Run with:
    python tests/test_global_search.py
"""

import json
import os
from pathlib import Path
import sys
import tempfile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

_TMPDIR = tempfile.TemporaryDirectory()
_TEST_DB = Path(_TMPDIR.name) / "search_test.db"
os.environ["USE_SQLITE"] = "1"
os.environ["THREATFORGE_DB_PATH"] = str(_TEST_DB)
os.environ["TF_DISABLE_DOTENV"] = "1"
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "threatforge.settings")

import django

django.setup()

from django.test import Client, override_settings

from services.auth import hash_password, register_user
from services.db import create_user, init_db, insert_activity, insert_scan, save_user_preferences, utc_now_iso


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


def test_global_search_rbac_and_rendering():
    init_db(_TEST_DB)
    alice_id = register_user("alice_s", "alice@example.com", "StrongPass123", db_path=_TEST_DB)["user_id"]
    bob_id = register_user("bob_s", "bob@example.com", "StrongPass123", db_path=_TEST_DB)["user_id"]
    ph, salt = hash_password("AdminPass123")
    admin_id = create_user("admin_s", "admin@example.com", ph, salt, role="admin", db_path=_TEST_DB)

    alice_scan_id = insert_scan(
        alice_id, "https://alice-app.example/", utc_now_iso(), 1.0, 45, "C", 2, 0, 2, 0,
        json.dumps({"target": "https://alice-app.example/", "secret": "ALICE_BLOB"}), 1, db_path=_TEST_DB,
    )
    insert_scan(
        bob_id, "https://bob-secret.example/", utc_now_iso(), 1.0, 88, "F", 5, 3, 2, 0,
        json.dumps({"target": "https://bob-secret.example/", "secret": "BOB_BLOB"}), 1, db_path=_TEST_DB,
    )
    save_user_preferences(
        alice_id,
        prefs_patch={
            "saved_views": [
                {"id": "sv_a1", "scope": "history", "name": "Alice Critical View", "state": {}, "is_default": False}
            ]
        },
        db_path=_TEST_DB,
    )
    insert_activity("scan_finished", user_id=alice_id, username="alice_s", detail="alice-app completed", db_path=_TEST_DB)
    insert_activity("scan_finished", user_id=bob_id, username="bob_s", detail="bob-secret completed", db_path=_TEST_DB)

    with override_settings(ALLOWED_HOSTS=["*"], SESSION_ENGINE="django.contrib.sessions.backends.cache"):
        # 1. Anonymous user sees only public pages
        anon = Client()
        r_anon = anon.get("/api/search/?q=terms")
        assert r_anon.status_code == 200
        d_anon = r_anon.json()
        assert any("Terms" in p["title"] for p in d_anon["pages"])
        assert d_anon["scans"] == [] and d_anon["users"] == [] and d_anon["activity"] == []

        # 2. Regular user Alice sees ONLY her own scans/views/activity, NEVER Bob's, and NO users
        c_alice = Client()
        s = c_alice.session
        s["auth_user_id"] = alice_id
        s.save()

        d_alice = c_alice.get("/api/search/?q=alice").json()
        assert any(sc["id"] == alice_scan_id for sc in d_alice["scans"])
        assert any(v["name"] == "Alice Critical View" for v in d_alice["saved_views"])
        assert any("alice-app" in ev["detail"] for ev in d_alice["activity"])
        assert d_alice["users"] == []
        assert "ALICE_BLOB" not in json.dumps(d_alice)

        # Numeric ID search finds Alice's scan
        d_num = c_alice.get(f"/api/search/?q=%23{alice_scan_id}").json()
        assert len(d_num["scans"]) == 1 and d_num["scans"][0]["id"] == alice_scan_id

        # Searching for Bob's target/activity must return nothing for Alice
        d_leak = c_alice.get("/api/search/?q=bob-secret").json()
        assert d_leak["scans"] == [] and d_leak["users"] == [] and d_leak["activity"] == []

        # 3. Admin sees all scans, users (without credentials), and admin pages
        c_admin = Client()
        s = c_admin.session
        s["auth_user_id"] = admin_id
        s.save()

        d_admin = c_admin.get("/api/search/?q=bob").json()
        assert any("bob-secret" in sc["target"] for sc in d_admin["scans"])
        assert any(u["username"] == "bob_s" for u in d_admin["users"])
        assert "password_hash" not in json.dumps(d_admin)
        assert "salt" not in json.dumps(d_admin)
        assert "BOB_BLOB" not in json.dumps(d_admin)

        # 4. Command palette renders across key pages
        for path in ("/", "/scan/", "/history/", "/profile/"):
            html = c_alice.get(path).content.decode("utf-8")
            assert 'id="tf-global-search-modal"' in html and "data-open-search" in html, path
        html_admin = c_admin.get("/admin-panel/").content.decode("utf-8")
        assert 'id="tf-global-search-modal"' in html_admin and "data-open-search" in html_admin


if __name__ == "__main__":
    print("Running ThreatForge global search tests...\n")
    ok = run_test("Global search RBAC, isolation, credential safety & palette render", test_global_search_rbac_and_rendering)
    _TMPDIR.cleanup()
    print("\n" + "=" * 50)
    if ok:
        print("ALL 1 GLOBAL SEARCH CHECK PASSED")
        sys.exit(0)
    else:
        print("GLOBAL SEARCH CHECK FAILED")
        sys.exit(1)
