"""
Onboarding Wizard Tests
=======================
Verifies server-side user preference persistence, auto-open behavior for
new users on /scan/, API validation, and suppression after completion or
existing scan history.

Run with:
    python tests/test_onboarding.py
"""

import json
import os
from pathlib import Path
import sys
import tempfile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

_TMPDIR = tempfile.TemporaryDirectory()
_TEST_DB = Path(_TMPDIR.name) / "onboarding_test.db"
os.environ["USE_SQLITE"] = "1"
os.environ["THREATFORGE_DB_PATH"] = str(_TEST_DB)
os.environ["TF_DISABLE_DOTENV"] = "1"
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "threatforge.settings")

import django

django.setup()

from django.test import Client, override_settings

from services.auth import register_user
from services.db import (
    get_user_preferences,
    init_db,
    insert_scan,
    save_user_preferences,
    utc_now_iso,
)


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


def test_user_preferences_roundtrip_and_merge():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "prefs.db"
        init_db(db_file)
        reg = register_user("pref_user", "pref@example.com", "StrongPass123", db_path=db_file)
        uid = reg["user_id"]

        initial = get_user_preferences(uid, db_path=db_file)
        assert initial == {"onboarding_completed": False, "prefs": {}}, initial

        saved1 = save_user_preferences(
            uid,
            onboarding_completed=True,
            prefs_patch={"default_scan_mode": "high"},
            db_path=db_file,
        )
        assert saved1["onboarding_completed"] is True
        assert saved1["prefs"] == {"default_scan_mode": "high"}

        # Partial merge keeps existing keys and state
        saved2 = save_user_preferences(
            uid,
            prefs_patch={"custom_key": "keep_me"},
            db_path=db_file,
        )
        assert saved2["onboarding_completed"] is True
        assert saved2["prefs"] == {"default_scan_mode": "high", "custom_key": "keep_me"}

        loaded = get_user_preferences(uid, db_path=db_file)
        assert loaded == saved2, loaded


def test_onboarding_wizard_flow_and_api_validation():
    init_db(_TEST_DB)
    reg_new = register_user("onboard_new", "new@example.com", "StrongPass123", db_path=_TEST_DB)
    uid_new = reg_new["user_id"]

    reg_exp = register_user("onboard_exp", "exp@example.com", "StrongPass123", db_path=_TEST_DB)
    uid_exp = reg_exp["user_id"]
    insert_scan(
        user_id=uid_exp,
        target="https://example.com",
        started_at=utc_now_iso(),
        duration_sec=1.0,
        risk_score=10,
        grade="A",
        total_findings=0,
        high_count=0,
        medium_count=0,
        low_count=0,
        report_json=json.dumps({"target": "https://example.com", "findings": []}),
        authorized_confirmed=1,
        db_path=_TEST_DB,
    )

    with override_settings(
        ALLOWED_HOSTS=["*"],
        SESSION_ENGINE="django.contrib.sessions.backends.cache",
    ):
        # 1. Unauthenticated API call returns 401
        anon = Client()
        r_unauth = anon.post(
            "/api/user/onboarding/",
            data=json.dumps({"completed": True}),
            content_type="application/json",
        )
        assert r_unauth.status_code == 401, r_unauth.status_code

        # 2. Brand new user sees auto-open onboarding wizard
        client = Client()
        sess = client.session
        sess["auth_user_id"] = uid_new
        sess.save()

        r1 = client.get("/scan/")
        assert r1.status_code == 200
        html1 = r1.content.decode("utf-8")
        assert 'id="tf-onboarding-modal"' in html1
        assert 'data-auto-open="true"' in html1
        assert 'data-default-mode="mid"' in html1

        # 3. Invalid scan mode is rejected with 400
        r_bad = client.post(
            "/api/user/onboarding/",
            data=json.dumps({"completed": True, "default_scan_mode": "extreme"}),
            content_type="application/json",
        )
        assert r_bad.status_code == 400, r_bad.status_code

        # 4. Valid completion saves state & default mode
        r_ok = client.post(
            "/api/user/onboarding/",
            data=json.dumps({"completed": True, "default_scan_mode": "high"}),
            content_type="application/json",
        )
        assert r_ok.status_code == 200, r_ok.content
        payload = r_ok.json()
        assert payload["ok"] is True
        assert payload["preferences"]["onboarding_completed"] is True
        assert payload["preferences"]["prefs"]["default_scan_mode"] == "high"

        # 5. Subsequent visit does NOT auto-open and applies saved default mode
        r2 = client.get("/scan/")
        assert r2.status_code == 200
        html2 = r2.content.decode("utf-8")
        assert 'data-auto-open="false"' in html2
        assert 'data-default-mode="high"' in html2

        # 6. Experienced user (with existing scan) does NOT auto-open
        client_exp = Client()
        sess_exp = client_exp.session
        sess_exp["auth_user_id"] = uid_exp
        sess_exp.save()
        r_exp = client_exp.get("/scan/")
        assert r_exp.status_code == 200
        assert 'data-auto-open="false"' in r_exp.content.decode("utf-8")


if __name__ == "__main__":
    print("Running ThreatForge onboarding wizard tests...\n")
    suite = [
        ("user_preferences round-trip & partial merge", test_user_preferences_roundtrip_and_merge),
        ("Onboarding auto-open, persistence & API validation", test_onboarding_wizard_flow_and_api_validation),
    ]
    results = [run_test(name, fn) for name, fn in suite]
    _TMPDIR.cleanup()
    print("\n" + "=" * 50)
    if all(results):
        print(f"ALL {len(results)} ONBOARDING CHECKS PASSED")
        sys.exit(0)
    else:
        print("SOME ONBOARDING CHECKS FAILED")
        sys.exit(1)
