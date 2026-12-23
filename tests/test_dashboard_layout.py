"""
Dashboard Widget Customization Tests
====================================
Verifies server-side persistence, input validation, role enforcement,
and reset behavior for customizable widget boards on /scan/, /profile/,
and /admin-panel/.

Run with:
    python tests/test_dashboard_layout.py
"""

from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import sys
import tempfile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

_TMPDIR = tempfile.TemporaryDirectory()
_TEST_DB = Path(_TMPDIR.name) / "layout_test.db"
os.environ["USE_SQLITE"] = "1"
os.environ["THREATFORGE_DB_PATH"] = str(_TEST_DB)
os.environ["TF_DISABLE_DOTENV"] = "1"
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "threatforge.settings")

import django

django.setup()

from django.test import Client, override_settings

from services.auth import hash_password, register_user
from services.db import create_user, init_db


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


def _extract_layout_json(html: str) -> dict:
    match = re.search(
        r'<script id="dashboard-layout-data" type="application/json">(.*?)</script>',
        html,
        re.S,
    )
    assert match, "Missing dashboard-layout-data JSON script in rendered page"
    return json.loads(match.group(1))


def test_dashboard_layout_api_and_persistence():
    init_db(_TEST_DB)
    reg_u = register_user("layout_user", "layoutu@example.com", "StrongPass123", db_path=_TEST_DB)
    uid = reg_u["user_id"]
    ph, salt = hash_password("AdminPass123")
    aid = create_user("layout_admin", "layouta@example.com", ph, salt, role="admin", db_path=_TEST_DB)

    with override_settings(
        ALLOWED_HOSTS=["*"],
        SESSION_ENGINE="django.contrib.sessions.backends.cache",
    ):
        # 1. Unauthenticated -> 401
        anon = Client()
        r_unauth = anon.post(
            "/api/user/dashboard-layout/",
            data=json.dumps({"dashboard": "scan", "order": ["presets"]}),
            content_type="application/json",
        )
        assert r_unauth.status_code == 401, r_unauth.status_code

        # 2. Signed-in regular user
        client = Client()
        sess = client.session
        sess["auth_user_id"] = uid
        sess.save()

        # Unknown dashboard -> 400
        r_unknown = client.post(
            "/api/user/dashboard-layout/",
            data=json.dumps({"dashboard": "nope"}),
            content_type="application/json",
        )
        assert r_unknown.status_code == 400, r_unknown.status_code

        # Non-admin trying to customize admin dashboard -> 403
        r_forbid = client.post(
            "/api/user/dashboard-layout/",
            data=json.dumps({"dashboard": "admin", "order": ["recent_scans"]}),
            content_type="application/json",
        )
        assert r_forbid.status_code == 403, r_forbid.status_code

        # Save custom scan layout with invalid IDs & omitted valid ID
        r_scan = client.post(
            "/api/user/dashboard-layout/",
            data=json.dumps({
                "dashboard": "scan",
                "order": ["recent_scans", "BOGUS_ID", "recent_scans"],
                "hidden": ["presets", "BOGUS_ID"],
            }),
            content_type="application/json",
        )
        assert r_scan.status_code == 200, r_scan.content
        scan_layout = r_scan.json()["layout"]
        assert scan_layout == {
            "order": ["recent_scans", "engines", "presets"],
            "hidden": ["presets"],
        }, scan_layout

        # Verify GET /scan/ renders saved layout
        html_scan = client.get("/scan/").content.decode("utf-8")
        assert _extract_layout_json(html_scan) == scan_layout
        assert 'data-widget-board="scan"' in html_scan

        # Save custom profile layout
        r_prof = client.post(
            "/api/user/dashboard-layout/",
            data=json.dumps({
                "dashboard": "profile",
                "order": ["security", "grades", "targets", "metrics"],
                "hidden": ["grades"],
            }),
            content_type="application/json",
        )
        assert r_prof.status_code == 200, r_prof.content
        html_prof = client.get("/profile/").content.decode("utf-8")
        assert _extract_layout_json(html_prof) == {
            "order": ["security", "grades", "targets", "metrics"],
            "hidden": ["grades"],
        }
        assert 'data-widget-board="profile"' in html_prof

        # Reset scan layout restores defaults without affecting profile layout
        r_reset = client.post(
            "/api/user/dashboard-layout/",
            data=json.dumps({"dashboard": "scan", "reset": True}),
            content_type="application/json",
        )
        assert r_reset.status_code == 200
        assert r_reset.json()["layout"] == {
            "order": ["engines", "presets", "recent_scans"],
            "hidden": [],
        }
        assert _extract_layout_json(client.get("/profile/").content.decode("utf-8"))["order"][0] == "security"

        # 3. Admin can customize admin dashboard
        admin_client = Client()
        asess = admin_client.session
        asess["auth_user_id"] = aid
        asess.save()

        r_admin = admin_client.post(
            "/api/user/dashboard-layout/",
            data=json.dumps({
                "dashboard": "admin",
                "order": ["recent_scans", "stats", "live_activity", "analytics"],
                "hidden": ["analytics"],
            }),
            content_type="application/json",
        )
        assert r_admin.status_code == 200, r_admin.content
        html_admin = admin_client.get("/admin-panel/").content.decode("utf-8")
        assert _extract_layout_json(html_admin) == {
            "order": ["recent_scans", "stats", "live_activity", "analytics"],
            "hidden": ["analytics"],
        }
        assert 'data-widget-board="admin"' in html_admin


def _direct_widget_ids(html: str, board_name: str) -> list[str]:
    void = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}

    class BoardParser(HTMLParser):
        def __init__(self):
            super().__init__()
            self.depth = 0
            self.board_depth = None
            self.ids = []

        def handle_starttag(self, tag, attrs):
            if tag in void:
                return
            attr_d = dict(attrs)
            if self.board_depth is None and attr_d.get("data-widget-board") == board_name:
                self.board_depth = self.depth
            elif self.board_depth is not None and self.depth == self.board_depth + 1 and "data-widget-id" in attr_d:
                self.ids.append(attr_d["data-widget-id"])
            self.depth += 1

        def handle_endtag(self, tag):
            if tag in void:
                return
            self.depth -= 1
            if self.board_depth is not None and self.depth == self.board_depth:
                self.board_depth = None

    clean = re.sub(r"<script\b[^>]*>.*?</script>", "", html, flags=re.S | re.I)
    parser = BoardParser()
    parser.feed(clean)
    return parser.ids


def test_templates_html_balance_and_direct_widget_children():
    void = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}

    class BalanceChecker(HTMLParser):
        def __init__(self):
            super().__init__()
            self.stack = []
            self.errors = []

        def handle_starttag(self, tag, attrs):
            if tag in void:
                return
            self.stack.append((tag, self.getpos()[0]))

        def handle_endtag(self, tag):
            if tag in void:
                return
            if not self.stack or self.stack[-1][0] != tag:
                self.errors.append(f"Mismatch </{tag}> at line {self.getpos()[0]}")
            else:
                self.stack.pop()

    for path in sorted((PROJECT_ROOT / "templates").glob("*.html")):
        src = path.read_text(encoding="utf-8")
        clean = re.sub(r"<script\b[^>]*>.*?</script>", "", src, flags=re.S | re.I)
        clean = re.sub(r"\{%.*?%\}|\{\{.*?\}\}", "", clean, flags=re.S)
        checker = BalanceChecker()
        checker.feed(clean)
        assert not checker.errors and not checker.stack, (
            f"{path.name}: errors={checker.errors}, unclosed={checker.stack}"
        )

    init_db(_TEST_DB)
    ph, salt = hash_password("StrongPass123")
    uid = create_user("balance_u", "bu@example.com", ph, salt, role="user", db_path=_TEST_DB)
    aid = create_user("balance_a", "ba@example.com", ph, salt, role="admin", db_path=_TEST_DB)

    with override_settings(ALLOWED_HOSTS=["*"], SESSION_ENGINE="django.contrib.sessions.backends.cache"):
        c = Client()
        s = c.session
        s["auth_user_id"] = uid
        s.save()
        assert set(_direct_widget_ids(c.get("/scan/").content.decode("utf-8"), "scan")) == {
            "engines", "presets", "recent_scans"
        }
        assert set(_direct_widget_ids(c.get("/profile/").content.decode("utf-8"), "profile")) == {
            "metrics", "targets", "grades", "security"
        }
        s = c.session
        s["auth_user_id"] = aid
        s.save()
        assert set(_direct_widget_ids(c.get("/admin-panel/").content.decode("utf-8"), "admin")) == {
            "stats", "analytics", "live_activity", "recent_scans"
        }


if __name__ == "__main__":
    print("Running ThreatForge dashboard customization tests...\n")
    suite = [
        ("Dashboard layout validation, RBAC, persistence & reset", test_dashboard_layout_api_and_persistence),
        ("Template HTML balance & direct widget-board children", test_templates_html_balance_and_direct_widget_children),
    ]
    results = [run_test(name, fn) for name, fn in suite]
    _TMPDIR.cleanup()
    print("\n" + "=" * 50)
    if all(results):
        print(f"ALL {len(results)} DASHBOARD LAYOUT CHECKS PASSED")
        sys.exit(0)
    else:
        print("SOME DASHBOARD LAYOUT CHECKS FAILED")
        sys.exit(1)
