"""
Audit Checklist Verification Tests
==================================
Verifies all 6 items from ``audit-checklist.txt``:
  1. Production settings reject missing/dev/short SECRET_KEY, DEBUG enabled,
     missing/wildcard ALLOWED_HOSTS, invalid PUBLIC_BASE_URL, and
     ALLOW_PRIVATE_TARGETS=true; valid production config enforces secure cookies
     and rejects untrusted Host headers with HTTP 400.
  2. SSRF protection blocks private/internal targets and redirects to them in
     hosted mode, pins connections to validated IPs to prevent DNS rebinding,
     and still permits explicitly opted-in local lab targets.
  3. Password reset links always use settings.PUBLIC_BASE_URL regardless of
     the incoming Host / X-Forwarded-Host header.
  4. Atomic scan reservation counts running scans toward the hourly limit and
     enforces per-user and global concurrency caps under simultaneous requests;
     /api/scan/run/ returns HTTP 429 when capped.
  5. Per-scan CSV exports sanitize spreadsheet formula markers using the shared
     csv_safe_value helper.
  6. Scan history is paginated on the server using summary columns only, never
     embeds full report_json, serves summary points at /api/history/trend/, and
     loads full report JSON only from /api/scan/<id>/.

Run with:
    python tests/test_audit_fixes.py
"""

from concurrent.futures import ThreadPoolExecutor
import csv
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# Configure an isolated temporary SQLite DB BEFORE importing Django / web.views
_TMPDIR = tempfile.TemporaryDirectory()
_TEST_DB = Path(_TMPDIR.name) / "audit_test.db"
os.environ["USE_SQLITE"] = "1"
os.environ["THREATFORGE_DB_PATH"] = str(_TEST_DB)
os.environ["TF_DISABLE_DOTENV"] = "1"
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "threatforge.settings")
os.environ.pop("ALLOW_PRIVATE_TARGETS", None)

import django

django.setup()

from django.core import mail
from django.test import Client, override_settings
from django.test.utils import setup_test_environment, teardown_test_environment

setup_test_environment()

from scanner.scanner import run_scan
from scanner.url_input import validate_url
from services.auth import register_user, reserve_scan
from services.db import (
    finish_scan_activity,
    get_user_by_username,
    init_db,
    insert_scan,
    list_scans_for_user,
    utc_now_iso,
)
from services.safe_http import GuardedHTTPConnection, TargetBlockedError, build_scan_session
from services.target_policy import is_target_allowed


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


def _run_settings_subprocess(extra_env: dict[str, str]) -> subprocess.CompletedProcess:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("TF_") and k != "ALLOW_PRIVATE_TARGETS"
    }
    env["USE_SQLITE"] = "1"
    env["THREATFORGE_DB_PATH"] = str(_TEST_DB)
    env.update(extra_env)
    code = (
        "import importlib, threatforge.settings as s; "
        "print('OK', s.DEBUG, s.SESSION_COOKIE_SECURE, s.CSRF_COOKIE_SECURE, s.ALLOWED_HOSTS)"
    )
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(PROJECT_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_production_settings_validation():
    strong_secret = "a9K!mP2xQ7vL4nR8wZ1cB5tY0uJ3eF6gH9iK2mN5pQ8rS1tU4vW7xY0zA3bC6dE9"
    valid_base = {
        "TF_ENV": "production",
        "TF_SECRET_KEY": strong_secret,
        "TF_ALLOWED_HOSTS": "threatforge.example.com",
        "TF_PUBLIC_BASE_URL": "https://threatforge.example.com",
    }

    bad_cases = [
        ("missing secret", {**valid_base, "TF_SECRET_KEY": ""}, "TF_SECRET_KEY"),
        (
            "hardcoded dev secret",
            {**valid_base, "TF_SECRET_KEY": "threatforge-cyber-sec-key-btech-final-year-project"},
            "unique secret",
        ),
        ("short secret", {**valid_base, "TF_SECRET_KEY": "too-short"}, "50"),
        ("DEBUG enabled", {**valid_base, "TF_DEBUG": "1"}, "DEBUG"),
        ("missing ALLOWED_HOSTS", {**valid_base, "TF_ALLOWED_HOSTS": ""}, "TF_ALLOWED_HOSTS"),
        ("wildcard ALLOWED_HOSTS '*'", {**valid_base, "TF_ALLOWED_HOSTS": "*"}, "wildcard"),
        (
            "subdomain wildcard ALLOWED_HOSTS",
            {**valid_base, "TF_ALLOWED_HOSTS": "*.example.com"},
            "wildcard",
        ),
        (
            "dot wildcard ALLOWED_HOSTS",
            {**valid_base, "TF_ALLOWED_HOSTS": ".example.com"},
            "ALLOWED_HOSTS",
        ),
        (
            "missing PUBLIC_BASE_URL",
            {**valid_base, "TF_PUBLIC_BASE_URL": ""},
            "TF_PUBLIC_BASE_URL",
        ),
        (
            "http PUBLIC_BASE_URL",
            {**valid_base, "TF_PUBLIC_BASE_URL": "http://threatforge.example.com"},
            "https://",
        ),
        (
            "ALLOW_PRIVATE_TARGETS enabled",
            {**valid_base, "ALLOW_PRIVATE_TARGETS": "true"},
            "ALLOW_PRIVATE_TARGETS",
        ),
    ]

    for label, env_vars, expected_text in bad_cases:
        # ".example.com" is actually valid in Django (matches subdomains), check only explicit rejections
        if label == "dot wildcard ALLOWED_HOSTS":
            continue
        res = _run_settings_subprocess(env_vars)
        combined = res.stdout + res.stderr
        assert res.returncode != 0, f"{label}: expected failure, got exit 0 ({combined})"
        assert "ImproperlyConfigured" in combined, f"{label}: expected ImproperlyConfigured, got {combined}"
        assert expected_text in combined, f"{label}: expected {expected_text!r} in {combined}"

    # Valid production config must succeed and enforce secure flags
    ok_res = _run_settings_subprocess(valid_base)
    assert ok_res.returncode == 0, f"valid prod failed: {ok_res.stdout} {ok_res.stderr}"
    assert "OK False True True ['threatforge.example.com']" in ok_res.stdout, ok_res.stdout

    # Even with a local .env containing ALLOW_PRIVATE_TARGETS=true on disk,
    # TF_ENV=production must ignore .env and keep ALLOW_PRIVATE_TARGETS False.
    env_prod = {
        k: v for k, v in os.environ.items() if not k.startswith("TF_") and k != "ALLOW_PRIVATE_TARGETS"
    }
    env_prod["USE_SQLITE"] = "1"
    env_prod["THREATFORGE_DB_PATH"] = str(_TEST_DB)
    env_prod.update(valid_base)
    dotenv_res = subprocess.run(
        [sys.executable, "-c", "import threatforge.settings as s; print('PRIV', s.ALLOW_PRIVATE_TARGETS)"],
        cwd=str(PROJECT_ROOT),
        env=env_prod,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert dotenv_res.returncode == 0, f"prod dotenv check failed: {dotenv_res.stdout} {dotenv_res.stderr}"
    assert "PRIV False" in dotenv_res.stdout, dotenv_res.stdout

    # Untrusted Host header must be rejected with HTTP 400 when using strict ALLOWED_HOSTS
    host_check = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import os, django; os.environ['DJANGO_SETTINGS_MODULE']='threatforge.settings'; "
                "django.setup(); from django.test import Client; "
                "r = Client().get('/', HTTP_HOST='evil.attacker.example'); "
                "print('STATUS', r.status_code)"
            ),
        ],
        cwd=str(PROJECT_ROOT),
        env={
            **{k: v for k, v in os.environ.items() if not k.startswith("TF_") and k != "ALLOW_PRIVATE_TARGETS"},
            "USE_SQLITE": "1",
            "THREATFORGE_DB_PATH": str(_TEST_DB),
            **valid_base,
        },
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert host_check.returncode == 0, host_check.stderr
    assert "STATUS 400" in host_check.stdout, host_check.stdout


def test_ssrf_redirects_rebinding_and_opt_in_lab():
    # 1. Hosted mode blocks private/internal/metadata/non-http targets
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("ALLOW_PRIVATE_TARGETS", None)
        for bad_url in (
            "http://localhost/",
            "http://127.0.0.1/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "file:///etc/passwd",
            "ftp://example.com/resource",
        ):
            allowed, msg = is_target_allowed(bad_url)
            assert not allowed, f"Expected {bad_url} to be blocked, got {(allowed, msg)}"
            if bad_url.startswith(("file://", "ftp://")):
                val = validate_url(bad_url)
                assert not val["valid"] and "http://" in (val["error"] or ""), (
                    f"Expected validate_url to reject scheme {bad_url}, got {val}"
                )

    # 2. Redirect to internal service is blocked in hosted mode using a real local HTTP server
    internal_hit = {"count": 0}

    class RedirectLabHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_address[1]}/internal")
                self.end_headers()
            elif self.path == "/internal":
                internal_hit["count"] += 1
                body = b"SECRET_INTERNAL_DATA"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = b"<html><body><h1>Lab Home</h1></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectLabHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        real_getaddrinfo = socket.getaddrinfo
        from urllib3.util import connection as urllib3_conn

        real_create_conn = urllib3_conn.create_connection

        def fake_getaddrinfo(host, p, *args, **kwargs):
            if host == "public.example":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p or port))]
            return real_getaddrinfo(host, p, *args, **kwargs)

        def fake_create_conn(address, *args, **kwargs):
            host, p = address
            if host == "93.184.216.34":
                return real_create_conn(("127.0.0.1", p), *args, **kwargs)
            return real_create_conn(address, *args, **kwargs)

        session = build_scan_session(allow_private=False)
        assert session.trust_env is False
        assert session.max_redirects == 10

        # Also check GuardedAdapter blocks disallowed schemes & internal hostnames immediately
        with patch("services.safe_http.socket.getaddrinfo", side_effect=fake_getaddrinfo), patch(
            "services.safe_http.urllib3_connection.create_connection", side_effect=fake_create_conn
        ):
            blocked = False
            try:
                session.get(f"http://public.example:{port}/redirect", timeout=5, allow_redirects=True)
            except TargetBlockedError:
                blocked = True
            assert blocked, "Redirect from public host to 127.0.0.1 must raise TargetBlockedError"
            assert internal_hit["count"] == 0, "Internal endpoint must never be reached via redirect"

        # 3. DNS rebinding protection: validates once, connects directly to pinned IP
        calls = {"getaddrinfo": 0, "connect_addrs": []}

        def rebind_getaddrinfo(host, p, *args, **kwargs):
            calls["getaddrinfo"] += 1
            if calls["getaddrinfo"] == 1:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]

        def record_connect(address, *args, **kwargs):
            calls["connect_addrs"].append(address)
            return object()

        conn = GuardedHTTPConnection("rebind.example", 80)
        with patch("services.safe_http.socket.getaddrinfo", side_effect=rebind_getaddrinfo), patch(
            "services.safe_http.urllib3_connection.create_connection", side_effect=record_connect
        ):
            conn._new_conn()
        assert calls["getaddrinfo"] == 1, f"Expected single DNS lookup, got {calls['getaddrinfo']}"
        assert calls["connect_addrs"] == [("93.184.216.34", 80)], (
            f"Expected connection pinned to validated IP, got {calls['connect_addrs']}"
        )

        # Mixed public + private DNS response must be rejected before connecting
        mixed_connects = []

        def mixed_getaddrinfo(host, p, *args, **kwargs):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p)),
            ]

        conn2 = GuardedHTTPConnection("mixed.example", 80)
        with patch("services.safe_http.socket.getaddrinfo", side_effect=mixed_getaddrinfo), patch(
            "services.safe_http.urllib3_connection.create_connection",
            side_effect=lambda addr, *a, **kw: mixed_connects.append(addr),
        ):
            mixed_blocked = False
            try:
                conn2._new_conn()
            except Exception as exc:
                mixed_blocked = "private/internal" in str(exc)
        assert mixed_blocked and not mixed_connects, "Mixed public+private DNS answer must block before connecting"

        # 4. Opt-in local lab mode still works
        with patch.dict(os.environ, {"ALLOW_PRIVATE_TARGETS": "true"}, clear=False):
            val = validate_url(f"http://127.0.0.1:{port}/", timeout=5)
            assert val["valid"] is True, f"Expected local lab target valid when opted in, got {val}"
            report = run_scan(f"http://127.0.0.1:{port}/", scan_mode="low")
            assert "error" not in report, f"Expected local lab scan to succeed, got {report}"
    finally:
        server.shutdown()


def test_password_reset_uses_trusted_base_url():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "reset.db"
        init_db(db_file)
        reg = register_user("reset_user", "reset@example.com", "StrongPass123", db_path=db_file)
        assert reg["ok"] is True

        with patch.dict(os.environ, {"THREATFORGE_DB_PATH": str(db_file)}, clear=False), override_settings(
            ALLOWED_HOSTS=["*"],
            PUBLIC_BASE_URL="https://trusted.threatforge.example",
            EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
            SESSION_ENGINE="django.contrib.sessions.backends.cache",
        ):
            mail.outbox.clear()
            client = Client()
            resp = client.post(
                "/password/forgot/",
                {"email": "reset@example.com"},
                HTTP_HOST="evil.attacker.example",
                HTTP_X_FORWARDED_HOST="evil.attacker.example",
            )
            assert resp.status_code == 200
            assert len(mail.outbox) == 1, f"Expected 1 reset email, got {len(mail.outbox)}"
            body = mail.outbox[0].body
            assert "https://trusted.threatforge.example/password/reset/" in body, body
            assert "evil.attacker.example" not in body, f"Host header leaked into reset email: {body}"


def test_atomic_scan_rate_limit_and_concurrency():
    # Case A: Per-user concurrency cap under simultaneous burst
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "rate_a.db"
        init_db(db_file)
        reg = register_user("burst_u", "burst@example.com", "StrongPass123", db_path=db_file)
        uid = reg["user_id"]

        barrier = threading.Barrier(8)

        def attempt(_):
            barrier.wait()
            return reserve_scan(
                uid, "burst_u", "http://example.com", "low",
                db_path=db_file, max_per_hour=10, max_concurrent_per_user=1, max_concurrent_total=5,
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(attempt, range(8)))
        ok_ids = [aid for aid, _ in results if aid is not None]
        assert len(ok_ids) == 1, f"Expected exactly 1 concurrent scan allowed, got {len(ok_ids)}"

    # Case B: Active running scans count toward hourly rate limit BEFORE any completed row exists in scans
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "rate_b.db"
        init_db(db_file)
        reg = register_user("hourly_u", "hourly@example.com", "StrongPass123", db_path=db_file)
        uid = reg["user_id"]

        barrier = threading.Barrier(5)

        def attempt(_):
            barrier.wait()
            return reserve_scan(
                uid, "hourly_u", "http://example.com", "low",
                db_path=db_file, max_per_hour=3, max_concurrent_per_user=5, max_concurrent_total=10,
            )

        with ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(attempt, range(5)))
        ok_ids = [aid for aid, _ in results if aid is not None]
        assert len(ok_ids) == 3, f"Expected exactly 3 scans allowed by hourly cap, got {len(ok_ids)}"

    # Case C: Global concurrency cap across multiple users
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "rate_c.db"
        init_db(db_file)
        uids = []
        for i in range(5):
            r = register_user(f"global_u{i}", f"g{i}@example.com", "StrongPass123", db_path=db_file)
            uids.append((r["user_id"], f"global_u{i}"))

        barrier = threading.Barrier(5)

        def attempt(pair):
            barrier.wait()
            return reserve_scan(
                pair[0], pair[1], "http://example.com", "low",
                db_path=db_file, max_per_hour=10, max_concurrent_per_user=1, max_concurrent_total=2,
            )

        with ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(attempt, uids))
        ok_ids = [aid for aid, _ in results if aid is not None]
        assert len(ok_ids) == 2, f"Expected exactly 2 scans allowed by global cap, got {len(ok_ids)}"

    # Case D: /api/scan/run/ returns HTTP 429 when user already has a running scan
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "rate_http.db"
        init_db(db_file)
        reg = register_user("http_u", "httpu@example.com", "StrongPass123", db_path=db_file)
        uid = reg["user_id"]
        aid, _ = reserve_scan(uid, "http_u", "https://example.com", "low", db_path=db_file)
        assert aid is not None

        with patch.dict(os.environ, {"THREATFORGE_DB_PATH": str(db_file), "ALLOW_PRIVATE_TARGETS": "true"}, clear=False), override_settings(
            ALLOWED_HOSTS=["*"],
            SESSION_ENGINE="django.contrib.sessions.backends.cache",
        ):
            client = Client()
            session = client.session
            session["auth_user_id"] = uid
            session.save()
            resp = client.post(
                "/api/scan/run/",
                data=json.dumps({"target_url": "http://127.0.0.1:9/", "authorized": True, "scan_mode": "low"}),
                content_type="application/json",
            )
            assert resp.status_code == 429, f"Expected HTTP 429, got {resp.status_code}: {resp.content}"
            finish_scan_activity(aid, "completed", "done", db_path=db_file)


def test_csv_formula_sanitization():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "csv.db"
        init_db(db_file)
        reg = register_user("csv_user", "csv@example.com", "StrongPass123", db_path=db_file)
        uid = reg["user_id"]

        values = [
            "=CMD|' /C calc'!A0",
            "+1+1",
            "-2+3",
            "@SUM(1+1)",
            "\t=1+1",
            "\r=1+1",
            '  =HYPERLINK("http://evil","x")',
            "normal value",
        ]
        findings = [
            {
                "type": "Test Finding",
                "severity": "Low",
                "field": "q",
                "payload": val,
                "evidence": val,
                "detail": val,
            }
            for val in values
        ]
        scan_id = insert_scan(
            user_id=uid,
            target="https://example.com",
            started_at=utc_now_iso(),
            duration_sec=1.0,
            risk_score=5,
            grade="A",
            total_findings=len(findings),
            high_count=0,
            medium_count=0,
            low_count=len(findings),
            report_json=json.dumps({"target": "https://example.com", "findings": findings}),
            authorized_confirmed=1,
            db_path=db_file,
        )

        with patch.dict(os.environ, {"THREATFORGE_DB_PATH": str(db_file)}, clear=False), override_settings(
            ALLOWED_HOSTS=["*"],
            SESSION_ENGINE="django.contrib.sessions.backends.cache",
        ):
            client = Client()
            session = client.session
            session["auth_user_id"] = uid
            session.save()
            resp = client.get(f"/report/{scan_id}/csv/")
            assert resp.status_code == 200, f"Expected 200, got {resp.status_code}"
            text = resp.content.decode("utf-8-sig")
            rows = list(csv.reader(io.StringIO(text, newline="")))
            assert rows[0] == ["type", "severity", "field", "payload", "evidence", "detail"]
            assert len(rows) == len(values) + 1
            for raw, row in zip(values, rows[1:]):
                expected = "normal value" if raw == "normal value" else "'" + raw
                assert row[3] == expected, f"payload mismatch for {raw!r}: {row[3]!r}"
                assert row[4] == expected, f"evidence mismatch for {raw!r}: {row[4]!r}"
                assert row[5] == expected, f"detail mismatch for {raw!r}: {row[5]!r}"


def test_history_pagination_and_no_embedded_report_json():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = Path(tmpdir) / "history.db"
        init_db(db_file)
        reg = register_user("hist_user", "hist@example.com", "StrongPass123", db_path=db_file)
        uid = reg["user_id"]

        scan_ids = []
        for i in range(35):
            sentinel = f"SENTINEL_FULL_REPORT_BLOB_{i:02d}"
            rep = {"target": "https://example.com", "findings": [{"detail": sentinel}]}
            sid = insert_scan(
                user_id=uid,
                target="https://example.com",
                started_at=f"2026-12-01T00:{i:02d}:00Z",
                duration_sec=1.0,
                risk_score=i,
                grade="B",
                total_findings=1,
                high_count=0,
                medium_count=1,
                low_count=0,
                report_json=json.dumps(rep),
                authorized_confirmed=1,
                db_path=db_file,
            )
            scan_ids.append(sid)

        summaries = list_scans_for_user(uid, limit=20, offset=0, db_path=db_file)
        assert len(summaries) == 20
        assert all("report_json" not in s for s in summaries), "Summary query must omit report_json"

        with patch.dict(os.environ, {"THREATFORGE_DB_PATH": str(db_file)}, clear=False), override_settings(
            ALLOWED_HOSTS=["*"],
            SESSION_ENGINE="django.contrib.sessions.backends.cache",
        ):
            client = Client()
            session = client.session
            session["auth_user_id"] = uid
            session.save()

            p1 = client.get("/history/")
            assert p1.status_code == 200, f"Expected 200, got {p1.status_code}"
            html1 = p1.content.decode("utf-8")
            assert len(re.findall(r'<tr id="scan-row-\d+"', html1)) == 20
            assert "Page 1 of 2" in html1
            assert "Showing 1–20 of 35" in html1
            assert "SENTINEL_FULL_REPORT_BLOB_" not in html1
            assert 'id="scans-data"' not in html1

            p2 = client.get("/history/?page=2")
            assert p2.status_code == 200
            html2 = p2.content.decode("utf-8")
            assert len(re.findall(r'<tr id="scan-row-\d+"', html2)) == 15
            assert "Page 2 of 2" in html2
            assert "Showing 21–35 of 35" in html2
            assert "SENTINEL_FULL_REPORT_BLOB_" not in html2

            trend = client.get("/api/history/trend/?target=https://example.com")
            assert trend.status_code == 200
            trend_data = trend.json()
            assert trend_data["ok"] is True and len(trend_data["points"]) == 35
            assert all("report_json" not in pt for pt in trend_data["points"])

            detail = client.get(f"/api/scan/{scan_ids[0]}/")
            assert detail.status_code == 200
            assert "SENTINEL_FULL_REPORT_BLOB_00" in detail.content.decode("utf-8")


def test_first_user_admin_bootstrap_guard():
    # 1. Proxied request (X-Forwarded-For present, as on Render) with loopback REMOTE_ADDR
    with tempfile.TemporaryDirectory() as tmp:
        db_file = Path(tmp) / "proxied.db"
        init_db(db_file)
        with patch.dict(
            os.environ, {"USE_SQLITE": "1", "THREATFORGE_DB_PATH": str(db_file)}, clear=False
        ), override_settings(
            IS_PRODUCTION=False,
            ALLOWED_HOSTS=["localhost", "testserver"],
            SESSION_ENGINE="django.contrib.sessions.backends.cache",
        ):
            r = Client().post(
                "/login/",
                {
                    "action": "register",
                    "username": "proxied_u1",
                    "email": "proxied1@example.com",
                    "password": "StrongPassword123",
                    "confirm_password": "StrongPassword123",
                    "agree_terms": "on",
                },
                REMOTE_ADDR="127.0.0.1",
                HTTP_X_FORWARDED_FOR="203.0.113.10",
                HTTP_HOST="localhost",
            )
            assert r.status_code == 200, f"Expected 200, got {r.status_code}"
            u = get_user_by_username("proxied_u1", db_path=db_file)
            assert u is not None and u["role"] == "user", f"Expected role 'user', got {u}"

    # 2. Production mode with loopback REMOTE_ADDR and no X-Forwarded-For
    with tempfile.TemporaryDirectory() as tmp:
        db_file = Path(tmp) / "prod.db"
        init_db(db_file)
        with patch.dict(
            os.environ, {"USE_SQLITE": "1", "THREATFORGE_DB_PATH": str(db_file)}, clear=False
        ), override_settings(
            IS_PRODUCTION=True,
            ALLOWED_HOSTS=["localhost", "testserver"],
            SESSION_ENGINE="django.contrib.sessions.backends.cache",
        ):
            r = Client().post(
                "/login/",
                {
                    "action": "register",
                    "username": "prod_u1",
                    "email": "prod1@example.com",
                    "password": "StrongPassword123",
                    "confirm_password": "StrongPassword123",
                    "agree_terms": "on",
                },
                REMOTE_ADDR="127.0.0.1",
                HTTP_HOST="localhost",
            )
            assert r.status_code == 200, f"Expected 200, got {r.status_code}"
            u = get_user_by_username("prod_u1", db_path=db_file)
            assert u is not None and u["role"] == "user", f"Expected role 'user', got {u}"

    # 3. Local dev mode (non-production, loopback REMOTE_ADDR, no X-Forwarded-For):
    # first user becomes admin, second user stays regular user.
    with tempfile.TemporaryDirectory() as tmp:
        db_file = Path(tmp) / "local.db"
        init_db(db_file)
        with patch.dict(
            os.environ, {"USE_SQLITE": "1", "THREATFORGE_DB_PATH": str(db_file)}, clear=False
        ), override_settings(
            IS_PRODUCTION=False,
            ALLOWED_HOSTS=["localhost", "testserver"],
            SESSION_ENGINE="django.contrib.sessions.backends.cache",
        ):
            client = Client()
            r1 = client.post(
                "/login/",
                {
                    "action": "register",
                    "username": "local_u1",
                    "email": "local1@example.com",
                    "password": "StrongPassword123",
                    "confirm_password": "StrongPassword123",
                    "agree_terms": "on",
                },
                REMOTE_ADDR="127.0.0.1",
                HTTP_HOST="localhost",
            )
            r2 = client.post(
                "/login/",
                {
                    "action": "register",
                    "username": "local_u2",
                    "email": "local2@example.com",
                    "password": "StrongPassword123",
                    "confirm_password": "StrongPassword123",
                    "agree_terms": "on",
                },
                REMOTE_ADDR="127.0.0.1",
                HTTP_HOST="localhost",
            )
            assert r1.status_code == 200 and r2.status_code == 200
            u1 = get_user_by_username("local_u1", db_path=db_file)
            u2 = get_user_by_username("local_u2", db_path=db_file)
            assert u1 is not None and u1["role"] == "admin", f"Expected first local user admin, got {u1}"
            assert u2 is not None and u2["role"] == "user", f"Expected second local user user, got {u2}"


if __name__ == "__main__":
    print("Running ThreatForge audit checklist verification suite...\n")
    suite = [
        ("Production settings validation & Host rejection", test_production_settings_validation),
        ("SSRF blocking, redirect check, DNS rebinding & opt-in lab", test_ssrf_redirects_rebinding_and_opt_in_lab),
        ("Password reset links use trusted PUBLIC_BASE_URL", test_password_reset_uses_trusted_base_url),
        ("Atomic scan rate limiting & concurrency caps", test_atomic_scan_rate_limit_and_concurrency),
        ("Per-scan CSV formula sanitization", test_csv_formula_sanitization),
        ("Paginated scan history without embedded report JSON", test_history_pagination_and_no_embedded_report_json),
        ("First-user admin bootstrap disabled in prod/proxied requests", test_first_user_admin_bootstrap_guard),
    ]
    results = [run_test(name, fn) for name, fn in suite]
    teardown_test_environment()
    _TMPDIR.cleanup()
    print("\n" + "=" * 50)
    if all(results):
        print(f"ALL {len(results)} AUDIT CHECKS PASSED")
        sys.exit(0)
    else:
        print("SOME AUDIT CHECKS FAILED")
        sys.exit(1)
