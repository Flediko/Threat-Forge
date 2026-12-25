"""
Django settings for ThreatForge project.
"""

import importlib.util
import os
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from django.core.exceptions import ImproperlyConfigured

try:
    import pymysql
    pymysql.install_as_MySQLdb()
    HAVE_PYMYSQL = True
except ImportError:
    HAVE_PYMYSQL = False

HAVE_WHITENOISE = importlib.util.find_spec("whitenoise") is not None

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv(path: Path) -> None:
    """Load simple KEY=VALUE pairs from a local .env file for development only."""
    if os.environ.get("TF_ENV", "development").strip().lower() in ("production", "prod"):
        return
    if os.environ.get("TF_DISABLE_DOTENV") == "1" or not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            os.environ.setdefault(key, value)


_load_dotenv(BASE_DIR / ".env")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_list(name: str) -> list[str]:
    return [item.strip() for item in os.environ.get(name, "").split(",") if item.strip()]


# ── Deployment configuration ─────────────────────────────────────────────────
# TF_ENV=production enables strict checks: a unique TF_SECRET_KEY, explicit
# TF_ALLOWED_HOSTS, a trusted TF_PUBLIC_BASE_URL, and DEBUG disabled.
# Anything else is treated as local development.
TF_ENV = os.environ.get("TF_ENV", "development").strip().lower()
IS_PRODUCTION = TF_ENV in ("production", "prod")

# Keys that must never be accepted in production (previously hardcoded / dev fallbacks).
_KNOWN_INSECURE_KEYS = {
    "threatforge-cyber-sec-key-btech-final-year-project",
    "django-insecure-threatforge-local-development-only-key-do-not-deploy",
}

DEBUG = _env_bool("TF_DEBUG", default=not IS_PRODUCTION)
SECRET_KEY = os.environ.get("TF_SECRET_KEY", "").strip()
ALLOWED_HOSTS = _env_list("TF_ALLOWED_HOSTS")
PUBLIC_BASE_URL = os.environ.get("TF_PUBLIC_BASE_URL", "").strip().rstrip("/")
# Scanning loopback/private/internal addresses is opt-in for local labs only.
ALLOW_PRIVATE_TARGETS = _env_bool("ALLOW_PRIVATE_TARGETS", default=False)

if IS_PRODUCTION:
    _problems = []
    if DEBUG:
        _problems.append("DEBUG must be disabled (unset TF_DEBUG or set TF_DEBUG=0).")
    if not SECRET_KEY:
        _problems.append("TF_SECRET_KEY is required.")
    elif SECRET_KEY in _KNOWN_INSECURE_KEYS or SECRET_KEY.startswith("django-insecure"):
        _problems.append("TF_SECRET_KEY must be a unique secret, not a development key.")
    elif len(SECRET_KEY) < 50 or len(set(SECRET_KEY)) < 5:
        _problems.append("TF_SECRET_KEY must be at least 50 random characters.")
    if not ALLOWED_HOSTS:
        _problems.append("TF_ALLOWED_HOSTS is required (comma-separated host names).")
    elif any(host in ("*", ".") or "*" in host for host in ALLOWED_HOSTS):
        _problems.append("TF_ALLOWED_HOSTS must list explicit host names, not a wildcard.")
    _base = urlparse(PUBLIC_BASE_URL)
    if not PUBLIC_BASE_URL:
        _problems.append("TF_PUBLIC_BASE_URL is required (e.g. https://threatforge.example.com).")
    elif _base.scheme != "https" or not _base.hostname or _base.path not in ("", "/") or _base.query:
        _problems.append("TF_PUBLIC_BASE_URL must be an https:// origin such as https://threatforge.example.com.")
    if ALLOW_PRIVATE_TARGETS:
        _problems.append("ALLOW_PRIVATE_TARGETS must not be enabled in production.")
    if _problems:
        raise ImproperlyConfigured(
            "Refusing to start ThreatForge in production:\n  - " + "\n  - ".join(_problems)
        )

    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    CSRF_TRUSTED_ORIGINS = [PUBLIC_BASE_URL]
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
else:
    if not SECRET_KEY:
        SECRET_KEY = "django-insecure-threatforge-local-development-only-key-do-not-deploy"
    if not ALLOWED_HOSTS:
        ALLOWED_HOSTS = ["localhost", "127.0.0.1", "[::1]"]
    if not PUBLIC_BASE_URL:
        PUBLIC_BASE_URL = "http://127.0.0.1:8000"

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "web",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    *(["whitenoise.middleware.WhiteNoiseMiddleware"] if HAVE_WHITENOISE else []),
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "web.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "web.context_processors.auth_user_context",
            ],
        },
    },
]

WSGI_APPLICATION = "threatforge.wsgi.application"

USE_SQLITE = os.environ.get("USE_SQLITE", "0") == "1"
DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()

if USE_SQLITE:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "db.sqlite3",
        }
    }
elif DATABASE_URL.startswith(("postgres://", "postgresql://")):
    _db = urlparse(DATABASE_URL)
    _db_query = parse_qs(_db.query)
    _pg_host = _db.hostname or ""
    _pg_options = {"prepare_threshold": None}
    if "sslmode" in _db_query and _db_query["sslmode"]:
        _pg_options["sslmode"] = _db_query["sslmode"][0]
    elif _pg_host not in ("localhost", "127.0.0.1", "::1"):
        _pg_options["sslmode"] = "require"
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": unquote(_db.path.lstrip("/")) or "postgres",
            "USER": unquote(_db.username or ""),
            "PASSWORD": unquote(_db.password or ""),
            "HOST": _pg_host,
            "PORT": str(_db.port or 5432),
            "CONN_MAX_AGE": 0,
            "DISABLE_SERVER_SIDE_CURSORS": True,
            "OPTIONS": _pg_options,
        }
    }
else:
    # WAMP's MySQL/MariaDB is the single source of application and Django data.
    # Do not silently switch databases when WAMP is stopped: that can make the
    # app appear to lose accounts and scans when it reconnects.
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.mysql",
            "NAME": os.environ.get("TF_MYSQL_DB", "threatforge"),
            "USER": os.environ.get("TF_MYSQL_USER", "root"),
            "PASSWORD": os.environ.get("TF_MYSQL_PASSWORD", ""),
            "HOST": os.environ.get("TF_MYSQL_HOST", "127.0.0.1"),
            "PORT": os.environ.get("TF_MYSQL_PORT", "3306"),
            "OPTIONS": {
                "charset": "utf8mb4",
                "init_command": "SET sql_mode='STRICT_TRANS_TABLES'",
            },
        }
    }

AUTH_PASSWORD_VALIDATORS = []

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"
if HAVE_WHITENOISE:
    WHITENOISE_USE_FINDERS = True

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Configure SMTP via TF_EMAIL_HOST, TF_EMAIL_PORT, TF_EMAIL_HOST_USER,
# TF_EMAIL_HOST_PASSWORD, and TF_EMAIL_USE_TLS. Development defaults to the
# console backend so reset links are visible to the developer without a mail server.
EMAIL_BACKEND = os.environ.get(
    "TF_EMAIL_BACKEND",
    "django.core.mail.backends.console.EmailBackend" if DEBUG else "django.core.mail.backends.smtp.EmailBackend",
)
EMAIL_HOST = os.environ.get("TF_EMAIL_HOST", "localhost")
EMAIL_PORT = int(os.environ.get("TF_EMAIL_PORT", "25"))
EMAIL_HOST_USER = os.environ.get("TF_EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = os.environ.get("TF_EMAIL_HOST_PASSWORD", "")
EMAIL_USE_TLS = os.environ.get("TF_EMAIL_USE_TLS", "0") == "1"
DEFAULT_FROM_EMAIL = os.environ.get("TF_DEFAULT_FROM_EMAIL", "ThreatForge <no-reply@localhost>")

# Session settings
SESSION_COOKIE_AGE = 86400  # 24 hours
SESSION_SAVE_EVERY_REQUEST = True
