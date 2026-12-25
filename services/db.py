"""
Database Layer (WAMP MySQL & SQLite tests)
=====================================
Provides parameterized database persistence for users, scans, and activity logs.
Defaults to WAMP MySQL (port 3306, user 'root', database 'threatforge');
SQLite is used only when explicitly enabled for offline unit tests.
"""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
from urllib.parse import parse_qs, urlparse

try:
    import pymysql
    import pymysql.cursors
    HAVE_PYMYSQL = True
except ImportError:
    HAVE_PYMYSQL = False

try:
    import psycopg
    from psycopg.rows import dict_row as psycopg_dict_row
    HAVE_PSYCOPG = True
except ImportError:
    psycopg = None
    psycopg_dict_row = None
    HAVE_PSYCOPG = False

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SQLITE_PATH = PROJECT_ROOT / "data" / "threatforge.db"

# MySQL / WAMP Configuration
MYSQL_HOST = os.environ.get("TF_MYSQL_HOST", "127.0.0.1")
MYSQL_PORT = int(os.environ.get("TF_MYSQL_PORT", 3306))
MYSQL_USER = os.environ.get("TF_MYSQL_USER", "root")
MYSQL_PASSWORD = os.environ.get("TF_MYSQL_PASSWORD", "")
MYSQL_DB = os.environ.get("TF_MYSQL_DB", "threatforge")

# Strictly whitelisted columns allowed in update_user()
_ALLOWED_USER_UPDATE_COLS = {
    "username",
    "email",
    "password_hash",
    "salt",
    "role",
    "is_active",
    "failed_logins",
    "locked_until",
    "last_login_at",
}


def utc_now_iso() -> str:
    """Return the current UTC time formatted as an ISO-8601 string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_database_url() -> str:
    """Return the configured PostgreSQL/Supabase DATABASE_URL, if any."""
    return os.environ.get("DATABASE_URL", "").strip()


def get_db_backend(db_path: str | Path | None = None) -> str:
    """Return 'sqlite', 'postgres', or 'mysql' for the active database."""
    if db_path is not None or os.environ.get("USE_SQLITE") == "1":
        return "sqlite"
    if get_database_url().startswith(("postgres://", "postgresql://")):
        if not HAVE_PSYCOPG:
            raise RuntimeError(
                "psycopg is required for PostgreSQL/Supabase mode. Install requirements.txt."
            )
        return "postgres"
    if not HAVE_PYMYSQL:
        raise RuntimeError("PyMySQL is required for WAMP mode. Install requirements.txt.")
    return "mysql"


def is_using_mysql(db_path: str | Path | None = None) -> bool:
    """Return True when the active backend is WAMP MySQL."""
    return get_db_backend(db_path) == "mysql"


def is_using_postgres(db_path: str | Path | None = None) -> bool:
    """Return True when the active backend is PostgreSQL / Supabase."""
    return get_db_backend(db_path) == "postgres"


def resolve_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve the SQLite database path and ensure its parent folder exists."""
    if db_path is not None:
        target = Path(db_path)
    elif os.environ.get("THREATFORGE_DB_PATH"):
        target = Path(os.environ["THREATFORGE_DB_PATH"])
    else:
        target = DEFAULT_SQLITE_PATH

    target.parent.mkdir(parents=True, exist_ok=True)
    return target


class MySQLConnectionWrapper:
    """Thin wrapper around PyMySQL connection to harmonize with sqlite execute interface."""

    def __init__(self, raw_conn):
        self._conn = raw_conn

    def execute(self, sql: str, params: tuple | list = ()):
        cur = self._conn.cursor()
        # Translate standard '?' placeholder to MySQL '%s'
        mysql_sql = sql.replace("?", "%s")
        cur.execute(mysql_sql, params)
        return cur

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._conn.close()


_PG_INSERT_RETURNING_RE = re.compile(
    r"^\s*INSERT\s+INTO\s+(users|scans|scan_activity|activity_log)\b",
    re.IGNORECASE,
)


class PostgresCursorWrapper:
    """Cursor wrapper exposing sqlite/pymysql-style lastrowid and row access."""

    def __init__(self, raw_cur, lastrowid: int | None = None):
        self._cur = raw_cur
        self.lastrowid = lastrowid

    @property
    def rowcount(self):
        return self._cur.rowcount

    @property
    def description(self):
        return self._cur.description

    def fetchone(self):
        return self._cur.fetchone()

    def fetchall(self):
        return self._cur.fetchall()

    def close(self):
        self._cur.close()


class PostgresConnectionWrapper:
    """Thin wrapper around psycopg 3 connection to match sqlite execute interface."""

    def __init__(self, raw_conn):
        self._conn = raw_conn

    def execute(self, sql: str, params: tuple | list = ()):
        cur = self._conn.cursor()
        pg_sql = sql.replace("?", "%s")
        wants_id = bool(_PG_INSERT_RETURNING_RE.match(pg_sql)) and "RETURNING" not in pg_sql.upper()
        if wants_id:
            pg_sql = pg_sql.rstrip().rstrip(";") + " RETURNING id;"
        cur.execute(pg_sql, params or None)
        lastrowid = None
        if wants_id:
            row = cur.fetchone()
            if row is not None and "id" in row and row["id"] is not None:
                lastrowid = int(row["id"])
        return PostgresCursorWrapper(cur, lastrowid=lastrowid)

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        self._conn.close()


@contextmanager
def get_conn(db_path: str | Path | None = None):
    """
    Context manager that opens a connection (PostgreSQL/Supabase when DATABASE_URL
    is set, WAMP MySQL by default, or SQLite when db_path/USE_SQLITE=1 is provided),
    commits on success, and always closes.
    """
    backend = get_db_backend(db_path)
    if backend == "mysql":
        conn = pymysql.connect(
            host=MYSQL_HOST,
            port=MYSQL_PORT,
            user=MYSQL_USER,
            password=MYSQL_PASSWORD,
            database=MYSQL_DB,
            charset="utf8mb4",
            cursorclass=pymysql.cursors.DictCursor,
            autocommit=False,
        )
        wrapper = MySQLConnectionWrapper(conn)
        try:
            yield wrapper
            wrapper.commit()
        except Exception:
            wrapper.rollback()
            raise
        finally:
            wrapper.close()
    elif backend == "postgres":
        dsn = get_database_url()
        parsed = urlparse(dsn)
        connect_kwargs = {
            "row_factory": psycopg_dict_row,
            "autocommit": False,
            "prepare_threshold": None,
        }
        if "sslmode" not in parse_qs(parsed.query) and (parsed.hostname or "") not in (
            "localhost",
            "127.0.0.1",
            "::1",
        ):
            connect_kwargs["sslmode"] = "require"
        conn = psycopg.connect(dsn, **connect_kwargs)
        wrapper = PostgresConnectionWrapper(conn)
        try:
            yield wrapper
            wrapper.commit()
        except Exception:
            wrapper.rollback()
            raise
        finally:
            wrapper.close()
    else:
        path = resolve_db_path(db_path)
        conn = sqlite3.connect(str(path), timeout=20.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def init_db(db_path: str | Path | None = None) -> None:
    """
    Create the database (if MySQL) and the users, scans, and activity_log tables.
    Safe to call repeatedly.
    """
    backend = get_db_backend(db_path)
    if backend == "mysql":
        # 1. Ensure database exists on WAMP MySQL server
        server_conn = pymysql.connect(
            host=MYSQL_HOST,
            port=MYSQL_PORT,
            user=MYSQL_USER,
            password=MYSQL_PASSWORD,
            charset="utf8mb4",
            autocommit=True,
        )
        try:
            with server_conn.cursor() as cur:
                cur.execute(
                    f"CREATE DATABASE IF NOT EXISTS `{MYSQL_DB}` "
                    "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
                )
        finally:
            server_conn.close()

        # 2. Create tables in the threatforge database
        with get_conn(db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    username VARCHAR(100) UNIQUE NOT NULL,
                    email VARCHAR(255) UNIQUE NOT NULL,
                    password_hash VARCHAR(255) NOT NULL,
                    salt VARCHAR(64) NOT NULL,
                    role VARCHAR(20) NOT NULL DEFAULT 'user',
                    is_active INT NOT NULL DEFAULT 1,
                    failed_logins INT NOT NULL DEFAULT 0,
                    locked_until VARCHAR(50),
                    created_at VARCHAR(50) NOT NULL,
                    last_login_at VARCHAR(50)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    user_id INT NOT NULL,
                    target VARCHAR(500) NOT NULL,
                    started_at VARCHAR(50) NOT NULL,
                    duration_sec DOUBLE,
                    risk_score INT,
                    grade VARCHAR(10),
                    total_findings INT,
                    high_count INT,
                    medium_count INT,
                    low_count INT,
                    report_json LONGTEXT NOT NULL,
                    authorized_confirmed INT NOT NULL DEFAULT 0,
                    INDEX idx_scans_user_id (user_id),
                    INDEX idx_scans_started_at (started_at),
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS activity_log (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    user_id INT,
                    username VARCHAR(100),
                    action VARCHAR(100) NOT NULL,
                    detail TEXT,
                    ip VARCHAR(64),
                    created_at VARCHAR(50) NOT NULL,
                    INDEX idx_activity_created_at (created_at)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_activity (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    user_id INT NOT NULL,
                    username VARCHAR(100) NOT NULL,
                    target VARCHAR(500) NOT NULL,
                    scan_mode VARCHAR(16) NOT NULL,
                    status VARCHAR(20) NOT NULL,
                    progress VARCHAR(255) NOT NULL,
                    started_at VARCHAR(50) NOT NULL,
                    updated_at VARCHAR(50) NOT NULL,
                    finished_at VARCHAR(50),
                    scan_id INT,
                    error TEXT,
                    INDEX idx_scan_activity_status_started (status, started_at)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_preferences (
                    user_id INT PRIMARY KEY,
                    onboarding_completed INT NOT NULL DEFAULT 0,
                    prefs_json LONGTEXT NOT NULL,
                    updated_at VARCHAR(50) NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """
            )
    elif backend == "postgres":
        # PostgreSQL / Supabase mode (do not attempt CREATE DATABASE)
        with get_conn(db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id SERIAL PRIMARY KEY,
                    username VARCHAR(100) UNIQUE NOT NULL,
                    email VARCHAR(255) UNIQUE NOT NULL,
                    password_hash VARCHAR(255) NOT NULL,
                    salt VARCHAR(64) NOT NULL,
                    role VARCHAR(20) NOT NULL DEFAULT 'user',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    failed_logins INTEGER NOT NULL DEFAULT 0,
                    locked_until VARCHAR(50),
                    created_at VARCHAR(50) NOT NULL,
                    last_login_at VARCHAR(50)
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id SERIAL PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    target VARCHAR(500) NOT NULL,
                    started_at VARCHAR(50) NOT NULL,
                    duration_sec DOUBLE PRECISION,
                    risk_score INTEGER,
                    grade VARCHAR(10),
                    total_findings INTEGER,
                    high_count INTEGER,
                    medium_count INTEGER,
                    low_count INTEGER,
                    report_json TEXT NOT NULL,
                    authorized_confirmed INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS activity_log (
                    id SERIAL PRIMARY KEY,
                    user_id INTEGER,
                    username VARCHAR(100),
                    action VARCHAR(100) NOT NULL,
                    detail TEXT,
                    ip VARCHAR(64),
                    created_at VARCHAR(50) NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_activity (
                    id SERIAL PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    username VARCHAR(100) NOT NULL,
                    target VARCHAR(500) NOT NULL,
                    scan_mode VARCHAR(16) NOT NULL,
                    status VARCHAR(20) NOT NULL,
                    progress VARCHAR(255) NOT NULL,
                    started_at VARCHAR(50) NOT NULL,
                    updated_at VARCHAR(50) NOT NULL,
                    finished_at VARCHAR(50),
                    scan_id INTEGER,
                    error TEXT
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_preferences (
                    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                    onboarding_completed INTEGER NOT NULL DEFAULT 0,
                    prefs_json TEXT NOT NULL,
                    updated_at VARCHAR(50) NOT NULL
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_activity_created_at ON activity_log(created_at);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scan_activity_status_started ON scan_activity(status, started_at);"
            )
    else:
        # SQLite mode (for test suites)
        with get_conn(db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    failed_logins INTEGER NOT NULL DEFAULT 0,
                    locked_until TEXT,
                    created_at TEXT NOT NULL,
                    last_login_at TEXT
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    target TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    duration_sec REAL,
                    risk_score INTEGER,
                    grade TEXT,
                    total_findings INTEGER,
                    high_count INTEGER,
                    medium_count INTEGER,
                    low_count INTEGER,
                    report_json TEXT NOT NULL,
                    authorized_confirmed INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS activity_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    username TEXT,
                    action TEXT NOT NULL,
                    detail TEXT,
                    ip TEXT,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_activity (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    username TEXT NOT NULL,
                    target TEXT NOT NULL,
                    scan_mode TEXT NOT NULL,
                    status TEXT NOT NULL,
                    progress TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    finished_at TEXT,
                    scan_id INTEGER,
                    error TEXT
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_preferences (
                    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                    onboarding_completed INTEGER NOT NULL DEFAULT 0,
                    prefs_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans(user_id);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_activity_created_at ON activity_log(created_at);"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scan_activity_status_started ON scan_activity(status, started_at);"
            )


# ── User Queries ─────────────────────────────────────────────────────────────

def get_user_by_username(
    username: str, db_path: str | Path | None = None
) -> dict | None:
    """Fetch a user row by case-insensitive username."""
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE LOWER(username) = LOWER(?);",
            (username.strip(),),
        ).fetchone()
        return dict(row) if row else None


def get_user_by_email(
    email: str, db_path: str | Path | None = None
) -> dict | None:
    """Fetch a user row by case-insensitive email."""
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE LOWER(email) = LOWER(?);",
            (email.strip(),),
        ).fetchone()
        return dict(row) if row else None


def get_user_by_id(
    user_id: int, db_path: str | Path | None = None
) -> dict | None:
    """Fetch a user row by primary key ID."""
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE id = ?;",
            (int(user_id),),
        ).fetchone()
        return dict(row) if row else None


def create_user(
    username: str,
    email: str,
    password_hash: str,
    salt: str,
    role: str = "user",
    db_path: str | Path | None = None,
) -> int:
    """Insert a new user and return the newly created user ID."""
    now = utc_now_iso()
    with get_conn(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO users (
                username, email, password_hash, salt, role,
                is_active, failed_logins, locked_until, created_at, last_login_at
            )
            VALUES (?, ?, ?, ?, ?, 1, 0, NULL, ?, NULL);
            """,
            (username.strip(), email.strip().lower(), password_hash, salt, role, now),
        )
        return int(cur.lastrowid)


def update_user(
    user_id: int, db_path: str | Path | None = None, **fields
) -> bool:
    """
    Update whitelisted fields on a user record using parameterized queries.
    """
    if not fields:
        return False

    invalid = set(fields.keys()) - _ALLOWED_USER_UPDATE_COLS
    if invalid:
        raise ValueError(f"Disallowed user update columns: {invalid}")

    # Static column assignments mapped from strictly validated whitelist
    col_clauses = []
    values = []
    for col in _ALLOWED_USER_UPDATE_COLS:
        if col in fields:
            col_clauses.append(f"{col} = ?")
            values.append(fields[col])

    if not col_clauses:
        return False

    values.append(int(user_id))
    sql = "UPDATE users SET " + ", ".join(col_clauses) + " WHERE id = ?;"
    with get_conn(db_path) as conn:
        cur = conn.execute(sql, tuple(values))
        return cur.rowcount > 0


def delete_user(user_id: int, db_path: str | Path | None = None) -> bool:
    """Delete a user by ID."""
    with get_conn(db_path) as conn:
        cur = conn.execute("DELETE FROM users WHERE id = ?;", (int(user_id),))
        return cur.rowcount > 0


def list_users(db_path: str | Path | None = None) -> list[dict]:
    """List all users with their total scan count."""
    with get_conn(db_path) as conn:
        rows = conn.execute(
            """
            SELECT u.id, u.username, u.email, u.password_hash, u.salt, u.role, u.is_active,
                   u.failed_logins, u.locked_until, u.created_at, u.last_login_at,
                   COUNT(s.id) AS scan_count
            FROM users u
            LEFT JOIN scans s ON s.user_id = u.id
            GROUP BY u.id, u.username, u.email, u.password_hash, u.salt, u.role, u.is_active,
                     u.failed_logins, u.locked_until, u.created_at, u.last_login_at
            ORDER BY u.created_at DESC;
            """
        ).fetchall()
        return [dict(r) for r in rows]



# ── Scan Queries ─────────────────────────────────────────────────────────────

def insert_scan(
    user_id: int,
    target: str,
    started_at: str,
    duration_sec: float,
    risk_score: int,
    grade: str,
    total_findings: int,
    high_count: int,
    medium_count: int,
    low_count: int,
    report_json: str,
    authorized_confirmed: int = 0,
    db_path: str | Path | None = None,
) -> int:
    """Insert a completed scan record and return its ID."""
    with get_conn(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (
                user_id, target, started_at, duration_sec,
                risk_score, grade, total_findings,
                high_count, medium_count, low_count,
                report_json, authorized_confirmed
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                int(user_id),
                target,
                started_at,
                float(duration_sec),
                int(risk_score),
                str(grade),
                int(total_findings),
                int(high_count),
                int(medium_count),
                int(low_count),
                report_json,
                1 if authorized_confirmed else 0,
            ),
        )
        return int(cur.lastrowid)


_SCAN_SUMMARY_COLUMNS = (
    "id, user_id, target, started_at, duration_sec, risk_score, grade, "
    "total_findings, high_count, medium_count, low_count, authorized_confirmed"
)

_SCAN_SORT_SQL = {
    "newest": "started_at DESC, id DESC",
    "oldest": "started_at ASC, id ASC",
    "risk_desc": "risk_score DESC, started_at DESC, id DESC",
    "risk_asc": "risk_score ASC, started_at DESC, id DESC",
}


def _build_scan_filter_clause(
    user_id: int,
    search: str | None = None,
    grade: str | None = None,
    min_high: int = 0,
) -> tuple[str, list]:
    """Return a parameterized WHERE clause and parameter list for user scans."""
    clauses = ["user_id = ?"]
    params: list = [int(user_id)]
    if search:
        clauses.append("LOWER(target) LIKE ?")
        params.append(f"%{search.strip().lower()}%")
    if grade and grade.upper() in ("A", "B", "C", "D", "F"):
        clauses.append("UPPER(grade) = ?")
        params.append(grade.upper())
    if min_high and int(min_high) > 0:
        clauses.append("high_count >= ?")
        params.append(int(min_high))
    return " AND ".join(clauses), params


def count_scans_for_user(
    user_id: int,
    search: str | None = None,
    grade: str | None = None,
    min_high: int = 0,
    db_path: str | Path | None = None,
) -> int:
    """Count scans belonging to *user_id* matching the optional filters."""
    where_sql, params = _build_scan_filter_clause(user_id, search=search, grade=grade, min_high=min_high)
    with get_conn(db_path) as conn:
        row = conn.execute(f"SELECT COUNT(*) AS cnt FROM scans WHERE {where_sql};", tuple(params)).fetchone()
        return int(dict(row)["cnt"]) if row else 0


def list_scans_for_user(
    user_id: int,
    db_path: str | Path | None = None,
    limit: int | None = None,
    offset: int = 0,
    search: str | None = None,
    grade: str | None = None,
    min_high: int = 0,
    sort: str = "newest",
) -> list[dict]:
    """
    Return scan *summaries* belonging to *user_id*.

    The large ``report_json`` column is intentionally excluded; use
    ``get_scan()`` to load one full report.
    """
    where_sql, params = _build_scan_filter_clause(user_id, search=search, grade=grade, min_high=min_high)
    order_sql = _SCAN_SORT_SQL.get(sort, _SCAN_SORT_SQL["newest"])
    sql = f"SELECT {_SCAN_SUMMARY_COLUMNS} FROM scans WHERE {where_sql} ORDER BY {order_sql}"
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        params.extend([max(0, int(limit)), max(0, int(offset))])
    with get_conn(db_path) as conn:
        rows = conn.execute(sql + ";", tuple(params)).fetchall()
        return [dict(r) for r in rows]



def get_scan_history_stats(
    user_id: int, db_path: str | Path | None = None
) -> dict:
    """Aggregate history metrics for *user_id* in SQL (no report JSON is loaded)."""
    month_prefix = datetime.now(timezone.utc).strftime("%Y-%m") + "%"
    with get_conn(db_path) as conn:
        row = conn.execute(
            """
            SELECT COUNT(*) AS total,
                   AVG(risk_score) AS avg_score,
                   SUM(CASE WHEN started_at LIKE ? THEN 1 ELSE 0 END) AS this_month,
                   COUNT(DISTINCT target) AS distinct_targets
            FROM scans WHERE user_id = ?;
            """,
            (month_prefix, int(user_id)),
        ).fetchone()
        grade_rows = conn.execute(
            "SELECT DISTINCT grade FROM scans WHERE user_id = ?;",
            (int(user_id),),
        ).fetchall()
    row = dict(row) if row else {}
    return {
        "total": int(row.get("total") or 0),
        "avg_score": round(float(row.get("avg_score") or 0), 1),
        "this_month": int(row.get("this_month") or 0),
        "distinct_targets": int(row.get("distinct_targets") or 0),
        "grades": [str(dict(g)["grade"] or "A") for g in grade_rows],
    }


def list_scan_targets_for_user(
    user_id: int, limit: int = 500, db_path: str | Path | None = None
) -> list[str]:
    """Return the distinct targets scanned by *user_id* (alphabetical)."""
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT DISTINCT target FROM scans WHERE user_id = ? ORDER BY target LIMIT ?;",
            (int(user_id), int(limit)),
        ).fetchall()
        return [dict(r)["target"] for r in rows]


def list_scan_trend_for_target(
    user_id: int, target: str, limit: int = 100, db_path: str | Path | None = None
) -> list[dict]:
    """Return up to *limit* most recent score points for one target, oldest first."""
    with get_conn(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, started_at, risk_score, grade FROM scans
            WHERE user_id = ? AND target = ?
            ORDER BY started_at DESC, id DESC LIMIT ?;
            """,
            (int(user_id), str(target), int(limit)),
        ).fetchall()
        return list(reversed([dict(r) for r in rows]))


def get_scan(
    scan_id: int,
    user_id: int | None = None,
    db_path: str | Path | None = None,
) -> dict | None:
    """
    Fetch a single scan by ID. When *user_id* is provided, ownership is
    enforced directly in the SQL query so users cannot read others' scans.
    """
    with get_conn(db_path) as conn:
        if user_id is not None:
            row = conn.execute(
                "SELECT * FROM scans WHERE id = ? AND user_id = ?;",
                (int(scan_id), int(user_id)),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT s.*, u.username FROM scans s LEFT JOIN users u ON u.id = s.user_id WHERE s.id = ?;",
                (int(scan_id),),
            ).fetchone()
        return dict(row) if row else None


def delete_scan(
    scan_id: int,
    user_id: int | None = None,
    db_path: str | Path | None = None,
) -> bool:
    """
    Delete a scan by ID. When *user_id* is provided, ownership is enforced
    in the SQL WHERE clause so a user can only delete their own scan.
    """
    with get_conn(db_path) as conn:
        if user_id is not None:
            cur = conn.execute(
                "DELETE FROM scans WHERE id = ? AND user_id = ?;",
                (int(scan_id), int(user_id)),
            )
        else:
            cur = conn.execute(
                "DELETE FROM scans WHERE id = ?;",
                (int(scan_id),),
            )
        return cur.rowcount > 0


def count_recent_scans_for_user(
    user_id: int,
    since_iso: str,
    db_path: str | Path | None = None,
) -> int:
    """Count non-failed scans (including currently running ones) *user_id* started since *since_iso*."""
    with get_conn(db_path) as conn:
        row = conn.execute(
            """
            SELECT (
                (SELECT COUNT(*) FROM scan_activity
                 WHERE user_id = ? AND status != 'failed' AND started_at >= ?)
                +
                (SELECT COUNT(*) FROM scans s
                 WHERE s.user_id = ? AND s.started_at >= ?
                   AND NOT EXISTS (SELECT 1 FROM scan_activity sa WHERE sa.scan_id = s.id))
            ) AS cnt;
            """,
            (int(user_id), since_iso, int(user_id), since_iso),
        ).fetchone()
        return int(dict(row)["cnt"]) if row else 0


def list_all_scans(db_path: str | Path | None = None) -> list[dict]:
    """Return all scans across all users (for admin panel), newest first."""
    with get_conn(db_path) as conn:
        rows = conn.execute(
            """
            SELECT s.id, s.user_id, s.target, s.started_at, s.duration_sec,
                   s.risk_score, s.grade, s.total_findings, s.high_count,
                   s.medium_count, s.low_count, s.authorized_confirmed, u.username
            FROM scans s
            LEFT JOIN users u ON u.id = s.user_id
            ORDER BY s.started_at DESC, s.id DESC;
            """
        ).fetchall()
        return [dict(r) for r in rows]



def start_scan_activity(
    user_id: int,
    username: str,
    target: str,
    scan_mode: str,
    db_path: str | Path | None = None,
) -> int:
    """Persist a scan's live status so administrators can monitor it."""
    now = utc_now_iso()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with get_conn(db_path) as conn:
        conn.execute(
            "DELETE FROM scan_activity WHERE status != 'running' AND finished_at < ?;",
            (cutoff,),
        )
        cur = conn.execute(
            """
            INSERT INTO scan_activity (
                user_id, username, target, scan_mode, status, progress,
                started_at, updated_at
            ) VALUES (?, ?, ?, ?, 'running', ?, ?, ?);
            """,
            (int(user_id), username, target[:500], scan_mode, "Starting scan", now, now),
        )
        return int(cur.lastrowid)


def reserve_scan_slot(
    user_id: int,
    username: str,
    target: str,
    scan_mode: str,
    max_per_hour: int,
    max_concurrent_per_user: int,
    max_concurrent_total: int,
    stale_after_minutes: int = 60,
    db_path: str | Path | None = None,
) -> tuple[int | None, str | None]:
    """
    Atomically check scan limits and, if allowed, record a ``running`` scan.

    The check and the insert happen while holding an exclusive lock (SQLite
    ``BEGIN IMMEDIATE`` / MySQL ``GET_LOCK``), so simultaneous submissions
    cannot all pass the check. Running scans count toward both the hourly
    limit and the concurrency caps. Failed runs do not count toward the
    hourly limit. ``running`` rows with no heartbeat for
    *stale_after_minutes* (e.g. after a server crash) are marked failed.

    Returns ``(activity_id, None)`` on success or ``(None, reason)`` where
    reason is one of ``"hourly"``, ``"user_concurrency"``,
    ``"global_concurrency"``, or ``"busy"``.
    """
    now_dt = datetime.now(timezone.utc)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    now = now_dt.strftime(fmt)
    hour_ago = (now_dt - timedelta(hours=1)).strftime(fmt)
    stale_cutoff = (now_dt - timedelta(minutes=stale_after_minutes)).strftime(fmt)
    cleanup_cutoff = (now_dt - timedelta(days=7)).strftime(fmt)
    backend = get_db_backend(db_path)
    mysql = backend == "mysql"

    with get_conn(db_path) as conn:
        if backend == "mysql":
            got = conn.execute("SELECT GET_LOCK('threatforge_scan_slots', 10) AS got;").fetchone()
            if not got or int(dict(got).get("got") or 0) != 1:
                return None, "busy"
        elif backend == "postgres":
            # Transaction-scoped advisory lock; auto-released on commit/rollback.
            conn.execute("SELECT pg_advisory_xact_lock(74839201);")
        else:
            conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute(
                """
                UPDATE scan_activity
                SET status = 'failed', progress = 'Scan abandoned', error = 'No heartbeat; marked stale',
                    finished_at = ?, updated_at = ?
                WHERE status = 'running' AND updated_at < ?;
                """,
                (now, now, stale_cutoff),
            )
            conn.execute(
                "DELETE FROM scan_activity WHERE status != 'running' AND finished_at < ?;",
                (cleanup_cutoff,),
            )
            row = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN status = 'running' THEN 1 ELSE 0 END) AS running_total,
                    SUM(CASE WHEN status = 'running' AND user_id = ? THEN 1 ELSE 0 END) AS running_user,
                    SUM(CASE WHEN user_id = ? AND status != 'failed' AND started_at >= ? THEN 1 ELSE 0 END) AS recent_user
                FROM scan_activity;
                """,
                (int(user_id), int(user_id), hour_ago),
            ).fetchone()
            row = dict(row) if row else {}
            running_total = int(row.get("running_total") or 0)
            running_user = int(row.get("running_user") or 0)
            recent_user = int(row.get("recent_user") or 0)

            if running_user >= max_concurrent_per_user:
                if mysql:
                    conn.commit()
                return None, "user_concurrency"
            if recent_user >= max_per_hour:
                if mysql:
                    conn.commit()
                return None, "hourly"
            if running_total >= max_concurrent_total:
                if mysql:
                    conn.commit()
                return None, "global_concurrency"

            cur = conn.execute(
                """
                INSERT INTO scan_activity (
                    user_id, username, target, scan_mode, status, progress,
                    started_at, updated_at
                ) VALUES (?, ?, ?, ?, 'running', ?, ?, ?);
                """,
                (int(user_id), username, target[:500], scan_mode, "Starting scan", now, now),
            )
            activity_id = int(cur.lastrowid)
            if mysql:
                # Commit so the new row is visible before releasing the lock.
                conn.commit()
            return activity_id, None
        except Exception:
            if mysql:
                conn.rollback()
            raise
        finally:
            if mysql:
                conn.execute("SELECT RELEASE_LOCK('threatforge_scan_slots');")


def update_scan_activity(
    activity_id: int,
    progress: str,
    db_path: str | Path | None = None,
) -> None:
    """Update the current stage and heartbeat for a running scan."""
    now = utc_now_iso()
    with get_conn(db_path) as conn:
        conn.execute(
            "UPDATE scan_activity SET progress = ?, updated_at = ? WHERE id = ? AND status = 'running';",
            (str(progress)[:255], now, int(activity_id)),
        )


def finish_scan_activity(
    activity_id: int,
    status: str,
    progress: str,
    scan_id: int | None = None,
    error: str | None = None,
    db_path: str | Path | None = None,
) -> None:
    """Mark a monitored scan as complete or failed."""
    now = utc_now_iso()
    with get_conn(db_path) as conn:
        conn.execute(
            """
            UPDATE scan_activity
            SET status = ?, progress = ?, scan_id = ?, error = ?, updated_at = ?, finished_at = ?
            WHERE id = ?;
            """,
            (status, str(progress)[:255], scan_id, str(error)[:1000] if error else None, now, now, int(activity_id)),
        )


def list_scan_activity(
    limit: int = 100,
    db_path: str | Path | None = None,
) -> list[dict]:
    """Return recent live and completed scan runs for the admin portal."""
    with get_conn(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM scan_activity ORDER BY started_at DESC, id DESC LIMIT ?;",
            (int(limit),),
        ).fetchall()
        return [dict(row) for row in rows]


# ── Activity Log Queries ─────────────────────────────────────────────────────

def insert_activity(
    action: str,
    user_id: int | None = None,
    username: str | None = None,
    detail: str | None = None,
    ip: str | None = None,
    db_path: str | Path | None = None,
) -> int:
    """Insert an activity log entry and return its ID."""
    now = utc_now_iso()
    with get_conn(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO activity_log (user_id, username, action, detail, ip, created_at)
            VALUES (?, ?, ?, ?, ?, ?);
            """,
            (user_id, username, action, detail, ip or "local", now),
        )
        return int(cur.lastrowid)


def list_activity(
    limit: int = 500,
    offset: int = 0,
    db_path: str | Path | None = None,
) -> list[dict]:
    """Return activity log rows ordered newest first."""
    with get_conn(db_path) as conn:
        rows = conn.execute(
            """
            SELECT * FROM activity_log
            ORDER BY created_at DESC, id DESC
            LIMIT ? OFFSET ?;
            """,
            (int(limit), int(offset)),
        ).fetchall()
        return [dict(r) for r in rows]



# ── User Preferences Queries ─────────────────────────────────────────────────

def get_user_preferences(
    user_id: int, db_path: str | Path | None = None
) -> dict:
    """Return onboarding state and JSON preference dict for *user_id*."""
    with get_conn(db_path) as conn:
        row = conn.execute(
            "SELECT onboarding_completed, prefs_json FROM user_preferences WHERE user_id = ?;",
            (int(user_id),),
        ).fetchone()
    if not row:
        return {"onboarding_completed": False, "prefs": {}}
    row_dict = dict(row)
    try:
        parsed = json.loads(row_dict.get("prefs_json") or "{}")
        if not isinstance(parsed, dict):
            parsed = {}
    except (TypeError, ValueError):
        parsed = {}
    return {
        "onboarding_completed": bool(row_dict.get("onboarding_completed")),
        "prefs": parsed,
    }


def save_user_preferences(
    user_id: int,
    onboarding_completed: bool | None = None,
    prefs_patch: dict | None = None,
    db_path: str | Path | None = None,
) -> dict:
    """Create or update *user_id*'s preferences, merging *prefs_patch* if provided."""
    now = utc_now_iso()
    with get_conn(db_path) as conn:
        existing = conn.execute(
            "SELECT onboarding_completed, prefs_json FROM user_preferences WHERE user_id = ?;",
            (int(user_id),),
        ).fetchone()
        if existing:
            ex_dict = dict(existing)
            try:
                prefs = json.loads(ex_dict.get("prefs_json") or "{}")
                if not isinstance(prefs, dict):
                    prefs = {}
            except (TypeError, ValueError):
                prefs = {}
            completed = bool(ex_dict.get("onboarding_completed"))
        else:
            prefs = {}
            completed = False

        if onboarding_completed is not None:
            completed = bool(onboarding_completed)
        if prefs_patch:
            prefs.update(prefs_patch)

        serialized = json.dumps(prefs)
        if existing:
            conn.execute(
                """
                UPDATE user_preferences
                SET onboarding_completed = ?, prefs_json = ?, updated_at = ?
                WHERE user_id = ?;
                """,
                (1 if completed else 0, serialized, now, int(user_id)),
            )
        else:
            conn.execute(
                """
                INSERT INTO user_preferences (user_id, onboarding_completed, prefs_json, updated_at)
                VALUES (?, ?, ?, ?);
                """,
                (int(user_id), 1 if completed else 0, serialized, now),
            )

    return {"onboarding_completed": completed, "prefs": prefs}


# ── Global Search Queries ────────────────────────────────────────────────────

def search_scans(
    query: str,
    user_id: int | None = None,
    limit: int = 6,
    db_path: str | Path | None = None,
) -> list[dict]:
    """Search scan summaries (never loading report_json), strictly scoped by *user_id* when provided."""
    q = (query or "").strip()
    if not q:
        return []
    q_lower = q.lower()
    clauses = []
    params: list = []

    if user_id is not None:
        clauses.append("s.user_id = ?")
        params.append(int(user_id))

    match_parts = ["LOWER(s.target) LIKE ?"]
    params.append(f"%{q_lower}%")

    digits = q.lstrip("#")
    if digits.isdigit():
        match_parts.append("s.id = ?")
        params.append(int(digits))

    if q_lower.startswith("grade ") and len(q_lower) == 7 and q_lower[-1] in "abcdf":
        match_parts.append("UPPER(s.grade) = ?")
        params.append(q_lower[-1].upper())

    clauses.append("(" + " OR ".join(match_parts) + ")")
    where_sql = " AND ".join(clauses)
    params.append(max(1, min(int(limit), 20)))

    with get_conn(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT s.id, s.user_id, s.target, s.started_at, s.risk_score, s.grade,
                   s.total_findings, s.high_count, u.username
            FROM scans s
            LEFT JOIN users u ON u.id = s.user_id
            WHERE {where_sql}
            ORDER BY s.started_at DESC, s.id DESC
            LIMIT ?;
            """,
            tuple(params),
        ).fetchall()
        return [dict(r) for r in rows]


def search_users(
    query: str,
    limit: int = 6,
    db_path: str | Path | None = None,
) -> list[dict]:
    """Search user accounts returning credential-safe columns only (admin use)."""
    q = (query or "").strip()
    if not q:
        return []
    pattern = f"%{q.lower()}%"
    match_parts = ["LOWER(username) LIKE ?", "LOWER(email) LIKE ?"]
    params: list = [pattern, pattern]

    digits = q.lstrip("#")
    if digits.isdigit():
        match_parts.append("id = ?")
        params.append(int(digits))

    params.append(max(1, min(int(limit), 20)))
    with get_conn(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT id, username, email, role, is_active
            FROM users
            WHERE {' OR '.join(match_parts)}
            ORDER BY username ASC
            LIMIT ?;
            """,
            tuple(params),
        ).fetchall()
        return [dict(r) for r in rows]


def search_activity(
    query: str,
    user_id: int | None = None,
    limit: int = 5,
    db_path: str | Path | None = None,
) -> list[dict]:
    """Search activity_log entries, scoped to *user_id* when provided."""
    q = (query or "").strip()
    if not q:
        return []
    pattern = f"%{q.lower()}%"
    clauses = ["(LOWER(action) LIKE ? OR LOWER(COALESCE(detail, '')) LIKE ?)"]
    params: list = [pattern, pattern]
    if user_id is not None:
        clauses.append("user_id = ?")
        params.append(int(user_id))
    params.append(max(1, min(int(limit), 20)))

    with get_conn(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT id, user_id, username, action, detail, created_at
            FROM activity_log
            WHERE {' AND '.join(clauses)}
            ORDER BY created_at DESC, id DESC
            LIMIT ?;
            """,
            tuple(params),
        ).fetchall()
        return [dict(r) for r in rows]
