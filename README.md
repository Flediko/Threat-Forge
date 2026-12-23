# ThreatForge

ThreatForge is a Django web application for authorized web application security checks. It runs a configurable scanner, stores reports and account activity, and provides separate workspaces for regular users and administrators.

## Features

- Nine scanner modules covering SQL injection, cross-site scripting (XSS), command injection, CSRF, brute-force protection, security headers, cookie flags, clickjacking, and open directory listings.
- Low, mid, and high scan modes, plus per-module selection.
- Live scan progress, risk scoring, finding summaries, and downloadable PDF and CSV reports.
- User registration, profile and password management, password recovery, and a Terms of Use page.
- A dedicated admin portal for user management, scan monitoring, activity review, database previews, and dataset export .
- ZIP dataset export containing CSV files for users, scans, findings, activity events, and scan runs. Password hashes and salts are excluded.
- Responsive interface styled with a flat black, monospace, green-signal design.

Only scan systems that you own or have explicit permission to test. Review the target scope before starting a scan.

## Requirements

- Python 3.10 or newer
- pip
- Optional: MySQL and PyMySQL for MySQL-backed application data

Install dependencies from the project directory:

    python -m pip install -r requirements.txt

## Run locally with WAMP

Start WAMP's MySQL/MariaDB service, then create a database named `threatforge` in phpMyAdmin with the `utf8mb4_unicode_ci` collation. From PowerShell in the project folder, install the dependencies and configure the connection (adjust the port or password if your WAMP setup differs):

    python -m pip install -r requirements.txt
    $env:TF_MYSQL_HOST = "127.0.0.1"
    $env:TF_MYSQL_PORT = "3306"
    $env:TF_MYSQL_USER = "root"
    $env:TF_MYSQL_PASSWORD = ""
    $env:TF_MYSQL_DB = "threatforge"
    python manage.py migrate
    python manage.py runserver 8000

Open [http://127.0.0.1:8000](http://127.0.0.1:8000).

Create the first account from the **Create Account** tab while opening the site on the same computer (`127.0.0.1` or `localhost`). That first local account becomes the administrator; later accounts are regular users. No admin script is needed. Open the Admin Portal after signing in with that account.

## Database configuration

WAMP MySQL/MariaDB is the default and required application database. Django sessions and ThreatForge users, scans, reports, and activity all use the same `threatforge` database. The application creates its own tables on startup; `python manage.py migrate` creates Django's session and framework tables. If WAMP is stopped or the connection settings are wrong, the application reports a database connection error instead of silently switching to an empty SQLite database.

| Variable | Default | Description |
| --- | --- | --- |
| TF_MYSQL_HOST | 127.0.0.1 | MySQL host |
| TF_MYSQL_PORT | 3306 | MySQL port |
| TF_MYSQL_USER | root | MySQL account |
| TF_MYSQL_PASSWORD | empty | MySQL password |
| TF_MYSQL_DB | threatforge | Database name |

SQLite is available only when explicitly enabled with `USE_SQLITE=1`, for offline development checks.

The application creates its ThreatForge tables when it starts. Run python manage.py migrate to create the Django tables used for sessions.

## Deployment & security configuration

Production mode (`TF_ENV=production`) refuses to start unless `TF_DEBUG` is disabled, a unique `TF_SECRET_KEY` (50+ random characters) is provided, `TF_ALLOWED_HOSTS` lists explicit host names (no wildcards), `TF_PUBLIC_BASE_URL` is an `https://` origin, and `ALLOW_PRIVATE_TARGETS` is not enabled.

For local development, you can place overrides such as `ALLOW_PRIVATE_TARGETS=true` once in a gitignored `.env` file in the project root instead of exporting them in every terminal session. `.env` is ignored when `TF_ENV=production`.

| Variable | Default | Description |
| --- | --- | --- |
| TF_ENV | development | Set to `production` to enforce strict startup checks |
| TF_SECRET_KEY | local dev fallback | Unique Django secret key (required in production) |
| TF_DEBUG | `1` in dev, `0` in prod | Must be disabled in production |
| TF_ALLOWED_HOSTS | `localhost,127.0.0.1,[::1]` | Comma-separated allowed host names (required in production, no wildcards) |
| TF_PUBLIC_BASE_URL | `http://127.0.0.1:8000` | Trusted origin used for password reset links (must be `https://` in production) |
| ALLOW_PRIVATE_TARGETS | `false` | Opt-in local lab flag; must remain `false` in production |
| TF_MAX_SCANS_PER_HOUR | `10` | Per-user hourly scan limit (active running scans count) |
| TF_MAX_CONCURRENT_SCANS_PER_USER | `1` | Simultaneous running scans allowed per user |
| TF_MAX_CONCURRENT_SCANS_TOTAL | `5` | Simultaneous running scans allowed overall |

## Password recovery email

During local development, password-reset emails use Django's console email backend. The reset link is printed in the terminal running runserver.

To send real email, set TF_EMAIL_BACKEND to django.core.mail.backends.smtp.EmailBackend and configure the SMTP connection:

| Variable | Description |
| --- | --- |
| TF_EMAIL_HOST | SMTP server |
| TF_EMAIL_PORT | SMTP port |
| TF_EMAIL_HOST_USER | SMTP username, if required |
| TF_EMAIL_HOST_PASSWORD | SMTP password, if required |
| TF_EMAIL_USE_TLS | Set to 1 to enable TLS |
| TF_DEFAULT_FROM_EMAIL | Sender address displayed in reset emails |

Reset links expire after one hour and become invalid after the password is changed.

## Main pages

| Page | URL | Purpose |
| --- | --- | --- |
| Home | / | Product overview |
| Scanner | /scan/ | Configure and run scans |
| History | /history/ | Review previous reports and trends |
| Profile | /profile/ | View account details and change password |
| Sign in and registration | /login/ | Access or create an account |
| Forgot password | /password/forgot/ | Request a reset link |
| Terms of Use | /terms/ | Read terms required for registration |
| Admin portal | /admin-panel/ | Manage accounts, scans, activity, and exported data |

Administrator accounts open the admin portal after signing in and cannot run scans. The first account registered locally is the administrator; public/non-local registrations cannot claim the initial administrator role.

## Scanner modes

| Mode | Coverage |
| --- | --- |
| Low | Security headers, cookie flags, clickjacking, and directory listing checks |
| Mid | Low-mode checks plus CSRF, SQL injection, XSS, and brute-force protection checks |
| High | Full scanner module set, including command-injection checks |

The exact module list is in scanner/scanner.py. Scans make HTTP requests to the selected target. Use a test environment and an approved target.

## Project layout

    scanner/       Scan orchestration, checks, report building, and scoring
    services/      Authentication, database access, activity logging, and PDF output
    web/           Django views and URL routes
    templates/     Django HTML templates
    static/        CSS, JavaScript, and frontend assets
    tests/          Offline unit-style test scripts
    sites_to_test/  Local sample targets for authorized scanner evaluation

See [sites_to_test/README.md](sites_to_test/README.md) for information about the local sample applications and how to run them.

## Run the existing checks

The repository's offline checks are standalone Python scripts:

    python tests/test_modules.py
    python tests/test_db.py
    python tests/test_scoring.py
    python tests/test_pdf.py
    python tests/test_ui_sanitization.py
    python tests/test_audit_fixes.py

The live sample-target verification is documented separately in sites_to_test/README.md.
