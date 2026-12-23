# CYBERSHIELD: Detecting Data Leaks Using SQL Injection

## Run locally (Python 3.10+)
    python -m venv .venv
    .venv\Scripts\activate        # macOS/Linux: source .venv/bin/activate
    pip install -r requirements.txt
    copy .env.example .env        # macOS/Linux: cp
    python -c "import secrets,base64,os;print('SECRET_KEY='+secrets.token_hex(32));print('AES_KEY='+base64.b64encode(os.urandom(32)).decode())"
Paste those two lines into `.env`, replacing the placeholders. Then:

    flask --app app create-admin
    flask --app app run

Open http://127.0.0.1:5000

## Demo and security tests
1. Register a user (sample: student@example.com / DemoPass#2026).
2. As admin, issue that user a code. As the user, enter it, then encrypt and decrypt sample data.
3. Reuse a one-time code: denied.
4. Analyze `' OR '1'='1`, `admin'--`, `1 UNION SELECT null`, `; DROP TABLE demo`.
5. As a normal user open /admin: 403. Fail login 5 times: rate limited.
6. Automated: `python -m pytest -q`

## Architecture
User -> Web app (Flask, CSRF, secure headers) -> Authentication (password, then capability code)
-> Security detection (pattern analysis) -> Database (ORM, bound parameters, AES-GCM records)
-> Monitoring (event log, admin dashboard)

## Deployment
Push to GitHub (`.env` is ignored). On Render or similar: build `pip install -r requirements.txt`,
start `gunicorn "app:create_app()"`. Set SECRET_KEY, AES_KEY, COOKIE_SECURE=1 and DATABASE_URL.
For PostgreSQL also `pip install psycopg2-binary` and give the app a database user with only the rights it needs.
Do not rely on SQLite on an ephemeral disk. Losing AES_KEY makes stored records unreadable.

## Limits
The detector is rule-based: it can miss attacks or flag harmless text. Bound parameters are the real protection.
Before production add IP-based rate limiting, MFA, key rotation and database migrations.
