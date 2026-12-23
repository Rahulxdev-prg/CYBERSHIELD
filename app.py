import base64, hashlib, hmac, os, re, secrets, time
from datetime import datetime, timedelta, timezone
from functools import wraps
import click
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import func, select, text
from werkzeug.security import check_password_hash, generate_password_hash
from config import Config

db = SQLAlchemy()
now = lambda: datetime.now(timezone.utc).replace(tzinfo=None)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    active = db.Column(db.Boolean, default=True)

class Event(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    at = db.Column(db.DateTime, default=now)
    kind = db.Column(db.String(30), index=True)
    level = db.Column(db.String(10))
    user_id = db.Column(db.Integer)
    detail = db.Column(db.String(200))

class Code(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.ForeignKey("user.id"), nullable=False)
    digest = db.Column(db.String(64), unique=True)
    expires = db.Column(db.DateTime)
    one_time = db.Column(db.Boolean)
    used = db.Column(db.Boolean, default=False)
    revoked = db.Column(db.Boolean, default=False)

class Record(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.ForeignKey("user.id"), nullable=False)
    label = db.Column(db.String(60))
    blob = db.Column(db.Text)

RULES = [
    (r"'\s*(or|and)\s+['\"\w]+\s*=\s*['\"\w]*", "Always-true/false condition", 3),
    (r"\bunion\b\s+(all\s+)?\bselect\b", "UNION SELECT data extraction", 3),
    (r";\s*(drop|delete|insert|update|alter|truncate|create)\b", "Stacked destructive query", 3),
    (r"\b(sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay", "Time-based blind injection", 3),
    (r"information_schema|sqlite_master|@@version", "Schema or version probing", 3),
    (r"\b(or|and)\b\s+\d+\s*=\s*\d+", "Numeric tautology", 2),
    (r"'\s*(--|#)|--\s*$|/\*", "SQL comment used to cut off a query", 2),
    (r"\bselect\b.+\bfrom\b", "Raw SQL statement", 1),
    (r"'", "Unbalanced or stray quote", 1),
]

def analyze(value):
    clean = re.sub(r"/\*.*?\*/", " ", value.lower())
    hits = [(n, w) for p, n, w in RULES
            if re.search(p, clean) or re.search(p, value.lower())]
    top = max((w for _, w in hits), default=0)
    if top == 1 and value.count("'") % 2 == 0:
        hits = [h for h in hits if h[0] != "Unbalanced or stray quote"]
        top = max((w for _, w in hits), default=0)
    return {0: "None", 1: "Low", 2: "Medium", 3: "High"}[top], [n for n, _ in hits]

def log(kind, detail="", level="Info", uid=None):
    db.session.add(Event(kind=kind, detail=detail[:200], level=level,
                         user_id=uid or session.get("uid")))
    db.session.commit()

def digest(code):
    return hashlib.sha256(code.strip().encode()).hexdigest()

def create_app(overrides=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config.update(overrides or {})
    key = base64.b64decode(app.config["AES_KEY"] or "")
    if not app.config["SECRET_KEY"] or len(key) != 32:
        raise RuntimeError("Set SECRET_KEY and a 32-byte base64 AES_KEY in .env")
    aes = AESGCM(key)
    db.init_app(app)
    with app.app_context():
        db.create_all()
    dummy = generate_password_hash(secrets.token_hex())

    @app.before_request
    def guard():
        g.user = db.session.get(User, session["uid"]) if "uid" in session else None
        if g.user and not g.user.active:
            session.clear(); g.user = None
        session.setdefault("csrf", secrets.token_hex(16))
        if request.method == "POST" and not hmac.compare_digest(
                request.form.get("csrf", "").encode(), session["csrf"].encode()):
            log("csrf_blocked", request.path, "High")
            abort(400)

    @app.after_request
    def headers(r):
        r.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        r.headers["X-Content-Type-Options"] = "nosniff"
        if g.get("user"):
            r.headers["Cache-Control"] = "no-store"
        return r

    def login_required(f):
        @wraps(f)
        def w(*a, **k):
            if not g.user:
                log("access_blocked", request.path, "Medium")
                return redirect(url_for("login"))
            return f(*a, **k)
        return w

    def admin_required(f):
        @wraps(f)
        @login_required
        def w(*a, **k):
            if not g.user.is_admin:
                log("access_blocked", request.path, "High")
                abort(403)
            return f(*a, **k)
        return w

    def verified():
        v = session.get("l2")
        c = db.session.get(Code, v[0]) if v else None
        return bool(c and not c.revoked and c.user_id == g.user.id
                    and c.expires > now() and v[1] > time.time())

    app.jinja_env.globals["verified"] = verified

    @app.get("/")
    def index():
        count = lambda *k: db.session.scalar(select(func.count(Event.id)).where(Event.kind.in_(k)))
        return render_template("index.html", scans=count("scan", "injection_blocked"),
                               blocked=count("injection_blocked", "access_blocked", "csrf_blocked"),
                               events=db.session.scalar(select(func.count(Event.id))))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            pw = request.form.get("password", "")
            if analyze(email)[0] in ("Medium", "High"):
                log("injection_blocked", "Registration form", "High")
                flash("Input rejected by the injection filter.")
            elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or len(email) > 120:
                flash("Enter a valid email address.")
            elif not 10 <= len(pw) <= 128:
                flash("Use a password of 10 to 128 characters.")
            elif db.session.scalar(select(User).where(User.email == email)):
                flash("Could not register with those details.")
            else:
                db.session.add(User(email=email, password_hash=generate_password_hash(pw)))
                db.session.commit()
                log("registered")
                flash("Account created. Sign in.")
                return redirect(url_for("login"))
        return render_template("auth.html", title="Create account")
    @app.route("/login", methods=["GET", "POST"])
    def login():
      
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()[:120]

            if analyze(email)[0] in ("Medium", "High"):
                log("injection_blocked", "Login form", "High")
                flash("Input rejected by the injection filter.")
                return render_template("auth.html", title="Sign in"), 400

            tag = "acct " + hashlib.sha256(email.encode()).hexdigest()[:12]

            fails = db.session.scalar(
                select(func.count(Event.id)).where(
                    Event.kind == "login_failed",
                    Event.detail == tag,
                    Event.at > now() - timedelta(minutes=15)
                )
            )

            if fails >= 5:
                log("access_blocked", "Login rate limit", "High")
                flash("Too many attempts. Try again in 15 minutes.")
                return render_template("auth.html", title="Sign in"), 429

            u = db.session.scalar(
                select(User).where(User.email == email)
            )

            ok = check_password_hash(
                u.password_hash if u else dummy,
                request.form.get("password", "")
            )

            if u and ok and u.active:
                session.clear()
                session.permanent = True
                session["uid"] = u.id
                log("login_ok", uid=u.id)

                # Administrator goes directly to admin dashboard
                if u.is_admin:
                    return redirect(url_for("admin"))

                # Student goes to student dashboard
                return redirect(url_for("dashboard"))

            log("login_failed", tag, "Medium")
            flash("Email or password is incorrect.")

        return render_template("auth.html", title="Sign in")
    @app.post("/logout")
    @login_required
    def logout():
        log("logout"); session.clear()
        return redirect(url_for("index"))

    @app.route("/dashboard", methods=["GET", "POST"])
    @login_required
    def dashboard():
        if request.method == "POST":
            c = db.session.scalar(select(Code).where(
                Code.digest == digest(request.form.get("code", "")),
                Code.user_id == g.user.id))
            if c and not c.revoked and not (c.one_time and c.used) and c.expires > now():
                c.used = True
                session["l2"] = [c.id, time.time() + 600]
                log("code_ok")
                flash("Layer 2 verified for up to 10 minutes.")
            else:
                log("code_failed", "Invalid, expired or used code", "High")
                flash("Access denied: invalid, expired or already used code.")
            return redirect(url_for("dashboard"))
        return render_template("dashboard.html")

    @app.route("/detection", methods=["GET", "POST"])
    @login_required
    def detection():
        result = None
        if request.method == "POST":
            value = request.form.get("query", "")[:500]
            risk, hits = result = analyze(value)
            blocked = risk in ("Medium", "High")
            log("injection_blocked" if blocked else "scan",
                f"{risk}: {', '.join(hits) or 'no patterns'}", risk if risk != "None" else "Info")
        history = db.session.scalars(select(Event).where(
            Event.user_id == g.user.id, Event.kind.in_(["scan", "injection_blocked"])
        ).order_by(Event.id.desc()).limit(10)).all()
        demo, matches = request.args.get("name", "' OR '1'='1")[:60], None
        # Safe demo: the value is bound, never concatenated into executed SQL.
        matches = db.session.execute(text("SELECT COUNT(*) FROM user WHERE email = :e"
                  if db.engine.name == "sqlite" else
                  'SELECT COUNT(*) FROM "user" WHERE email = :e'), {"e": demo}).scalar()
        return render_template("detection.html", result=result, history=history,
                               demo=demo, matches=matches)

    @app.route("/encryption", methods=["GET", "POST"])
    @login_required
    def encryption():
        if not verified():
            log("access_blocked", "Vault without Layer 2", "Medium")
            flash("Verify a capability code first.")
            return redirect(url_for("dashboard"))
        plain = None
        aad = str(g.user.id).encode()
        if request.method == "POST":
            if "record" in request.form:
                r = db.session.scalar(select(Record).where(
                    Record.id == request.form.get("record", type=int),
                    Record.user_id == g.user.id))
                if not r:
                    log("access_blocked", "Record not owned", "High"); abort(404)
                raw = base64.b64decode(r.blob)
                try:
                    plain = (r.label, aes.decrypt(raw[:12], raw[12:], aad).decode())
                    log("decrypt", f"record {r.id}")
                except Exception:
                    log("security_alert", f"Integrity check failed, record {r.id}", "High")
                    flash("Decryption failed: the data or key has changed.")
            else:
                label = request.form.get("label", "").strip()[:60]
                secret = request.form.get("secret", "")[:1000]
                if label and secret:
                    nonce = os.urandom(12)
                    blob = base64.b64encode(nonce + aes.encrypt(nonce, secret.encode(), aad))
                    db.session.add(Record(user_id=g.user.id, label=label, blob=blob.decode()))
                    db.session.commit()
                    log("encrypt")
                else:
                    flash("Enter both a label and sample data.")
        records = db.session.scalars(select(Record).where(Record.user_id == g.user.id)).all()
        return render_template("encryption.html", records=records, plain=plain)

    @app.route("/admin", methods=["GET", "POST"])
    @admin_required
    def admin():
        new_code = None
        if request.method == "POST":
            action = request.form.get("action")
            ident = request.form.get("id", type=int)
            if action == "issue" and db.session.get(User, ident):
                new_code = secrets.token_urlsafe(18)
                mins = min(max(request.form.get("minutes", 30, type=int), 1), 1440)
                db.session.add(Code(user_id=ident, digest=digest(new_code),
                    expires=now() + timedelta(minutes=mins),
                    one_time="one_time" in request.form))
                db.session.commit(); log("code_issued", f"for user {ident}")
            elif action == "toggle" and ident != g.user.id and (u := db.session.get(User, ident)):
                u.active = not u.active; db.session.commit()
                log("user_changed", f"user {ident} active={u.active}", "Medium")
            elif action == "revoke" and (c := db.session.get(Code, ident)):
                c.revoked = True; db.session.commit(); log("code_revoked", f"code {ident}")
        def group(col, *where):
            return dict(db.session.execute(
                select(col, func.count()).select_from(Event).where(*where).group_by(col)).all())
        day = func.date(Event.at)
        return render_template("admin.html", new_code=new_code, kinds=group(Event.kind),
            risks=group(Event.level, Event.kind.in_(["scan", "injection_blocked"])),
            days=group(day, Event.at > now() - timedelta(days=7)),
            users=db.session.scalars(select(User)).all(), time_now=now(),
            codes=db.session.scalars(select(Code).order_by(Code.id.desc()).limit(20)).all(),
            events=db.session.scalars(select(Event).order_by(Event.id.desc()).limit(8)).all())

    @app.get("/logs")
    @login_required
    def logs():
        q = select(Event).order_by(Event.id.desc()).limit(100)
        if not g.user.is_admin:
            q = q.where(Event.user_id == g.user.id)
        return render_template("logs.html", events=db.session.scalars(q).all())

    @app.cli.command("create-admin")
    @click.option("--email", prompt=True)
    @click.password_option()
    def create_admin(email, password):
        if len(password) < 10:
            raise click.ClickException("Password needs 10+ characters.")
        db.session.add(User(email=email.strip().lower(), is_admin=True,
                            password_hash=generate_password_hash(password)))
        db.session.commit()
        click.echo("Admin created.")

    return app
