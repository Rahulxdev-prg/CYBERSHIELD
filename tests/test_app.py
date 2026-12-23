import base64, os, re
import pytest
from app import create_app, db, User, Code, Record, analyze
from werkzeug.security import generate_password_hash

@pytest.fixture
def app():
    a = create_app({"TESTING": True, "SECRET_KEY": "t", "SQLALCHEMY_DATABASE_URI": "sqlite://",
                    "AES_KEY": base64.b64encode(os.urandom(32)).decode()})
    with a.app_context():
        db.session.add(User(email="admin@example.com", is_admin=True,
                            password_hash=generate_password_hash("AdminPass#1")))
        db.session.commit()
    return a

def post(c, url, **data):
    c.get("/login")
    with c.session_transaction() as s:
        data["csrf"] = s["csrf"]
    return c.post(url, data=data, follow_redirects=True)

def test_detection():
    assert analyze("' OR '1'='1")[0] == "High"
    assert analyze("admin'--")[0] == "Medium"
    assert analyze("1 UNION/**/SELECT x")[0] == "High"
    assert analyze("alice@example.com")[0] == "None"

def test_full_flow(app):
    u, a = app.test_client(), app.test_client()
    post(u, "/register", email="s@example.com", password="DemoPass#2026")
    with app.app_context():
        assert "DemoPass" not in db.session.query(User).filter_by(email="s@example.com").one().password_hash
    post(u, "/login", email="s@example.com", password="DemoPass#2026")
    assert u.get("/admin").status_code == 403
    assert b"Verify a capability code first" in u.get("/encryption", follow_redirects=True).data
    assert b"Risk: High" in post(u, "/detection", query="' OR 1=1 --").data
    assert b"Matching rows: 0" in u.get("/detection").data
    post(a, "/login", email="admin@example.com", password="AdminPass#1")
    page = post(a, "/admin", action="issue", id=2, minutes=5, one_time="on").data.decode()
    code = re.search(r"shown once: <code>(.+?)</code>", page).group(1)
    assert b"Layer 2 verified" in post(u, "/dashboard", code=code).data
    post(u, "/encryption", label="demo", secret="sample-secret-42")
    with app.app_context():
        r = db.session.query(Record).one()
        assert "sample-secret" not in r.blob
        rid = r.id
    assert b"sample-secret-42" in post(u, "/encryption", record=rid).data
    assert b"Access denied" in post(u, "/dashboard", code=code).data
    assert a.get("/admin").status_code == 200 and u.get("/logs").status_code == 200
    post(u, "/logout")
    assert u.get("/dashboard").status_code == 302

def test_csrf_and_rate_limit(app):
    c = app.test_client()
    assert c.post("/login", data={}).status_code == 400
    for _ in range(5):
        post(c, "/login", email="admin@example.com", password="wrong")
    assert post(c, "/login", email="admin@example.com", password="AdminPass#1").status_code == 429
