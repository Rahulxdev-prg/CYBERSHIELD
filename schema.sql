-- Reference schema (SQLite). The app creates these tables itself through SQLAlchemy.
CREATE TABLE user(id INTEGER PRIMARY KEY, email VARCHAR(120) UNIQUE NOT NULL, password_hash VARCHAR(255) NOT NULL, is_admin BOOLEAN, active BOOLEAN);
CREATE TABLE event(id INTEGER PRIMARY KEY, at DATETIME, kind VARCHAR(30), level VARCHAR(10), user_id INTEGER, detail VARCHAR(200));
CREATE TABLE code(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES user(id), digest VARCHAR(64) UNIQUE, expires DATETIME, one_time BOOLEAN, used BOOLEAN, revoked BOOLEAN);
CREATE TABLE record(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES user(id), label VARCHAR(60), blob TEXT);
