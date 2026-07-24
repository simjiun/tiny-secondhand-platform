#!/usr/bin/env python3
"""Tiny Second-hand Shopping Platform.

Small standard-library web app for the secure coding assignment.  It keeps data
in SQLite, stores uploaded product images on disk, and implements the required
authentication, product, chat, report, moderation, and transfer features.
"""

from __future__ import annotations

import base64
import binascii
import cgi
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import struct
import sys
import time
import urllib.parse
import zlib
from contextlib import contextmanager
from datetime import datetime, timezone
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("APP_DATA_DIR", BASE_DIR / "app_data"))
UPLOAD_DIR = DATA_DIR / "uploads"
DB_PATH = Path(os.environ.get("APP_DB_PATH", DATA_DIR / "market.db"))

SESSION_COOKIE = "tiny_market_session"
SESSION_TTL_SECONDS = int(os.environ.get("APP_SESSION_TTL_SECONDS", "28800"))
COOKIE_SECURE = os.environ.get("APP_COOKIE_SECURE", "0") == "1"
PASSWORD_ITERATIONS = int(os.environ.get("APP_PASSWORD_ITERATIONS", "310000"))
REPORT_THRESHOLD = int(os.environ.get("APP_REPORT_THRESHOLD", "3"))
MAX_REQUEST_BYTES = int(os.environ.get("APP_MAX_REQUEST_BYTES", str(6 * 1024 * 1024)))
MAX_IMAGE_BYTES = int(os.environ.get("APP_MAX_IMAGE_BYTES", str(2 * 1024 * 1024)))
MAX_MESSAGE_CHARS = 500
MAX_TEXT_CHARS = 4000

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,24}$")
UPLOAD_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{20,80}\.(?:jpg|jpeg|png|gif|webp)$")
ALLOWED_STATUSES = {"available", "reserved", "sold"}

LOGIN_BUCKETS: dict[str, list[float]] = {}


class AppError(Exception):
    def __init__(self, status: HTTPStatus, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def h(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def trim_text(value: str, max_chars: int = MAX_TEXT_CHARS) -> str:
    value = re.sub(r"\r\n?", "\n", value or "").strip()
    if len(value) > max_chars:
        raise AppError(HTTPStatus.BAD_REQUEST, f"Text is too long. Limit: {max_chars} chars.")
    return value


def money(value: int) -> str:
    return f"KRW {int(value):,}"


def parse_int(value: str, name: str, minimum: int = 0, maximum: int = 1_000_000_000) -> int:
    try:
        parsed = int(str(value).replace(",", "").strip())
    except (TypeError, ValueError):
        raise AppError(HTTPStatus.BAD_REQUEST, f"{name} must be a number.")
    if parsed < minimum or parsed > maximum:
        raise AppError(HTTPStatus.BAD_REQUEST, f"{name} is out of range.")
    return parsed


def normalize_username(username: str) -> str:
    username = (username or "").strip()
    if not USERNAME_RE.fullmatch(username):
        raise AppError(
            HTTPStatus.BAD_REQUEST,
            "Username must be 3-30 chars and use letters, numbers, or underscore.",
        )
    return username


def normalize_email(email: str) -> str:
    email = (email or "").strip().lower()
    if not EMAIL_RE.fullmatch(email):
        raise AppError(HTTPStatus.BAD_REQUEST, "Email format is invalid.")
    return email


def validate_password(password: str) -> None:
    if len(password or "") < 10:
        raise AppError(HTTPStatus.BAD_REQUEST, "Password must be at least 10 characters.")
    checks = [
        any(ch.islower() for ch in password),
        any(ch.isupper() for ch in password),
        any(ch.isdigit() for ch in password),
    ]
    if sum(checks) < 2:
        raise AppError(
            HTTPStatus.BAD_REQUEST,
            "Password must include at least two of lowercase, uppercase, and digits.",
        )


def hash_password(password: str) -> str:
    validate_password(password)
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS)
    return "pbkdf2_sha256${}${}${}".format(
        PASSWORD_ITERATIONS,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, iterations, salt_b64, digest_b64 = encoded.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iterations))
    except (ValueError, binascii.Error, TypeError):
        return False
    return hmac.compare_digest(expected, actual)


@contextmanager
def db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                bio TEXT NOT NULL DEFAULT '',
                balance_won INTEGER NOT NULL DEFAULT 100000,
                is_admin INTEGER NOT NULL DEFAULT 0,
                is_suspended INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                price_won INTEGER NOT NULL CHECK (price_won >= 0),
                seller_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                image_filename TEXT,
                status TEXT NOT NULL DEFAULT 'available'
                    CHECK (status IN ('available', 'reserved', 'sold')),
                is_blocked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                recipient_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                reporter_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                target_type TEXT NOT NULL CHECK (target_type IN ('product', 'user')),
                target_id INTEGER NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
                created_at TEXT NOT NULL,
                resolved_at TEXT,
                UNIQUE (reporter_id, target_type, target_id)
            );

            CREATE TABLE IF NOT EXISTS transfers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                amount_won INTEGER NOT NULL CHECK (amount_won > 0),
                memo TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                token_hash TEXT NOT NULL UNIQUE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                csrf_token TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                user_agent TEXT NOT NULL DEFAULT '',
                ip_address TEXT NOT NULL DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_products_search
                ON products(title, status, is_blocked, created_at);
            CREATE INDEX IF NOT EXISTS idx_products_seller
                ON products(seller_id);
            CREATE INDEX IF NOT EXISTS idx_messages_global
                ON messages(recipient_id, id);
            CREATE INDEX IF NOT EXISTS idx_reports_target
                ON reports(target_type, target_id, status);
            CREATE INDEX IF NOT EXISTS idx_sessions_token
                ON sessions(token_hash, expires_at);
            """
        )


def create_user(
    username: str,
    email: str,
    password: str,
    *,
    bio: str = "",
    is_admin: bool = False,
    balance_won: int = 100000,
) -> int:
    username = normalize_username(username)
    email = normalize_email(email)
    password_hash = hash_password(password)
    now = utc_now()
    with db() as conn:
        try:
            cur = conn.execute(
                """
                INSERT INTO users
                    (username, email, password_hash, bio, balance_won, is_admin, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (username, email, password_hash, trim_text(bio, 500), balance_won, int(is_admin), now, now),
            )
        except sqlite3.IntegrityError as exc:
            raise AppError(HTTPStatus.CONFLICT, "Username or email already exists.") from exc
        return int(cur.lastrowid)


def detect_image_type(data: bytes) -> str | None:
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


def save_upload(field: cgi.FieldStorage | None, *, required: bool = False) -> str | None:
    if field is None or not getattr(field, "filename", ""):
        if required:
            raise AppError(HTTPStatus.BAD_REQUEST, "Product image is required.")
        return None

    original = Path(field.filename).name.lower()
    if not re.search(r"\.(jpe?g|png|gif|webp)$", original):
        raise AppError(HTTPStatus.BAD_REQUEST, "Only jpg, png, gif, and webp images are allowed.")

    data = field.file.read(MAX_IMAGE_BYTES + 1)
    if len(data) > MAX_IMAGE_BYTES:
        raise AppError(HTTPStatus.BAD_REQUEST, "Image is too large.")
    image_type = detect_image_type(data)
    if image_type is None:
        raise AppError(HTTPStatus.BAD_REQUEST, "Uploaded file is not a supported image.")

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    filename = f"{secrets.token_urlsafe(24)}.{image_type}"
    target = UPLOAD_DIR / filename
    target.write_bytes(data)
    return filename


def png_bytes(width: int, height: int, rgb_a: tuple[int, int, int], rgb_b: tuple[int, int, int]) -> bytes:
    rows = []
    for y in range(height):
        row = bytearray([0])
        for x in range(width):
            t = (x + y) / max(1, width + height - 2)
            r = int(rgb_a[0] * (1 - t) + rgb_b[0] * t)
            g = int(rgb_a[1] * (1 - t) + rgb_b[1] * t)
            b = int(rgb_a[2] * (1 - t) + rgb_b[2] * t)
            row.extend((r, g, b))
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(kind: bytes, payload: bytes) -> bytes:
        return (
            struct.pack(">I", len(payload))
            + kind
            + payload
            + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF)
        )

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def ensure_demo_image(name: str, color_a: tuple[int, int, int], color_b: tuple[int, int, int]) -> str:
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    filename = f"demo-{name}.png"
    target = UPLOAD_DIR / filename
    if not target.exists():
        target.write_bytes(png_bytes(640, 420, color_a, color_b))
    return filename


def seed_demo() -> None:
    init_db()
    demo_users = [
        ("admin", "admin@example.com", "AdminPass123", "Platform administrator", True, 500000),
        ("alice", "alice@example.com", "AlicePass123", "Careful seller with verified items", False, 120000),
        ("brian", "brian@example.com", "BrianPass123", "Buyer interested in cameras and keyboards", False, 100000),
        ("chloe", "chloe@example.com", "ChloePass123", "Trading books and small electronics", False, 150000),
    ]
    ids: dict[str, int] = {}
    with db() as conn:
        for username, email, password, bio, is_admin, balance in demo_users:
            row = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
            if row:
                ids[username] = int(row["id"])
                continue
            ids[username] = create_user(
                username,
                email,
                password,
                bio=bio,
                is_admin=is_admin,
                balance_won=balance,
            )

    images = {
        "keyboard": ensure_demo_image("keyboard", (54, 89, 140), (235, 194, 93)),
        "camera": ensure_demo_image("camera", (42, 120, 104), (231, 238, 221)),
        "book": ensure_demo_image("book", (127, 66, 100), (242, 204, 143)),
    }
    products = [
        ("Compact mechanical keyboard", "Clean switches, original cable included.", 45000, "alice", images["keyboard"]),
        ("Film camera body", "Tested shutter and light meter. Lens is not included.", 82000, "chloe", images["camera"]),
        ("Secure coding workbook", "Lightly used notes book for web security practice.", 18000, "alice", images["book"]),
    ]
    now = utc_now()
    with db() as conn:
        for title, desc, price, seller, image in products:
            exists = conn.execute("SELECT id FROM products WHERE title = ?", (title,)).fetchone()
            if exists:
                continue
            conn.execute(
                """
                INSERT INTO products
                    (title, description, price_won, seller_id, image_filename, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (title, desc, price, ids[seller], image, now, now),
            )


def create_admin_from_env() -> None:
    username = os.environ.get("APP_ADMIN_USERNAME")
    email = os.environ.get("APP_ADMIN_EMAIL")
    password = os.environ.get("APP_ADMIN_PASSWORD")
    if not username or not email or not password:
        raise SystemExit(
            "Set APP_ADMIN_USERNAME, APP_ADMIN_EMAIL, and APP_ADMIN_PASSWORD before running create-admin."
        )
    init_db()
    try:
        user_id = create_user(username, email, password, bio="Administrator", is_admin=True, balance_won=0)
    except AppError as exc:
        raise SystemExit(exc.message) from exc
    print(f"Admin user created: id={user_id}, username={username}")


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def make_cookie(token: str, max_age: int = SESSION_TTL_SECONDS) -> str:
    cookie = SimpleCookie()
    cookie[SESSION_COOKIE] = token
    cookie[SESSION_COOKIE]["httponly"] = True
    cookie[SESSION_COOKIE]["samesite"] = "Lax"
    cookie[SESSION_COOKIE]["path"] = "/"
    cookie[SESSION_COOKIE]["max-age"] = str(max_age)
    if COOKIE_SECURE:
        cookie[SESSION_COOKIE]["secure"] = True
    return cookie.output(header="").strip()


def clear_cookie() -> str:
    cookie = SimpleCookie()
    cookie[SESSION_COOKIE] = ""
    cookie[SESSION_COOKIE]["httponly"] = True
    cookie[SESSION_COOKIE]["samesite"] = "Lax"
    cookie[SESSION_COOKIE]["path"] = "/"
    cookie[SESSION_COOKIE]["max-age"] = "0"
    if COOKIE_SECURE:
        cookie[SESSION_COOKIE]["secure"] = True
    return cookie.output(header="").strip()


def is_rate_limited(ip_address: str) -> bool:
    now = time.time()
    bucket = [ts for ts in LOGIN_BUCKETS.get(ip_address, []) if now - ts < 600]
    LOGIN_BUCKETS[ip_address] = bucket
    return len(bucket) >= 8


def record_failed_login(ip_address: str) -> None:
    LOGIN_BUCKETS.setdefault(ip_address, []).append(time.time())


def clear_login_bucket(ip_address: str) -> None:
    LOGIN_BUCKETS.pop(ip_address, None)


class MarketHandler(BaseHTTPRequestHandler):
    server_version = "TinySecondhand/1.0"

    def log_message(self, fmt: str, *args: object) -> None:
        if os.environ.get("APP_QUIET_LOGS") == "1":
            return
        super().log_message(fmt, *args)

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "form-action 'self'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'",
        )
        super().end_headers()

    def do_GET(self) -> None:
        try:
            self.head_only = False
            self.route_get()
        except AppError as exc:
            self.render_error(exc.status, exc.message)
        except BrokenPipeError:
            return
        except Exception as exc:  # pragma: no cover - defensive server boundary
            self.log_error("Unhandled error: %r", exc)
            self.render_error(HTTPStatus.INTERNAL_SERVER_ERROR, "Unexpected server error.")

    def do_HEAD(self) -> None:
        try:
            if self.path_only == "/events":
                raise AppError(HTTPStatus.METHOD_NOT_ALLOWED, "HEAD is not supported for event streams.")
            self.head_only = True
            self.route_get()
        except AppError as exc:
            self.render_error(exc.status, exc.message)
        except Exception as exc:  # pragma: no cover - defensive server boundary
            self.log_error("Unhandled error: %r", exc)
            self.render_error(HTTPStatus.INTERNAL_SERVER_ERROR, "Unexpected server error.")

    def do_POST(self) -> None:
        try:
            self.head_only = False
            self.route_post()
        except AppError as exc:
            self.render_error(exc.status, exc.message)
        except BrokenPipeError:
            return
        except Exception as exc:  # pragma: no cover - defensive server boundary
            self.log_error("Unhandled error: %r", exc)
            self.render_error(HTTPStatus.INTERNAL_SERVER_ERROR, "Unexpected server error.")

    @property
    def parsed_url(self) -> urllib.parse.ParseResult:
        return urllib.parse.urlparse(self.path)

    @property
    def path_only(self) -> str:
        return self.parsed_url.path

    @property
    def query(self) -> dict[str, list[str]]:
        return urllib.parse.parse_qs(self.parsed_url.query, keep_blank_values=True)

    def query_one(self, name: str, default: str = "") -> str:
        return self.query.get(name, [default])[0]

    def client_ip(self) -> str:
        forwarded = self.headers.get("X-Forwarded-For", "")
        if forwarded and os.environ.get("APP_TRUST_PROXY") == "1":
            return forwarded.split(",", 1)[0].strip()
        return self.client_address[0]

    def cookie_token(self) -> str | None:
        raw = self.headers.get("Cookie", "")
        if not raw:
            return None
        cookie = SimpleCookie()
        cookie.load(raw)
        morsel = cookie.get(SESSION_COOKIE)
        if not morsel:
            return None
        value = morsel.value
        if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", value):
            return None
        return value

    def current_session(self) -> tuple[dict[str, object] | None, sqlite3.Row | None]:
        token = self.cookie_token()
        if not token:
            return None, None
        now_ts = int(time.time())
        with db() as conn:
            row = conn.execute(
                """
                SELECT s.*, u.id AS user_id, u.username, u.email, u.bio, u.balance_won,
                       u.is_admin, u.is_suspended
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ? AND s.expires_at > ?
                """,
                (token_hash(token), now_ts),
            ).fetchone()
            if row is None:
                return None, None
            session = conn.execute("SELECT * FROM sessions WHERE id = ?", (row["id"],)).fetchone()
            return dict(row), session

    def current_user(self) -> dict[str, object] | None:
        user, _session = self.current_session()
        return user

    def require_login(self) -> dict[str, object]:
        user = self.current_user()
        if not user:
            raise AppError(HTTPStatus.UNAUTHORIZED, "Login is required.")
        if int(user["is_suspended"]):
            raise AppError(HTTPStatus.FORBIDDEN, "This account is suspended.")
        return user

    def require_admin(self) -> dict[str, object]:
        user = self.require_login()
        if not int(user["is_admin"]):
            raise AppError(HTTPStatus.FORBIDDEN, "Administrator permission is required.")
        return user

    def csrf_token(self) -> str:
        token = self.cookie_token()
        if not token:
            return ""
        with db() as conn:
            row = conn.execute(
                "SELECT csrf_token FROM sessions WHERE token_hash = ? AND expires_at > ?",
                (token_hash(token), int(time.time())),
            ).fetchone()
            return "" if row is None else str(row["csrf_token"])

    def require_csrf(self, form: dict[str, str]) -> None:
        expected = self.csrf_token()
        supplied = form.get("csrf_token") or self.headers.get("X-CSRF-Token", "")
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            raise AppError(HTTPStatus.FORBIDDEN, "Invalid CSRF token.")

    def parse_form(self) -> tuple[dict[str, str], dict[str, cgi.FieldStorage]]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise AppError(HTTPStatus.BAD_REQUEST, "Invalid Content-Length.")
        if length > MAX_REQUEST_BYTES:
            raise AppError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request body is too large.")

        content_type, _params = cgi.parse_header(self.headers.get("Content-Type", ""))
        fields: dict[str, str] = {}
        files: dict[str, cgi.FieldStorage] = {}

        if content_type == "multipart/form-data":
            env = {
                "REQUEST_METHOD": "POST",
                "CONTENT_TYPE": self.headers.get("Content-Type", ""),
                "CONTENT_LENGTH": str(length),
            }
            fs = cgi.FieldStorage(fp=self.rfile, headers=self.headers, environ=env, keep_blank_values=True)
            for key in fs.keys():
                item = fs[key]
                if isinstance(item, list):
                    item = item[0]
                if getattr(item, "filename", None):
                    files[key] = item
                else:
                    fields[key] = item.value
            return fields, files

        body = self.rfile.read(length).decode("utf-8", "replace")
        if content_type in ("application/x-www-form-urlencoded", ""):
            parsed = urllib.parse.parse_qs(body, keep_blank_values=True)
            fields = {key: values[0] for key, values in parsed.items()}
            return fields, files

        if content_type == "application/json":
            try:
                payload = json.loads(body or "{}")
            except json.JSONDecodeError as exc:
                raise AppError(HTTPStatus.BAD_REQUEST, "Invalid JSON body.") from exc
            fields = {str(key): str(value) for key, value in payload.items()}
            return fields, files

        raise AppError(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Unsupported form encoding.")

    def redirect(self, location: str, flash: str | None = None, level: str = "ok") -> None:
        if flash:
            separator = "&" if "?" in location else "?"
            location = (
                f"{location}{separator}"
                + urllib.parse.urlencode({"flash": flash, "level": level}, doseq=False)
            )
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", location)
        self.end_headers()

    def send_bytes(self, status: HTTPStatus, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if content_type.startswith("text/html"):
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if getattr(self, "head_only", False):
            return
        self.wfile.write(body)

    def send_json(self, payload: dict[str, object], status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_bytes(status, body, "application/json; charset=utf-8")

    def render(self, title: str, body: str, *, status: HTTPStatus = HTTPStatus.OK) -> None:
        user = self.current_user()
        csrf = self.csrf_token()
        flash = self.query_one("flash")
        level = self.query_one("level", "ok")
        nav = [
            '<a href="/">Market</a>',
        ]
        if user:
            nav.extend(
                [
                    '<a href="/products/new">Sell</a>',
                    '<a href="/chat">Global chat</a>',
                    '<a href="/me">My page</a>',
                ]
            )
            if int(user["is_admin"]):
                nav.append('<a href="/admin">Admin</a>')
            nav.append(
                f"""
                <form action="/logout" method="post" class="nav-form">
                    <input type="hidden" name="csrf_token" value="{h(csrf)}">
                    <button type="submit">Logout</button>
                </form>
                """
            )
        else:
            nav.extend(['<a href="/login">Login</a>', '<a href="/register">Register</a>'])

        flash_html = ""
        if flash:
            cls = "flash-error" if level == "error" else "flash-ok"
            flash_html = f'<div class="flash {cls}">{h(flash)}</div>'

        account = ""
        if user:
            account = (
                f'<span class="account">Signed in as <strong>{h(user["username"])}</strong> '
                f'({money(int(user["balance_won"]))})</span>'
            )

        page = f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="csrf-token" content="{h(csrf)}">
    <title>{h(title)} - Tiny Market</title>
    <link rel="stylesheet" href="/static/styles.css">
    <script defer src="/static/app.js"></script>
</head>
<body>
    <header class="topbar">
        <div class="brand"><a href="/">Tiny Market</a></div>
        <nav>{''.join(nav)}</nav>
        {account}
    </header>
    <main class="shell">
        {flash_html}
        {body}
    </main>
</body>
</html>"""
        self.send_bytes(status, page.encode("utf-8"), "text/html; charset=utf-8")

    def render_error(self, status: HTTPStatus, message: str) -> None:
        body = f"""
        <section class="panel narrow">
            <h1>{status.value} {h(status.phrase)}</h1>
            <p>{h(message)}</p>
            <a class="button" href="/">Back to market</a>
        </section>
        """
        self.render(status.phrase, body, status=status)

    def route_get(self) -> None:
        path = self.path_only
        if path == "/":
            return self.handle_home()
        if path == "/register":
            return self.handle_register_page()
        if path == "/login":
            return self.handle_login_page()
        if path == "/me":
            return self.handle_me()
        if path == "/products/new":
            return self.handle_product_form()
        if path == "/chat":
            return self.handle_chat()
        if path == "/events":
            return self.handle_events()
        if path == "/admin":
            return self.handle_admin()
        if path.startswith("/profile/"):
            return self.handle_profile(path)
        if path.startswith("/products/") and path.endswith("/edit"):
            return self.handle_product_edit_page(path)
        if path.startswith("/products/"):
            return self.handle_product_detail(path)
        if path.startswith("/messages/"):
            return self.handle_direct_messages(path)
        if path.startswith("/static/"):
            return self.serve_static(path)
        if path.startswith("/uploads/"):
            return self.serve_upload(path)
        raise AppError(HTTPStatus.NOT_FOUND, "Page not found.")

    def route_post(self) -> None:
        path = self.path_only
        if path == "/register":
            return self.handle_register_post()
        if path == "/login":
            return self.handle_login_post()
        if path == "/logout":
            return self.handle_logout_post()
        if path == "/me":
            return self.handle_me_post()
        if path == "/me/password":
            return self.handle_password_post()
        if path == "/products/new":
            return self.handle_product_create()
        if path == "/reports":
            return self.handle_report_post()
        if path == "/chat/send":
            return self.handle_chat_send(None)
        if path == "/transfer":
            return self.handle_transfer_post()
        if path.startswith("/products/") and path.endswith("/edit"):
            return self.handle_product_edit_post(path)
        if path.startswith("/products/") and path.endswith("/delete"):
            return self.handle_product_delete(path)
        if path.startswith("/messages/") and path.endswith("/send"):
            return self.handle_direct_send(path)
        if path.startswith("/admin/user/") and path.endswith("/toggle-suspension"):
            return self.handle_admin_toggle_user(path)
        if path.startswith("/admin/product/") and path.endswith("/toggle-block"):
            return self.handle_admin_toggle_product(path)
        if path.startswith("/admin/report/") and path.endswith("/resolve"):
            return self.handle_admin_resolve_report(path)
        raise AppError(HTTPStatus.NOT_FOUND, "Route not found.")

    def serve_static(self, path: str) -> None:
        rel = path.removeprefix("/static/")
        if rel not in {"styles.css", "app.js"}:
            raise AppError(HTTPStatus.NOT_FOUND, "Static file not found.")
        file_path = BASE_DIR / "static" / rel
        if not file_path.exists():
            raise AppError(HTTPStatus.NOT_FOUND, "Static file not found.")
        content_type = "text/css; charset=utf-8" if rel.endswith(".css") else "application/javascript; charset=utf-8"
        self.send_bytes(HTTPStatus.OK, file_path.read_bytes(), content_type)

    def serve_upload(self, path: str) -> None:
        filename = path.removeprefix("/uploads/")
        if not UPLOAD_NAME_RE.fullmatch(filename) and not filename.startswith("demo-"):
            raise AppError(HTTPStatus.NOT_FOUND, "Image not found.")
        target = (UPLOAD_DIR / filename).resolve()
        if not str(target).startswith(str(UPLOAD_DIR.resolve())) or not target.exists():
            raise AppError(HTTPStatus.NOT_FOUND, "Image not found.")
        suffix = target.suffix.lower()
        content_type = {
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".png": "image/png",
            ".gif": "image/gif",
            ".webp": "image/webp",
        }.get(suffix)
        if not content_type:
            raise AppError(HTTPStatus.NOT_FOUND, "Image not found.")
        self.send_bytes(HTTPStatus.OK, target.read_bytes(), content_type)

    def handle_home(self) -> None:
        search = trim_text(self.query_one("q"), 120)
        params: list[object] = []
        where = "p.is_blocked = 0 AND u.is_suspended = 0"
        if search:
            where += " AND (p.title LIKE ? OR p.description LIKE ? OR u.username LIKE ?)"
            like = f"%{search}%"
            params.extend([like, like, like])
        with db() as conn:
            products = conn.execute(
                f"""
                SELECT p.*, u.username AS seller_name
                FROM products p
                JOIN users u ON u.id = p.seller_id
                WHERE {where}
                ORDER BY p.created_at DESC, p.id DESC
                LIMIT 60
                """,
                params,
            ).fetchall()
        cards = "".join(self.product_card(product) for product in products)
        empty = '<p class="muted">No products found.</p>' if not products else ""
        body = f"""
        <section class="toolbar">
            <form action="/" method="get" class="search-form">
                <input name="q" value="{h(search)}" placeholder="Search products, descriptions, sellers">
                <button type="submit">Search</button>
            </form>
            <a class="button primary" href="/products/new">List product</a>
        </section>
        <section class="product-grid">
            {cards}
        </section>
        {empty}
        """
        self.render("Market", body)

    def product_card(self, product: sqlite3.Row) -> str:
        image = self.product_image(product)
        status = h(product["status"])
        return f"""
        <article class="product-card">
            <a class="product-image" href="/products/{int(product['id'])}">
                {image}
            </a>
            <div class="product-card-body">
                <div class="row spread">
                    <span class="badge">{status}</span>
                    <span class="price">{money(int(product['price_won']))}</span>
                </div>
                <h2><a href="/products/{int(product['id'])}">{h(product['title'])}</a></h2>
                <p>{h(product['description'])}</p>
                <a class="seller" href="/profile/{int(product['seller_id'])}">@{h(product['seller_name'])}</a>
            </div>
        </article>
        """

    def product_image(self, product: sqlite3.Row | dict[str, object]) -> str:
        filename = product["image_filename"]
        if filename:
            return f'<img src="/uploads/{h(filename)}" alt="{h(product["title"])}">'
        return '<div class="image-placeholder">No image</div>'

    def handle_register_page(self) -> None:
        body = """
        <section class="panel narrow">
            <h1>Create account</h1>
            <form action="/register" method="post" class="form-stack">
                <label>Username
                    <input name="username" autocomplete="username" required minlength="3" maxlength="30">
                </label>
                <label>Email
                    <input name="email" type="email" autocomplete="email" required maxlength="254">
                </label>
                <label>Password
                    <input name="password" type="password" autocomplete="new-password" required minlength="10">
                </label>
                <label>Bio
                    <textarea name="bio" maxlength="500"></textarea>
                </label>
                <button type="submit" class="primary">Register</button>
            </form>
        </section>
        """
        self.render("Register", body)

    def handle_register_post(self) -> None:
        form, _files = self.parse_form()
        username = normalize_username(form.get("username", ""))
        email = normalize_email(form.get("email", ""))
        password = form.get("password", "")
        bio = trim_text(form.get("bio", ""), 500)
        create_user(username, email, password, bio=bio)
        self.redirect("/login", "Account created. Please log in.")

    def handle_login_page(self) -> None:
        body = """
        <section class="panel narrow">
            <h1>Login</h1>
            <form action="/login" method="post" class="form-stack">
                <label>Email
                    <input name="email" type="email" autocomplete="email" required>
                </label>
                <label>Password
                    <input name="password" type="password" autocomplete="current-password" required>
                </label>
                <button type="submit" class="primary">Login</button>
            </form>
        </section>
        """
        self.render("Login", body)

    def handle_login_post(self) -> None:
        ip_address = self.client_ip()
        if is_rate_limited(ip_address):
            raise AppError(HTTPStatus.TOO_MANY_REQUESTS, "Too many failed login attempts. Try later.")

        form, _files = self.parse_form()
        email = normalize_email(form.get("email", ""))
        password = form.get("password", "")
        with db() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
            if row is None or not verify_password(password, row["password_hash"]):
                record_failed_login(ip_address)
                raise AppError(HTTPStatus.UNAUTHORIZED, "Invalid email or password.")
            if int(row["is_suspended"]):
                raise AppError(HTTPStatus.FORBIDDEN, "This account is suspended.")

            token = secrets.token_urlsafe(48)
            csrf = secrets.token_urlsafe(32)
            conn.execute(
                """
                INSERT INTO sessions(token_hash, user_id, csrf_token, expires_at, created_at, user_agent, ip_address)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    token_hash(token),
                    int(row["id"]),
                    csrf,
                    int(time.time()) + SESSION_TTL_SECONDS,
                    utc_now(),
                    self.headers.get("User-Agent", "")[:300],
                    ip_address,
                ),
            )
        clear_login_bucket(ip_address)
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", "/")
        self.send_header("Set-Cookie", make_cookie(token))
        self.end_headers()

    def handle_logout_post(self) -> None:
        form, _files = self.parse_form()
        self.require_csrf(form)
        token = self.cookie_token()
        if token:
            with db() as conn:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash(token),))
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", "/")
        self.send_header("Set-Cookie", clear_cookie())
        self.end_headers()

    def handle_me(self) -> None:
        user = self.require_login()
        csrf = self.csrf_token()
        with db() as conn:
            products = conn.execute(
                """
                SELECT p.*, u.username AS seller_name
                FROM products p
                JOIN users u ON u.id = p.seller_id
                WHERE p.seller_id = ?
                ORDER BY p.created_at DESC
                """,
                (int(user["user_id"]),),
            ).fetchall()
            transfers = conn.execute(
                """
                SELECT t.*, su.username AS sender_name, ru.username AS recipient_name
                FROM transfers t
                JOIN users su ON su.id = t.sender_id
                JOIN users ru ON ru.id = t.recipient_id
                WHERE t.sender_id = ? OR t.recipient_id = ?
                ORDER BY t.id DESC
                LIMIT 20
                """,
                (int(user["user_id"]), int(user["user_id"])),
            ).fetchall()

        product_rows = "".join(self.my_product_row(product, csrf) for product in products)
        if not products:
            product_rows = '<tr><td colspan="5" class="muted">No products listed.</td></tr>'
        transfer_rows = "".join(self.transfer_row(row, int(user["user_id"])) for row in transfers)
        if not transfers:
            transfer_rows = '<tr><td colspan="4" class="muted">No transfers yet.</td></tr>'

        body = f"""
        <section class="dashboard">
            <div class="panel">
                <h1>My page</h1>
                <form action="/me" method="post" class="form-stack">
                    <input type="hidden" name="csrf_token" value="{h(csrf)}">
                    <label>Email
                        <input value="{h(user['email'])}" disabled>
                    </label>
                    <label>Bio
                        <textarea name="bio" maxlength="500">{h(user['bio'])}</textarea>
                    </label>
                    <button type="submit" class="primary">Update profile</button>
                </form>
            </div>
            <div class="panel">
                <h2>Password</h2>
                <form action="/me/password" method="post" class="form-stack">
                    <input type="hidden" name="csrf_token" value="{h(csrf)}">
                    <label>Current password
                        <input name="current_password" type="password" autocomplete="current-password" required>
                    </label>
                    <label>New password
                        <input name="new_password" type="password" autocomplete="new-password" minlength="10" required>
                    </label>
                    <button type="submit">Change password</button>
                </form>
            </div>
        </section>

        <section class="panel">
            <div class="row spread">
                <h2>My products</h2>
                <a class="button primary" href="/products/new">Add product</a>
            </div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>Title</th><th>Status</th><th>Blocked</th><th>Price</th><th>Actions</th></tr></thead>
                    <tbody>{product_rows}</tbody>
                </table>
            </div>
        </section>

        <section class="panel">
            <h2>Wallet</h2>
            <p class="metric">{money(int(user['balance_won']))}</p>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>When</th><th>Counterparty</th><th>Amount</th><th>Memo</th></tr></thead>
                    <tbody>{transfer_rows}</tbody>
                </table>
            </div>
        </section>
        """
        self.render("My page", body)

    def my_product_row(self, product: sqlite3.Row, csrf: str) -> str:
        blocked = "yes" if int(product["is_blocked"]) else "no"
        return f"""
        <tr>
            <td><a href="/products/{int(product['id'])}">{h(product['title'])}</a></td>
            <td>{h(product['status'])}</td>
            <td>{blocked}</td>
            <td>{money(int(product['price_won']))}</td>
            <td class="actions">
                <a class="button small" href="/products/{int(product['id'])}/edit">Edit</a>
                <form action="/products/{int(product['id'])}/delete" method="post" data-confirm="Delete this product?">
                    <input type="hidden" name="csrf_token" value="{h(csrf)}">
                    <button class="danger small" type="submit">Delete</button>
                </form>
            </td>
        </tr>
        """

    def transfer_row(self, row: sqlite3.Row, user_id: int) -> str:
        outgoing = int(row["sender_id"]) == user_id
        name = row["recipient_name"] if outgoing else row["sender_name"]
        sign = "-" if outgoing else "+"
        cls = "negative" if outgoing else "positive"
        return f"""
        <tr>
            <td>{h(row['created_at'])}</td>
            <td>{h(name)}</td>
            <td class="{cls}">{sign}{money(int(row['amount_won']))}</td>
            <td>{h(row['memo'])}</td>
        </tr>
        """

    def handle_me_post(self) -> None:
        user = self.require_login()
        form, _files = self.parse_form()
        self.require_csrf(form)
        bio = trim_text(form.get("bio", ""), 500)
        with db() as conn:
            conn.execute("UPDATE users SET bio = ?, updated_at = ? WHERE id = ?", (bio, utc_now(), int(user["user_id"])))
        self.redirect("/me", "Profile updated.")

    def handle_password_post(self) -> None:
        user = self.require_login()
        form, _files = self.parse_form()
        self.require_csrf(form)
        current = form.get("current_password", "")
        new = form.get("new_password", "")
        with db() as conn:
            row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (int(user["user_id"]),)).fetchone()
            if row is None or not verify_password(current, row["password_hash"]):
                raise AppError(HTTPStatus.UNAUTHORIZED, "Current password is wrong.")
            conn.execute(
                "UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?",
                (hash_password(new), utc_now(), int(user["user_id"])),
            )
            conn.execute("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?", (int(user["user_id"]), token_hash(self.cookie_token() or "")))
        self.redirect("/me", "Password changed.")

    def handle_profile(self, path: str) -> None:
        profile_id = self.path_id(path, "/profile/")
        current = self.current_user()
        csrf = self.csrf_token()
        with db() as conn:
            user = conn.execute(
                "SELECT id, username, bio, balance_won, is_suspended, created_at FROM users WHERE id = ?",
                (profile_id,),
            ).fetchone()
            if user is None:
                raise AppError(HTTPStatus.NOT_FOUND, "User not found.")
            products = conn.execute(
                """
                SELECT p.*, u.username AS seller_name
                FROM products p
                JOIN users u ON u.id = p.seller_id
                WHERE p.seller_id = ? AND p.is_blocked = 0
                ORDER BY p.created_at DESC
                LIMIT 20
                """,
                (profile_id,),
            ).fetchall()
        suspended = '<span class="badge danger">suspended</span>' if int(user["is_suspended"]) else ""
        product_cards = "".join(self.product_card(product) for product in products)
        chat = ""
        transfer = ""
        report = ""
        if current and int(current["user_id"]) != profile_id:
            chat = f'<a class="button primary" href="/messages/{profile_id}">Message</a>'
            transfer = f"""
            <form action="/transfer" method="post" class="inline-form">
                <input type="hidden" name="csrf_token" value="{h(csrf)}">
                <input type="hidden" name="recipient_id" value="{profile_id}">
                <input name="amount_won" type="number" min="1" max="100000000" placeholder="Amount KRW" required>
                <input name="memo" maxlength="120" placeholder="Memo">
                <button type="submit">Transfer</button>
            </form>
            """
            report = self.report_form("user", profile_id, csrf)
        body = f"""
        <section class="panel">
            <div class="row spread">
                <div>
                    <h1>@{h(user['username'])} {suspended}</h1>
                    <p>{h(user['bio']) or '<span class="muted">No bio.</span>'}</p>
                </div>
                <div class="actions">{chat}</div>
            </div>
            {transfer}
            {report}
        </section>
        <section class="product-grid">{product_cards}</section>
        """
        self.render(f"Profile {user['username']}", body)

    def handle_product_form(self) -> None:
        self.require_login()
        csrf = self.csrf_token()
        body = f"""
        <section class="panel narrow">
            <h1>List product</h1>
            <form action="/products/new" method="post" enctype="multipart/form-data" class="form-stack">
                <input type="hidden" name="csrf_token" value="{h(csrf)}">
                <label>Title
                    <input name="title" required minlength="2" maxlength="120">
                </label>
                <label>Description
                    <textarea name="description" required maxlength="4000"></textarea>
                </label>
                <label>Price (KRW)
                    <input name="price_won" type="number" min="0" max="1000000000" required>
                </label>
                <label>Product image
                    <input name="image" type="file" accept="image/png,image/jpeg,image/gif,image/webp" required>
                </label>
                <button type="submit" class="primary">Publish</button>
            </form>
        </section>
        """
        self.render("List product", body)

    def handle_product_create(self) -> None:
        user = self.require_login()
        form, files = self.parse_form()
        self.require_csrf(form)
        title = trim_text(form.get("title", ""), 120)
        description = trim_text(form.get("description", ""), MAX_TEXT_CHARS)
        if len(title) < 2:
            raise AppError(HTTPStatus.BAD_REQUEST, "Title is too short.")
        if len(description) < 5:
            raise AppError(HTTPStatus.BAD_REQUEST, "Description is too short.")
        price_won = parse_int(form.get("price_won", ""), "Price", 0, 1_000_000_000)
        filename = save_upload(files.get("image"), required=True)
        now = utc_now()
        with db() as conn:
            cur = conn.execute(
                """
                INSERT INTO products(title, description, price_won, seller_id, image_filename, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (title, description, price_won, int(user["user_id"]), filename, now, now),
            )
        self.redirect(f"/products/{int(cur.lastrowid)}", "Product listed.")

    def handle_product_detail(self, path: str) -> None:
        product_id = self.path_id(path, "/products/")
        current = self.current_user()
        csrf = self.csrf_token()
        with db() as conn:
            product = conn.execute(
                """
                SELECT p.*, u.username AS seller_name, u.bio AS seller_bio, u.is_suspended
                FROM products p
                JOIN users u ON u.id = p.seller_id
                WHERE p.id = ?
                """,
                (product_id,),
            ).fetchone()
        if product is None:
            raise AppError(HTTPStatus.NOT_FOUND, "Product not found.")
        if int(product["is_blocked"]) and not (current and int(current["is_admin"])):
            raise AppError(HTTPStatus.GONE, "This product is blocked.")
        image = self.product_image(product)
        owner_actions = ""
        if current and (int(current["user_id"]) == int(product["seller_id"]) or int(current["is_admin"])):
            owner_actions = f"""
            <div class="actions">
                <a class="button" href="/products/{product_id}/edit">Edit</a>
                <form action="/products/{product_id}/delete" method="post" data-confirm="Delete this product?">
                    <input type="hidden" name="csrf_token" value="{h(csrf)}">
                    <button type="submit" class="danger">Delete</button>
                </form>
            </div>
            """
        seller_actions = ""
        if current and int(current["user_id"]) != int(product["seller_id"]):
            seller_actions = f"""
            <a class="button primary" href="/messages/{int(product['seller_id'])}">Message seller</a>
            {self.report_form("product", product_id, csrf)}
            """
        blocked = '<span class="badge danger">blocked</span>' if int(product["is_blocked"]) else ""
        body = f"""
        <section class="detail-layout">
            <div class="detail-image">{image}</div>
            <div class="panel">
                <div class="row spread">
                    <span class="badge">{h(product['status'])}</span>
                    {blocked}
                </div>
                <h1>{h(product['title'])}</h1>
                <p class="price big">{money(int(product['price_won']))}</p>
                <p class="preserve">{h(product['description'])}</p>
                <p>Seller: <a href="/profile/{int(product['seller_id'])}">@{h(product['seller_name'])}</a></p>
                {seller_actions}
                {owner_actions}
            </div>
        </section>
        """
        self.render(str(product["title"]), body)

    def handle_product_edit_page(self, path: str) -> None:
        product_id = self.path_id(path.removesuffix("/edit"), "/products/")
        user = self.require_login()
        csrf = self.csrf_token()
        product = self.load_product_for_edit(product_id, user)
        status_options = "".join(
            f'<option value="{h(status)}" {"selected" if status == product["status"] else ""}>{h(status)}</option>'
            for status in ["available", "reserved", "sold"]
        )
        body = f"""
        <section class="panel narrow">
            <h1>Edit product</h1>
            <form action="/products/{product_id}/edit" method="post" enctype="multipart/form-data" class="form-stack">
                <input type="hidden" name="csrf_token" value="{h(csrf)}">
                <label>Title
                    <input name="title" value="{h(product['title'])}" required minlength="2" maxlength="120">
                </label>
                <label>Description
                    <textarea name="description" required maxlength="4000">{h(product['description'])}</textarea>
                </label>
                <label>Price (KRW)
                    <input name="price_won" type="number" min="0" max="1000000000" value="{int(product['price_won'])}" required>
                </label>
                <label>Status
                    <select name="status">{status_options}</select>
                </label>
                <label>Replace image
                    <input name="image" type="file" accept="image/png,image/jpeg,image/gif,image/webp">
                </label>
                <button type="submit" class="primary">Save</button>
            </form>
        </section>
        """
        self.render("Edit product", body)

    def handle_product_edit_post(self, path: str) -> None:
        product_id = self.path_id(path.removesuffix("/edit"), "/products/")
        user = self.require_login()
        product = self.load_product_for_edit(product_id, user)
        form, files = self.parse_form()
        self.require_csrf(form)
        title = trim_text(form.get("title", ""), 120)
        description = trim_text(form.get("description", ""), MAX_TEXT_CHARS)
        status = form.get("status", "")
        if status not in ALLOWED_STATUSES:
            raise AppError(HTTPStatus.BAD_REQUEST, "Invalid status.")
        price_won = parse_int(form.get("price_won", ""), "Price", 0, 1_000_000_000)
        filename = save_upload(files.get("image"), required=False) or product["image_filename"]
        with db() as conn:
            conn.execute(
                """
                UPDATE products
                SET title = ?, description = ?, price_won = ?, status = ?, image_filename = ?, updated_at = ?
                WHERE id = ?
                """,
                (title, description, price_won, status, filename, utc_now(), product_id),
            )
        self.redirect(f"/products/{product_id}", "Product updated.")

    def handle_product_delete(self, path: str) -> None:
        product_id = self.path_id(path.removesuffix("/delete"), "/products/")
        user = self.require_login()
        self.load_product_for_edit(product_id, user)
        form, _files = self.parse_form()
        self.require_csrf(form)
        with db() as conn:
            conn.execute("DELETE FROM products WHERE id = ?", (product_id,))
        self.redirect("/me", "Product deleted.")

    def load_product_for_edit(self, product_id: int, user: dict[str, object]) -> sqlite3.Row:
        with db() as conn:
            product = conn.execute("SELECT * FROM products WHERE id = ?", (product_id,)).fetchone()
        if product is None:
            raise AppError(HTTPStatus.NOT_FOUND, "Product not found.")
        if int(product["seller_id"]) != int(user["user_id"]) and not int(user["is_admin"]):
            raise AppError(HTTPStatus.FORBIDDEN, "Only the seller or admin can edit this product.")
        return product

    def report_form(self, target_type: str, target_id: int, csrf: str) -> str:
        return f"""
        <details class="report-box">
            <summary>Report {h(target_type)}</summary>
            <form action="/reports" method="post" class="inline-form">
                <input type="hidden" name="csrf_token" value="{h(csrf)}">
                <input type="hidden" name="target_type" value="{h(target_type)}">
                <input type="hidden" name="target_id" value="{int(target_id)}">
                <input name="reason" maxlength="500" placeholder="Reason" required>
                <button type="submit" class="danger">Report</button>
            </form>
        </details>
        """

    def handle_report_post(self) -> None:
        user = self.require_login()
        form, _files = self.parse_form()
        self.require_csrf(form)
        target_type = form.get("target_type", "")
        if target_type not in {"product", "user"}:
            raise AppError(HTTPStatus.BAD_REQUEST, "Invalid report target.")
        target_id = parse_int(form.get("target_id", ""), "Target id", 1, 2_147_483_647)
        reason = trim_text(form.get("reason", ""), 500)
        if len(reason) < 3:
            raise AppError(HTTPStatus.BAD_REQUEST, "Report reason is too short.")
        if target_type == "user" and target_id == int(user["user_id"]):
            raise AppError(HTTPStatus.BAD_REQUEST, "You cannot report yourself.")
        with db() as conn:
            if target_type == "product":
                exists = conn.execute("SELECT id FROM products WHERE id = ?", (target_id,)).fetchone()
            else:
                exists = conn.execute("SELECT id FROM users WHERE id = ?", (target_id,)).fetchone()
            if exists is None:
                raise AppError(HTTPStatus.NOT_FOUND, "Report target not found.")
            try:
                conn.execute(
                    """
                    INSERT INTO reports(reporter_id, target_type, target_id, reason, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (int(user["user_id"]), target_type, target_id, reason, utc_now()),
                )
            except sqlite3.IntegrityError as exc:
                raise AppError(HTTPStatus.CONFLICT, "You already reported this target.") from exc
            self.apply_auto_block(conn, target_type, target_id)
        self.redirect("/", "Report submitted.")

    def apply_auto_block(self, conn: sqlite3.Connection, target_type: str, target_id: int) -> None:
        count = conn.execute(
            """
            SELECT COUNT(*) AS count
            FROM reports
            WHERE target_type = ? AND target_id = ? AND status = 'open'
            """,
            (target_type, target_id),
        ).fetchone()["count"]
        if int(count) < REPORT_THRESHOLD:
            return
        if target_type == "product":
            conn.execute("UPDATE products SET is_blocked = 1, updated_at = ? WHERE id = ?", (utc_now(), target_id))
        else:
            conn.execute("UPDATE users SET is_suspended = 1, updated_at = ? WHERE id = ?", (utc_now(), target_id))
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (target_id,))

    def handle_chat(self) -> None:
        self.require_login()
        csrf = self.csrf_token()
        with db() as conn:
            rows = conn.execute(
                """
                SELECT m.*, u.username AS sender_name
                FROM messages m
                JOIN users u ON u.id = m.sender_id
                WHERE m.recipient_id IS NULL
                ORDER BY m.id DESC
                LIMIT 50
                """
            ).fetchall()
        messages = "".join(self.message_html(row) for row in reversed(rows))
        body = f"""
        <section class="panel chat-panel" data-chat-room="global">
            <div class="row spread">
                <h1>Global chat</h1>
                <span class="muted">Messages are streamed with Server-Sent Events.</span>
            </div>
            <div id="message-list" class="message-list">{messages}</div>
            <form id="chat-form" action="/chat/send" method="post" class="chat-form">
                <input type="hidden" name="csrf_token" value="{h(csrf)}">
                <input name="content" maxlength="{MAX_MESSAGE_CHARS}" autocomplete="off" required placeholder="Write a message">
                <button type="submit" class="primary">Send</button>
            </form>
        </section>
        """
        self.render("Global chat", body)

    def handle_direct_messages(self, path: str) -> None:
        user = self.require_login()
        peer_id = self.path_id(path, "/messages/")
        if peer_id == int(user["user_id"]):
            raise AppError(HTTPStatus.BAD_REQUEST, "Cannot open a direct chat with yourself.")
        csrf = self.csrf_token()
        with db() as conn:
            peer = conn.execute("SELECT id, username, is_suspended FROM users WHERE id = ?", (peer_id,)).fetchone()
            if peer is None:
                raise AppError(HTTPStatus.NOT_FOUND, "User not found.")
            rows = conn.execute(
                """
                SELECT m.*, u.username AS sender_name
                FROM messages m
                JOIN users u ON u.id = m.sender_id
                WHERE (m.sender_id = ? AND m.recipient_id = ?)
                   OR (m.sender_id = ? AND m.recipient_id = ?)
                ORDER BY m.id DESC
                LIMIT 50
                """,
                (int(user["user_id"]), peer_id, peer_id, int(user["user_id"])),
            ).fetchall()
        disabled = "disabled" if int(peer["is_suspended"]) else ""
        messages = "".join(self.message_html(row, current_id=int(user["user_id"])) for row in reversed(rows))
        body = f"""
        <section class="panel chat-panel" data-chat-room="direct" data-peer-id="{peer_id}">
            <div class="row spread">
                <h1>Direct chat with @{h(peer['username'])}</h1>
                <a class="button" href="/profile/{peer_id}">Profile</a>
            </div>
            <div id="message-list" class="message-list">{messages}</div>
            <form id="chat-form" action="/messages/{peer_id}/send" method="post" class="chat-form">
                <input type="hidden" name="csrf_token" value="{h(csrf)}">
                <input name="content" maxlength="{MAX_MESSAGE_CHARS}" autocomplete="off" required placeholder="Write a message" {disabled}>
                <button type="submit" class="primary" {disabled}>Send</button>
            </form>
        </section>
        """
        self.render(f"Chat with {peer['username']}", body)

    def message_html(self, row: sqlite3.Row, current_id: int | None = None) -> str:
        mine = current_id is not None and int(row["sender_id"]) == current_id
        cls = "message mine" if mine else "message"
        return f"""
        <article class="{cls}" data-message-id="{int(row['id'])}">
            <div class="message-meta">@{h(row['sender_name'])} · {h(row['created_at'])}</div>
            <div class="message-body">{h(row['content'])}</div>
        </article>
        """

    def handle_chat_send(self, recipient_id: int | None) -> None:
        user = self.require_login()
        form, _files = self.parse_form()
        self.require_csrf(form)
        content = trim_text(form.get("content", ""), MAX_MESSAGE_CHARS)
        if len(content) < 1:
            raise AppError(HTTPStatus.BAD_REQUEST, "Message is empty.")
        if recipient_id is not None:
            with db() as conn:
                peer = conn.execute(
                    "SELECT is_suspended FROM users WHERE id = ?",
                    (recipient_id,),
                ).fetchone()
                if peer is None:
                    raise AppError(HTTPStatus.NOT_FOUND, "Recipient not found.")
                if int(peer["is_suspended"]):
                    raise AppError(HTTPStatus.FORBIDDEN, "Recipient is suspended.")
        with db() as conn:
            cur = conn.execute(
                "INSERT INTO messages(sender_id, recipient_id, content, created_at) VALUES (?, ?, ?, ?)",
                (int(user["user_id"]), recipient_id, content, utc_now()),
            )
        accept = self.headers.get("Accept", "")
        if "application/json" in accept:
            return self.send_json({"ok": True, "id": int(cur.lastrowid)})
        self.redirect("/chat" if recipient_id is None else f"/messages/{recipient_id}")

    def handle_direct_send(self, path: str) -> None:
        peer_id = self.path_id(path.removesuffix("/send"), "/messages/")
        user = self.require_login()
        if peer_id == int(user["user_id"]):
            raise AppError(HTTPStatus.BAD_REQUEST, "Cannot message yourself.")
        return self.handle_chat_send(peer_id)

    def handle_events(self) -> None:
        user = self.require_login()
        room = self.query_one("room")
        last_id = parse_int(self.query_one("last_id", "0"), "last_id", 0, 2_147_483_647)
        peer_id: int | None = None
        if room == "direct":
            peer_id = parse_int(self.query_one("peer_id", ""), "peer_id", 1, 2_147_483_647)
            if peer_id == int(user["user_id"]):
                raise AppError(HTTPStatus.BAD_REQUEST, "Invalid peer.")
        elif room != "global":
            raise AppError(HTTPStatus.BAD_REQUEST, "Invalid stream room.")

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()

        deadline = time.time() + 45
        current_last = last_id
        while time.time() < deadline:
            rows = self.fetch_messages(int(user["user_id"]), room, current_last, peer_id)
            for row in rows:
                current_last = max(current_last, int(row["id"]))
                payload = {
                    "id": int(row["id"]),
                    "sender": row["sender_name"],
                    "content": row["content"],
                    "created_at": row["created_at"],
                    "mine": int(row["sender_id"]) == int(user["user_id"]),
                }
                self.wfile.write(f"event: message\ndata: {json.dumps(payload)}\n\n".encode("utf-8"))
                self.wfile.flush()
            if not rows:
                self.wfile.write(b": heartbeat\n\n")
                self.wfile.flush()
            time.sleep(1)

    def fetch_messages(
        self,
        user_id: int,
        room: str,
        last_id: int,
        peer_id: int | None,
    ) -> list[sqlite3.Row]:
        with db() as conn:
            if room == "global":
                return conn.execute(
                    """
                    SELECT m.*, u.username AS sender_name
                    FROM messages m
                    JOIN users u ON u.id = m.sender_id
                    WHERE m.recipient_id IS NULL AND m.id > ?
                    ORDER BY m.id ASC
                    LIMIT 25
                    """,
                    (last_id,),
                ).fetchall()
            return conn.execute(
                """
                SELECT m.*, u.username AS sender_name
                FROM messages m
                JOIN users u ON u.id = m.sender_id
                WHERE m.id > ?
                  AND ((m.sender_id = ? AND m.recipient_id = ?)
                    OR (m.sender_id = ? AND m.recipient_id = ?))
                ORDER BY m.id ASC
                LIMIT 25
                """,
                (last_id, user_id, peer_id, peer_id, user_id),
            ).fetchall()

    def handle_transfer_post(self) -> None:
        user = self.require_login()
        form, _files = self.parse_form()
        self.require_csrf(form)
        recipient_id = parse_int(form.get("recipient_id", ""), "Recipient", 1, 2_147_483_647)
        amount = parse_int(form.get("amount_won", ""), "Amount", 1, 100_000_000)
        memo = trim_text(form.get("memo", ""), 120)
        if recipient_id == int(user["user_id"]):
            raise AppError(HTTPStatus.BAD_REQUEST, "Cannot transfer to yourself.")
        with db() as conn:
            sender = conn.execute("SELECT balance_won FROM users WHERE id = ?", (int(user["user_id"]),)).fetchone()
            recipient = conn.execute("SELECT is_suspended FROM users WHERE id = ?", (recipient_id,)).fetchone()
            if recipient is None:
                raise AppError(HTTPStatus.NOT_FOUND, "Recipient not found.")
            if int(recipient["is_suspended"]):
                raise AppError(HTTPStatus.FORBIDDEN, "Recipient is suspended.")
            if sender is None or int(sender["balance_won"]) < amount:
                raise AppError(HTTPStatus.BAD_REQUEST, "Insufficient balance.")
            conn.execute("UPDATE users SET balance_won = balance_won - ? WHERE id = ?", (amount, int(user["user_id"])))
            conn.execute("UPDATE users SET balance_won = balance_won + ? WHERE id = ?", (amount, recipient_id))
            conn.execute(
                "INSERT INTO transfers(sender_id, recipient_id, amount_won, memo, created_at) VALUES (?, ?, ?, ?, ?)",
                (int(user["user_id"]), recipient_id, amount, memo, utc_now()),
            )
        self.redirect(f"/profile/{recipient_id}", "Transfer completed.")

    def handle_admin(self) -> None:
        self.require_admin()
        csrf = self.csrf_token()
        with db() as conn:
            users = conn.execute(
                """
                SELECT id, username, email, balance_won, is_admin, is_suspended, created_at
                FROM users
                ORDER BY id ASC
                """
            ).fetchall()
            products = conn.execute(
                """
                SELECT p.id, p.title, p.status, p.is_blocked, p.price_won, u.username AS seller_name
                FROM products p
                JOIN users u ON u.id = p.seller_id
                ORDER BY p.id DESC
                LIMIT 100
                """
            ).fetchall()
            reports = conn.execute(
                """
                SELECT r.*, reporter.username AS reporter_name
                FROM reports r
                JOIN users reporter ON reporter.id = r.reporter_id
                ORDER BY r.status ASC, r.id DESC
                LIMIT 100
                """
            ).fetchall()

        user_rows = "".join(self.admin_user_row(row, csrf) for row in users)
        product_rows = "".join(self.admin_product_row(row, csrf) for row in products)
        report_rows = "".join(self.admin_report_row(row, csrf) for row in reports)
        body = f"""
        <section class="panel">
            <h1>Admin dashboard</h1>
            <p class="muted">Manual moderation is available in addition to automatic report threshold blocking.</p>
        </section>
        <section class="panel">
            <h2>Users</h2>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>ID</th><th>Username</th><th>Email</th><th>Balance</th><th>Role</th><th>Status</th><th>Action</th></tr></thead>
                    <tbody>{user_rows}</tbody>
                </table>
            </div>
        </section>
        <section class="panel">
            <h2>Products</h2>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>ID</th><th>Title</th><th>Seller</th><th>Price</th><th>Status</th><th>Blocked</th><th>Action</th></tr></thead>
                    <tbody>{product_rows}</tbody>
                </table>
            </div>
        </section>
        <section class="panel">
            <h2>Reports</h2>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>ID</th><th>Reporter</th><th>Target</th><th>Reason</th><th>Status</th><th>Action</th></tr></thead>
                    <tbody>{report_rows or '<tr><td colspan="6" class="muted">No reports.</td></tr>'}</tbody>
                </table>
            </div>
        </section>
        """
        self.render("Admin", body)

    def admin_user_row(self, row: sqlite3.Row, csrf: str) -> str:
        status = "suspended" if int(row["is_suspended"]) else "active"
        role = "admin" if int(row["is_admin"]) else "user"
        label = "Unsuspend" if int(row["is_suspended"]) else "Suspend"
        disabled = "disabled" if int(row["is_admin"]) else ""
        return f"""
        <tr>
            <td>{int(row['id'])}</td>
            <td><a href="/profile/{int(row['id'])}">@{h(row['username'])}</a></td>
            <td>{h(row['email'])}</td>
            <td>{money(int(row['balance_won']))}</td>
            <td>{role}</td>
            <td>{status}</td>
            <td>
                <form action="/admin/user/{int(row['id'])}/toggle-suspension" method="post" data-confirm="{label} this user?">
                    <input type="hidden" name="csrf_token" value="{h(csrf)}">
                    <button type="submit" class="small danger" {disabled}>{label}</button>
                </form>
            </td>
        </tr>
        """

    def admin_product_row(self, row: sqlite3.Row, csrf: str) -> str:
        blocked = "yes" if int(row["is_blocked"]) else "no"
        label = "Unblock" if int(row["is_blocked"]) else "Block"
        return f"""
        <tr>
            <td>{int(row['id'])}</td>
            <td><a href="/products/{int(row['id'])}">{h(row['title'])}</a></td>
            <td>{h(row['seller_name'])}</td>
            <td>{money(int(row['price_won']))}</td>
            <td>{h(row['status'])}</td>
            <td>{blocked}</td>
            <td>
                <form action="/admin/product/{int(row['id'])}/toggle-block" method="post">
                    <input type="hidden" name="csrf_token" value="{h(csrf)}">
                    <button type="submit" class="small danger">{label}</button>
                </form>
            </td>
        </tr>
        """

    def admin_report_row(self, row: sqlite3.Row, csrf: str) -> str:
        action = ""
        if row["status"] == "open":
            action = f"""
            <form action="/admin/report/{int(row['id'])}/resolve" method="post">
                <input type="hidden" name="csrf_token" value="{h(csrf)}">
                <button type="submit" class="small">Resolve</button>
            </form>
            """
        return f"""
        <tr>
            <td>{int(row['id'])}</td>
            <td>@{h(row['reporter_name'])}</td>
            <td>{h(row['target_type'])}:{int(row['target_id'])}</td>
            <td>{h(row['reason'])}</td>
            <td>{h(row['status'])}</td>
            <td>{action}</td>
        </tr>
        """

    def handle_admin_toggle_user(self, path: str) -> None:
        admin = self.require_admin()
        user_id = self.path_id(path.removesuffix("/toggle-suspension"), "/admin/user/")
        if user_id == int(admin["user_id"]):
            raise AppError(HTTPStatus.BAD_REQUEST, "Admin cannot suspend self.")
        form, _files = self.parse_form()
        self.require_csrf(form)
        with db() as conn:
            row = conn.execute("SELECT is_admin, is_suspended FROM users WHERE id = ?", (user_id,)).fetchone()
            if row is None:
                raise AppError(HTTPStatus.NOT_FOUND, "User not found.")
            if int(row["is_admin"]):
                raise AppError(HTTPStatus.FORBIDDEN, "Admin accounts cannot be suspended here.")
            next_state = 0 if int(row["is_suspended"]) else 1
            conn.execute("UPDATE users SET is_suspended = ?, updated_at = ? WHERE id = ?", (next_state, utc_now(), user_id))
            if next_state:
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
        self.redirect("/admin", "User status updated.")

    def handle_admin_toggle_product(self, path: str) -> None:
        self.require_admin()
        product_id = self.path_id(path.removesuffix("/toggle-block"), "/admin/product/")
        form, _files = self.parse_form()
        self.require_csrf(form)
        with db() as conn:
            row = conn.execute("SELECT is_blocked FROM products WHERE id = ?", (product_id,)).fetchone()
            if row is None:
                raise AppError(HTTPStatus.NOT_FOUND, "Product not found.")
            next_state = 0 if int(row["is_blocked"]) else 1
            conn.execute("UPDATE products SET is_blocked = ?, updated_at = ? WHERE id = ?", (next_state, utc_now(), product_id))
        self.redirect("/admin", "Product block state updated.")

    def handle_admin_resolve_report(self, path: str) -> None:
        self.require_admin()
        report_id = self.path_id(path.removesuffix("/resolve"), "/admin/report/")
        form, _files = self.parse_form()
        self.require_csrf(form)
        with db() as conn:
            conn.execute(
                "UPDATE reports SET status = 'resolved', resolved_at = ? WHERE id = ?",
                (utc_now(), report_id),
            )
        self.redirect("/admin", "Report resolved.")

    def path_id(self, path: str, prefix: str) -> int:
        raw = path.removeprefix(prefix).strip("/")
        if "/" in raw:
            raw = raw.split("/", 1)[0]
        return parse_int(raw, "id", 1, 2_147_483_647)


def runserver(host: str = "127.0.0.1", port: int = 8000) -> None:
    init_db()
    server = ThreadingHTTPServer((host, port), MarketHandler)
    print(f"Tiny Market running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        server.server_close()


def usage() -> None:
    print(
        """
Usage:
  python3 app.py [runserver [host] [port]]
  python3 app.py init-db
  python3 app.py seed-demo
  python3 app.py create-admin
"""
    )


def main(argv: list[str]) -> int:
    command = argv[1] if len(argv) > 1 else "runserver"
    if command == "init-db":
        init_db()
        print(f"Database initialized at {DB_PATH}")
        return 0
    if command == "seed-demo":
        seed_demo()
        print("Demo data created.")
        print("Demo accounts: admin@example.com/AdminPass123, alice@example.com/AlicePass123")
        return 0
    if command == "create-admin":
        create_admin_from_env()
        return 0
    if command == "runserver":
        host = argv[2] if len(argv) > 2 else os.environ.get("APP_HOST", "127.0.0.1")
        port = int(argv[3]) if len(argv) > 3 else int(os.environ.get("APP_PORT", "8000"))
        runserver(host, port)
        return 0
    usage()
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
