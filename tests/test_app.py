import http.cookiejar
import importlib.util
import os
import re
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path


PROJECT_DIR = Path(__file__).resolve().parents[1]


def load_app(temp_dir: Path):
    os.environ["APP_DATA_DIR"] = str(temp_dir / "data")
    os.environ["APP_DB_PATH"] = str(temp_dir / "data" / "test.db")
    os.environ["APP_QUIET_LOGS"] = "1"
    os.environ["APP_REPORT_THRESHOLD"] = "3"
    spec = importlib.util.spec_from_file_location("market_app_test", PROJECT_DIR / "app.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def csrf_from(html: str) -> str:
    match = re.search(r'name="csrf-token" content="([^"]+)"', html)
    if not match:
        raise AssertionError("csrf meta tag not found")
    return match.group(1)


class FunctionalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="tiny-market-test-"))
        self.app = load_app(self.tmp)
        self.app.init_db()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self.app.MarketHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.opener = self.new_opener()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        shutil.rmtree(self.tmp)

    def new_opener(self):
        jar = http.cookiejar.CookieJar()
        return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

    def get(self, path: str, opener=None) -> str:
        opener = opener or self.opener
        with opener.open(self.base + path, timeout=5) as response:
            return response.read().decode("utf-8")

    def head(self, path: str, opener=None):
        opener = opener or self.opener
        request = urllib.request.Request(self.base + path, method="HEAD")
        return opener.open(request, timeout=5)

    def post_form(self, path: str, data: dict[str, str], opener=None) -> str:
        opener = opener or self.opener
        encoded = urllib.parse.urlencode(data).encode("utf-8")
        request = urllib.request.Request(self.base + path, data=encoded, method="POST")
        request.add_header("Content-Type", "application/x-www-form-urlencoded")
        with opener.open(request, timeout=5) as response:
            return response.read().decode("utf-8")

    def post_multipart(self, path: str, fields: dict[str, str], files: dict[str, tuple[str, bytes]], opener=None) -> str:
        opener = opener or self.opener
        boundary = "----TinyMarketTestBoundary"
        body = bytearray()
        for name, value in fields.items():
            body.extend(f"--{boundary}\r\n".encode())
            body.extend(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode())
            body.extend(str(value).encode("utf-8"))
            body.extend(b"\r\n")
        for name, (filename, content) in files.items():
            body.extend(f"--{boundary}\r\n".encode())
            body.extend(
                f'Content-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'.encode()
            )
            body.extend(b"Content-Type: image/png\r\n\r\n")
            body.extend(content)
            body.extend(b"\r\n")
        body.extend(f"--{boundary}--\r\n".encode())

        request = urllib.request.Request(self.base + path, data=bytes(body), method="POST")
        request.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
        with opener.open(request, timeout=5) as response:
            return response.read().decode("utf-8")

    def register_and_login(self, opener, username, email, password):
        self.post_form(
            "/register",
            {
                "username": username,
                "email": email,
                "password": password,
                "bio": "hello",
            },
            opener=opener,
        )
        self.post_form("/login", {"email": email, "password": password}, opener=opener)
        return csrf_from(self.get("/me", opener=opener))

    def test_head_request_returns_security_headers_without_body(self):
        with self.head("/") as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers["X-Frame-Options"], "DENY")
            self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
            self.assertEqual(response.read(), b"")

    def test_register_login_product_upload_and_xss_escaping(self):
        csrf = self.register_and_login(
            self.opener,
            "mallory",
            "mallory@example.com",
            "Mallory12345",
        )
        image = self.app.png_bytes(8, 8, (30, 80, 120), (230, 200, 90))
        html = self.post_multipart(
            "/products/new",
            {
                "csrf_token": csrf,
                "title": "<script>alert(1)</script>",
                "description": "Clean item <img src=x onerror=alert(1)>",
                "price_won": "3000",
            },
            {"image": ("item.png", image)},
        )
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html)

    def test_authenticated_post_requires_csrf(self):
        self.register_and_login(self.opener, "alice", "alice@example.com", "AlicePass123")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.post_form("/me", {"bio": "changed without csrf"})
        self.assertEqual(ctx.exception.code, 403)

        csrf = csrf_from(self.get("/me"))
        html = self.post_form("/me", {"csrf_token": csrf, "bio": "changed with csrf"})
        self.assertIn("Profile updated", html)

    def test_transfer_updates_balances_and_rejects_overdraft(self):
        sender = self.new_opener()
        recipient = self.new_opener()
        csrf = self.register_and_login(sender, "seller", "seller@example.com", "SellerPass123")
        self.register_and_login(recipient, "buyer", "buyer@example.com", "BuyerPass123")

        with self.app.db() as conn:
            buyer_id = conn.execute("SELECT id FROM users WHERE username = 'buyer'").fetchone()["id"]

        self.post_form(
            "/transfer",
            {"csrf_token": csrf, "recipient_id": str(buyer_id), "amount_won": "20000", "memo": "deposit"},
            opener=sender,
        )

        with self.app.db() as conn:
            seller_balance = conn.execute("SELECT balance_won FROM users WHERE username = 'seller'").fetchone()[0]
            buyer_balance = conn.execute("SELECT balance_won FROM users WHERE username = 'buyer'").fetchone()[0]
        self.assertEqual(seller_balance, 80000)
        self.assertEqual(buyer_balance, 120000)

        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.post_form(
                "/transfer",
                {"csrf_token": csrf, "recipient_id": str(buyer_id), "amount_won": "999999999", "memo": "bad"},
                opener=sender,
            )
        self.assertEqual(ctx.exception.code, 400)

    def test_report_threshold_blocks_product(self):
        owner = self.new_opener()
        reporters = [self.new_opener(), self.new_opener(), self.new_opener()]
        owner_csrf = self.register_and_login(owner, "owner", "owner@example.com", "OwnerPass123")
        image = self.app.png_bytes(8, 8, (140, 50, 50), (240, 210, 120))
        self.post_multipart(
            "/products/new",
            {
                "csrf_token": owner_csrf,
                "title": "Suspicious listing",
                "description": "This listing will be reported.",
                "price_won": "1000",
            },
            {"image": ("listing.png", image)},
            opener=owner,
        )
        with self.app.db() as conn:
            product_id = conn.execute("SELECT id FROM products WHERE title = 'Suspicious listing'").fetchone()[0]

        for idx, opener in enumerate(reporters, start=1):
            csrf = self.register_and_login(opener, f"reporter{idx}", f"reporter{idx}@example.com", "Reporter123")
            self.post_form(
                "/reports",
                {
                    "csrf_token": csrf,
                    "target_type": "product",
                    "target_id": str(product_id),
                    "reason": f"bad listing {idx}",
                },
                opener=opener,
            )

        with self.app.db() as conn:
            blocked = conn.execute("SELECT is_blocked FROM products WHERE id = ?", (product_id,)).fetchone()[0]
        self.assertEqual(blocked, 1)


if __name__ == "__main__":
    unittest.main()
