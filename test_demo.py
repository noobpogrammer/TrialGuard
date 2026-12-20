"""Run against an isolated database after training."""
import os
import tempfile
import unittest

tmp = tempfile.TemporaryDirectory()
os.environ["TRIAL_DB"] = os.path.join(tmp.name, "test.db")
from app import app


class Demo(unittest.TestCase):
    def setUp(self):
        self.c = app.test_client()
        app.config["ADMIN_PASSWORD"] = "demo-test"
        self.c.environ_base["HTTP_AUTHORIZATION"] = "Basic YWRtaW46ZGVtby10ZXN0"
        self.post(action="reset")

    def post(self, **data):
        return self.c.post("/api", json=data)

    def signup(self, user, token=1):
        return self.post(name="Demo", email=user+"@example.com",
                         browser="profile", payment=token, phone=True)

    def rows(self):
        return self.c.get("/api").get_json()

    def test_duplicate(self):
        self.signup("avery")
        self.assertEqual(self.signup("avery").status_code, 409)
        self.assertEqual(len(self.rows()), 1)

    def test_review_and_reset(self):
        self.signup("avery")
        self.signup("jules", 2)
        self.signup("avery2")
        self.assertEqual([r["status"] for r in self.rows()],
                         ["Rejected", "Pending", "Approved"])
        r = self.rows()[1]
        self.post(action="Approved", id=r["id"])
        self.assertEqual(self.rows()[1]["status"], "Approved")
        self.assertEqual(self.rows()[1]["trace"], r["trace"])
        self.post(action="reset")
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.signup("avery").status_code, 200)

    def test_invalid_email(self):
        self.assertEqual(self.post(email="invalid").status_code, 400)
        self.assertEqual(self.rows(), [])

    def test_admin_boundary(self):
        public = app.test_client()
        self.signup("avery")
        for path in ("/admin", "/static/admin.html", "/api"):
            self.assertEqual(public.get(path).status_code, 401)
        for action in ("reset", "Approved", "Rejected"):
            self.assertEqual(public.post("/api", json={"action": action}).status_code, 401)
        self.assertEqual(public.get("/api", auth=("admin", "wrong")).status_code, 401)
        self.assertEqual(len(self.rows()), 1)
        app.config["ADMIN_PASSWORD"] = None
        self.assertEqual(self.c.get("/api").status_code, 503)

    def test_burst_review(self):
        public = app.test_client()
        for _ in range(4):
            public.post("/api", json={"browser": "profile", "email": "bad"})
        self.signup("avery")
        row = self.rows()[0]
        self.assertEqual(row["status"], "Pending")
        self.assertIn("R16 · Rapid browser attempts → Review", row["trace"])

    def test_window(self):
        from unittest.mock import patch
        with patch("app.time.time", return_value=1000) as clock:
            self.signup("avery")
            for _ in range(19):
                self.assertEqual(self.signup("avery").status_code, 409)
            clock.return_value = 1059
            response = self.signup("jules", 2)
            self.assertEqual(response.status_code, 429)
            self.assertEqual(response.headers["Retry-After"], "1")
            self.assertEqual(len(self.rows()), 1)
            other = app.test_client()
            other.environ_base["REMOTE_ADDR"] = "192.0.2.1"
            self.assertEqual(other.post("/api", json={}).status_code, 400)
            clock.return_value = 1060
            self.assertEqual(self.signup("jules", 2).status_code, 200)
            self.assertNotIn("Rapid browser attempts", self.rows()[0]["signals"])

    def test_demo_isolated(self):
        self.signup("avery")
        for case in ("links", "keys", "limit"):
            result = app.test_client().post("/demo/"+case, json={}).get_json()
            self.assertTrue(result["passed"], case)
        self.assertEqual(len(self.rows()), 1)

    def test_indirect_review(self):
        self.signup("ali")
        self.signup("ahmed", 2)
        self.post(name="Hassan", browser="other", payment=2, phone=True,
                  email="hassan@example.com")
        row = self.rows()[0]
        self.assertEqual(row["status"], "Pending")
        self.assertEqual([x["via"] for x in row["path"]], ["payment", "browser"])
        self.assertEqual(self.rows()[1]["path"], [])
        self.post(name="Separate", browser="fresh", payment=4, phone=True,
                  email="unrelated@example.com")
        self.assertEqual(self.rows()[0]["path"], [])

    def test_hmac(self):
        import app as server
        import hmac
        from unittest.mock import patch
        value = server.digest("profile", "browser")
        self.assertEqual(value, hmac.digest(server.KEY, b"browser\0profile", "sha256").hex())
        self.assertNotEqual(value, server.digest("profile", "network"))
        with patch.object(server, "KEY", b"a"*32):
            self.assertNotEqual(value, server.digest("profile", "browser"))
        self.signup("avery")
        self.assertEqual(self.rows()[0]["browser"], value)
