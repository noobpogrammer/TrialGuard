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
