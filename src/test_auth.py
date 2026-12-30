import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException, Request

import app


class TeacherAuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_teachers_file = app.TEACHERS_FILE
        self.original_session_secret = app.SESSION_SECRET
        app.TEACHERS_FILE = Path(self.temp_dir.name) / "teachers.json"
        app.SESSION_SECRET = b"test-session-secret"

        salt = b"test-password-salt"
        password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            b"correct-password",
            salt,
            app.PASSWORD_HASH_ITERATIONS,
        )
        encoded_hash = (
            f"pbkdf2_sha256${app.PASSWORD_HASH_ITERATIONS}$"
            + base64.urlsafe_b64encode(salt).decode()
            + "$"
            + base64.urlsafe_b64encode(password_hash).decode()
        )
        app.TEACHERS_FILE.write_text(
            json.dumps(
                {
                    "teachers": [
                        {"username": "teacher", "password_hash": encoded_hash}
                    ]
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self):
        app.TEACHERS_FILE = self.original_teachers_file
        app.SESSION_SECRET = self.original_session_secret
        self.temp_dir.cleanup()

    @staticmethod
    def _request_with_cookie(token=None):
        headers = []
        if token:
            headers.append(
                (b"cookie", f"{app.SESSION_COOKIE}={token}".encode())
            )
        return Request({"type": "http", "headers": headers})

    def test_password_hash_accepts_only_correct_password(self):
        account = app._load_teacher_accounts()[0]
        self.assertTrue(
            app._verify_password("correct-password", account["password_hash"])
        )
        self.assertFalse(
            app._verify_password("incorrect-password", account["password_hash"])
        )

    def test_teacher_session_is_signed_and_expires(self):
        token = app._create_session_token("teacher")
        self.assertTrue(app._is_authenticated(self._request_with_cookie(token)))

        payload, _ = token.split(".", 1)
        tampered_token = f"{payload}.invalid-signature"
        self.assertFalse(
            app._is_authenticated(self._request_with_cookie(tampered_token))
        )

        with patch("app.time.time", return_value=1_000):
            expired_token = app._create_session_token("teacher")
        with patch(
            "app.time.time",
            return_value=1_000 + app.SESSION_DURATION_SECONDS,
        ):
            self.assertFalse(
                app._is_authenticated(self._request_with_cookie(expired_token))
            )

    def test_registration_guard_rejects_anonymous_requests(self):
        with self.assertRaises(HTTPException) as error:
            app.require_teacher(self._request_with_cookie())
        self.assertEqual(error.exception.status_code, 401)


if __name__ == "__main__":
    unittest.main()
