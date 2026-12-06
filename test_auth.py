"""Unit tests for the registration workflow (Jira story QM-5)."""
import unittest

import auth_service


class RegistrationTests(unittest.TestCase):
    def setUp(self):
        auth_service.users.clear()

    def test_successful_registration(self):
        result = auth_service.register_user("alice@example.com", "StrongPass123!")
        self.assertEqual(result, (201, "pending_verification"))

    def test_duplicate_registration(self):
        auth_service.register_user("alice@example.com", "StrongPass123!")
        status, _ = auth_service.register_user("alice@example.com", "StrongPass123!")
        self.assertEqual(status, 409)

    def test_short_password(self):
        status, _ = auth_service.register_user("bob@example.com", "short")
        self.assertEqual(status, 400)

    def test_password_is_hashed(self):
        auth_service.register_user("carol@example.com", "StrongPass123!")
        user = auth_service.users["carol@example.com"]
        self.assertTrue(auth_service.verify_password("StrongPass123!", user["salt"], user["hash"]))
        self.assertNotIn(b"StrongPass123!", user["hash"])


if __name__ == "__main__":
    unittest.main()
