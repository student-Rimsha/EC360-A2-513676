"""QuickCart authentication service: user registration (Jira story QM-5)."""
import hashlib
import hmac
import os
import re

users = {}  # in-memory store used for this demo


def hash_password(password, salt=None):
    """Return (salt, hash) using PBKDF2-HMAC-SHA256."""
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return salt, digest


def verify_password(password, salt, digest):
    return hmac.compare_digest(hash_password(password, salt)[1], digest)


def register_user(email, password):
    """Return (status_code, message) like a REST endpoint would."""
    email = email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return 400, "Invalid email address"
    if len(password) < 12:
        return 400, "Password must be at least 12 characters"
    if email in users:
        return 409, "An account with this email already exists"
    salt, digest = hash_password(password)
    users[email] = {"salt": salt, "hash": digest, "verified": False}
    return 201, "pending_verification"
