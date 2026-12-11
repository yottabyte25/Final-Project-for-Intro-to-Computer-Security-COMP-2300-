"""storage.py - the ONLY place that reads/writes files on disk.

Keeping all file access here means the security layer (encrypting the
contact list, etc.) can be added later by editing just these two functions.
"""
import json
import os
import tempfile  # ADDED/UPDATED (M1–3)

# Override with SECURE_DROP_DATA_DIR for testing.
DATA_DIR = os.environ.get(
    "SECURE_DROP_DATA_DIR",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"),
)
USERS_FILE = os.path.join(DATA_DIR, "users.json")
CONTACTS_FILE = os.path.join(DATA_DIR, "contacts.json")
CSR_FILE = os.path.join(DATA_DIR, "identity.csr.pem")  # ADDED/UPDATED (M1–3)
CERT_FILE = os.path.join(DATA_DIR, "identity.cert.pem")  # ADDED/UPDATED (M1–3)


def load_json(path, default=None):
    """Return the parsed JSON at `path`, or `default` if it doesn't exist."""
    if not os.path.exists(path):
        return default
    with open(path, "r") as f:
        return json.load(f)


def save_json(path, data):
    """Write `data` as JSON to `path` (via a temp file so a crash can't corrupt it)."""
    save_text(path, json.dumps(data, indent=2))  # ADDED/UPDATED (M1–3)


def load_text(path):  # ADDED/UPDATED (M1–3)
    with open(path, "r", encoding="utf-8") as f:  # ADDED/UPDATED (M1–3)
        return f.read()  # ADDED/UPDATED (M1–3)


def save_text(path, data):  # ADDED/UPDATED (M1–3)
    # Unique, owner-only temporary file and atomic replacement.
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)  # ADDED/UPDATED (M1–3)
    fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(path))  # ADDED/UPDATED (M1–3)
    try:  # ADDED/UPDATED (M1–3)
        with os.fdopen(fd, "w", encoding="utf-8") as f:  # ADDED/UPDATED (M1–3)
            f.write(data)  # ADDED/UPDATED (M1–3)
            f.flush()  # ADDED/UPDATED (M1–3)
            os.fsync(f.fileno())  # ADDED/UPDATED (M1–3)
        os.replace(tmp_path, path)  # ADDED/UPDATED (M1–3)
    finally:  # ADDED/UPDATED (M1–3)
        if os.path.exists(tmp_path):  # ADDED/UPDATED (M1–3)
            os.unlink(tmp_path)  # ADDED/UPDATED (M1–3)
