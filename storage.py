"""storage.py - the ONLY place that reads/writes files on disk.

Keeping all file access here means the security layer (encrypting the
contact list, etc.) can be added later by editing just these two functions.
"""
import json
import os

# Override with SECURE_DROP_DATA_DIR for testing.
DATA_DIR = os.environ.get(
    "SECURE_DROP_DATA_DIR",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"),
)
USERS_FILE = os.path.join(DATA_DIR, "users.json")
CONTACTS_FILE = os.path.join(DATA_DIR, "contacts.json")


def load_json(path, default=None):
    """Return the parsed JSON at `path`, or `default` if it doesn't exist."""
    if not os.path.exists(path):
        return default
    with open(path, "r") as f:
        return json.load(f)


def save_json(path, data):
    """Write `data` as JSON to `path` (via a temp file so a crash can't corrupt it)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = path + ".tmp"
    with open(tmp_path, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp_path, path)
