"""users.py - Milestone 1 (registration) and Milestone 2 (login).

After a successful login the user's info is kept in memory in `_session`.
Later milestones (contacts encryption, authentication) can store derived keys
in the same session dict. logout() clears it when the program exits.
"""
import getpass
import re

import storage
from crypto_utils import hash_password, verify_password

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

_session = None  # set by login(), cleared by logout()


# ---------- helpers (reused by contacts.py) ----------

def normalize_email(email):
    return email.strip().lower()


def is_valid_email(email):
    return bool(EMAIL_RE.match(email))


def prompt_nonempty(prompt):
    """Keep asking until the user types something non-blank."""
    while True:
        value = input(prompt).strip()
        if value:
            return value
        print("  Input cannot be empty.")


def prompt_email(prompt="Enter Email Address: "):
    """Keep asking until the user types a valid-looking email. Returns it normalized."""
    while True:
        email = normalize_email(input(prompt))
        if is_valid_email(email):
            return email
        print("  Invalid email address.")


# ---------- Milestone 1: registration ----------

def user_exists():
    return storage.load_json(storage.USERS_FILE) is not None


def register_user():
    """Run the one-time registration flow. Returns True if a user was registered."""
    print("No users are registered with this client.")
    answer = input("Do you want to register a new user (y/n)? ").strip().lower()
    if answer != "y":
        return False

    print()
    name = prompt_nonempty("Enter Full Name: ")
    email = prompt_email("Enter Email Address: ")

    while True:
        password = getpass.getpass("Enter Password: ")
        confirm = getpass.getpass("Re-enter Password: ")
        if not password:
            print("Password cannot be empty.\n")
        elif password != confirm:
            print("Passwords do not match. Try again.\n")
        else:
            break

    print("\nPasswords Match.")
    storage.save_json(storage.USERS_FILE, {
        "name": name,
        "email": email,
        "password": hash_password(password),
    })
    print("User Registered.")
    return True


# ---------- Milestone 2: login ----------

def login():
    """Prompt until the credentials match the registered user.

    Returns True on success. Raises EOFError / KeyboardInterrupt if the user
    gives up (the caller handles that).
    """
    global _session
    record = storage.load_json(storage.USERS_FILE)

    while True:
        email = normalize_email(input("Enter Email Address: "))
        password = getpass.getpass("Enter Password: ")

        if email == record["email"] and verify_password(password, record["password"]):
            # Keep only what later milestones need; NOT the password hash.
            _session = {"name": record["name"], "email": record["email"]}
            return True

        print("Email and Password Combination Invalid.\n")


def logout():
    """Clear everything held in memory for the session."""
    global _session
    _session = None


def get_current_user():
    """Return {'name': ..., 'email': ...} of the logged-in user (None if logged out).

    B and C: call this to get "who am I".
    """
    return _session
