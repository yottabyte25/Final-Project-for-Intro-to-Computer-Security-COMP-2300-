"""users.py - Milestone 1 (registration) and Milestone 2 (login).

After a successful login the user's info is kept in memory in `_session`.
Later milestones (contacts encryption, authentication) can store derived keys
in the same session dict. logout() clears it when the program exits.
"""
import getpass
import re
import os  # ADDED/UPDATED (M1–3)
from cryptography import x509  # ADDED/UPDATED (M1–3)
from cryptography.hazmat.primitives import serialization  # ADDED/UPDATED (M1–3)

import pki  # ADDED: automatic certificate at registration
import storage
from crypto_utils import hash_password, verify_password, derive_key, encode, decode, create_identity, load_identity  # ADDED/UPDATED (M1–3)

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
    # Use a separate salt for the encryption key, not the stored password verifier.
    salt = os.urandom(16)  # ADDED/UPDATED (M1–3)
    key = derive_key(password, salt)  # ADDED/UPDATED (M1–3)
    encrypted_private, csr = create_identity(email, key)  # ADDED/UPDATED (M1–3)
    storage.save_json(storage.USERS_FILE, {
        "name": name,
        "email": email,
        "password": hash_password(password),
        "key_salt": encode(salt),  # ADDED/UPDATED (M1–3)
        "private_key": encrypted_private,  # ADDED/UPDATED (M1–3)
        "csr": csr,  # ADDED/UPDATED (M1–3)
    })
    storage.save_text(storage.CSR_FILE, csr)  # ADDED/UPDATED (M1–3)
    print("User Registered.")
    # ADDED: the trusted CA is assumed present (shipped in ca/), so sign the CSR now.
    if not pki.issue_local_certificate():
        print("No CA key found: submit identity.csr.pem to the trusted CA.")
    return True


# ---------- Milestone 2: login ----------

def login():
    """Prompt until the credentials match the registered user.

    Returns True on success. Raises EOFError / KeyboardInterrupt if the user
    gives up (the caller handles that).
    """
    global _session
    logout()  # ADDED/UPDATED (M1–3)
    record = storage.load_json(storage.USERS_FILE)
    if not isinstance(record.get("password"), dict):  # ADDED/UPDATED (M1–3)
        raise ValueError("Legacy plaintext account: back up and re-register in a fresh data directory.")  # ADDED/UPDATED (M1–3)

    while True:
        email = normalize_email(input("Enter Email Address: "))
        password = getpass.getpass("Enter Password: ")

        if email == record["email"] and verify_password(password, record["password"]):
            # Keep only what later milestones need; NOT the password hash.
            key = derive_key(password, decode(record["key_salt"]))  # ADDED/UPDATED (M1–3)
            private = load_identity(record["private_key"], email, key)  # ADDED/UPDATED (M1–3)
            certificate = None  # ADDED/UPDATED (M1–3)
            # The CA-issued certificate is optional until networking is implemented.
            if os.path.exists(storage.CERT_FILE):  # ADDED/UPDATED (M1–3)
                certificate = x509.load_pem_x509_certificate(storage.load_text(storage.CERT_FILE).encode())  # ADDED/UPDATED (M1–3)
                if certificate.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo):  # ADDED/UPDATED (M1–3)
                    raise ValueError("Certificate does not match the registered private key")  # ADDED/UPDATED (M1–3)
                if email not in certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.RFC822Name):  # ADDED/UPDATED (M1–3)
                    raise ValueError("Certificate email does not match registered account")  # ADDED/UPDATED (M1–3)
            _session = {"name": record["name"], "email": email, "storage_key": key, "private_key": private, "certificate": certificate}  # ADDED/UPDATED (M1–3)
            del password  # ADDED/UPDATED (M1–3)
            return True

        print("Email and Password Combination Invalid.\n")


def logout():
    """Clear everything held in memory for the session."""
    global _session
    if _session is not None:  # ADDED/UPDATED (M1–3)
        _session.clear()  # Drop references; Python cannot guarantee physical memory erasure.  # ADDED/UPDATED (M1–3)
    _session = None


def get_current_user():
    """Return {'name': ..., 'email': ...} of the logged-in user (None if logged out).

    B and C: call this to get "who am I".
    """
    return _session

