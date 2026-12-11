"""contacts.py - Milestone 3 (adding contacts).

Contacts are authenticated and encrypted in contacts.json.

B and C: use get_contacts() and is_contact(email).
"""
import json  # ADDED/UPDATED (M1–3)
import storage
from cryptography.exceptions import InvalidTag  # ADDED/UPDATED (M1–3)
from crypto_utils import encrypt_data, decrypt_data, encode, decode  # ADDED/UPDATED (M1–3)
from users import prompt_email, prompt_nonempty, get_current_user  # ADDED/UPDATED (M1–3)


def get_contacts():
    """Return the whole contact book as a dict keyed by (lowercase) email."""
    user = get_current_user()  # ADDED/UPDATED (M1–3)
    if user is None:  # ADDED/UPDATED (M1–3)
        raise ValueError("Login required")  # ADDED/UPDATED (M1–3)
    envelope = storage.load_json(storage.CONTACTS_FILE, default=None)  # ADDED/UPDATED (M1–3)
    if envelope is None:  # ADDED/UPDATED (M1–3)
        return {}  # ADDED/UPDATED (M1–3)
    if not isinstance(envelope, dict) or envelope.get("version") != 1:  # ADDED/UPDATED (M1–3)
        raise ValueError("Invalid or legacy contact file; refusing to overwrite it")  # ADDED/UPDATED (M1–3)
    aad = ("contacts-v1:" + user["email"]).encode()  # ADDED/UPDATED (M1–3)
    try:  # ADDED/UPDATED (M1–3)
        return json.loads(decrypt_data(decode(envelope["ciphertext"]), user["storage_key"], aad=aad))  # ADDED/UPDATED (M1–3)
    except (InvalidTag, ValueError, KeyError, TypeError) as exc:  # ADDED/UPDATED (M1–3)
        raise ValueError("Contact file authentication failed") from exc  # ADDED/UPDATED (M1–3)


def is_contact(email):
    """True if `email` is in this user's contact list."""
    return email.strip().lower() in get_contacts()


def add_contact():
    """Interactive 'add' command. Overwrites the contact if the email exists."""
    name = prompt_nonempty("  Enter Full Name: ")
    email = prompt_email("  Enter Email Address: ")

    contacts = get_contacts()
    contacts[email] = {"name": name, "email": email}
    user = get_current_user()  # ADDED/UPDATED (M1–3)
    aad = ("contacts-v1:" + user["email"]).encode()  # ADDED/UPDATED (M1–3)
    ciphertext = encrypt_data(json.dumps(contacts).encode(), user["storage_key"], aad=aad)  # ADDED/UPDATED (M1–3)
    storage.save_json(storage.CONTACTS_FILE, {"version": 1, "ciphertext": encode(ciphertext)})  # ADDED/UPDATED (M1–3)
    print("  Contact Added.")
