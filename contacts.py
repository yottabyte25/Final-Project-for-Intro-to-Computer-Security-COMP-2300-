"""contacts.py - Milestone 3 (adding contacts).

Contacts are stored as {email: {"name": ..., "email": ...}} in contacts.json.
All disk access goes through storage.py so encryption can be added later.

B and C: use get_contacts() and is_contact(email).
"""
import storage
from users import prompt_email, prompt_nonempty


def get_contacts():
    """Return the whole contact book as a dict keyed by (lowercase) email."""
    return storage.load_json(storage.CONTACTS_FILE, default={})


def is_contact(email):
    """True if `email` is in this user's contact list."""
    return email.strip().lower() in get_contacts()


def add_contact():
    """Interactive 'add' command. Overwrites the contact if the email exists."""
    name = prompt_nonempty("  Enter Full Name: ")
    email = prompt_email("  Enter Email Address: ")

    contacts = get_contacts()
    contacts[email] = {"name": name, "email": email}
    storage.save_json(storage.CONTACTS_FILE, contacts)
    print("  Contact Added.")
