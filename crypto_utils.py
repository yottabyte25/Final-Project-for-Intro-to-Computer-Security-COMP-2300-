"""crypto_utils.py - shared crypto helpers (Person A owns the skeleton).

Everything here is a PLACEHOLDER with no real security. Each function keeps
the signature we will want later, so B and C can already call them and the
real implementation can be dropped in without touching their code.
"""


def hash_password(password):
    """TODO (security): return a salted hash (argon2 / scrypt / bcrypt)."""
    return password


def verify_password(password, stored):
    """TODO (security): verify against the salted hash from hash_password()."""
    return password == stored


def encrypt_data(data, key=None):
    """TODO (security): symmetric encryption (e.g. AES-GCM). `data` is bytes."""
    return data


def decrypt_data(data, key=None):
    """TODO (security): inverse of encrypt_data()."""
    return data
