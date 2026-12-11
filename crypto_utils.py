"""Reusable password, authenticated encryption and identity helpers."""
import base64  # ADDED/UPDATED (M1–3)
import hmac  # ADDED/UPDATED (M1–3)
import os  # ADDED/UPDATED (M1–3)

from cryptography import x509  # ADDED/UPDATED (M1–3)
from cryptography.hazmat.primitives import hashes, serialization  # ADDED/UPDATED (M1–3)
from cryptography.hazmat.primitives.asymmetric import ec  # ADDED/UPDATED (M1–3)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # ADDED/UPDATED (M1–3)
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt  # ADDED/UPDATED (M1–3)
from cryptography.x509.oid import NameOID  # ADDED/UPDATED (M1–3)


def encode(data):  # ADDED/UPDATED (M1–3)
    return base64.b64encode(data).decode("ascii")  # ADDED/UPDATED (M1–3)


def decode(data):  # ADDED/UPDATED (M1–3)
    return base64.b64decode(data, validate=True)  # ADDED/UPDATED (M1–3)


def derive_key(password, salt):  # ADDED/UPDATED (M1–3)
    # Memory-hard KDF; separate random salts isolate password verification and storage.
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode("utf-8"))  # ADDED/UPDATED (M1–3)


def hash_password(password):
    """Return a versioned, salted password verifier (never the password)."""
    salt = os.urandom(16)  # ADDED/UPDATED (M1–3)
    return {"algorithm": "scrypt-v1", "salt": encode(salt), "hash": encode(derive_key(password, salt))}  # ADDED/UPDATED (M1–3)


def verify_password(password, stored):
    """Compare password verifiers in constant time; reject legacy plaintext."""
    if not isinstance(stored, dict) or stored.get("algorithm") != "scrypt-v1":  # ADDED/UPDATED (M1–3)
        return False  # ADDED/UPDATED (M1–3)
    return hmac.compare_digest(derive_key(password, decode(stored["salt"])), decode(stored["hash"]))  # ADDED/UPDATED (M1–3)


def encrypt_data(data, key=None, *, aad=None):  # ADDED/UPDATED (M1–3)
    """Return nonce + authenticated ciphertext (including GCM tag)."""
    if key is None or len(key) != 32:  # ADDED/UPDATED (M1–3)
        raise ValueError("A 256-bit encryption key is required")  # ADDED/UPDATED (M1–3)
    nonce = os.urandom(12)  # ADDED/UPDATED (M1–3)
    return nonce + AESGCM(key).encrypt(nonce, data, aad)  # ADDED/UPDATED (M1–3)


def decrypt_data(data, key=None, *, aad=None):  # ADDED/UPDATED (M1–3)
    """Authenticate before returning plaintext; InvalidTag signals tampering."""
    if key is None or len(key) != 32 or len(data) < 28:  # ADDED/UPDATED (M1–3)
        raise ValueError("Invalid key or encrypted data")  # ADDED/UPDATED (M1–3)
    return AESGCM(key).decrypt(data[:12], data[12:], aad)  # ADDED/UPDATED (M1–3)


def create_identity(email, key):  # ADDED/UPDATED (M1–3)
    # Generate a signing key and CSR for the external trusted CA.
    private = ec.generate_private_key(ec.SECP256R1())  # ADDED/UPDATED (M1–3)
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())  # ADDED/UPDATED (M1–3)
    csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, email)])).add_extension(x509.SubjectAlternativeName([x509.RFC822Name(email)]), critical=False).sign(private, hashes.SHA256())  # ADDED/UPDATED (M1–3)
    return encode(encrypt_data(pem, key, aad=("identity:" + email).encode())), csr.public_bytes(serialization.Encoding.PEM).decode("ascii")  # ADDED/UPDATED (M1–3)


def load_identity(encrypted, email, key):  # ADDED/UPDATED (M1–3)
    pem = decrypt_data(decode(encrypted), key, aad=("identity:" + email).encode())  # ADDED/UPDATED (M1–3)
    return serialization.load_pem_private_key(pem, password=None)  # ADDED/UPDATED (M1–3)
