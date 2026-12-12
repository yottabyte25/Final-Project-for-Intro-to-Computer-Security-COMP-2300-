"""pki.py - stand-in for the trusted CA, plus TLS contexts for Milestone 4.

Registration (users.py) already creates the key pair and data/identity.csr.pem.
The CA signs that request, and every client trusts the CA certificate.

    python3 pki.py init-ca            # once, on the machine acting as the CA
    python3 pki.py sign [DATA_DIR]    # signs DATA_DIR/identity.csr.pem and writes
                                      # identity.cert.pem and ca.cert.pem next to it

ca/ca.key is the CA's secret: never copy it to clients or commit it.
A real CA would also confirm the requester owns the email; this test CA does not.

ADDED: the assignment lets us assume a trusted CA is already present, so the
project now ships with a ready-made test CA in ca/, and registration signs the
new user's CSR automatically (issue_local_certificate). No manual `sign` step.
The trade-off: anyone with the project folder holds ca.key and could issue
certificates; a real deployment keeps that key on a separate CA machine.
"""
import datetime
import os
import ssl
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import storage

CA_DIR = os.environ.get(
    "SECURE_DROP_CA_DIR",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "ca"),
)
CA_KEY_FILE = os.path.join(CA_DIR, "ca.key")
CA_ROOT_FILE = os.path.join(CA_DIR, "ca.cert.pem")
# The CA certificate every client trusts.
TRUSTED_CA_FILE = os.environ.get(
    "SECURE_DROP_CA_CERT", os.path.join(storage.DATA_DIR, "ca.cert.pem"))

PEM = serialization.Encoding.PEM


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _key_usage(**on):
    flags = dict(digital_signature=False, content_commitment=False, key_encipherment=False,
                 data_encipherment=False, key_agreement=False, key_cert_sign=False,
                 crl_sign=False, encipher_only=False, decipher_only=False)
    flags.update(on)
    return x509.KeyUsage(**flags)


def init_ca():
    """Create the self-signed test CA."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SecureDrop Test CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - datetime.timedelta(minutes=5))
        .not_valid_after(_now() + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_key_usage(key_cert_sign=True, crl_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    # storage.save_text creates owner-only (0600) files.
    storage.save_text(CA_KEY_FILE, key.private_bytes(
        PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode())
    storage.save_text(CA_ROOT_FILE, cert.public_bytes(PEM).decode())


def _ca_sign(csr):
    if not csr.is_signature_valid:
        raise ValueError("CSR signature invalid")
    ca_key = serialization.load_pem_private_key(
        storage.load_text(CA_KEY_FILE).encode(), password=None)
    ca_cert = x509.load_pem_x509_certificate(storage.load_text(CA_ROOT_FILE).encode())
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    return (
        x509.CertificateBuilder()
        .subject_name(csr.subject).issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - datetime.timedelta(minutes=5))
        .not_valid_after(_now() + datetime.timedelta(days=365))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(digital_signature=True), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH,
                                              ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                       critical=False)
        .sign(ca_key, hashes.SHA256())
    )


def sign_csr(data_dir=storage.DATA_DIR):
    """Sign a client's identity.csr.pem; also give it the CA certificate to trust."""
    csr_path = os.path.join(data_dir, os.path.basename(storage.CSR_FILE))
    cert_path = os.path.join(data_dir, os.path.basename(storage.CERT_FILE))
    csr = x509.load_pem_x509_csr(storage.load_text(csr_path).encode())
    storage.save_text(cert_path, _ca_sign(csr).public_bytes(PEM).decode())
    storage.save_text(os.path.join(data_dir, "ca.cert.pem"), storage.load_text(CA_ROOT_FILE))


def issue_local_certificate():  # ADDED
    """Sign this client's identity.csr.pem right after registration.

    Returns True if a certificate was issued, False if no CA key is available
    (then `python3 pki.py sign` must be run on the CA machine, as before).
    """
    if not os.path.exists(CA_KEY_FILE) or not os.path.exists(CA_ROOT_FILE):
        return False
    sign_csr(storage.DATA_DIR)
    return True


def build_contexts(private_key, certificate):
    """Turn the logged-in session's key and certificate into (server_ctx, client_ctx).

    ssl can only load keys from files, so the key is written to a private temporary
    folder encrypted under a one-time random password, loaded, and deleted at once.
    The unencrypted key never touches the disk.
    """
    if certificate is None:
        raise ValueError("No CA-issued certificate yet: run `python3 pki.py sign` "
                         "on this client's data folder, then log in again.")
    if not os.path.exists(TRUSTED_CA_FILE):
        raise ValueError(f"Trusted CA certificate missing: {TRUSTED_CA_FILE}")

    one_time = os.urandom(32)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname = False   # peers are identified by the email in their cert
    with tempfile.TemporaryDirectory() as tmp:      # created owner-only (0700)
        key_path = os.path.join(tmp, "key.pem")
        cert_path = os.path.join(tmp, "cert.pem")
        with open(key_path, "wb") as f:
            f.write(private_key.private_bytes(
                PEM, serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(one_time)))
        with open(cert_path, "wb") as f:
            f.write(certificate.public_bytes(PEM))
        for ctx in (server, client):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3   # 1.3 encrypts certificates on the wire
            ctx.verify_mode = ssl.CERT_REQUIRED            # mutual authentication
            ctx.load_verify_locations(TRUSTED_CA_FILE)
            ctx.load_cert_chain(cert_path, key_path, password=one_time)
    return server, client


if __name__ == "__main__":
    if sys.argv[1:2] == ["init-ca"]:
        init_ca()
        print(f"CA created in {CA_DIR}")
    elif sys.argv[1:2] == ["sign"]:
        target = sys.argv[2] if len(sys.argv) > 2 else storage.DATA_DIR
        sign_csr(target)
        print(f"Signed certificate written to {target}")
    else:
        print("usage: python3 pki.py init-ca | sign [DATA_DIR]")
