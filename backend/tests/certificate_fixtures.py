"""Self-made certificates for tests; no real host or key is involved."""
import base64
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def make_certificate(name="srv.example.test", days=90, rsa_bits=None, not_after=None, key=None):
    """Return (certificate, private key)."""
    key = key or (rsa.generate_private_key(65537, rsa_bits) if rsa_bits else ec.generate_private_key(ec.SECP256R1()))
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    issuer = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Example Issuing CA")])
    now = datetime.now(timezone.utc).replace(microsecond=0)
    certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=800))
                   .not_valid_after(not_after or now + timedelta(days=days, hours=1))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
                   .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), False)
                   .sign(key, hashes.SHA256()))
    return certificate, key


def pem(certificate):
    return certificate.public_bytes(serialization.Encoding.PEM).decode()


def key_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


def windows_payload(*certificates, store="My", omitted=0):
    return {"Format": "lanlens-certificates", "Omitted": omitted, "Certificates": [
        {"Store": store, "Name": "Büro", "PrivateKey": True, "Der": base64.b64encode(item.public_bytes(serialization.Encoding.DER)).decode()}
        for item in certificates]}
