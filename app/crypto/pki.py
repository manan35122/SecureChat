from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from datetime import datetime, timezone
from cryptography.hazmat.primitives.asymmetric import rsa
from typing import Union

def verify_cert(cert_pem: bytes, ca_cert_pem: bytes, expected_cn: str) -> bool:
    """
    Verify a certificate against a CA certificate and expected CN.
    """
    cert = x509.load_pem_x509_certificate(cert_pem)
    ca_cert = x509.load_pem_x509_certificate(ca_cert_pem)

    # Verify signature chain
    ca_public_key = ca_cert.public_key()
    try:
        ca_public_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm
        )
    except Exception as e:
        raise ValueError(f"Certificate signature invalid: {e}")

    # Check CN
    cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    if cn != expected_cn:
        raise ValueError(f"CN mismatch: expected '{expected_cn}', got '{cn}'")

    # Check validity period
    now = datetime.now(timezone.utc)
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        raise ValueError("Certificate expired or not yet valid")

    return True


def load_cert_public_key(cert_pem: bytes):
    """
    Extract the public key from a PEM certificate (for verifying signatures).
    Returns a cryptography public key object.
    """
    cert = x509.load_pem_x509_certificate(cert_pem)
    return cert.public_key()
def load_private_key(pem_data: bytes, password: Union[bytes, None] = None) -> rsa.RSAPrivateKey:
    """
    Load an RSA private key from PEM bytes.
    """
    return serialization.load_pem_private_key(pem_data, password=password)

# ------------------------
# Load an RSA public key from PEM
# ------------------------
def load_public_key(pem_data: bytes) -> rsa.RSAPublicKey:
    """
    Load an RSA public key from PEM bytes.
    """
    return serialization.load_pem_public_key(pem_data)