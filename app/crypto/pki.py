# app/crypto/pki.py
from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding
from datetime import datetime

def verify_cert(cert_pem: bytes, ca_cert_pem: bytes, expected_cn: str) -> bool:
    """
    Verify a certificate against a CA certificate and expected CN.
    
    Args:
        cert_pem: certificate to verify (bytes)
        ca_cert_pem: root CA certificate (bytes)
        expected_cn: expected Common Name (string)
    
    Returns:
        True if certificate is valid, raises ValueError otherwise
    """
    # Load certificates
    cert = x509.load_pem_x509_certificate(cert_pem)
    ca_cert = x509.load_pem_x509_certificate(ca_cert_pem)

    # 1. Verify signature chain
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

    # 2. Check CN
    cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    if cn != expected_cn:
        raise ValueError(f"CN mismatch: expected '{expected_cn}', got '{cn}'")

    # 3. Check validity period
    now = datetime.utcnow()
    if not (cert.not_valid_before <= now <= cert.not_valid_after):
        raise ValueError("Certificate is expired or not yet valid")

    return True
