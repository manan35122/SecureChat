# app/crypto/sign.py

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.backends import default_backend

# -----------------------------
# RSA Key Helpers
# -----------------------------

def generate_rsa_keypair(key_size: int = 2048):
    """
    Generate an RSA private key and corresponding public key.
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    return private_key, public_key


def load_private_key(pem_data: bytes):
    """
    Load RSA private key from PEM bytes.
    """
    return serialization.load_pem_private_key(
        pem_data,
        password=None,
        backend=default_backend()
    )


def load_public_key(pem_data: bytes):
    """
    Load RSA public key from PEM bytes.
    """
    return serialization.load_pem_public_key(
        pem_data,
        backend=default_backend()
    )


# -----------------------------
# Signing & Verification
# -----------------------------

def sign_message(private_key, message: bytes) -> bytes:
    """
    Sign a message using RSA private key and SHA-256.
    Returns the signature bytes.
    """
    signature = private_key.sign(
        message,
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    return signature


def verify_signature(public_key, message: bytes, signature: bytes) -> bool:
    """
    Verify a signature using RSA public key.
    Returns True if valid, False if invalid.
    """
    try:
        public_key.verify(
            signature,
            message,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False
