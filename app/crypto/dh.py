from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ----------------- DH helpers -----------------
def generate_parameters():
    return dh.generate_parameters(generator=2, key_size=2048)

def generate_private_key(parameters):
    return parameters.generate_private_key()

def get_public_bytes(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

def load_peer_public_key(peer_bytes):
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_public_key(peer_bytes)

def derive_shared_key(private_key, peer_public_key):
    shared_secret = private_key.exchange(peer_public_key)
    aes_key = HKDF(
        algorithm=hashes.SHA256(),
        length=16,  # AES-128
        salt=None,
        info=b'secure chat'
    ).derive(shared_secret)
    return aes_key

# ----------------- Main DH functions -----------------
def generate_dh_keypair(parameters=None):
    if parameters is None:
        parameters = generate_parameters()
    private_key = generate_private_key(parameters)
    public_key_bytes = get_public_bytes(private_key.public_key())
    return private_key, public_key_bytes

def compute_shared_secret(private_key, peer_public_bytes):
    peer_public_key = load_peer_public_key(peer_public_bytes)
    return derive_shared_key(private_key, peer_public_key)
