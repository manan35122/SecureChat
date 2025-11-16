import socket
import json
import base64
from hashlib import sha256
from crypto.pki import load_private_key, verify_cert
from crypto.dh import generate_parameters, generate_dh_keypair, compute_shared_secret, serialization
from crypto.aes import aes_encrypt
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 12345

# ===== Load required files =====
with open("../certs/client_cert.pem","rb") as f:
    client_cert = f.read()
with open("../certs/client_key.pem","rb") as f:
    client_priv = load_private_key(f.read())
with open("../certs/ca_cert.pem","rb") as f:
    ca_cert = f.read()

# ===== 1. Connect =====
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.connect((SERVER_HOST, SERVER_PORT))

# ===== 2. Certificate exchange =====
sock.send(client_cert)
server_cert = sock.recv(4096)
verify_cert(server_cert, ca_cert, expected_cn="server.securechat.local")

# ===== 3. DH parameters =====
params_bytes = sock.recv(4096)
dh_parameters = serialization.load_pem_parameters(params_bytes)
sock.send(b"OK")

# ===== 4. DH for auth =====
dh_priv, dh_pub = generate_dh_keypair(dh_parameters)
sock.send(dh_pub)
server_dh_pub = sock.recv(4096)
Ks = compute_shared_secret(dh_priv, server_dh_pub)
K_session = sha256(Ks).digest()[:16]


auth_payload = {
    "action": "login",
    "username": "rohab",
    "password": "rohab123"
}
pt = json.dumps(auth_payload).encode()
ct = aes_encrypt(pt, K_session)
sock.send(ct)
print(sock.recv(4096))

chat_priv, chat_pub = generate_dh_keypair(dh_parameters)
sock.send(chat_pub)
server_chat_pub = sock.recv(4096)
Ks_chat = compute_shared_secret(chat_priv, server_chat_pub)
K_chat = sha256(Ks_chat).digest()[:16]


replay_packet =  {
    "seqno": 1,                     
    "ts": 1763279888833,              
    "ct": "H7mQPzXID0JjFgPu1pRCor6ue517COTvQUhY5ND6E14=",              
    "sig": "DZ+kHaGRungILGenHjx3KVhUkhy08HJXaDdA6UZtGzPvHMmronnKhz1v/hFkKw1ylYH05R3YMuRRXm8rHqXtUd1xcxALr9BcDmY1DJ6od7Uv90wDl3gbWQOJUrvCfeSG98zt3GVqixaqD7yXIImfYyvRNYaJ4hvHqoWV+lycx0aAia0d0Oj6ejBqxcSZ3XI+HTUEIwPnjT6V8BH5vBul5M7zTDYk9XeHphmPjAVQfjGUXomFbbgss6d+7kHHwL+3HX5qZFUNH5L2IA6DTRejaCqs8JrnmcCKVH9XgD+ouHNuHFGUdjrPrSE37+kQyvbHtNn0ByZS01H4fvvVayfjUQ=="              # OLD signature
}

sock.send(json.dumps(replay_packet).encode())
print(sock.recv(4096))     
