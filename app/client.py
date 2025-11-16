import socket
import json
import base64
from getpass import getpass
from hashlib import sha256
from time import time
from crypto.dh import generate_dh_keypair, compute_shared_secret, serialization
from crypto.aes import aes_encrypt, aes_decrypt
from crypto.pki import verify_cert, load_private_key, load_cert_public_key
from common.protocol import AuthMessage
from colorama import Fore, init
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from storage.transcript import save_transcript_entry, generate_session_receipt

init(autoreset=True)

def now_ms():
    return int(time() * 1000)

def main():
    print(Fore.CYAN + "=== Secure Chat Client ===")
    host = input("Server IP [127.0.0.1]: ") or "127.0.0.1"
    port = int(input("Server Port [12345]: ") or 12345)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((host, port))
    print(Fore.GREEN + f"Connected to {host}:{port}")

    # ----------------- Certificate exchange -----------------
    with open("../certs/client_cert.pem", "rb") as f:
        client_cert_bytes = f.read()
    sock.send(client_cert_bytes)

    server_cert_bytes = sock.recv(4096)
    with open("../certs/ca_cert.pem", "rb") as f:
        ca_cert_bytes = f.read()
    try:
     verify_cert(server_cert_bytes, ca_cert_bytes, expected_cn="server.securechat.local")
     print(Fore.GREEN + "Server certificate verified ✅")
    except Exception as e:
        print("\n✖ SECURITY ERROR: Invalid or tampered server certificate!")
        print(f"Details: {e}")
        print("Connection terminated.\n")
        sock.close()
        return

    # ----------------- Receive DH parameters -----------------
    params_bytes = sock.recv(4096)
    dh_parameters = serialization.load_pem_parameters(params_bytes)
    sock.send(b"OK")  # confirmation

    # ----------------- DH key exchange for authentication -----------------
    dh_private, dh_public_bytes = generate_dh_keypair(dh_parameters)
    sock.send(dh_public_bytes)
    server_dh_public_bytes = sock.recv(4096)
    Ks = compute_shared_secret(dh_private, server_dh_public_bytes)
    K_session = sha256(Ks).digest()[:16]
    print(Fore.GREEN + f"Derived AES key for auth: {K_session.hex()}")

    # ----------------- Menu -----------------
    print(Fore.CYAN + "\n=== Menu ===")
    print("1. Register")
    print("2. Login")
    choice = input("Choose [1-2]: ").strip()

    if choice == "1":
        action = "register"
        email = input("Email: ").strip()
    elif choice == "2":
        action = "login"
        email = ""
    else:
        print(Fore.RED + "Invalid choice")
        sock.close()
        return

    username = input("Username: ").strip()
    password = getpass("Password: ").strip()

    auth_msg = {"action": action, "username": username, "password": password}
    if action == "register":
        auth_msg["email"] = email

    ciphertext = aes_encrypt(json.dumps(auth_msg).encode(), K_session)
    sock.send(ciphertext)

    response = sock.recv(4096)
    print(Fore.YELLOW + response.decode())
    if not response.decode().startswith("Login successful"):
        sock.close()
        return

    # ----------------- DH key exchange for chat session -----------------
    dh_private_chat, dh_public_bytes_chat = generate_dh_keypair(dh_parameters)
    sock.send(dh_public_bytes_chat)
    server_chat_public_bytes = sock.recv(4096)
    Ks_chat = compute_shared_secret(dh_private_chat, server_chat_public_bytes)
    K_chat = sha256(Ks_chat).digest()[:16]
    print(Fore.GREEN + f"Derived chat AES key: {K_chat.hex()}")

    # Load RSA private key
    with open("../certs/client_key.pem", "rb") as f:
        client_rsa_priv = load_private_key(f.read())

    seqno = 0
    print(Fore.CYAN + "You can now send messages. Type 'exit' to quit.")

    while True:
        msg_text = input(Fore.GREEN + f"{username}: ")
        if msg_text.lower() == "exit":
            break
        seqno += 1
        ts = now_ms()

        # AES encrypt
        ct_bytes = aes_encrypt(msg_text.encode(), K_chat)
        ct_b64 = base64.b64encode(ct_bytes).decode()

        # Compute hash for signature
        h_bytes = f"{seqno}{ts}{ct_b64}".encode()

        # Sign with RSA
        signature = client_rsa_priv.sign(
            h_bytes,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        sig_b64 = base64.b64encode(signature).decode()

        # Save to transcript
        save_transcript_entry(
            peer=username,
            seqno=seqno,
            timestamp=ts,
            ciphertext=ct_bytes,
            signature=signature,
            peer_cert_fingerprint=sha256(client_cert_bytes).hexdigest()
        )

        msg_json = {
            "type": "msg",
            "seqno": seqno,
            "ts": ts,
            "ct": ct_b64,
            "sig": sig_b64
        }

        packet_json = json.dumps(msg_json).encode()
        print("DEBUG PACKET SENT:", packet_json.decode())   # <-- EXACT JSON SENT
        sock.send(packet_json)

        ack = sock.recv(4096)
        print(Fore.YELLOW + ack.decode())

    # ----------------- Generate session receipt -----------------
    receipt = generate_session_receipt(
        peer=username,
        rsa_priv_key=client_rsa_priv,
        first_seq=1,
        last_seq=seqno
    )
    print(Fore.CYAN + f"Session receipt generated: {receipt}")
    sock.close()

if __name__ == "__main__":
    main()
