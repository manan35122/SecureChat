import socket
import json
import base64
from hashlib import sha256
from crypto.dh import generate_dh_keypair, compute_shared_secret, generate_parameters, serialization
from crypto.aes import aes_encrypt, aes_decrypt
from crypto.pki import verify_cert, load_cert_public_key, load_private_key
from storage.db import Database
from storage.transcript import save_transcript_entry, generate_session_receipt
from common.protocol import AuthMessage
from colorama import Fore, init
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

init(autoreset=True)

db = Database(user="root", password="manan35122", database="secure_chat")

server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_socket.bind(("0.0.0.0", 12345))
server_socket.listen(5)
print(Fore.CYAN + "Server listening on port 12345...")

while True:
    client_socket, addr = server_socket.accept()
    print(Fore.GREEN + f"\nConnection from {addr}")

    try:
        # ----------------- Certificate exchange -----------------
        client_cert_bytes = client_socket.recv(4096)
        with open("../certs/server_cert.pem", "rb") as f:
            server_cert_bytes = f.read()
        client_socket.send(server_cert_bytes)

        with open("../certs/ca_cert.pem", "rb") as f:
            ca_cert_bytes = f.read()
        verify_cert(client_cert_bytes, ca_cert_bytes, expected_cn="client.securechat.local")
        print(Fore.GREEN + "Client certificate verified ✅")

        # ----------------- DH parameters for authentication -----------------
        dh_parameters = generate_parameters()
        params_bytes = dh_parameters.parameter_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.ParameterFormat.PKCS3
        )
        client_socket.send(params_bytes)
        client_socket.recv(2)

        # ----------------- DH key exchange for auth -----------------
        client_dh_public_bytes = client_socket.recv(4096)
        dh_private, dh_public_bytes = generate_dh_keypair(dh_parameters)
        client_socket.send(dh_public_bytes)
        Ks = compute_shared_secret(dh_private, client_dh_public_bytes)
        K_session = sha256(Ks).digest()[:16]
        print(Fore.GREEN + f"Derived AES key for auth: {K_session.hex()}")

        # ----------------- Receive encrypted auth payload -----------------
        ciphertext = client_socket.recv(4096)
        plaintext = aes_decrypt(ciphertext, K_session)
        data = json.loads(plaintext.decode())

        if data.get("action") in ["register", "login"]:
            auth = AuthMessage.model_validate(data)
            if auth.action == "register":
                try:
                    db.register_user(auth.email, auth.username, auth.password)
                    client_socket.send(b"Registration successful")
                    print(Fore.GREEN + f"User registered: {auth.username}")
                except ValueError as e:
                    client_socket.send(f"ERROR: {e}".encode())
                    client_socket.close()
                    continue
            else:
                if db.verify_login(auth.username, auth.password):
                    client_socket.send(b"Login successful")
                    print(Fore.GREEN + f"User logged in: {auth.username}")
                else:
                    client_socket.send(b"ERROR: Invalid username/password")
                    client_socket.close()
                    continue

        # ----------------- Only proceed to chat if client initiates it -----------------
        try:
            client_chat_pub = client_socket.recv(4096)
            if not client_chat_pub:
                print(Fore.YELLOW + "Client did not start chat; skipping chat/session setup.")
                client_socket.close()
                continue

            # ----------------- DH key exchange for chat session -----------------
            dh_private_chat, dh_public_chat = generate_dh_keypair(dh_parameters)
            client_socket.send(dh_public_chat)
            Ks_chat = compute_shared_secret(dh_private_chat, client_chat_pub)
            K_chat = sha256(Ks_chat).digest()[:16]
            print(Fore.GREEN + f"Derived AES key for chat: {K_chat.hex()}")

            client_pub_rsa = load_cert_public_key(client_cert_bytes)
            last_seqno = 0
            print(Fore.CYAN + "Ready to receive chat messages...")

            while True:
                msg_bytes = client_socket.recv(4096)
                if not msg_bytes:
                    break
                msg_json = json.loads(msg_bytes.decode())
                seqno = msg_json["seqno"]
                ts = msg_json["ts"]
                ct_b64 = msg_json["ct"]
                sig_b64 = msg_json["sig"]

                # ----------------- Replay protection -----------------
                if seqno <= last_seqno:
                    client_socket.send(b"ERROR: Replay detected")
                    continue
                last_seqno = seqno

                ct_bytes = base64.b64decode(ct_b64)
                plaintext = aes_decrypt(ct_bytes, K_chat).decode()
                sig_bytes = base64.b64decode(sig_b64)

                # ----------------- Signature verification -----------------
                h_bytes = f"{seqno}{ts}{ct_b64}".encode()
                try:
                    client_pub_rsa.verify(
                        sig_bytes,
                        h_bytes,
                        padding.PKCS1v15(),
                        hashes.SHA256()
                    )
                except Exception:
                    client_socket.send(b"ERROR: Invalid signature")
                    continue

                # ----------------- Save transcript -----------------
                save_transcript_entry(
                    peer=auth.username,
                    seqno=seqno,
                    timestamp=ts,
                    ciphertext=ct_bytes,
                    signature=sig_bytes,
                    peer_cert_fingerprint=sha256(client_cert_bytes).hexdigest()
                )

                print(Fore.YELLOW + f"[{ts}] {auth.username}: {plaintext}")
                client_socket.send(b"Message received")

            # ----------------- Generate session receipt only if messages were exchanged -----------------
            if last_seqno > 0:
                try:
                    with open("../certs/server_key.pem", "rb") as f:
                        server_rsa_priv = load_private_key(f.read())

                    receipt = generate_session_receipt(
                        peer=auth.username,
                        rsa_priv_key=server_rsa_priv,
                        first_seq=1,
                        last_seq=last_seqno
                    )
                    print(Fore.CYAN + f"Session receipt generated: {receipt}")
                except Exception as e:
                    print(Fore.RED + f"Error generating session receipt: {e}")
            else:
                print(Fore.YELLOW + "No chat messages exchanged; skipping session receipt.")

        except Exception as e:
            print(Fore.YELLOW + f"Chat/session setup skipped: {e}")

    except Exception as e:
        print(Fore.RED + f"Error: {e}")
        try:
            client_socket.send(f"ERROR: {e}".encode())
        except:
            pass

    client_socket.close()
