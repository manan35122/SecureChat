import socket
import threading

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 12345
PROXY_PORT = 9999

tampered_once = False  # only tamper the certificate once


def forward(src, dst, tamper=False):
    global tampered_once

    while True:
        data = src.recv(4096)
        if not data:
            break

        # Tamper only server → client direction on first packet
        if tamper and not tampered_once:
            print("\n[Original certificate chunk]", data[:80], "...\n")

            tampered = bytearray(data)
            if len(tampered) > 20:
                tampered[20] ^= 0x01   # flip a bit

            print("[Tampered certificate chunk]", tampered[:80], "...\n")

            data = bytes(tampered)
            tampered_once = True

        dst.sendall(data)


def main():
    print(f"[+] Tamper proxy running on 127.0.0.1:{PROXY_PORT}")

    proxy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy.bind(("127.0.0.1", PROXY_PORT))
    proxy.listen(1)

    client_sock, _ = proxy.accept()
    print("[+] Client connected")

    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.connect((SERVER_HOST, SERVER_PORT))
    print("[+] Connected to real server\n")

    # Thread: client → server (no tamper)
    threading.Thread(target=forward, args=(client_sock, server_sock, False)).start()

    # Thread: server → client (do tamper)
    threading.Thread(target=forward, args=(server_sock, client_sock, True)).start()


if __name__ == "__main__":
    main()
