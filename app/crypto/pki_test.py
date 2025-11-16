

from pki import verify_cert

ca_cert_path = "../../certs/ca_cert.pem"
client_cert_path = "../../certs/client_cert.pem"
server_cert_path = "../../certs/server_cert.pem"
fake_cert_path = "../../certs/fake_cert.pem"  

with open(ca_cert_path, "rb") as f:
    ca_cert_bytes = f.read()

with open(client_cert_path, "rb") as f:
    client_cert_bytes = f.read()

with open(server_cert_path, "rb") as f:
    server_cert_bytes = f.read()

with open(fake_cert_path, "rb") as f:
    fake_cert_bytes = f.read()


def test_valid_cert():
    print("=== Valid Certificate Test ===")
    try:
        verify_cert(client_cert_bytes, ca_cert_bytes, expected_cn="client.securechat.local")
        print("Client certificate verification PASSED")
    except Exception as e:
        print("Client certificate verification FAILED:", e)

def test_invalid_cn():
    print("\n=== Invalid CN Test ===")
    try:

        verify_cert(client_cert_bytes, ca_cert_bytes, expected_cn="server")
    except Exception as e:
        print("Invalid CN test PASSED (error raised):", e)

def test_invalid_signature():
    print("\n=== Invalid Signature Test ===")
    try:
        verify_cert(fake_cert_bytes, ca_cert_bytes, expected_cn="client.securechat.local")
    except Exception as e:
        print("Invalid signature test PASSED (error raised):", e)

if __name__ == "__main__":
    test_valid_cert()
    test_invalid_cn()
    test_invalid_signature()
