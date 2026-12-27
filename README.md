# SecureChat

SecureChat is a secure, end-to-end encrypted chat application built with Python. It implements certificate-based authentication, Diffie-Hellman key exchange, AES encryption for message confidentiality, and session receipts for message integrity. The system includes protection against replay attacks and message tampering.

---

## Features

1. **User Authentication**
   - Registration and login with MySQL database
   - Certificate-based authentication (PKI)
   
2. **Secure Communication**
   - Diffie-Hellman key exchange to establish session keys
   - AES encryption for chat messages
   - RSA signatures for message integrity

3. **Security Protections**
   - Replay attack detection
   - Message tampering detection
   - Session receipts to verify all messages in a session

4. **Logging & Transcripts**
   - All chat messages are logged to transcripts
   - Session receipts generated after chat completion

5. **Testing**
   - Scripts for replay attacks and tampering testing

---

## Project Structure

```
SecureChat/
│
├─ app/
│  ├─ server.py           # Main server file
│  ├─ replay_attack.py    # Replay attack testing script
│  ├─ tamper.py           # Message tampering testing script
│
├─ crypto/
│  ├─ aes.py              # AES encryption/decryption
│  ├─ dh.py               # Diffie-Hellman key exchange
│  └─ pki.py              # Certificate verification and RSA functions
│
├─ storage/
│  ├─ db.py               # Database (MySQL) handling
│  └─ transcript.py       # Transcript saving and session receipt
│
├─ common/
│  └─ protocol.py         # Authentication message protocol
│
├─ certs/                 # Certificates and keys (do NOT push to GitHub)
│  ├─ server_cert.pem
│  ├─ server_key.pem
│  └─ ca_cert.pem
│
├─ .venv/                 # Virtual environment (ignored in Git)
├─ .gitignore
└─ README.md
```

---

## Installation

1. Clone the repository:
```bash
git clone https://github.com/manan35122/SecureChat.git
cd SecureChat
```

2. Create and activate a virtual environment:
```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS/Linux
source .venv/bin/activate
```

3. Install dependencies:
```bash
pip install -r requirements.txt
```

4. Setup MySQL database:
```sql
CREATE DATABASE secure_chat;
CREATE USER 'root'@'localhost' IDENTIFIED BY '<your-password>';
GRANT ALL PRIVILEGES ON secure_chat.* TO 'root'@'localhost';
```

---

## Usage

1. **Run the server**:
```bash
cd app
python server.py
```

2. **Run testing scripts** (optional):
```bash
python replay_attack.py
python tamper.py
```

3. **Connect clients** using a client application (not included here) that follows the SecureChat protocol.

---

## Security Notes

- All certificates (`*.pem`) and keys (`*.key`) are excluded from GitHub using `.gitignore`.
- Session receipts are only generated after actual chat messages are exchanged, not during registration/login.
- The server checks for replay attacks by validating sequence numbers.
- All messages are signed and verified using RSA to prevent tampering.

---

## Contributions

- Use `git pull` and `git push` to contribute.
- Create meaningful commits, for example:
  - `Add registration and login functionality with database`
  - `Implement DH key exchange for chat session`
  - `Add AES encryption and replay protection`
  - `Generate session receipts after chat completion`

---

## License

This project is licensed under the MIT License. See `LICENSE` for details.

---

## References

- [Python Cryptography Documentation](https://cryptography.io/en/latest/)
- [Diffie-Hellman Key Exchange](https://en.wikipedia.org/wiki/Diffie%E2%80%93Hellman_key_exchange)
- [AES Encryption](https://en.wikipedia.org/wiki/Advanced_Encryption_Standard)
- [RSA Signatures](https://en.wikipedia.org/wiki/RSA_(cryptosystem))
