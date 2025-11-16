# app/storage/transcript.py
import json
import os
import base64
from pathlib import Path
from hashlib import sha256

# Directory for transcript logs
TRANSCRIPT_DIR = Path(__file__).parent.parent.parent / "transcripts"
TRANSCRIPT_DIR.mkdir(parents=True, exist_ok=True)

# -------------------------------
# Save chat message to transcript
# -------------------------------
def save_message(chat_msg: dict):
    """
    Save a single chat message to the sender's transcript file.
    Each line is a JSON string of a ChatMessage.
    """
    sender = chat_msg.get("sender", "unknown")
    transcript_file = TRANSCRIPT_DIR / f"{sender}_transcript.txt"
    
    with open(transcript_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(chat_msg) + "\n")


def save_transcript_entry(peer: str, seqno: int, timestamp: int, ciphertext: bytes, signature: bytes, peer_cert_fingerprint: str):
    """
    Save one chat message in append-only transcript file with encryption and signature.
    """
    transcript_file = TRANSCRIPT_DIR / f"{peer}_transcript.txt"
    line = json.dumps({
        "seqno": seqno,
        "timestamp": timestamp,
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "sig": base64.b64encode(signature).decode(),
        "peer_cert_fingerprint": peer_cert_fingerprint
    })
    with open(transcript_file, "a", encoding="utf-8") as f:
        f.write(line + "\n")


# -------------------------------
# Read transcript
# -------------------------------
def read_transcript(username: str):
    """
    Read the transcript of a user.
    Returns a list of chat messages as dicts.
    """
    transcript_file = TRANSCRIPT_DIR / f"{username}_transcript.txt"
    if not transcript_file.exists():
        return []
    
    messages = []
    with open(transcript_file, "r", encoding="utf-8") as f:
        for line in f:
            try:
                messages.append(json.loads(line.strip()))
            except json.JSONDecodeError:
                continue
    return messages


# -------------------------------
# Compute transcript hash
# -------------------------------
def compute_transcript_hash(peer: str) -> bytes:
    """
    Compute SHA256 hash of concatenated transcript lines.
    """
    transcript_file = TRANSCRIPT_DIR / f"{peer}_transcript.txt"
    if not transcript_file.exists():
        return b""
    with open(transcript_file, "r", encoding="utf-8") as f:
        all_lines = f.read()
    return sha256(all_lines.encode()).digest()


# -------------------------------
# Generate session receipt
# -------------------------------
def generate_session_receipt(peer: str, rsa_priv_key, first_seq: int, last_seq: int) -> dict:
    """
    Create a signed session receipt JSON.
    Stores the receipt locally as well.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    import base64

    transcript_hash = compute_transcript_hash(peer)
    signature = rsa_priv_key.sign(
        transcript_hash,
        padding.PKCS1v15(),
        hashes.SHA256()
    )

    receipt = {
        "type": "receipt",
        "peer": peer,
        "first_seq": first_seq,
        "last_seq": last_seq,
        "transcript_sha256": transcript_hash.hex(),
        "sig": base64.b64encode(signature).decode()
    }

    # Save receipt locally
    receipt_file = TRANSCRIPT_DIR / f"{peer}_session_receipt.json"
    with open(receipt_file, "w", encoding="utf-8") as f:
        json.dump(receipt, f, indent=2)

    return receipt
