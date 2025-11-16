# app/common/protocol.py
from pydantic import BaseModel, EmailStr
from typing import Optional

# -------------------------------
# Registration & Login Messages
# -------------------------------
class AuthMessage(BaseModel):
    action: str  # "register" or "login"
    username: str
    password: str
    email: Optional[EmailStr] = None  # only for registration

# -------------------------------
# Chat Message
# -------------------------------
class ChatMessage(BaseModel):
    sender: str
    recipient: str  # could be "server" or another username
    timestamp: int  # milliseconds
    content: str    # AES-encrypted message content

# -------------------------------
# Message Receipt (for non-repudiation)
# -------------------------------
class Receipt(BaseModel):
    message_id: str
    sender: str
    recipient: str
    timestamp: int
    status: str  # "delivered" or "read"
