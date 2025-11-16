
import os
from hashlib import sha256
import mysql.connector

class Database:
    def __init__(self, user, password, database, host="localhost"):
        """
        Connect to MySQL database
        """
        self.conn = mysql.connector.connect(
            user=user,
            password=password,
            host=host,
            database=database
        )
        self.cursor = self.conn.cursor()
        self._create_users_table()

    def _create_users_table(self):
        """
        Create users table if it doesn't exist
        """
        self.cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            email VARCHAR(255) NOT NULL,
            username VARCHAR(50) NOT NULL UNIQUE,
            salt VARBINARY(16) NOT NULL,
            pwd_hash CHAR(64) NOT NULL,
            PRIMARY KEY (username)
        )
        """)
        self.conn.commit()

    def register_user(self, email: str, username: str, password: str):
        """
        Register a new user securely with salted SHA256 password
        """
        self.cursor.execute(
            "SELECT username FROM users WHERE username=%s OR email=%s",
            (username, email)
        )
        if self.cursor.fetchone():
            raise ValueError("Username or email already exists")


        salt = os.urandom(16)


        pwd_hash = sha256(salt + password.encode()).hexdigest()
        self.cursor.execute(
            "INSERT INTO users (email, username, salt, pwd_hash) VALUES (%s, %s, %s, %s)",
            (email, username, salt, pwd_hash)
        )
        self.conn.commit()

    def verify_login(self, username: str, password: str) -> bool:
        """
        Verify login credentials
        """
        self.cursor.execute(
            "SELECT salt, pwd_hash FROM users WHERE username=%s",
            (username,)
        )
        result = self.cursor.fetchone()
        if not result:
            return False  

        salt, stored_hash = result
        computed_hash = sha256(salt + password.encode()).hexdigest()

        return computed_hash == stored_hash
