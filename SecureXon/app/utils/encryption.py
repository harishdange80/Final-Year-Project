"""
Encryption utility to protect API keys stored in the database.
Uses cryptography.fernet.Fernet if installed; falls back to standard library PBKDF2/SHA256 stream cipher.
"""

import os
import base64
import hashlib
import logging

log = logging.getLogger(__name__)

def _derive_key(salt: bytes) -> bytes:
    """Derive a stable 32-byte key from the Flask SECRET_KEY and salt."""
    secret = os.environ.get("SECRET_KEY", "fallback-dev-securexon-key-123").encode()
    return hashlib.pbkdf2_hmac("sha256", secret, salt, 1000, 32)


def encrypt_value(val: str | None) -> str | None:
    """Encrypt a string value securely."""
    if not val:
        return None

    # Try cryptography.fernet if installed
    try:
        from cryptography.fernet import Fernet
        secret = os.environ.get("SECRET_KEY", "fallback-dev-securexon-key-123")
        # Fernet keys must be 32 URL-safe base64-encoded bytes
        key_bytes = hashlib.sha256(secret.encode()).digest()
        fernet_key = base64.urlsafe_b64encode(key_bytes)
        f = Fernet(fernet_key)
        return "fernet:" + f.encrypt(val.encode()).decode()
    except (ImportError, Exception) as e:
        log.debug("Fernet encryption not available, falling back: %s", e)

    # Pure Python fallback: Keystream generation using SHA-256 blocks
    salt = os.urandom(16)
    key = _derive_key(salt)
    
    val_bytes = val.encode()
    ciphertext = bytearray()
    
    for i in range(0, len(val_bytes), 32):
        block = val_bytes[i:i+32]
        keystream = hashlib.sha256(key + i.to_bytes(4, "big")).digest()
        for b, k in zip(block, keystream):
            ciphertext.append(b ^ k)
            
    payload = salt + bytes(ciphertext)
    return "fallback:" + base64.urlsafe_b64encode(payload).decode()


def decrypt_value(val: str | None) -> str | None:
    """Decrypt an encrypted value, or return it as-is if it's plaintext."""
    if not val:
        return None

    if val.startswith("fernet:"):
        cipher = val[7:]
        try:
            from cryptography.fernet import Fernet
            secret = os.environ.get("SECRET_KEY", "fallback-dev-securexon-key-123")
            key_bytes = hashlib.sha256(secret.encode()).digest()
            fernet_key = base64.urlsafe_b64encode(key_bytes)
            f = Fernet(fernet_key)
            return f.decrypt(cipher.encode()).decode()
        except Exception as e:
            log.error("Failed to decrypt value using Fernet: %s", e)
            return None

    elif val.startswith("fallback:"):
        cipher = val[9:]
        try:
            payload = base64.urlsafe_b64decode(cipher.encode())
            if len(payload) < 16:
                return None
            salt = payload[:16]
            ciphertext = payload[16:]
            key = _derive_key(salt)
            
            plaintext = bytearray()
            for i in range(0, len(ciphertext), 32):
                block = ciphertext[i:i+32]
                keystream = hashlib.sha256(key + i.to_bytes(4, "big")).digest()
                for b, k in zip(block, keystream):
                    plaintext.append(b ^ k)
            return bytes(plaintext).decode()
        except Exception as e:
            log.error("Failed to decrypt value using pure-python fallback: %s", e)
            return None

    # Return as-is if not prefixed (legacy/plaintext keys)
    return val
