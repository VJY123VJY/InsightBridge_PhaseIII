import hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.serialization import load_pem_private_key

def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

def load_public_key(pem_path: str):
    with open(pem_path, 'rb') as f:
        return load_pem_public_key(f.read())

def load_private_key(pem_path: str):
    with open(pem_path, 'rb') as f:
        return load_pem_private_key(f.read(), password=None)

def verify_signature(public_key, message: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(
            signature,
            message,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

def sign_message(private_key, message: bytes) -> bytes:
    return private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())