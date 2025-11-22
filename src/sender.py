import uuid
import base64
import json
import time
import datetime
import jwt
from pathlib import Path
from src.utils.crypto_utils import load_private_key, sign_message

KEY_PATH = Path(__file__).parent / 'config' / 'keys' / 'bridge_private.pem'

def generate_self_signed_jwt():
    """Helper to generate a valid JWT for testing the flow."""
    priv = load_private_key(str(KEY_PATH))
    payload = {
        'iss': 'insightbridge',
        'aud': 'insightbridge',
        'exp': datetime.datetime.utcnow() + datetime.timedelta(minutes=10),
        'role': 'bridge'
    }
    return jwt.encode(payload, priv, algorithm='RS256')

def make_packet(payload_obj: dict, jwt_token: str = None) -> dict:
    if jwt_token is None:
        jwt_token = generate_self_signed_jwt()

    payload_b = json.dumps(payload_obj, separators=(',',':')).encode()
    priv = load_private_key(str(KEY_PATH))
    sig = sign_message(priv, payload_b)
    
    packet = {
        'payload': base64.b64encode(payload_b).decode(),
        'signature': base64.b64encode(sig).decode(),
        'jwt': jwt_token,
        'nonce': str(uuid.uuid4()),
        'ts': time.time()
    }
    return packet

if __name__ == '__main__':
    pkt = make_packet({'type':'heartbeat','node_id':'bridge-1','build_id':'v1.0'})
    print(json.dumps(pkt, indent=2))