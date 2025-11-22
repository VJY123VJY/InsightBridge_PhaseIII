import jwt
from jwt import InvalidTokenError
from typing import Dict

def decode_and_verify_jwt(token: str, public_pem_path: str, issuer: str, audience: str) -> Dict:
    """Decode RS256 JWT and enforce exp, iss, aud; returns payload or raises Exception."""
    with open(public_pem_path, 'rb') as f:
        pub = f.read()
    try:
        payload = jwt.decode(token, pub, algorithms=['RS256'], issuer=issuer, audience=audience)
        return payload
    except InvalidTokenError as e:
        raise