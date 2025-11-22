import json
import time
import base64
from pathlib import Path
from src.utils.crypto_utils import load_public_key, verify_signature, sha256_bytes
from src.utils.jwt_utils import decode_and_verify_jwt
from src.utils.ledger import HashChain
from src.utils.storage import append_json

CONFIG_DIR = Path(__file__).parent / 'config'
PUBKEY = CONFIG_DIR / 'keys' / 'bridge_public.pem'

LOG_ROOT = Path(__file__).parent.parent / 'logs'
SEC_REJ = LOG_ROOT / 'security_rejections.json'
REPLAY_LOG = LOG_ROOT / 'replay_attempts.json'
AUDIT_CHAIN = LOG_ROOT / 'audit_chain.json'
BUFFER_QUARANTINE = LOG_ROOT / 'buffer_quarantine.json'
NONCE_STORE_FILE = LOG_ROOT / 'nonces.json'

class Receiver:
    def __init__(self, issuer='insightbridge', audience='insightbridge'):
        self.public_key = load_public_key(str(PUBKEY))
        self.issuer = issuer
        self.audience = audience
        self.nonces = self._load_nonces()
        self.known = set(self.nonces)
        self.hashchain = HashChain(str(AUDIT_CHAIN))
        if not self.hashchain.validate():
            raise RuntimeError('Hash-chain validation failed on startup')
        self.heartbeat_last_seen = {}

    def _load_nonces(self):
        if NONCE_STORE_FILE.exists():
            try:
                return json.loads(NONCE_STORE_FILE.read_text())
            except Exception:
                return []
        return []

    def _persist_nonces(self):
        NONCE_STORE_FILE.parent.mkdir(parents=True, exist_ok=True)
        NONCE_STORE_FILE.write_text(json.dumps(self.nonces[-1000:]))

    def _reject(self, reason:str, packet: dict):
        entry = {'ts': time.time(), 'reason': reason, 'packet_snippet': str(packet)[:200]}
        append_json(str(SEC_REJ), entry)

    def _log_replay(self, packet: dict):
        entry = {'ts': time.time(), 'packet_nonce': packet.get('nonce')}
        append_json(str(REPLAY_LOG), entry)

    def process_packet(self, raw_packet: dict) -> bool:
        try:
            # 1. Signature verification
            payload_b = base64.b64decode(raw_packet['payload'])
            sig_b = base64.b64decode(raw_packet['signature'])
            
            if not verify_signature(self.public_key, payload_b, sig_b):
                print('❌ Signature verification failed')
                self._reject('invalid_signature', raw_packet)
                return False

            # 2. JWT decoding & role enforcement
            try:
                jwt_payload = decode_and_verify_jwt(raw_packet['jwt'], str(PUBKEY), issuer=self.issuer, audience=self.audience)
            except Exception as e:
                self._reject('invalid_jwt', {'error': str(e)})
                return False
                
            if jwt_payload.get('role') != 'bridge':
                self._reject('invalid_role', {'role': jwt_payload.get('role')})
                return False

            # 3. Nonce replay protection
            nonce = raw_packet.get('nonce')
            if nonce in self.known:
                print(f'⚠️ Replay detected: {nonce}')
                self._log_replay(raw_packet)
                return False
            if not nonce:
                self._reject('missing_nonce', raw_packet)
                return False
                
            self.nonces.append(nonce)
            self.known.add(nonce)
            if len(self.nonces) > 1000:
                removed = self.nonces.pop(0)
                self.known.discard(removed)
            self._persist_nonces()

            # 4. Ledger hash-chain
            payload_hash = sha256_bytes(payload_b)
            self.hashchain.append(payload_hash)

            # 5. Buffer integrity validation
            try:
                pkt_json = json.loads(payload_b.decode())
            except Exception:
                pkt_json = {}

            if pkt_json.get('buffered'):
                expected_f = pkt_json.get('fingerprint')
                recomputed = sha256_bytes(pkt_json.get('data','').encode())
                if recomputed != expected_f:
                    append_json(str(BUFFER_QUARANTINE), {'ts': time.time(), 'packet': raw_packet})
                    return False

            # 6. Heartbeat telemetry
            if pkt_json.get('type') == 'heartbeat':
                node = pkt_json.get('node_id','unknown')
                self.heartbeat_last_seen[node] = time.time()
                print(f"💓 Heartbeat received from {node}")

            return True
            
        except Exception as e:
            self._reject('processing_error', {'error': str(e)})
            return False

if __name__ == '__main__':
    r = Receiver()
    ex = Path(__file__).parent.parent / 'examples' / 'sample_packet.json'
    if ex.exists():
        try:
            pkt = json.loads(ex.read_text())
            print('Processing Packet:', r.process_packet(pkt))
        except json.JSONDecodeError:
            print("Invalid JSON in example file")
    else:
        print('No example packet found.')   