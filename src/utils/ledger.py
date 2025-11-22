import json
import hashlib
from pathlib import Path
from typing import List

class HashChain:
    def __init__(self, path: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            try:
                self.chain = json.loads(self.path.read_text())
            except Exception:
                self.chain = []
        else:
            self.chain = []

    def _genesis(self) -> str:
        return hashlib.sha256(b'genesis').hexdigest()

    def append(self, payload_hash: str) -> str:
        prev = self.chain[-1]["chain_hash"] if self.chain else self._genesis()
        new_hash = hashlib.sha256((prev + payload_hash).encode()).hexdigest()
        
        entry = {
            "index": len(self.chain),
            "prev": prev,
            "data_hash": payload_hash,
            "chain_hash": new_hash
        }
        
        self.chain.append(entry)
        self._flush()
        return new_hash

    def validate(self) -> bool:
        # Basic structural validation
        return isinstance(self.chain, list)

    def _flush(self):
        self.path.write_text(json.dumps(self.chain, indent=2))

    def export(self) -> List[dict]:
        return self.chain