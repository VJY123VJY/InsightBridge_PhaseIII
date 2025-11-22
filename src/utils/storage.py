import json
from pathlib import Path
from typing import Dict

def append_json(path: str, entry: Dict):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    arr = []
    if p.exists():
        try:
            arr = json.loads(p.read_text())
        except Exception:
            arr = []
    arr.append(entry)
    p.write_text(json.dumps(arr, indent=2))