import os
import json
import sys
import shutil

# 1. Clean up logs to avoid confusion
log_dir = "logs"
if os.path.exists(log_dir):
    for filename in os.listdir(log_dir):
        file_path = os.path.join(log_dir, filename)
        try:
            # Reset logs to empty arrays
            if filename.endswith(".json"):
                with open(file_path, 'w') as f:
                    json.dump([], f)
        except Exception:
            pass
print("🧹 Logs cleared.")

# 2. Generate a FRESH packet
print("⚙️ Generating new signed packet...")
try:
    # Import sender from src
    sys.path.append(os.getcwd())
    from src.sender import make_packet
    
    packet = make_packet({
        'type': 'heartbeat',
        'node_id': 'bridge-1', 
        'build_id': 'v2.0'
    })
    
    # Write to file
    with open("examples/sample_packet.json", "w") as f:
        json.dump(packet, f, indent=2)
        
except ImportError:
    print("❌ Error: Run this from the InsightBridge_PhaseIII folder.")
    sys.exit(1)

# 3. Run Receiver
print("🚀 Sending packet to Receiver...")
os.system("python -m src.receiver")