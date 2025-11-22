#!/usr/bin/env bash
set -e

echo "🚀 Starting InsightBridge Deployment..."
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Ensure directories exist
mkdir -p src/config/keys
mkdir -p logs
mkdir -p examples

# Initialize empty logs if they don't exist
echo "[]" > logs/security_rejections.json
echo "[]" > logs/replay_attempts.json
echo "[]" > logs/audit_chain.json
echo "[]" > logs/buffer_quarantine.json

# Generate keys if missing
if [ ! -f src/config/keys/bridge_private.pem ]; then
    echo "🔑 Generating fresh RSA keys..."
    python3 generate_keys.py
fi

echo "✅ Deployed successfully. Activate venv with: source .venv/bin/activate"