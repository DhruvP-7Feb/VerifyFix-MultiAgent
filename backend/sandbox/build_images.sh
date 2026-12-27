#!/bin/bash
set -e
cd "$(dirname "$0")"

echo "Building VerifyFix sandbox images (Python + JavaScript)..."
docker build -f py.Dockerfile -t verifyfix-sandbox-py:latest .
docker build -f js.Dockerfile -t verifyfix-sandbox-js:latest .
echo "[SUCCESS] Built verifyfix-sandbox-py:latest and verifyfix-sandbox-js:latest!"
