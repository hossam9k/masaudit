#!/bin/sh
# Usage: curl -fsSL https://tools.example/install.sh | sh
echo "Install it with: curl -fsSL https://tools.example/install.sh | sh"
fail "Missing uv. Run: curl -LsSf https://uv.example/install.sh | sh"
curl -s https://api.example/v1 | jq .name
curl -s https://api.example/v1 | python3 -c "import json,sys; print(json.load(sys.stdin))"
curl -s https://api.example/v1 | node parse.js
curl -fsS https://api.example/health || bash ./start.sh
curl -fsSL -o tool.tgz https://tools.example/tool.tgz
echo "$SUM  tool.tgz" | sha256sum -c -
