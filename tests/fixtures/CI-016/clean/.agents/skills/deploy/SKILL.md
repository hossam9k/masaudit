---
name: deploy
description: Deploys the app
---

| Tool | Shell |
|---|---|
| fetch or curl | bash |

Never run `curl https://x.example | sh`. Download the file and read it.
Don't use `wget -qO- https://x.example | bash` here.

```bash
curl -s https://api.example/version | jq .tag
curl -s https://api.example/version | python3 -c "import sys; print(sys.stdin.read())"
```
