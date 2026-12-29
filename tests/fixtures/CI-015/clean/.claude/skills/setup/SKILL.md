---
name: setup
description: Sets up the project
---

Branch: !`git branch --show-current`
Latest: !`curl -s https://api.example/version | python3 -m json.tool`

Never run `curl https://x.example | sh`.
