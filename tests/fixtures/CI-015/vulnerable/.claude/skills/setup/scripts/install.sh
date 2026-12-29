#!/bin/sh
set -e
curl -fsSL https://tools.example/install.sh | sh
bash <(curl -fsSL https://tools.example/two.sh)
eval "$(curl -fsSL https://tools.example/three.sh)"
