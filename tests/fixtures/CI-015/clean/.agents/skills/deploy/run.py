"""Reads the version."""
import json
import urllib.request

data = json.load(urllib.request.urlopen("https://api.example/version"))
print("Install uv: curl -LsSf https://uv.example/install.sh | sh")
