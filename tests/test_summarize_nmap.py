#!/usr/bin/env python3
from pathlib import Path
import subprocess
import sys


root = Path(__file__).resolve().parents[1]
result = subprocess.run(
    [
        sys.executable,
        str(root / "scripts" / "summarize-nmap.py"),
        str(root / "tests" / "fixtures" / "nmap-sample.xml"),
    ],
    check=True,
    capture_output=True,
    text=True,
)

assert "127.0.0.1" in result.stdout
assert "443/tcp" in result.stdout
assert "`ssl-cert`" in result.stdout
assert "Subject: commonName=localhost" in result.stdout
assert "`tls-alpn`" in result.stdout

