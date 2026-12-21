#!/usr/bin/env python3
"""Compatibility launcher: starts the JavaScript bot with Node.js."""

import os
import shutil
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
NODE = shutil.which("node")

if NODE is None:
    raise SystemExit("Node.js 22.13+ is required. Install Node.js, then run `npm install`.")

version = subprocess.run([NODE, "--version"], check=True, capture_output=True, text=True).stdout.strip()
parts = tuple(int(part) for part in version.lstrip("v").split(".")[:2])
if parts < (22, 13):
    raise SystemExit(f"Node.js 22.13+ is required; found {version}.")

os.execv(NODE, [NODE, str(ROOT / "index.js"), *sys.argv[1:]])
