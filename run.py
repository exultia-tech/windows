#!/usr/bin/env python3
"""
Exultia Standalone Compiled Binary Entrypoint.
"""
import os
import sys

try:
    os.umask(0o077)
    _meipass = getattr(sys, "_MEIPASS", None)
    if _meipass and os.name != "nt":
        os.chmod(_meipass, 0o700)
except Exception:
    pass

# Ensure package is on sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from exultia_cli.main import cli_entry

if __name__ == "__main__":
    cli_entry()

