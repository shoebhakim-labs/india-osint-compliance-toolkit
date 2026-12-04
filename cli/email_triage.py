#!/usr/bin/env python3
"""Email header triage, or a domain check with --domain. Same as: python -m indiakit email|domain ..."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from indiakit.cli import main  # noqa: E402
args = sys.argv[1:]
if args and args[0] == "--domain":
    sys.exit(main(["domain"] + args[1:]))
sys.exit(main(["email"] + args))
