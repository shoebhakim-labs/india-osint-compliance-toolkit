#!/usr/bin/env python3
"""Indian OSINT search queries. Same as: python -m indiakit dorks ..."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from indiakit.cli import main  # noqa: E402
sys.exit(main(["dorks"] + sys.argv[1:]))
