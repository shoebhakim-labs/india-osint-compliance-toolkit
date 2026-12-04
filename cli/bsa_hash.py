#!/usr/bin/env python3
"""BSA s.63(4) hash and Part A + Part B certificate. Same as: python -m indiakit hash ..."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from indiakit.cli import main  # noqa: E402
sys.exit(main(["hash"] + sys.argv[1:]))
