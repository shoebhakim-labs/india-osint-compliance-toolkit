#!/usr/bin/env python3
"""Indian statutory deadline in IST. Same as: python -m indiakit deadline ..."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from indiakit.cli import main  # noqa: E402
sys.exit(main(["deadline"] + sys.argv[1:]))
