#!/usr/bin/env python3
"""Root CLI entrypoint delegating to mathguard.main."""

import os
import sys

# Ensure mathguard directory is in python search path
root_dir = os.path.dirname(os.path.abspath(__file__))
mathguard_dir = os.path.join(root_dir, "mathguard")
if mathguard_dir not in sys.path:
    sys.path.insert(0, mathguard_dir)

from mathguard.main import main

if __name__ == "__main__":
    main()
