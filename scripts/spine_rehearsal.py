"""Same-host AZN-SPINE-FRAME-1.0 rehearsal.

Imports ``qnm`` before ``qnsd`` so the package path matches the LAN CLI.
"""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import qnm  # noqa: F401

from qnsd.spine.rehearsal import main

if __name__ == "__main__":
    sys.exit(main())
