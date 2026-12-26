"""Module entry point for python -m remmap_schema_audit."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
