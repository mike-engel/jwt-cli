"""Allow ``python -m jwtscope``."""

import sys

from jwtscope.cli import main

if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
