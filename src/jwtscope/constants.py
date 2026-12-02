"""Fixed identifiers shared across the package."""

from typing import Final

APP_NAME: Final = "jwtscope"

EXIT_OK: Final = 0
EXIT_BAD_TOKEN: Final = 1
EXIT_USAGE: Final = 2
EXIT_VERIFY_FAILED: Final = 3
EXIT_INPUT_ERROR: Final = 4
EXIT_INTERRUPTED: Final = 130

ENV_CONFIG_PATH: Final = "JWTSCOPE_CONFIG"
