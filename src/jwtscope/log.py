"""Logging helpers. Diagnostics always go to standard error."""

import logging
import sys

from jwtscope.constants import APP_NAME

_HANDLER_NAME = f"{APP_NAME}-stderr"


def get_logger(name: str) -> logging.Logger:
    """Return a child of the package logger."""
    return logging.getLogger(f"{APP_NAME}.{name}")


def configure_logging(level: str) -> None:
    """Attach a single standard error handler to the package logger at ``level``."""
    root = logging.getLogger(APP_NAME)
    root.setLevel(level.upper())
    if not any(h.get_name() == _HANDLER_NAME for h in root.handlers):
        handler = logging.StreamHandler(sys.stderr)
        handler.set_name(_HANDLER_NAME)
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        root.addHandler(handler)
