"""jwtscope: decode, inspect and verify JSON Web Tokens."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("jwtscope")
except PackageNotFoundError:  # pragma: no cover - only when run from an uninstalled tree
    __version__ = "0.0.0"

__all__ = ["__version__"]
