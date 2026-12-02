"""Exception types. Each carries the process exit code it maps to."""

from jwtscope.constants import EXIT_BAD_TOKEN, EXIT_INPUT_ERROR, EXIT_VERIFY_FAILED


class JwtScopeError(Exception):
    """Base class for every error this package reports to the user."""

    exit_code: int = EXIT_INPUT_ERROR


class TokenFormatError(JwtScopeError):
    """The input is not a decodable token."""

    exit_code = EXIT_BAD_TOKEN


class VerificationError(JwtScopeError):
    """The token was decoded but failed verification."""

    exit_code = EXIT_VERIFY_FAILED


class KeyMaterialError(JwtScopeError):
    """A key, secret or key set could not be loaded or used."""


class ConfigError(JwtScopeError):
    """The configuration is missing, malformed or invalid."""


class TokenInputError(JwtScopeError):
    """No token could be read from the selected source."""
