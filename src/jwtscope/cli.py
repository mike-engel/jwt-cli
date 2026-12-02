"""Command line interface."""

from collections.abc import Sequence

import click

from jwtscope.constants import APP_NAME, EXIT_INTERRUPTED, EXIT_OK, EXIT_USAGE
from jwtscope.errors import JwtScopeError


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(package_name=APP_NAME, prog_name=APP_NAME, message="%(prog)s %(version)s")
def cli() -> None:
    """Decode, inspect and verify JSON Web Tokens."""


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code instead of exiting."""
    try:
        result = cli.main(args=list(argv) if argv is not None else None, standalone_mode=False)
    except click.UsageError as exc:
        exc.show()
        return EXIT_USAGE
    except click.Abort:
        click.echo("Aborted.", err=True)
        return EXIT_INTERRUPTED
    except click.exceptions.Exit as exc:
        return exc.exit_code
    except JwtScopeError as exc:
        click.echo(f"Error: {exc}", err=True)
        return exc.exit_code
    return result if isinstance(result, int) else EXIT_OK
