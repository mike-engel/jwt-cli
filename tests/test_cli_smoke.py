from importlib.metadata import version

from click.testing import CliRunner

from jwtscope.cli import cli, main
from jwtscope.constants import EXIT_USAGE


def test_version_reports_package_version() -> None:
    result = CliRunner().invoke(cli, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"jwtscope {version('jwtscope')}"


def test_unknown_option_returns_usage_exit_code() -> None:
    assert main(["--no-such-option"]) == EXIT_USAGE
