"""Smoke tests for the IntentGate CLI."""

import pytest
from typer.testing import CliRunner

from intentgate.cli import app

runner = CliRunner()

SUBCOMMANDS = [
    "intent",
    "generate",
    "verify",
    "replay",
    "apply",
    "rollback",
    "report",
]


def test_root_help_exits_zero() -> None:
    """`intentgate --help` exits with code 0."""
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0


@pytest.mark.parametrize("command", SUBCOMMANDS)
def test_subcommand_help_exits_zero(command: str) -> None:
    """Each subcommand's `--help` exits with code 0."""
    result = runner.invoke(app, [command, "--help"])
    assert result.exit_code == 0
