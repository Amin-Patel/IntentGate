"""Command-line interface for IntentGate."""

from pathlib import Path

import typer

from intentgate import __version__

app = typer.Typer(
    name="intentgate",
    help="Verify plain-English firewall requirements with Z3 and replay before nftables apply.",
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    """Print package version and exit when `--version` is passed."""
    if value:
        typer.echo(f"intentgate {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show the IntentGate version and exit.",
    ),
) -> None:
    """IntentGate CLI root."""


def _not_implemented() -> None:
    """Print stub message and exit with non-zero status."""
    typer.echo("not implemented yet")
    raise typer.Exit(code=1)


@app.command()
def intent(
    requirement_file: Path = typer.Argument(
        ...,
        help="Path to the plain-English requirement file.",
    ),
) -> None:
    """Parse a plain-English requirement file into structured intent clauses."""
    _ = requirement_file
    _not_implemented()


@app.command()
def generate() -> None:
    """Generate a candidate nftables ruleset from confirmed intent."""
    _not_implemented()


@app.command()
def verify() -> None:
    """Check candidate ruleset syntax and semantic equivalence with Z3."""
    _not_implemented()


@app.command()
def replay() -> None:
    """Replay recorded Zeek conn.log traffic against a candidate ruleset."""
    _not_implemented()


@app.command()
def apply(
    i_understand_this_changes_firewall: bool = typer.Option(
        ...,
        "--i-understand-this-changes-firewall",
        help="Required acknowledgment before modifying live firewall state.",
    ),
) -> None:
    """Apply a verified ruleset with confirmation and automatic rollback."""
    _ = i_understand_this_changes_firewall
    _not_implemented()


@app.command()
def rollback() -> None:
    """Revert to the previous firewall ruleset snapshot."""
    _not_implemented()


@app.command()
def report() -> None:
    """Inspect provenance and verification reports."""
    _not_implemented()
