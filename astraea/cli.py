"""Command-line interface.

Defensive use only. Astraea reads scanner reports on disk. It does not call a model
unless you pass --explain, and it redacts secrets before that call.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from astraea import __version__
from astraea.models import parse_severity
from astraea.report import render
from astraea.run import AstraeaError, triage_paths

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help=(
        "Weigh every finding. Keep the ones that matter.\n\n"
        "Defensive use only. Astraea triages SARIF, Gitleaks, Semgrep, and npm audit "
        "output on this machine. The model step is off unless you pass --explain."
    ),
)


def _emit(rendered: str, output_format: str) -> None:
    """Color severity labels on a terminal. Pipes and files stay plain text."""
    if output_format != "pretty" or not sys.stdout.isatty():
        typer.echo(rendered, nl=False)
        return
    console = Console()
    styles = {
        "CRITICAL": "bold red",
        "HIGH": "bold yellow",
        "MEDIUM": "cyan",
        "LOW": "dim",
        "INFO": "dim",
        "WARN": "bold yellow",
    }
    lines = rendered.splitlines()
    for index, line in enumerate(lines):
        style = None
        for prefix, candidate in styles.items():
            if line.startswith(prefix):
                style = candidate
                break
        console.print(
            line,
            style=style,
            highlight=False,
            markup=False,
            end="\n" if index < len(lines) - 1 or rendered.endswith("\n") else "",
        )


def _version(value: bool) -> None:
    if value:
        typer.echo(f"astraea {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", "-V", callback=_version, is_eager=True, help="Show the version and exit."),
    ] = False,
) -> None:
    """Astraea triages scanner output locally."""


@app.command()
def triage(
    paths: Annotated[
        list[Path] | None,
        typer.Argument(help="Scanner reports or a directory of them. Defaults to the current directory."),
    ] = None,
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="pretty, json, markdown, or sarif."),
    ] = "pretty",
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write the selected format to this file as well as stdout."),
    ] = None,
    fail_on: Annotated[
        str,
        typer.Option(
            "--fail-on",
            help="Exit 2 at this post-triage severity or above: critical, high, medium, low, info, none.",
        ),
    ] = "high",
    no_write: Annotated[
        bool,
        typer.Option("--no-write", help="Do not write astraea-report.md and astraea.sarif."),
    ] = False,
    sarif: Annotated[
        Path | None,
        typer.Option("--sarif", help="Also write a SARIF report to this path."),
    ] = None,
    markdown: Annotated[
        Path | None,
        typer.Option("--markdown", help="Also write a Markdown report to this path."),
    ] = None,
    explain: Annotated[
        bool,
        typer.Option(
            "--explain",
            help="Ask an OpenAI-compatible model to explain findings. Off by default. Needs a key or a local endpoint.",
        ),
    ] = False,
    base_url: Annotated[
        str | None,
        typer.Option("--base-url", help="OpenAI-compatible base URL. Overrides ASTRAEA_BASE_URL."),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option("--model", help="Model name. Overrides ASTRAEA_MODEL. Default: gpt-4o-mini."),
    ] = None,
) -> None:
    """Dedupe, rank, and explain scanner findings."""
    try:
        parse_severity(fail_on)
        report = triage_paths(
            paths,
            fail_on=fail_on,
            explain=explain,
            base_url=base_url,
            model=model,
        )
        rendered = render(report, output_format)
    except (AstraeaError, ValueError) as exc:
        typer.echo(f"astraea: {exc}", err=True)
        raise typer.Exit(code=1) from exc
    _emit(rendered, output_format)
    if out is not None:
        out.write_text(rendered, encoding="utf-8")
    if markdown is not None:
        markdown.write_text(render(report, "markdown"), encoding="utf-8")
    if sarif is not None:
        sarif.write_text(render(report, "sarif"), encoding="utf-8")
    if not no_write and output_format == "pretty" and out is None and markdown is None and sarif is None:
        Path("astraea-report.md").write_text(render(report, "markdown"), encoding="utf-8")
        Path("astraea.sarif").write_text(render(report, "sarif"), encoding="utf-8")
        typer.echo("Wrote astraea-report.md    astraea.sarif", err=True)
    if report.failed:
        raise typer.Exit(code=2)
