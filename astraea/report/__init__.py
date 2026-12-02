"""Render a report. Every format is scrubbed before it is returned."""

from __future__ import annotations

from astraea.models import Report
from astraea.redact import redact_text
from astraea.report.json_report import render_json
from astraea.report.markdown import render_markdown
from astraea.report.pretty import render_pretty
from astraea.report.sarif import render_sarif

_FORMATS = {
    "pretty": render_pretty,
    "json": render_json,
    "markdown": render_markdown,
    "sarif": render_sarif,
}


def render(report: Report, output_format: str) -> str:
    try:
        renderer = _FORMATS[output_format]
    except KeyError as exc:
        allowed = ", ".join(_FORMATS)
        raise ValueError(f"unknown format {output_format!r}; expected one of: {allowed}") from exc
    return redact_text(renderer(report), report.vault)


__all__ = ["render", "render_json", "render_markdown", "render_pretty", "render_sarif"]
