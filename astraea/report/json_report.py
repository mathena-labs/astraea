"""JSON report for scripts."""

from __future__ import annotations

import json

from astraea.models import Report


def render_json(report: Report) -> str:
    payload = report.model_dump(mode="json")
    return json.dumps(payload, indent=2) + "\n"
