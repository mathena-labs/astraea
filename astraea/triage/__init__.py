"""Dedupe, classify, explain, and rank. No network."""

from astraea.triage.dedupe import dedupe
from astraea.triage.explain import explain_finding
from astraea.triage.heuristics import classify
from astraea.triage.rank import rank_findings

__all__ = ["classify", "dedupe", "explain_finding", "rank_findings"]
