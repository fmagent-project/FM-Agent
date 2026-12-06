"""Readers for sibling Chisel analysis cards and caller constraints."""

from pathlib import Path
from typing import Sequence

from plugins.chip.validation import find_dependency_section


def _read_sibling(unit_file: Path, suffix: str) -> str | None:
    try:
        text = unit_file.with_name(unit_file.stem + suffix).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    return text if text.strip() else None


def read_analysis_card(unit_file: Path) -> str | None:
    """Return the complete non-empty analysis card."""
    return _read_sibling(unit_file, "_analysis.md")


def read_constraint_expectation(
    caller_file: Path, callee_fqn: str, aliases: Sequence[str] = (),
) -> str | None:
    """Return the caller's constraint section for the requested dependency."""
    text = _read_sibling(caller_file, "_constraints.md")
    return find_dependency_section(text, callee_fqn, aliases) if text is not None else None


ANALYSIS_SELF_READER = read_analysis_card
ANALYSIS_CONSTRAINTS_READER = read_constraint_expectation
