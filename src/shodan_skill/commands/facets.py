"""Offline diagnostics for REST search facets. Never modify request parameters."""

from __future__ import annotations

import json
import re
from difflib import get_close_matches
from pathlib import Path
from typing import TextIO

from shodan_skill.errors import UsageError
from shodan_skill.redaction import redact


def _catalog(path: Path) -> set[str]:
    try:
        if not path.is_file() or path.stat().st_size > 1_048_576:
            raise ValueError
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError) as exc:
        raise UsageError("Expected --facet-catalog to be a readable JSON file of at most 1 MiB.") from exc
    if isinstance(data, dict) and data.get("ok") is True:
        metadata = data.get("meta", {})
        if not isinstance(metadata, dict) or metadata.get("command", "search-facets") != "search-facets":
            raise UsageError("Expected --facet-catalog output from 'search facets'.")
        data = data.get("data")
    if not isinstance(data, list) or not data or not all(isinstance(item, str) and item.strip() for item in data):
        raise UsageError("Expected a non-empty list of names from 'search facets' in --facet-catalog.")
    return set(data)


def check_facets(value: str | None, path: Path | None, stderr: TextIO, secrets: tuple[str, ...]) -> set[str]:
    """Report suspect names and return the names still needing response checks."""
    if value is None:
        if path is not None:
            raise UsageError("--facet-catalog requires --facets.")
        return set()
    catalog = _catalog(path) if path is not None else None
    names: dict[str, int] = {}
    for i, part in enumerate(value.split(","), 1):
        names.setdefault(part.partition(":")[0].strip(), i)
    pending = set(names)
    for name, index in names.items():
        if catalog is None:
            if name.casefold() not in {"country_name", "country.name"}:
                continue
            message = f"Unrecognized facet {name!r}. Did you mean 'country'?"
        elif name not in catalog:
            message = f"Facet #{index} is absent from the local catalog."
            matches = get_close_matches(name, catalog, n=1, cutoff=0.7) if len(name) <= 128 else []
            if matches and re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", matches[0]):
                message += f" Did you mean {matches[0]!r}?"
        else:
            continue
        print(f"warning: {redact(message, secrets=secrets)} Check 'search facets'.", file=stderr)
        pending.remove(name)
    return pending


def check_facet_result(names: set[str], result: object, stderr: TextIO) -> None:
    if not names or not isinstance(result, dict) or ("facets" not in result and result.get("total") == 0):
        return
    facets = result.get("facets")
    if not isinstance(facets, dict) or any(facets.get(name) is None for name in names):
        print("warning: Missing or null facet data. Check 'search facets' before interpreting counts.", file=stderr)
