"""Extract and compare operation documentation for human review."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterator, Mapping
from difflib import SequenceMatcher
from html.parser import HTMLParser

HEADINGS = {"h1", "h2", "h3", "h4", "h5", "h6"}
IGNORED = {"script", "style", "noscript", "svg"}
TEXT_BLOCKS = {"p", "li", "dt", "dd", "tr", "pre"}
OPERATION_HEADING = re.compile(r"^(GET|POST|PUT|DELETE|PATCH)\s*(/[^\s?#]*)")
EXAMPLE_HEADING = re.compile(r"\b(?:examples?|samples?)\b", re.IGNORECASE)
PERMISSION_TEXT = re.compile(
    r"\b(?:enterprise|corporate|membership|permissions?|entitlements?|subscription|api plans?|account plans?"
    r"|requires?\b[^.]*\b(?:account|key|plan|role|access))\b",
    re.IGNORECASE,
)
CREDIT_TEXT = re.compile(r"\b(?:credits?|billing|costs?|charg(?:es?|ed|ing))\b", re.IGNORECASE)
RESPONSE_TEXT = re.compile(r"\b(?:returns?|response|status codes?)\b", re.IGNORECASE)
STATUS_HEADING = re.compile(r"^(?:http\s+)?[1-5][0-9]{2}(?:\s|$)", re.IGNORECASE)
SECTION_ORDER = ("Parameters", "Permissions", "Credits", "Response", "Other documentation")
MAX_DETAIL_CHARS = 45_000

OperationReview = dict[str, list[str]]
FamilyReview = dict[str, OperationReview]


def operation_from_heading(heading: str) -> tuple[str, str] | None:
    match = OPERATION_HEADING.match(heading)
    if match is None:
        return None
    method, path = match.groups()
    return method, path.rstrip("/") or "/"


class _ReviewBlocks(HTMLParser):
    """Collect headings, paragraphs, list items and standalone example blocks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.blocks: list[tuple[str, str]] = []
        self._tag: str | None = None
        self._kind = ""
        self._depth = 0
        self._ignored_depth = 0
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in IGNORED:
            self._ignored_depth += 1
        if self._ignored_depth:
            return
        if self._tag is not None:
            if tag == self._tag:
                self._depth += 1
            if tag in TEXT_BLOCKS or tag in {"br", "td", "th"}:
                self._parts.append(" ")
            return
        if tag == "div" and "examples" in (dict(attrs).get("class") or "").split():
            self._kind = "example"
        elif tag in HEADINGS | TEXT_BLOCKS:
            self._kind = tag
        else:
            return
        self._tag, self._depth = tag, 1

    def handle_endtag(self, tag: str) -> None:
        if tag in IGNORED and self._ignored_depth:
            self._ignored_depth -= 1
            return
        if self._ignored_depth or tag != self._tag:
            return
        self._depth -= 1
        if self._depth:
            return
        separator = " " if tag in HEADINGS else ""
        text = " ".join(separator.join(self._parts).split())
        if text:
            self.blocks.append((self._kind, text))
        self._tag = None
        self._parts.clear()

    def handle_data(self, data: str) -> None:
        if self._tag is not None and not self._ignored_depth:
            self._parts.append(data)


def _section(heading: str) -> str:
    label = heading.casefold().rstrip(":")
    if EXAMPLE_HEADING.search(label):
        return "Examples"
    if label.startswith(
        ("parameter", "query parameter", "path parameter", "body parameter", "request url", "request body")
    ):
        return "Parameters"
    if label.startswith(("credit", "billing", "pricing", "cost")):
        return "Credits"
    if label.startswith(("requirement", "permission", "access", "auth", "entitlement")):
        return "Permissions"
    if label.startswith(("response", "return", "error", "status code")) or STATUS_HEADING.match(label):
        return "Response"
    return "Other documentation"


def _body_sections(section: str, text: str) -> set[str]:
    sections = {section}
    if CREDIT_TEXT.search(text):
        sections.add("Credits")
        if section == "Permissions" and not PERMISSION_TEXT.search(text):
            sections.remove("Permissions")
    if PERMISSION_TEXT.search(text):
        sections.add("Permissions")
    if RESPONSE_TEXT.search(text) and section == "Other documentation":
        sections.add("Response")
    if section == "Other documentation" and len(sections) > 1:
        sections.remove(section)
    return sections


def extract_review(html: str, operations: list[tuple[str, str]]) -> FamilyReview:
    """Keep normalized contract text and fingerprints of example blocks."""
    parser = _ReviewBlocks()
    parser.feed(html)
    parser.close()
    review: FamilyReview = {f"{method} {path}": {} for method, path in operations}
    current: OperationReview | None = None
    group_permission = ""
    section = "Other documentation"
    for kind, text in parser.blocks:
        if kind in HEADINGS:
            operation = operation_from_heading(text)
            next_section = _section(text)
            if operation is not None:
                current = review.get(" ".join(operation))
                if current is not None and group_permission:
                    current.setdefault("Permissions", []).append(group_permission)
                section = "Other documentation"
            elif kind == "h1" and next_section == "Other documentation":
                current = None
                group_permission = text if PERMISSION_TEXT.search(text) else ""
            elif current is not None:
                section = next_section
                if section == "Response" and re.search(r"\b[1-5][0-9]{2}\b", text):
                    current.setdefault(section, []).append(text)
            continue
        if current is None:
            continue
        if kind == "example" or section == "Examples" or (kind == "pre" and section == "Other documentation"):
            current.setdefault("Examples", []).append(hashlib.sha256(text.encode("utf-8")).hexdigest())
        else:
            for label in sorted(_body_sections(section, text)):
                current.setdefault(label, []).append(text)
    return review


def _text_diff(before: list[str], after: list[str]) -> Iterator[str]:
    for tag, start, end, first, last in SequenceMatcher(a=before, b=after, autojunk=False).get_opcodes():
        if tag != "equal":
            yield from (f"    - {text}" for text in before[start:end])
            yield from (f"    + {text}" for text in after[first:last])


def _example_diff(before: list[str], after: list[str]) -> str:
    counts = {"changed": 0, "removed": 0, "added": 0}
    for tag, start, end, first, last in SequenceMatcher(a=before, b=after, autojunk=False).get_opcodes():
        if tag != "equal":
            changed = min(end - start, last - first)
            counts["changed"] += changed
            counts["removed"] += end - start - changed
            counts["added"] += last - first - changed
    return ", ".join(f"{count} {label}" for label, count in counts.items() if count)


def _code_span(text: str) -> str:
    # An upstream heading cannot break the review's Markdown structure.
    fence = "`" * (1 + max((len(run) for run in re.findall(r"`+", text)), default=0))
    return f"{fence} {text} {fence}"


def review_sections(expected: Mapping[str, FamilyReview], current: Mapping[str, FamilyReview]) -> list[str]:
    lines = ["", "## Operation documentation changes", ""]
    examples = ["", "## Example changes", ""]
    size = 0
    details_omitted = examples_omitted = False
    for family in sorted(expected.keys() | current.keys()):
        old_family, new_family = expected.get(family, {}), current.get(family, {})
        for operation in sorted(old_family.keys() | new_family.keys()):
            before, after = old_family.get(operation, {}), new_family.get(operation, {})
            name = _code_span(f"{family} {operation}")
            changes: list[str] = []
            for section in SECTION_ORDER:
                old, new = before.get(section, []), after.get(section, [])
                if old != new:
                    changes.extend([f"**{section}**", "", *_text_diff(old, new), ""])
            if changes:
                cost = sum(len(line) + 1 for line in changes) + len(name) + 8
                if size + cost <= MAX_DETAIL_CHARS:
                    lines.extend([f"### {name}", "", *changes])
                    size += cost
                else:
                    details_omitted = True
            old_examples, new_examples = before.get("Examples", []), after.get("Examples", [])
            if old_examples != new_examples:
                summary = f"- {name} · {_example_diff(old_examples, new_examples)}"
                if size + len(summary) + 1 <= MAX_DETAIL_CHARS:
                    examples.append(summary)
                    size += len(summary) + 1
                else:
                    examples_omitted = True
    if details_omitted:
        lines.extend(["Some details were omitted for length. See the candidate review baseline for the full diff.", ""])
    elif len(lines) == 3:
        lines.append("No changes detected in the extracted operation text.")
    if examples_omitted:
        examples.append("Some example changes were omitted for length. See the candidate review baseline.")
    elif len(examples) == 3:
        examples.append("No changes detected in the extracted example blocks.")
    return [*lines, *examples]
