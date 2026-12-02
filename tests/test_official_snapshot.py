from __future__ import annotations

from copy import deepcopy
from pathlib import Path

from scripts.refresh_official_snapshot import (
    DOCUMENT_SOURCES,
    build_snapshot,
    load_snapshot,
    parse_document,
    review_baseline_path,
    snapshot_differences,
    snapshot_report,
    write_snapshot,
)


def test_document_parser_extracts_heading_operations_and_strips_query_parameters() -> None:
    html = """
    <html><body>
      <h6><span>GET</span><span>/shodan/custom?query={query}</span></h6>
      <h6>POST /shodan/scan</h6>
      <h6>GET /shodan/custom?query={query}</h6>
      <pre>GET /example/from-code-must-not-count</pre>
      <script>GET /example/from-script-must-not-count</script>
    </body></html>
    """

    operations, digest = parse_document(html)

    assert operations == [
        ("GET", "/shodan/custom"),
        ("POST", "/shodan/scan"),
    ]
    assert len(digest) == 64
    assert digest == parse_document(html.replace("\n", "   "))[1]


def test_snapshot_builder_records_source_hashes_and_detects_text_or_endpoint_drift() -> None:
    documents = {family: f"<h6>GET /{family}</h6><p>parameter text</p>" for family in DOCUMENT_SOURCES}
    snapshot = build_snapshot(documents, retrieved_at="2026-07-27")

    assert snapshot["retrieved_at"] == "2026-07-27"
    assert len(snapshot["operations"]) == 4
    assert all(source["operation_count"] == 1 for source in snapshot["sources"].values())
    assert snapshot_differences(snapshot, deepcopy(snapshot)) == []

    changed_text = build_snapshot(
        {**documents, "rest": "<h6>GET /rest</h6><p>changed parameter text</p>"},
        retrieved_at="2026-07-28",
    )
    assert snapshot_differences(snapshot, changed_text) == ["rest normalized documentation text changed"]

    changed_endpoint = build_snapshot(
        {**documents, "rest": "<h6>GET /rest/new</h6><p>parameter text</p>"},
        retrieved_at="2026-07-28",
    )
    differences = snapshot_differences(snapshot, changed_endpoint)
    assert "documented HTTP operation inventory changed" in differences
    assert "rest normalized documentation text changed" in differences


def test_checked_in_snapshot_has_exact_official_sources_and_58_operations() -> None:
    snapshot = load_snapshot(Path("references/official-api-snapshot.yaml"))

    assert set(snapshot["sources"]) == set(DOCUMENT_SOURCES)
    assert len(snapshot["operations"]) == 58
    assert {family: snapshot["sources"][family]["operation_count"] for family in DOCUMENT_SOURCES} == {
        "rest": 45,
        "streaming": 8,
        "trends": 3,
        "exploits": 2,
    }
    assert set(snapshot["review"]) == set(DOCUMENT_SOURCES)
    assert sum(len(operations) for operations in snapshot["review"].values()) == 58
    assert all(sections for operations in snapshot["review"].values() for sections in operations.values())


def test_fetch_retries_transient_errors_and_stops_after_three_attempts(monkeypatch) -> None:
    from urllib.error import URLError

    import pytest

    import scripts.refresh_official_snapshot as refresh

    calls = []
    sleeps = []

    def fetch(url, *, timeout):
        calls.append((url, timeout))
        if len(calls) < 3:
            raise URLError("temporary network failure")
        return "<h6>GET /rest</h6>"

    monkeypatch.setattr(refresh, "_fetch_document_once", fetch)
    monkeypatch.setattr(refresh.time, "sleep", sleeps.append)
    assert refresh._fetch_document("https://developer.shodan.io/api", timeout=5).startswith("<h6>")
    assert len(calls) == 3 and sleeps == [1, 2]

    calls.clear()

    def unavailable(url, *, timeout):
        calls.append(url)
        raise URLError("still unavailable")

    monkeypatch.setattr(refresh, "_fetch_document_once", unavailable)
    with pytest.raises(URLError):
        refresh._fetch_document("https://developer.shodan.io/api")
    assert len(calls) == 3


def test_fetch_does_not_retry_permanent_http_failures(monkeypatch) -> None:
    from urllib.error import HTTPError

    import pytest

    import scripts.refresh_official_snapshot as refresh

    def missing(url, *, timeout):
        raise HTTPError(url, 404, "Not Found", None, None)

    def unexpected_sleep(seconds):
        pytest.fail("permanent HTTP errors must not retry")

    monkeypatch.setattr(refresh, "_fetch_document_once", missing)
    monkeypatch.setattr(refresh.time, "sleep", unexpected_sleep)
    with pytest.raises(HTTPError):
        refresh._fetch_document("https://developer.shodan.io/api")


def test_snapshot_report_distinguishes_inventory_and_text_changes() -> None:
    documents = {family: f"<h6>GET /{family}</h6><p>old text</p>" for family in DOCUMENT_SOURCES}
    old = build_snapshot(documents)
    changed = build_snapshot({**documents, "rest": "<h6>GET /rest/new</h6>"})
    report = snapshot_report(old, changed)
    assert "Added: `rest GET /rest/new`" in report
    assert "Removed: `rest GET /rest`" in report
    changed = build_snapshot({**documents, "rest": "<h6>GET /rest</h6><p>new text</p>"})
    report = snapshot_report(old, changed)
    assert "All 4 method/path pairs are unchanged" in report
    assert "Text changes can still affect API behavior" in report
    assert "    - old text" in report
    assert "    + new text" in report


def test_report_groups_contract_changes_by_operation_and_lists_examples_separately() -> None:
    rest = """
    <h1>Dataset Access · Enterprise</h1>
    <h6><span>GET</span><span>/items/{id}</span></h6>
    <h6>Item</h6>
    <h6>Request URL</h6><pre>https://example.test/items/{id}</pre>
    <h6>Parameters</h6><ul><li><b>limit</b>: default 10</li><li><b>filter</b>: optional</li></ul>
    <h6>Requirements</h6><p>Requires Enterprise plan.</p><p>Consumes 1 credit.</p>
    <h6>Response fields</h6><p>Returns an item object.</p>
    <div class="examples"><div><pre>request example before</pre></div></div>
    <h6>GET /second</h6><h6>Sample Response</h6><pre>unchanged second example</pre>
    <h6>GET /third</h6><h6>Sample Response</h6><pre>response example before</pre>
    """
    documents = {family: f"<h6>GET /{family}</h6>" for family in DOCUMENT_SOURCES}
    new_rest = (
        rest.replace("default 10", "default 25")
        .replace("<li><b>filter</b>: optional</li>", "<li><b>cursor</b>: optional</li>")
        .replace("Requires Enterprise plan.", "Requires an administrator role.")
        .replace("Consumes 1 credit.", "Consumes 2 credits.")
        .replace("Returns an item object.", "Returns a paginated envelope.")
        .replace("request example before", "request example after")
        .replace("<h6>Sample Response</h6><pre>response example before</pre>", "")
    )
    before = build_snapshot({**documents, "rest": rest})
    after = build_snapshot({**documents, "rest": new_rest})

    report = snapshot_report(before, after)
    contract, examples = report.split("## Example changes")
    assert "### ` rest GET /items/{id} `" in contract
    assert "**Parameters**" in contract
    assert "    - limit: default 10" in contract and "    + limit: default 25" in contract
    assert "    - filter: optional" in contract and "    + cursor: optional" in contract
    assert "**Permissions**" in contract
    assert "    - Requires Enterprise plan." in contract and "    + Requires an administrator role." in contract
    assert "**Credits**" in contract
    assert "    - Consumes 1 credit." in contract and "    + Consumes 2 credits." in contract
    assert "**Response**" in contract
    assert "    - Returns an item object." in contract and "    + Returns a paginated envelope." in contract
    assert "GET /second" not in report and "GET /third" not in contract
    assert "` rest GET /items/{id} ` · 1 changed" in examples
    assert "` rest GET /third ` · 1 removed" in examples
    assert "request example" not in report and "response example" not in report


def test_example_only_drift_does_not_report_a_response_contract_change() -> None:
    documents = {family: f"<h6>GET /{family}</h6>" for family in DOCUMENT_SOURCES}
    old = build_snapshot(documents)
    new = build_snapshot({**documents, "rest": "<h6>GET /rest</h6><h6>Sample Response</h6><pre>sample body</pre>"})
    report = snapshot_report(old, new)
    assert "` rest GET /rest ` · 1 added" in report
    assert "No changes detected in the extracted operation text." in report
    assert "**Response**" not in report and "sample body" not in report


def test_report_handles_legacy_snapshot_without_inventing_previous_text() -> None:
    documents = {family: f"<h6>GET /{family}</h6><p>new text</p>" for family in DOCUMENT_SOURCES}
    current = build_snapshot(documents)
    legacy = {key: value for key, value in current.items() if key != "review"}
    assert snapshot_differences(legacy, current) == ["operation review baseline is missing"]
    report = snapshot_report(legacy, current)
    assert "no comparable operation text baseline" in report
    assert "    + new text" not in report


def test_check_writes_candidate_and_report_without_accepting_drift(tmp_path, monkeypatch) -> None:
    import yaml

    import scripts.refresh_official_snapshot as refresh

    documents = {family: f"<h6>GET /{family}</h6>" for family in DOCUMENT_SOURCES}
    old = build_snapshot(documents, retrieved_at="2026-01-01")
    current = build_snapshot({**documents, "rest": "<h6>GET /rest/new</h6>"})
    path, candidate, report = (tmp_path / name for name in ("accepted.yaml", "candidate.yaml", "report.md"))
    path.write_text(yaml.safe_dump(old))
    accepted = path.read_bytes()
    monkeypatch.setattr(refresh, "fetch_snapshot", lambda **kwargs: current)
    assert (
        refresh.main(
            ["--check", "--snapshot", str(path), "--candidate-snapshot", str(candidate), "--report", str(report)]
        )
        == 1
    )
    assert path.read_bytes() == accepted
    assert refresh.load_snapshot(candidate) == current
    assert review_baseline_path(candidate).exists()
    assert "Added:" in report.read_text()


def test_write_skips_date_only_changes_and_fetch_failure_preserves_snapshot(tmp_path, monkeypatch) -> None:
    from urllib.error import URLError

    import yaml

    import scripts.refresh_official_snapshot as refresh

    documents = {family: f"<h6>GET /{family}</h6>" for family in DOCUMENT_SOURCES}
    old = build_snapshot(documents, retrieved_at="2026-01-01")
    current = build_snapshot(documents, retrieved_at="2026-01-02")
    path = tmp_path / "snapshot.yaml"
    path.write_text(yaml.safe_dump(old))
    accepted = path.read_bytes()
    monkeypatch.setattr(refresh, "fetch_snapshot", lambda **kwargs: current)
    assert refresh.main(["--write", "--snapshot", str(path)]) == 0
    assert path.read_bytes() == accepted

    def unavailable(**kwargs):
        raise URLError("upstream unavailable")

    monkeypatch.setattr(refresh, "fetch_snapshot", unavailable)
    report = tmp_path / "report.md"
    assert refresh.main(["--write", "--snapshot", str(path), "--report", str(report)]) == 2
    assert path.read_bytes() == accepted
    assert "fetch failed" in report.read_text()


def test_check_rejects_paths_that_would_overwrite_accepted_evidence(tmp_path) -> None:
    import pytest

    from scripts.refresh_official_snapshot import main

    path = str(tmp_path / "snapshot.yaml")
    with pytest.raises(SystemExit):
        main(["--check", "--snapshot", path, "--candidate-snapshot", path])
    with pytest.raises(SystemExit):
        main(["--check", "--snapshot", path, "--report", path])
    with pytest.raises(SystemExit):
        main(["--check", "--snapshot", path, "--report", str(review_baseline_path(Path(path)))])


def test_stale_review_baseline_is_rejected(tmp_path) -> None:
    import pytest
    import yaml

    documents = {family: f"<h6>GET /{family}</h6>" for family in DOCUMENT_SOURCES}
    path = tmp_path / "snapshot.yaml"
    write_snapshot(path, build_snapshot(documents))
    inventory = yaml.safe_load(path.read_text())
    inventory["sources"]["rest"]["document_sha256"] = "1" * 64
    path.write_text(yaml.safe_dump(inventory))
    with pytest.raises(ValueError, match="does not match the snapshot sources"):
        load_snapshot(path)
