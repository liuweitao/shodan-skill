from __future__ import annotations

import json
import os
import subprocess
import sys
from copy import deepcopy
from pathlib import Path

import pytest
import yaml

from scripts.prepare_snapshot_update import prepare_update

ROOT = Path(__file__).resolve().parents[1]


def workflow(name: str) -> dict:
    return yaml.load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def protected_repository() -> dict:
    settings = json.loads((ROOT / ".github/maintenance-settings.json").read_text())
    definition = settings["ruleset"]
    return {
        "repository": {"allow_auto_merge": True, "default_branch": "master"},
        "branch": {"name": "master", "protected": True},
        "rulesets": {"123": deepcopy(definition)},
        "rules": [
            {**deepcopy(rule), "ruleset_id": 123, "ruleset_source_type": "Repository"} for rule in definition["rules"]
        ],
    }


def run_gate(tmp_path: Path, response: dict) -> subprocess.CompletedProcess:
    steps = workflow("dependabot-automerge.yml")["jobs"]["enable"]["steps"]
    code = next(step["run"] for step in steps if step.get("id") == "protection")
    (tmp_path / "maintenance-protection.json").write_text(json.dumps(response))
    return subprocess.run(
        [sys.executable, "-c", code],
        env={**os.environ, "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(tmp_path / "output")},
        text=True,
        capture_output=True,
        check=False,
    )


def test_merge_gate_accepts_only_the_configured_protection(tmp_path: Path) -> None:
    result = run_gate(tmp_path, protected_repository())
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "output").read_text() == "ready=true\n"


@pytest.mark.parametrize(
    "weakened",
    [
        "absent",
        "auto-merge",
        "bypass",
        "hidden-bypass",
        "nonzero-bypass-count",
        "disabled",
        "strict",
        "missing-branch",
        "wrong-branch",
        "unprotected-branch",
        "conversations",
        "deletion",
        "force-push",
        "missing-check",
        "wrong-app",
    ],
)
def test_merge_gate_fails_closed_for_incomplete_or_weaker_protection(tmp_path: Path, weakened: str) -> None:
    response = protected_repository()
    definition = response["rulesets"]["123"]
    rules = response["rules"]
    status = next(rule for rule in rules if rule["type"] == "required_status_checks")["parameters"]
    review = next(rule for rule in rules if rule["type"] == "pull_request")["parameters"]
    if weakened == "absent":
        response["rules"] = []
    elif weakened == "auto-merge":
        response["repository"]["allow_auto_merge"] = False
    elif weakened == "bypass":
        definition["bypass_actors"] = [{"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"}]
    elif weakened == "hidden-bypass":
        del definition["bypass_actors"]
    elif weakened == "nonzero-bypass-count":
        del definition["bypass_actors"]
        definition["bypass_actor_count"] = 1
    elif weakened == "disabled":
        definition["enforcement"] = "disabled"
    elif weakened == "strict":
        status["strict_required_status_checks_policy"] = False
    elif weakened == "missing-branch":
        response["branch"] = {}
    elif weakened == "wrong-branch":
        response["branch"]["name"] = "another-branch"
    elif weakened == "unprotected-branch":
        response["branch"]["protected"] = False
    elif weakened == "conversations":
        review["required_review_thread_resolution"] = False
    elif weakened in {"deletion", "force-push"}:
        removed = "deletion" if weakened == "deletion" else "non_fast_forward"
        response["rules"] = [rule for rule in rules if rule["type"] != removed]
    elif weakened == "missing-check":
        status["required_status_checks"].pop()
    elif weakened == "wrong-app":
        status["required_status_checks"][0]["integration_id"] = 0
    result = run_gate(tmp_path, response)
    assert result.returncode != 0
    assert "Auto-merge refused" in result.stderr
    assert not (tmp_path / "output").exists()


def test_privileged_merge_workflow_never_checks_out_pr_code_or_skips_metadata_verification() -> None:
    automation = workflow("dependabot-automerge.yml")
    assert set(automation["on"]) == {"pull_request_target", "pull_request", "repository_dispatch", "workflow_dispatch"}
    assert "github.event_name == 'pull_request_target'" in automation["jobs"]["enable"]["if"]
    audit = automation["jobs"]["audit"]
    assert audit["permissions"] == automation["jobs"]["enable"]["permissions"]
    assert len(audit["steps"]) == 2
    assert all("uses" not in step for step in audit["steps"])
    assert audit["steps"][0]["run"] == next(
        step["run"]
        for step in automation["jobs"]["enable"]["steps"]
        if step["name"] == "Read effective branch protection"
    )
    assert "gh pr merge" not in "\n".join(step.get("run", "") for step in audit["steps"])
    assert audit["steps"][-1]["run"] == next(
        step["run"] for step in automation["jobs"]["enable"]["steps"] if step.get("id") == "protection"
    )
    job = automation["jobs"]["enable"]
    assert "dependabot[bot]" in job["if"]
    assert "head.repo.full_name == github.repository" in job["if"]
    assert "base.ref == github.event.repository.default_branch" in job["if"]
    assert job["permissions"] == {"contents": "write", "pull-requests": "write"}
    uses = [step for step in job["steps"] if "uses" in step]
    assert len(uses) == 1 and uses[0]["uses"].startswith("dependabot/fetch-metadata@")
    assert set(uses[0]["with"]) == {"github-token"}
    read = next(step for step in job["steps"] if step["name"] == "Read effective branch protection")
    assert "semver-major" not in read["if"]
    assert "semver-minor" in read["if"] and "semver-patch" in read["if"]
    assert "maintainer-changes == 'false'" in read["if"]
    merge = job["steps"][-1]
    assert merge["if"] == "steps.protection.outputs.ready == 'true'"
    assert "--auto --squash --match-head-commit" in merge["run"]
    assert "${{" not in merge["run"]


def test_documentation_job_only_proposes_allowed_files_and_never_merges() -> None:
    job = workflow("docs-drift.yml")["jobs"]["compare"]
    assert job["permissions"] == {"contents": "write", "pull-requests": "write"}
    proposal = next(step for step in job["steps"] if step.get("id") == "proposal")
    assert proposal["if"] == "steps.snapshot.outputs.drift == 'true'"
    assert proposal["with"]["branch"] == "automation/official-documentation"
    assert proposal["with"]["add-paths"].splitlines() == [
        "references/official-api-snapshot.yaml",
        "references/official-api-snapshot.review.yaml",
        "references/api-coverage.yaml",
        "platforms/",
    ]
    assert "gh pr merge" not in "\n".join(step.get("run", "") for step in job["steps"])


@pytest.fixture
def snapshot_fixture(tmp_path: Path) -> tuple[Path, dict, str]:
    references = tmp_path / "references"
    references.mkdir()
    snapshot = yaml.safe_load((ROOT / "references/official-api-snapshot.yaml").read_text())
    (references / "official-api-snapshot.yaml").write_text(yaml.safe_dump(snapshot))
    manifest = (ROOT / "references/api-coverage.yaml").read_text()
    (references / "api-coverage.yaml").write_text(manifest)
    return tmp_path, snapshot, manifest


def test_prepare_update_changes_only_snapshot_and_retrieval_metadata(snapshot_fixture) -> None:
    root, snapshot, old_manifest = snapshot_fixture
    candidate = root / "candidate.yaml"
    snapshot["retrieved_at"] = "2026-11-11"
    snapshot["sources"]["rest"]["document_sha256"] = "1" * 64
    candidate.write_text(yaml.safe_dump(snapshot))
    assert prepare_update(candidate, root=root)
    assert yaml.safe_load((root / "references/official-api-snapshot.yaml").read_text()) == snapshot
    old_date = yaml.safe_load(old_manifest)["official_retrieved"]
    assert (root / "references/api-coverage.yaml").read_text() == old_manifest.replace(str(old_date), "2026-11-11", 1)


def test_prepare_date_only_or_invalid_candidate_does_not_modify_sources(snapshot_fixture) -> None:
    root, snapshot, manifest = snapshot_fixture
    accepted = (root / "references/official-api-snapshot.yaml").read_bytes()
    candidate = root / "candidate.yaml"
    snapshot["retrieved_at"] = "2026-11-11"
    candidate.write_text(yaml.safe_dump(snapshot))
    assert not prepare_update(candidate, root=root)
    broken = deepcopy(snapshot)
    broken["sources"]["rest"]["operation_count"] = 0
    candidate.write_text(yaml.safe_dump(broken))
    with pytest.raises(ValueError):
        prepare_update(candidate, root=root)
    assert (root / "references/official-api-snapshot.yaml").read_bytes() == accepted
    assert (root / "references/api-coverage.yaml").read_text() == manifest


def test_prepare_update_promotes_the_matching_review_baseline(snapshot_fixture) -> None:
    from scripts.refresh_official_snapshot import load_snapshot, review_baseline_path, write_snapshot

    root, _, _ = snapshot_fixture
    accepted_path = root / "references/official-api-snapshot.yaml"
    accepted = load_snapshot(ROOT / "references/official-api-snapshot.yaml")
    write_snapshot(accepted_path, accepted)
    updated = deepcopy(accepted)
    updated["sources"]["rest"]["document_sha256"] = "3" * 64
    updated["review"]["rest"]["GET /shodan/host/{ip}"]["Parameters"].append("New parameter description.")
    candidate = root / "candidate.yaml"
    write_snapshot(candidate, updated)

    assert prepare_update(candidate, root=root)
    assert load_snapshot(accepted_path) == updated

    review_baseline_path(candidate).unlink()
    with pytest.raises(ValueError, match="missing its official review baseline"):
        prepare_update(candidate, root=root)
    assert load_snapshot(accepted_path) == updated


def test_new_operations_do_not_gain_automatic_implementation_or_test_claims(snapshot_fixture) -> None:
    root, snapshot, old_manifest = snapshot_fixture
    snapshot["operations"].append({"api": "rest", "method": "GET", "path": "/new/upstream/operation"})
    snapshot["sources"]["rest"]["operation_count"] += 1
    candidate = root / "candidate.yaml"
    candidate.write_text(yaml.safe_dump(snapshot))
    assert prepare_update(candidate, root=root)
    assert (root / "references/api-coverage.yaml").read_text() == old_manifest


def test_bad_manifest_date_field_is_rejected_before_snapshot_changes(snapshot_fixture) -> None:
    root, snapshot, manifest = snapshot_fixture
    accepted = (root / "references/official-api-snapshot.yaml").read_bytes()
    snapshot["sources"]["rest"]["document_sha256"] = "2" * 64
    candidate = root / "candidate.yaml"
    candidate.write_text(yaml.safe_dump(snapshot))
    bad = manifest.replace("official_retrieved:", "previous_retrieved:", 1)
    (root / "references/api-coverage.yaml").write_text(bad)
    with pytest.raises(ValueError, match="exactly one"):
        prepare_update(candidate, root=root)
    assert (root / "references/official-api-snapshot.yaml").read_bytes() == accepted
    assert (root / "references/api-coverage.yaml").read_text() == bad


def test_ruleset_gate_accepts_verified_zero_count_without_reading_actor_identities(tmp_path: Path) -> None:
    response = protected_repository()
    definition = response["rulesets"]["123"]
    del definition["bypass_actors"]
    definition["bypass_actor_count"] = 0
    result = run_gate(tmp_path, response)
    assert result.returncode == 0, result.stderr
