"""Step 4: CI workflow, container and configuration docs are present and wired correctly."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from compliance_pipeline.io_utils import read_text
from compliance_pipeline.store import ComplianceStore, default_db_path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


@pytest.fixture(scope="module")
def workflow() -> dict:
    data = yaml.safe_load(read_text(WORKFLOW))
    assert isinstance(data, dict)
    return data


def _triggers(wf: dict) -> dict:
    # YAML 1.1 parses a bare `on:` key as boolean True.
    return wf.get("on", wf.get(True))


def _all_steps(wf: dict) -> list[dict]:
    return [s for job in wf["jobs"].values() for s in job.get("steps", [])]


def _run_lines(wf: dict) -> str:
    return "\n".join(s.get("run", "") for s in _all_steps(wf))


# ------------------------------------------------------------------ CI workflow


def test_workflow_triggers_on_push_and_pr_to_main(workflow):
    on = _triggers(workflow)
    assert on["push"]["branches"] == ["main"]
    assert on["pull_request"]["branches"] == ["main"]


def test_workflow_sets_utf8_and_least_privilege(workflow):
    assert str(workflow["env"]["PYTHONUTF8"]) == "1"
    assert workflow["permissions"] == {"contents": "read"}


def test_workflow_jobs_have_runner_and_steps(workflow):
    assert workflow["jobs"]
    for name, job in workflow["jobs"].items():
        assert "runs-on" in job, name
        assert job["steps"], name
        for step in job["steps"]:
            assert ("uses" in step) ^ ("run" in step), f"{name}: step needs exactly one of uses/run: {step}"


def test_workflow_sets_up_python_311_plus_and_uv(workflow):
    test_job = workflow["jobs"]["test"]
    versions = test_job["strategy"]["matrix"]["python-version"]
    assert versions and all(tuple(map(int, v.split("."))) >= (3, 11) for v in versions)
    uses = [s.get("uses", "") for s in test_job["steps"]]
    assert any(u.startswith("astral-sh/setup-uv@") for u in uses)
    assert any(u.startswith("actions/checkout@") for u in uses)
    setup = next(s for s in test_job["steps"] if s.get("uses", "").startswith("astral-sh/setup-uv@"))
    assert setup["with"]["python-version"] == "${{ matrix.python-version }}"


def test_workflow_covers_windows(workflow):
    assert "windows-latest" in workflow["jobs"]["test"]["strategy"]["matrix"]["os"]


def test_workflow_installs_tests_and_gates(workflow):
    runs = _run_lines(workflow)
    assert re.search(r"uv sync --dev\b", runs)
    assert re.search(r"^uv run pytest\b", runs, re.MULTILINE)
    assert "uv run python -m compliance_pipeline.cli eval --min-accuracy 1.0" in runs
    # order matters: install -> tests -> gate
    order = [runs.index("uv sync --dev"), runs.index("uv run pytest"), runs.index("eval --min-accuracy")]
    assert order == sorted(order)


def test_workflow_builds_and_smoke_tests_docker(workflow):
    job = workflow["jobs"]["docker"]
    assert job["needs"] == "test"
    runs = "\n".join(s.get("run", "") for s in job["steps"])
    assert "docker build" in runs and "/health" in runs and "/cases/evaluate" in runs


# ------------------------------------------------------------------ Dockerfile & .dockerignore


@pytest.fixture(scope="module")
def dockerfile() -> str:
    return read_text(ROOT / "Dockerfile")


def _instructions(dockerfile: str) -> list[tuple[str, str]]:
    joined = re.sub(r"\\\n\s*", " ", dockerfile)
    out = []
    for line in joined.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            op, _, rest = line.partition(" ")
            out.append((op.upper(), rest.strip()))
    return out


def test_dockerfile_base_image_and_uv(dockerfile):
    ins = _instructions(dockerfile)
    froms = [rest for op, rest in ins if op == "FROM"]
    assert froms == ["python:3.11-slim"]
    assert any(op == "COPY" and "ghcr.io/astral-sh/uv:" in rest for op, rest in ins)
    runs = " ".join(rest for op, rest in ins if op == "RUN")
    assert "uv sync --locked --no-dev" in runs


def test_dockerfile_runs_as_non_root(dockerfile):
    ins = _instructions(dockerfile)
    users = [rest for op, rest in ins if op == "USER"]
    assert users and users[-1] not in ("root", "0")
    # USER must come after all RUN steps that need root, and before CMD
    ops = [op for op, _ in ins]
    assert ops.index("USER") > max(i for i, op in enumerate(ops) if op == "RUN")
    assert ops.index("USER") < ops.index("CMD")


def test_dockerfile_exposes_and_serves_on_8020(dockerfile):
    ins = dict(_instructions(dockerfile))
    assert ins["EXPOSE"] == "8020"
    cmd = ins["CMD"]
    for token in ('"compliance_pipeline.cli"', '"serve"', '"--host", "0.0.0.0"', '"--port", "8020"'):
        assert token in cmd
    assert "COMPLIANCE_DB_PATH=/data/compliance_audit.db" in dockerfile
    assert "PYTHONUTF8=1" in dockerfile


def test_dockerignore_excludes_local_state():
    entries = {line.strip() for line in read_text(ROOT / ".dockerignore").splitlines()
               if line.strip() and not line.startswith("#")}
    for required in (".venv", "*.db", ".git", ".pytest_cache"):
        assert required in entries
    assert any("__pycache__" in e for e in entries)
    assert "!.env.example" in entries and ".env" in entries


def test_docker_build_context_contains_what_the_image_copies(dockerfile):
    for op, rest in _instructions(dockerfile):
        if op == "COPY" and "--from" not in rest:
            for src in rest.split()[:-1]:
                assert (ROOT / src).exists(), src


# ------------------------------------------------------------------ .env.example


@pytest.fixture(scope="module")
def env_example() -> dict[str, str]:
    pairs = {}
    for line in read_text(ROOT / ".env.example").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            key, sep, value = line.partition("=")
            assert sep, f"not KEY=VALUE: {line!r}"
            pairs[key] = value
    return pairs


def test_env_example_documents_keys(env_example):
    for key in ("COMPLIANCE_CASE_ROOTS", "COMPLIANCE_DB_PATH", "COMPLIANCE_EXTRACTOR",
                "COMPLIANCE_LLM_PROVIDER", "COMPLIANCE_LLM_MODEL", "COMPLIANCE_LLM_API_KEY"):
        assert key in env_example
    assert env_example["COMPLIANCE_EXTRACTOR"] == "offline"


def test_env_example_contains_no_real_secrets(env_example):
    for key, value in env_example.items():
        if "KEY" in key or "TOKEN" in key or "SECRET" in key:
            assert value == "", f"{key} must be a blank placeholder"


def test_env_example_is_safe_for_offline_mode(env_example, monkeypatch, tmp_path):
    """Loading every value from .env.example must leave the offline pipeline working."""
    from fastapi.testclient import TestClient

    from compliance_pipeline.api import create_app

    for key, value in env_example.items():
        monkeypatch.setenv(key, value)
    monkeypatch.chdir(tmp_path)  # relative COMPLIANCE_DB_PATH lands in tmp
    assert default_db_path() == "compliance_audit.db"
    with TestClient(create_app()) as c:
        r = c.post("/cases/evaluate", json={"case_dir": "relocation_audit/clean_a"})
        assert r.status_code == 200 and r.json()["decision"] == "APPROVED"
    assert (tmp_path / "compliance_audit.db").is_file()


def test_store_default_path_follows_env(monkeypatch, tmp_path):
    target = tmp_path / "env.db"
    monkeypatch.setenv("COMPLIANCE_DB_PATH", str(target))
    with ComplianceStore() as s:
        assert s.path == str(target)
    assert target.is_file()


# ------------------------------------------------------------------ repo hygiene & CLI entry


def test_gitattributes_forces_lf():
    assert "eol=lf" in read_text(ROOT / ".gitattributes")


def test_gitignore_excludes_secrets_and_db():
    lines = read_text(ROOT / ".gitignore").splitlines()
    assert ".env" in lines and "*.db" in lines


def test_eval_gate_command_exactly_as_ci_runs_it(tmp_path):
    p = subprocess.run([sys.executable, "-m", "compliance_pipeline.cli", "eval", "--min-accuracy", "1.0",
                        "-o", str(tmp_path / "eval_report.md")], capture_output=True, timeout=120, cwd=ROOT)
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
    assert b"accuracy=100.0%" in p.stdout


def test_readme_has_ci_and_docker_section():
    readme = read_text(ROOT / "README.md")
    assert "## CI & Docker" in readme
    assert "docker run" in readme and "--min-accuracy 1.0" in readme
