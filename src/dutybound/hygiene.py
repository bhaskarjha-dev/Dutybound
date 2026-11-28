"""Local offline repository security, workflow, contract, and privacy hygiene checks."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from dutybound.data.seed import DATA_DIR, DATASET_DIR, ROOT

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PRIVATE )?KEY-----")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("anthropic_key", re.compile(r"sk-ant-api03-[A-Za-z0-9\-_]{20,}")),
    ("openai_key", re.compile(r"sk-proj-[A-Za-z0-9\-_]{20,}")),
    ("github_pat", re.compile(r"gh[pousr]_[A-Za-z0-9_]{30,}")),
)


def _committable_files(root: Path) -> list[Path]:
    try:
        out = subprocess.check_output(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
            cwd=root,
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return [root / p for p in out.splitlines() if p.strip() and (root / p).exists()]
    except Exception:
        return [
            p
            for p in root.rglob("*")
            if p.is_file()
            and ".spec" not in p.parts
            and ".venv" not in p.parts
            and ".pgdata" not in p.parts
        ]


def audit_repo_hygiene(root: Path = ROOT) -> dict[str, Any]:
    """Validate git exclusions, workflow SHA pinning, secret absence, and C4/C8 JSON schemas."""
    errors: list[str] = []

    gitignore = (root / ".gitignore").read_text(encoding="utf-8")
    if ".spec/" not in gitignore or "CONTRACT.md" not in gitignore:
        errors.append(".gitignore must exclude both .spec/ and CONTRACT.md")

    has_local_spec = (root / ".spec").exists() or (root / "CONTRACT.md").exists()
    git_exclude_path = root / ".git" / "info" / "exclude"
    if has_local_spec and git_exclude_path.exists():
        git_exclude = git_exclude_path.read_text(encoding="utf-8")
        if ".spec/" not in git_exclude or "CONTRACT.md" not in git_exclude:
            errors.append(".git/info/exclude must exclude both .spec/ and CONTRACT.md")

    committable = _committable_files(root)
    for path in committable:
        rel = str(path.relative_to(root)).replace("\\", "/")
        if rel.startswith(".spec/") or path.name == "CONTRACT.md":
            errors.append(f"Private planning artifact exposed to git: {rel}")
        if path.suffix == ".eval":
            errors.append(f"Binary .eval archive found in committable files: {rel}")
        if path.stat().st_size > 5_000_000:
            errors.append(f"Large file >5 MB in committable tree: {rel}")
        if path.suffix.lower() in {".py", ".md", ".yaml", ".yml", ".json", ".toml", ".sql", ".ps1"}:
            content = path.read_text(encoding="utf-8", errors="ignore")
            for pname, pat in SECRET_PATTERNS:
                if pat.search(content):
                    errors.append(f"Secret pattern {pname} matched in {rel}")

    for folder in (DATA_DIR, DATASET_DIR):
        for path in folder.glob("*"):
            if path.is_file() and path.stat().st_size > 200 * 1024:
                errors.append(f"Fixture exceeds 200 KB cap: {path.relative_to(root)}")

    wf_path = root / ".github" / "workflows" / "ci.yml"
    if wf_path.exists():
        wf_text = wf_path.read_text(encoding="utf-8")
        try:
            yaml.safe_load(wf_text)
        except yaml.YAMLError as exc:
            errors.append(f"Invalid YAML in .github/workflows/ci.yml: {exc}")
        if "permissions: {}" not in wf_text:
            errors.append(".github/workflows/ci.yml must declare top-level permissions: {}")
        for m in re.finditer(r"uses:\s*([^\s#]+)", wf_text):
            ref = m.group(1)
            if "@" not in ref or not re.fullmatch(r"[0-9a-f]{40}", ref.split("@", 1)[1]):
                errors.append(f"Unpinned GitHub Action reference in ci.yml: {ref}")

    c4_schema = json.loads(
        (root / "contracts" / "c4" / "events.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.Draft202012Validator.check_schema(c4_schema)
    c8_schema = json.loads(
        (root / "contracts" / "c8" / "evidence.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.Draft202012Validator.check_schema(c8_schema)

    return {
        "committable_files_checked": len(committable),
        "errors": errors,
        "passed": len(errors) == 0,
    }
