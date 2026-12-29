import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from scanner_worker import scan_engine as engine


def test_offline_findings_block(monkeypatch):
    monkeypatch.setenv("SCANNER_OFFLINE_SECRETS", "1")
    monkeypatch.setattr(engine.shutil, "which", lambda tool: tool)
    run = AsyncMock(return_value=(0, '{"Verified":false,"Raw":"sentinel"}', ""))
    monkeypatch.setattr(engine, "_run", run)
    findings = asyncio.run(engine._run_trufflehog("sample", {}))
    cmd = run.call_args.args[0]
    assert "--no-verification" in cmd and "--only-verified" not in cmd
    assert findings[0]["block"] and "sentinel" not in str(findings)
    for result in [(1, "", ""), (0, "bad report", "")]:
        run.return_value = result
        with pytest.raises(RuntimeError):
            asyncio.run(engine._run_trufflehog("sample", {}))


def test_child_environment(monkeypatch):
    for key in (
        "SCANNER_WORKER_DATABASE_URL",
        "SCANNER_WORKER_DB_PASSWORD",
        "GIT_CLONE_TOKEN_GITHUB",
    ):
        monkeypatch.setenv(key, "sentinel")
    rc, output, _ = asyncio.run(
        engine._run(
            [
                "python3",
                "-c",
                'import os; print(int("sentinel" in os.environ.values()))',
            ]
        )
    )
    assert rc == 0 and output.strip() == "0"


def test_clone_credentials_not_in_checkout_or_errors(monkeypatch):
    provider = SimpleNamespace(
        provider="github", host="example.org", allow_private=False, clone_account=None
    )
    monkeypatch.setattr(
        engine.git_clone, "match_provider", AsyncMock(return_value=provider)
    )
    monkeypatch.setattr(engine.git_clone, "validate_host", lambda *_: None)
    monkeypatch.setenv("GIT_CLONE_TOKEN_GITHUB", "sentinel")
    run = AsyncMock(return_value=(1, "", "sentinel"))
    monkeypatch.setattr(engine, "_run", run)
    url = "https://example.org/org/project"
    ok, error = asyncio.run(engine._clone_repo(None, url, "dest"))
    argv = run.call_args.args[0]
    assert not ok and "sentinel" not in error
    assert url in argv and "sentinel" not in str(argv)
    assert run.call_args.kwargs["env"]["WORKER_GIT_PASSWORD"] == "sentinel"
