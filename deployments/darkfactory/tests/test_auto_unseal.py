"""Run the entrypoint against synthetic CLI responses, without a Vault server."""

import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit
ENTRY = Path(__file__).parents[1] / "vault" / "auto-unseal.sh"
MARKER = "Unseal Key 1: example-share\nInitial Root Token: example-root\n"
COMMANDS = r"""
sleep() { return 1; }
vault() {
    case "$1" in
        server) return 0 ;;
        status)
            if [ -f unsealed ]; then return "$AFTER"; fi
            return "$BEFORE" ;;
    esac
    case "$1 $2" in
        "operator init")
            if [ "$3" = -status ]; then return "$INIT"; fi
            echo init >>writes
            printf '%s' "$MARKER" ;;
        "operator unseal")
            [ "$3" = "example-share" ] || return 1
            touch unsealed ;;
        "token create"|"policy write"|"secrets enable") echo "$1 $2" >>writes ;;
        "kv put")
            echo put >>writes
            [ "$3" = "-cas=0" ] && [ "$5" = "value=-" ] || return 1
            [ "$(wc -c)" -eq 64 ] || return 1 ;;
        "kv get")
            [ "$VAULT_TOKEN" = "$VAULT_PROXY_TOKEN" ] || return 1
            printf '%s' "$STORED"
            return "$GET" ;;
        *) echo unexpected >>writes; return 1 ;;
    esac
}
"""


def run_entry(folder: Path, **overrides: str) -> bool:
    env = {
        "PATH": "/usr/bin:/bin",
        "VAULT_PROXY_TOKEN": "example-proxy",
        "MARKER": MARKER,
        "BEFORE": "2",
        "INIT": "0",
        "AFTER": "0",
        "GET": "0",
        "STORED": "a" * 64,
    }
    command = ENTRY.read_text().replace("/vault/data/.vault-init", "./marker")
    result = subprocess.run(  # noqa: S603 - fixed entrypoint and CLI fixture
        ["/bin/sh"],
        input=COMMANDS + command,
        cwd=folder,
        env=env | overrides,
        text=True,
        capture_output=True,
        check=False,
        timeout=5,
    )
    for private in ("example-share", "example-root", "example-proxy", env["STORED"]):
        assert private not in result.stdout + result.stderr
    assert ("[vault-df] ready" in result.stdout) == (result.returncode == 0)
    return result.returncode == 0


@pytest.mark.parametrize(
    ("changes", "success"),
    [
        ({}, True),
        ({"BEFORE": "0"}, True),
        ({"BEFORE": "1"}, False),
        ({"INIT": "1"}, False),
        ({"INIT": "2"}, False),
        ({"AFTER": "2"}, False),
        ({"AFTER": "1"}, False),
        ({"GET": "2"}, False),
        ({"STORED": ""}, False),
        ({"STORED": "b" * 63}, False),
        ({"STORED": "x" * 64}, False),
    ],
)
def test_restart(tmp_path: Path, changes: dict[str, str], success: bool) -> None:
    marker = tmp_path / "marker"
    marker.write_text(MARKER)
    marker.chmod(0o600)
    assert run_entry(tmp_path, **changes) is success
    assert marker.read_text() == MARKER
    assert not (tmp_path / "writes").exists()


@pytest.mark.parametrize("state", ["missing", "empty", "partial", "duplicate", "public", "link"])
def test_bad_state_stops_before_unseal(tmp_path: Path, state: str) -> None:
    marker = tmp_path / "marker"
    if state == "link":
        marker.symlink_to("missing")
    elif state != "missing":
        marker.write_text(
            {"empty": "", "partial": "broken", "duplicate": MARKER * 2}.get(state, MARKER)
        )
        marker.chmod(0o644 if state == "public" else 0o600)
    assert not run_entry(tmp_path)
    assert not (tmp_path / "unsealed").exists()
    assert not (tmp_path / "writes").exists()


def test_first_boot_then_restart(tmp_path: Path) -> None:
    assert run_entry(tmp_path, INIT="2")
    marker = tmp_path / "marker"
    assert marker.stat().st_mode & 0o777 == 0o600
    assert marker.read_text() == MARKER
    writes = tmp_path / "writes"
    assert writes.read_text().splitlines() == [
        "init",
        "secrets enable",
        "policy write",
        "token create",
        "put",
    ]
    writes.unlink()
    assert run_entry(tmp_path)
    assert not writes.exists()


@pytest.mark.parametrize("changes", [{"BEFORE": "0", "INIT": "2"}, {"INIT": "1"}])
def test_no_bootstrap_on_unconfirmed_new_state(tmp_path: Path, changes: dict[str, str]) -> None:
    assert not run_entry(tmp_path, **changes)
    assert not (tmp_path / "marker").exists()
    assert not (tmp_path / "writes").exists()


def test_no_bootstrap_through_dangling_link(tmp_path: Path) -> None:
    (tmp_path / "marker").symlink_to("missing")
    assert not run_entry(tmp_path, INIT="2")
    assert not (tmp_path / "missing").exists()
    assert not (tmp_path / "writes").exists()
