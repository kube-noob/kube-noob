"""`verify --command` reads a tool under every name it is installed as (G458).

Measured on main at 66e2cff, in a directory whose Makefile's `deploy` target runs `kubectl apply -f app.yaml` and
whose app.yaml is a privileged Pod:

- `make deploy` exits 1 (deny, KN-S001), and `gmake deploy` and `bmake deploy` exit 0 (allow). They run the same
  Makefile; the reader keyed on the word `make`.
- `kubectl argo rollouts promote web` is not determined (exit 5), and `kubectl-argo-rollouts promote web`, the same
  plugin run by its own binary name, exits 0. kubectl runs a plugin by exec'ing `kubectl-<name>`; so can anyone.
- `skaffold run` is not determined, and `tilt up` and `devspace deploy`, which do the same job, exit 0.

An allow on a command that changes a cluster is the false pass this product exists to refuse.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

PRIVILEGED = (
    "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\n"
    "spec:\n  containers: [{name: c, image: nginx, securityContext: {privileged: true}}]\n"
)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "Makefile").write_text("deploy:\n\tkubectl apply -f app.yaml\n")
    (tmp_path / "app.yaml").write_text(PRIVILEGED)
    return tmp_path


def _verify(cwd: Path, command: str) -> int:
    return subprocess.run(
        [sys.executable, "-m", "kube_noob", "verify", "--command", command, "--format", "json"],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    ).returncode


@pytest.mark.parametrize("make", ["make", "gmake", "bmake", "pmake", "remake", "/usr/local/bin/gmake"])
def test_every_make_reads_the_makefile(repo: Path, make: str) -> None:
    assert _verify(repo, f"{make} deploy") == 1, f"{make} deploy ran a privileged Pod's apply and was not denied"


@pytest.mark.parametrize(
    "command",
    [
        "kubectl-argo-rollouts promote web",
        "/usr/local/bin/kubectl-argo-rollouts promote web",
        "kubectl-cnpg promote cluster-1 2",
        "oc-mirror --config imageset.yaml docker://registry.example/mirror",
    ],
)
def test_a_plugin_run_by_its_own_binary_is_read_as_the_plugin(repo: Path, command: str) -> None:
    assert _verify(repo, command) == 5, f"{command!r} changes a cluster through a plugin and was allowed"


@pytest.mark.parametrize("command", ["tilt up", "tilt ci", "tilt down", "devspace deploy", "devspace dev"])
def test_a_dev_loop_deployer_is_not_determined(repo: Path, command: str) -> None:
    assert _verify(repo, command) == 5, f"{command!r} deploys to a cluster and was allowed"


@pytest.mark.parametrize(
    "command", ["tilt version", "tilt get uiresources", "tilt logs", "devspace version", "devspace list deployments"]
)
def test_their_reading_subcommands_still_pass(repo: Path, command: str) -> None:
    assert _verify(repo, command) == 0, f"{command!r} only reads and was not allowed"


@pytest.mark.parametrize("command", ["make --version", "gmake --version", "ls -la", "kubectl get pods"])
def test_reading_commands_are_unchanged(repo: Path, command: str) -> None:
    assert _verify(repo, command) == 0, command
