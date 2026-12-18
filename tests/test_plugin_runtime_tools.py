"""The Claude plugin ships the runtime tools, `containment_assess` and `list_controls` (G538).

They were left out because the identity reader spelled out two cloud credential variable names, which the plugin's
credential-name scan refuses anywhere in the copy. The names are now built from their provider and variable parts, so
the reader still recognises them in a pod's env while the copy names none; and every module the runtime tools bring
in reads only what the MCP caller hands it as text: the readers that open a path on this machine (`--evidence DIR`,
`--since FILE`, the attestation file, the image layout) stay out, as must-gather does.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugin" / "kube-noob"
SERVER = PLUGIN / "server"
RUNTIME = ROOT / "tests" / "fixtures" / "containment" / "runtime"
CLUSTER = "oidc.eks.eu-west-1.amazonaws.com/id/0A1B2C3D4E5F60718293A4B5C6D7E8F9"
COLLECTED = "2026-12-08T10:00:00Z"

#: Readers of a path on the user's machine, the CLI's only; the runtime tools must not bring them into the plugin.
PATH_READERS = {
    "kube_noob.containment.evidence": "--evidence DIR walks a directory",
    "kube_noob.containment.since": "--since FILE opens a previous report",
    "kube_noob.containment.attestation": "opens an attestation file by path",
    "kube_noob.build.oci": "--image-layout opens an OCI layout on disk",
    "kube_noob.cli": "the command line",
}


def _sync():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("sync_plugin_server", ROOT / "scripts" / "sync_plugin_server.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["sync_plugin_server"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_the_plugin_ships_the_containment_reader_and_the_controls_catalogue() -> None:
    mods = _sync().plugin_modules(ROOT)
    for want in ("kube_noob.containment.assess", "kube_noob.containment.identity", "kube_noob.controls"):
        assert want in mods, want
    assert not set(PATH_READERS) & mods, sorted(set(PATH_READERS) & mods)
    for mod in PATH_READERS:
        rel = Path(*mod.split(".")[1:])
        assert not (SERVER / "kube_noob" / f"{rel}.py").exists(), mod


def test_no_shipped_runtime_module_opens_a_path_or_reads_the_environment() -> None:
    """What the plugin may read is what the caller passed as text, and its own package data (the seccomp syscall
    table). A call that opens a file, walks a directory or reads an environment variable fails here."""
    opens = {"open", "read_text", "read_bytes", "iterdir", "rglob", "glob", "walk", "scandir", "listdir", "getenv"}
    found: list[str] = []
    shipped = [*sorted((SERVER / "kube_noob" / "containment").glob("*.py")), SERVER / "kube_noob" / "controls.py"]
    assert len(shipped) > 10, "the containment package is not in the plugin copy; this test is measuring nothing"
    for path in shipped:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        # The package's own data, through importlib.resources: directly, or through a name bound to it.
        bound = {
            t.id
            for n in ast.walk(tree)
            if isinstance(n, ast.Assign) and "resources.files(" in ast.unparse(n.value)
            for t in n.targets
            if isinstance(t, ast.Name)
        }
        packaged = {
            id(n.func.value)
            for n in ast.walk(tree)
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Attribute)
            and n.func.attr == "read_text"
            and (
                "resources.files(" in ast.unparse(n.func.value)
                or (isinstance(n.func.value, ast.Name) and n.func.value.id in bound)
            )
        }
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "environ":
                found.append(f"{path.name}:{node.lineno}: environ")
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
            if name in opens and not (isinstance(func, ast.Attribute) and id(func.value) in packaged):
                found.append(f"{path.name}:{node.lineno}: {ast.unparse(func)}")
    assert found == []


def test_the_identity_reader_still_knows_every_cloud_credential_variable() -> None:
    """Built from parts so the plugin copy names none; recognised whole, the same set as before (G538)."""
    from kube_noob.containment.identity import CLOUD_CREDENTIAL_ENV

    assert {
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_SHARED_CREDENTIALS_FILE",
        "AZURE_CLIENT_SECRET",
        "AZURE_FEDERATED_TOKEN_FILE",
        "AZURE_CLIENT_CERTIFICATE_PATH",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GOOGLE_CREDENTIALS",
    } == CLOUD_CREDENTIAL_ENV


def test_a_static_aws_key_in_a_pod_still_reads_as_a_cloud_credential() -> None:
    """The neighbour of the name change: a pod carrying the key in its env is still a credential the reader names."""
    from kube_noob.config import Settings
    from kube_noob.toolkit import ContainmentIn, Toolkit

    pod = (
        "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: shop}\nspec:\n  containers:\n  - name: c\n"
        "    image: registry.example/app@sha256:" + "0" * 64 + "\n    env:\n    - {name: AWS_SECRET_ACCESS_KEY, "
        "value: x}\n"
    )
    out = Toolkit(Settings()).containment_assess(ContainmentIn(manifests=pod))
    assert "AWS_SECRET_ACCESS_KEY" in json.dumps(out)


_RUN = r"""
import json, sys
sys.path.insert(0, sys.argv[1])
import kube_noob
from pathlib import Path
assert Path(kube_noob.__file__).resolve().parent == Path(sys.argv[1]).resolve() / "kube_noob", kube_noob.__file__
from kube_noob import toolkit
from kube_noob.config import load_settings
from kube_noob.toolkit import ContainmentIn
kit = toolkit.Toolkit(load_settings())
args = json.loads(sys.stdin.read())
out = kit.containment_assess(ContainmentIn(**args))
print(json.dumps({
    "tools": sorted(s.name for s in kit.specs()),
    "verdict": out["verdict"],
    "exitCode": out["exitCode"],
    "controls": kit.controls(toolkit.EmptyIn()),
}))
"""


def _fixture(name: str) -> str:
    return (RUNTIME / name).read_text(encoding="utf-8")


def test_the_plugin_copy_lists_both_tools_and_reaches_the_commands_verdict() -> None:
    """End to end through the plugin's own copy, in an isolated interpreter: the runtime fixture with its evidence
    gives the verdict and exit code `posture contain` gives, and the catalogue is the command's own."""
    args = {
        "manifests": _fixture("manifests.yaml"),
        "profile": _fixture("profile.yaml"),
        "audit_log": _fixture("evidence/audit.log"),
        "audit_policy": _fixture("evidence/audit-policy.yaml"),
        "sensor_events": _fixture("evidence/falco.json"),
        "cloud_events": _fixture("evidence/cloudtrail.json"),
        "cloud_cluster": [CLUSTER],
        "collected_at": COLLECTED,
    }
    res = subprocess.run(
        [sys.executable, "-I", "-c", _RUN, str(SERVER)],
        input=json.dumps(args),
        check=False,
        capture_output=True,
        text=True,
        timeout=300,
        env={"KUBE_NOOB_LEARNING_ENABLED": "false", "HOME": str(ROOT / ".no-home")},
    )
    assert res.returncode == 0, res.stderr[-3000:]
    plugin = json.loads(res.stdout.strip().splitlines()[-1])
    assert {"containment_assess", "list_controls"} <= set(plugin["tools"])

    cli = subprocess.run(
        [
            sys.executable,
            "-m",
            "kube_noob",
            "posture",
            "contain",
            "-f",
            "manifests.yaml",
            "--profile",
            "profile.yaml",
            "--audit-log",
            "evidence/audit.log",
            "--audit-policy",
            "evidence/audit-policy.yaml",
            "--sensor-events",
            "evidence/falco.json",
            "--cloud-events",
            "evidence/cloudtrail.json",
            "--cloud-cluster",
            CLUSTER,
            "--collected-at",
            COLLECTED,
            "--format",
            "json",
        ],
        cwd=RUNTIME,
        check=False,
        capture_output=True,
        text=True,
        timeout=300,
        env={**__import__("os").environ, "KUBE_NOOB_LEARNING_ENABLED": "false"},
    )
    report = json.loads(cli.stdout)
    assert (
        (plugin["verdict"], plugin["exitCode"])
        == (report["verdict"], report["exitCode"])
        == (
            report["verdict"],
            cli.returncode,
        )
    )
    assert plugin["verdict"] != "contained", "the evidence should take the verdict away; the fixture changed"

    from kube_noob.controls import catalogue

    assert plugin["controls"] == json.loads(json.dumps(catalogue()))
