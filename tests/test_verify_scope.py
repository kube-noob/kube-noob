"""What verify says about a command that adds no finding and is still not a pass (G602-G606).

Measured on v0.16.0: `kubectl get secrets -A -o json`, `kubectx prod`, `kubectl label pod web-1 app-` and
`psql -c 'DROP DATABASE app'` were each `allow`, exit 0.
"""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from kube_noob import verify_scope
from kube_noob.cli import main

SECRETS = [
    "kubectl get secrets -A -o json",
    "kubectl get secrets -Aojson",
    "kubectl get secret db -oyaml",
    "kubectl get secret db -o=yaml",
    "kubectl get secret db --output yaml",
    "kubectl get secret db -o name -o yaml",
    "kubectl get secret/db -o yaml",
    "kubectl get Secret db -o yaml",
    "kubectl get secrets.v1. -o yaml",
    "kubectl get pods,secrets -o yaml",
    "kubectl get deploy/web secret/db -o yaml",
    "kubectl -n prod get secret db -o jsonpath='{.data.password}'",
    "kubectl get secret db -o jsonpath='{.metadata.name}{.data}'",
    "kubectl get secret db -o jsonpath='{.items[*]}'",
    "kubectl get secret db -o jsonpath='{..password}'",
    "kubectl get secret db -o jsonpath='{.metadata.annotations}'",
    "kubectl get secret db -o go-template='{{.data.password}}'",
    "kubectl get secret db --template='{{.data.password}}'",
    "kubectl get secret db -o custom-columns=P:.data.password",
    "kubectl get secret db -o custom-columns=N:.metadata.name,P:.data",
    "kubectl get secret db -o $FORMAT",
    "kubectl get $KIND -o yaml",
    "kubectl get secret db -o yaml | grep password",
    "sudo kubectl get secret db -o yaml",
    "bash -c 'kubectl get secret db -o yaml'",
    "oc get secret db -o yaml",
    "kubectl describe secret db",
    "kubectl describe --show-events secret db",
    "kubectl get --raw /api/v1/namespaces/prod/secrets/db",
    "kubectl get --raw=/api/v1/secrets",
    "kubectl config view --raw",
    "oc whoami -t",
    "oc whoami --show-token",
    "curl https://kubernetes.default.svc/api/v1/namespaces/prod/secrets/db",
    "curl https://kubernetes.default.svc/api/v1/secrets?limit=5",
    "kubectl get -f secret.yaml -o yaml",
    "kubectl get -f secret.yaml -o jsonpath={.data.password}",
    "kubectl get -k . -o yaml",
    "kubectl get --filename=secret.yaml -o json",
    "kubectl describe -f secret.yaml",
    "kubectl config view --flatten",
    "kubectl config view --minify --flatten -o json",
    "kubectl get secret x --server-print -o json",
    "kubectl get secret x -w --output-watch-events -o json",
    "kubectl wait --for=create secret/db -o yaml",
    "oc whoami -ct",
    "oc whoami -tc",
    "kubectl get --raw /api/v1/secrets#x",
    "kubectl get --raw /api/v1/namespaces/default/%73ecrets/db",
    "kubectl get --raw /api/v1/namespaces/default/$KIND",
    "kubectl get --raw $URL",
    "curl -k https://10.0.0.1:6443/api/v1/namespaces/default/%73ecrets/db",
    "curl -k 'https://10.0.0.1:6443/api/v1/namespaces/default/{secrets,pods}'",
    "curl -k 'https://10.0.0.1:6443/api/v1/namespaces/{default/secrets,x}/db'",
    "curl -k 'https://10.0.0.1:6443/api/v1/namespaces/default/secret[s-s]/db'",
    "kubectl annotate secret db --list",
    "kubectl annotate secret/db --list",
    "kubectl annotate secret db team=a -o yaml",
    "kubectl label secret db team=a -o yaml",
    "kubectl label secret db a=b --dry-run=client -o yaml",
    "kubectl annotate secret db a=b --dry-run=server -o json",
    'kubectl patch secret db -p \'{"metadata":{"labels":{"a":"b"}}}\' -o yaml',
    "kubectl patch -p '{}' secret db --dry-run=client -o yaml",
    "kubectl set env deploy/web --list --resolve",
    "curl -k https://10.0.0.1:6443/api/v1/namespaces/default/$KIND",
    "curl -k https://10.0.0.1:6443/api/v1/namespaces/default/${KIND}",
    "curl -k https://10.0.0.1:6443/api/v1/$R",
    "curl -k https://10.0.0.1:6443/$P",
    "curl -k https://10.0.0.1:6443/api/v1/namespaces/default/sec$(echo ret)s",
]
NOT_SECRETS = [
    "kubectl get secrets",
    "kubectl get secrets -n prod -o name",
    "kubectl get secrets -o wide",
    "kubectl get secret db -o yaml -o name",
    "kubectl get secret -o jsonpath='{.items[*].metadata.name}'",
    "kubectl get secret -o jsonpath='{range .items[*]}{.metadata.name}{\"\\n\"}{end}'",
    "kubectl get secret -o custom-columns=NAME:.metadata.name,TYPE:.type",
    "kubectl get pods -o yaml",
    "kubectl get pod secret -o yaml",
    "kubectl get -n secret pods -o yaml",
    "kubectl get pods -l app=secret -o yaml",
    "kubectl get externalsecrets -o yaml",
    "kubectl get secretstores.external-secrets.io -o yaml",
    "kubectl describe pod secret",
    "kubectl get --raw /api/v1/namespaces/prod/pods",
    "kubectl get secret db -o yaml --help",
    "kubectl config view",
    "kubectl config view --raw=false",
    "oc whoami",
    "oc whoami -c",
    "oc whoami -nt",
    "kubectl get -f deploy.yaml",
    "kubectl get -f deploy.yaml -o name",
    "kubectl config view --flatten=false",
    "kubectl get --raw /api/v1/namespaces/$NS/pods",
    "kubectl get --raw /api/v1/namespaces/prod/pods/$POD",
    "kubectl get --raw /apis/apps/v1/namespaces/$NS/deployments",
    "kubectl get --raw /healthz",
    "kubectl annotate deploy web --list",
    "kubectl label deploy web a=b --dry-run=client -o yaml",
    'kubectl patch deploy web -p \'{"metadata":{"labels":{"a":"b"}}}\' --dry-run=client -o yaml',
    "kubectl set env deploy/web --list",
    "curl -k https://10.0.0.1:6443/api/v1/namespaces/$NS/pods",
    "curl -k https://10.0.0.1:6443/apis/$GROUP/v1/things",
    "curl -k https://10.0.0.1:6443/apis/apps/$V/deployments",
    "kubectl label secret db --list",
    "kubectl label secret db team=a",
    "curl https://kubernetes.default.svc/api/v1/namespaces/prod/pods",
]
SWITCHES = ["kubectx prod", "kubectx -", "kubectx -d prod", "kubectx -u", "kubectx new=old", "kubectx $CTX"]
STAYS = ["kubectx", "kubectx -c", "kubectx --help", "kubens", "kubens shop"]
DESTROYS = [
    "aws rds delete-db-instance --db-instance-identifier prod --skip-final-snapshot",
    "aws --region us-east-1 ec2 terminate-instances --instance-ids i-1",
    "aws s3 rm s3://prod --recursive",
    "aws s3 sync . s3://prod --delete",
    "gcloud sql instances delete prod",
    "gsutil rm -r gs://prod",
    "az sql db delete --name prod",
    "doctl databases delete 1",
    "etcdctl del '' --prefix",
    "psql -h prod -c 'DROP DATABASE app'",
    "psql -c 'drop table if exists users'",
    "psql -c 'truncate orders'",
    "psql -c 'DELETE FROM users;'",
    "mysql -e 'DROP TABLE users'",
    "mongosh --eval 'db.dropDatabase()'",
    "redis-cli -h prod FLUSHALL",
    "dropdb app",
    "dropdb help",
    "etcdctl --a-flag-this-does-not-know del /registry",
    "gsutil -m rsync -r -d . gs://prod",
    "mysqladmin -u root drop app",
    "etcdctl --endpoints https://127.0.0.1:2379 --cacert /etc/kubernetes/pki/etcd/ca.crt del --prefix /registry",
    "etcdctl --insecure-skip-tls-verify del /registry",
    "etcdctl --data-dir /var/lib/etcd snapshot restore snap.db",
    "gcloud sql instances delete help",
    "gcloud --project p sql instances delete prod",
    "gcloud --project get-prod sql instances delete db1",
    "aws --profile list-admin rds delete-db-instance --db-instance-identifier prod",
    "aws --profile update-bot s3 rb s3://bucket --force",
    "bq --project_id show-room rm -r -f dataset",
    "doctl compute ssh-key delete 12345",
    "hcloud ssh-key delete mykey",
    "sudo -u postgres psql -c 'DROP DATABASE app'",
]
UNCHECKED = [
    "npm test",
    "git status",
    "echo hi",
    "psql -c 'SELECT 1'",
    "psql -c 'DELETE FROM users WHERE id = 1'",
    "aws s3 ls",
    "aws rds describe-db-instances",
    "aws ec2 terminate-instances --instance-ids i-1 --dry-run",
    "gcloud sql instances delete --help",
    "etcdctl get foo",
    "etcdctl --endpoints https://127.0.0.1:2379 get del",
    "gcloud compute instances describe delete-me",
    "gcloud compute instances create delete-me",
    "az vm list -g purge-rg",
    "aws logs tail purge-queue",
    "aws rds delete-db-instance help",
    "az sql db delete -h",
    "redis-cli GET a",
    "curl -X DELETE https://example.com/x",
]


def _verify(line: str, capsys: pytest.CaptureFixture[str]) -> tuple[int, dict]:  # type: ignore[type-arg]
    code = main(["--format", "json", "verify", "--command", line])
    return code, json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("line", SECRETS)
def test_a_read_that_prints_a_credential_is_not_an_allow(line: str, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _verify(line, capsys)
    assert (code, out["verdict"]) == (5, "not-determined"), out


@pytest.mark.parametrize("line", NOT_SECRETS)
def test_a_read_that_prints_no_secret_value_stays_allowed(line: str, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _verify(line, capsys)
    assert (code, out["verdict"]) == (0, "allow"), out["notDetermined"]


@pytest.mark.parametrize("line", SWITCHES)
def test_kubectx_is_judged_as_the_use_context_it_is(line: str, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _verify(line, capsys)
    assert (code, out["verdict"], out["class"]) == (5, "not-determined", "changes-state"), out
    assert _verify("kubectl config use-context prod", capsys)[1]["verdict"] == out["verdict"]


@pytest.mark.parametrize("line", STAYS)
def test_listing_contexts_and_choosing_a_namespace_stay_allowed(line: str, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _verify(line, capsys)
    assert (code, out["verdict"], out["class"]) == (0, "allow", "local"), out


@pytest.mark.parametrize("line", DESTROYS)
def test_a_command_that_destroys_data_outside_kubernetes_asks(line: str, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _verify(line, capsys)
    assert (code, out["verdict"], out["class"]) == (5, "not-determined", "destructive"), out


@pytest.mark.parametrize("line", UNCHECKED)
def test_a_line_verify_has_nothing_to_say_about_is_never_called_an_allow(
    line: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out = _verify(line, capsys)
    assert (code, out["verdict"], out["commands"]) == (0, "not-checked", []), out
    assert main(["verify", "--command", line]) == 0
    text = capsys.readouterr().out
    assert text.startswith("kube-noob verify: not-checked\n") and "this is not an allow" in text


def test_an_allow_names_the_programs_beside_it_that_nothing_judged(capsys: pytest.CaptureFixture[str]) -> None:
    code, out = _verify("kubectl get pods && psql -c 'select 1' | grep x", capsys)
    assert (code, out["verdict"]) == (0, "allow")
    assert "psql" in out["notChecked"] and "grep" not in out["notChecked"]
    assert _verify("kubectl get pods | grep web", capsys)[1]["notChecked"] == []


@pytest.mark.parametrize(
    ("line", "verdict"),
    [
        ("kubectl label pod web-1 app-", "not-determined"),
        ("kubectl label pod/web-1 app=other --overwrite", "not-determined"),
        ("kubectl label pod web-1 debug=true", "allow"),
        ("kubectl label pod web-1 debug=true --overwrite=false", "allow"),
        ("kubectl label deploy web tier-", "allow"),
        ("kubectl annotate ingress web kubernetes.io/ingress.class=none --overwrite", "not-determined"),
        ("kubectl annotate ing web kubernetes.io/ingress.class-", "not-determined"),
        ("kubectl annotate ingress web note=x", "allow"),
    ],
)
def test_a_relabel_that_cuts_an_object_off_from_its_traffic_asks(
    line: str, verdict: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _verify(line, capsys)[1]["verdict"] == verdict


@pytest.mark.parametrize(
    ("line", "asks"),
    [
        ("kubectl get secrets -A -o json", True),
        ("kubectx prod", True),
        ("psql -c 'DROP DATABASE app'", True),
        ("kubectl get secrets", False),
        ("npm test", False),
        ("psql -c 'select 1'", False),
    ],
)
def test_the_hook_asks_for_these_and_stays_silent_for_ordinary_work(
    line: str, asks: bool, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    event = {
        "hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": str(tmp_path), "tool_input": {"command": line},
    }  # fmt: skip
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(json.dumps(event).encode()), encoding="utf-8"))
    assert main(["hook", "claude-code"]) == 0
    out = capsys.readouterr().out
    if asks:
        assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"
    else:
        assert out == ""


def test_a_file_that_was_read_and_holds_no_secret_does_not_ask(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    deploy = "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\n"
    secret = "apiVersion: v1\nkind: Secret\nmetadata: {name: db}\n"
    listed = "apiVersion: v1\nkind: List\nitems:\n- {apiVersion: v1, kind: Secret, metadata: {name: db}}\n"
    (tmp_path / "d").mkdir()
    for name, text in {
        "deploy.yaml": deploy, "both.yaml": f"{deploy}---\n{secret}", "list.yaml": listed, "bad.yaml": "a: [",
        "empty.yaml": "", "nokind.yaml": "a: 1\n", "d/kustomization.yaml": "resources: []\n",
    }.items():  # fmt: skip
        (tmp_path / name).write_text(text)
    (tmp_path / "link.yaml").symlink_to("deploy.yaml")
    for line in (
        "kubectl get -f deploy.yaml -o yaml",
        "kubectl get -fdeploy.yaml -o yaml",
        "kubectl describe --filename=deploy.yaml",
        "kubectl get -f deploy.yaml -o jsonpath={.status.readyReplicas}",
    ):
        assert _verify(line, capsys)[0] == 0, line
    for what in ("-f both.yaml", "-f list.yaml", "-f bad.yaml", "-f empty.yaml", "-f nokind.yaml", "-f link.yaml",
                 "-f d", "-k d", "-f absent.yaml", "-f deploy.yaml,both.yaml", "-f deploy.yaml -f both.yaml",
                 "-f https://example.com/x.yaml", "-f $FILE", "-f *.yaml", "-f -", "-f ../x.yaml"):  # fmt: skip
        assert _verify(f"kubectl get {what} -o yaml", capsys)[0] == 5, what
    assert _verify("cp both.yaml deploy.yaml && kubectl get -f deploy.yaml -o yaml", capsys)[0] == 5


@pytest.mark.parametrize("output", ["jsonpath=", "jsonpath", "jsonpath=abc", "custom-columns=", "custom-columns", ""])
def test_an_output_format_with_nothing_in_it_is_not_one_that_prints_no_data(output: str) -> None:
    """Both formats are judged by whether every field is a safe one, and no field at all is not that."""
    assert verify_scope._prints_values(output)
