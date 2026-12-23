"""`verify --command` reads an HTTP client that talks to the Kubernetes API server (G561).

Measured on main at 05913a3c (`kube-noob verify --command ...`, exit code after each):

- `curl https://kubernetes.default.svc/api/v1/namespaces/prod` -- allow, class none, 0.
- `curl -X DELETE https://kubernetes.default.svc/api/v1/namespaces/prod` -- allow, class none, 0.
- `ls -la` -- allow, class none, 0.
- `curl -X DELETE https://example.com/x` -- allow, class none, 0.
- `curl -G -d x https://kubernetes.default.svc/api/v1/pods`, `curl -X GET --data x ...` and
  `curl -X DELETE -X GET ...` -- allow, class none, 0.

The DELETE deletes a namespace and everything in it, the same change `kubectl delete ns prod` makes, and that one is
destructive and not determined (exit 5). verify answered allow because it read only the programs it models, and a
request straight to the API server is a cluster change without kubectl. An allow on a command that changes a
cluster is the false pass this product exists to refuse.

What is read: curl, wget, HTTPie (`http`, `https`) and xh (`xh`, `xhs`). The API server is a URL whose host is
the in-cluster Service name (`kubernetes`, `kubernetes.default`, `kubernetes.default.svc`,
`kubernetes.default.svc.<cluster domain>`), `$KUBERNETES_SERVICE_HOST`, port 6443, a loopback host with a path
under `/api` or `/apis` (`kubectl proxy`), or any host with a path only the API server serves (a namespaced or
cluster resource under `/api/v1` or `/apis/GROUP/VERSION`, which is also what a Rancher-style proxy forwards).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from kube_noob import verify
from kube_noob.cli import main

OCP = {"platform": "openshift", "version": "4.20"}
API = "https://kubernetes.default.svc/api/v1/namespaces/prod"


def _verify(cmd: str, cwd: Path) -> dict:  # type: ignore[type-arg]
    plan = verify.plan(cmd, cwd=cwd)
    return verify.evaluate(plan.sources, command=plan, from_command=True, **OCP)  # type: ignore[arg-type]


def _classes(r: dict) -> list[str]:  # type: ignore[type-arg]
    return [c["class"] for c in r["commands"]]


# -- the defect ---------------------------------------------------------------------------------------------------


def test_a_delete_sent_to_the_api_server_is_destructive_and_not_determined(tmp_path: Path) -> None:
    """The same class and verdict as `kubectl delete ns prod`."""
    r = _verify(f"curl -X DELETE {API}", tmp_path)
    kubectl = _verify("kubectl delete ns prod", tmp_path)
    assert r["verdict"] == kubectl["verdict"] == "not-determined"
    assert r["class"] == kubectl["class"] == "destructive"
    assert any("Kubernetes API server" in why and "DELETE" in why for why in r["notDetermined"])


@pytest.mark.parametrize(
    "cmd",
    [
        # curl, every spelling of the method
        f"curl -X DELETE {API}",
        f"curl -XDELETE {API}",
        f"curl --request DELETE {API}",
        f"curl --request=DELETE {API}",
        f"curl -sX DELETE {API}",
        f"curl -sSXDELETE {API}",
        f"curl -X delete {API}",
        f"curl -X Delete {API}",
        f"curl -X PATCH -H 'Content-Type: application/merge-patch+json' -d '{{}}' {API}",
        f"curl -X PUT -d @ns.json {API}",
        f"curl -X POST {API}/pods",
        # curl, a body without -X is a POST (-T a PUT)
        f"curl -d @pod.json {API}/pods",
        f"curl --data-binary @pod.json {API}/pods",
        f"curl --data-raw '{{}}' {API}/pods",
        f"curl --data-urlencode a=b {API}/pods",
        f"curl --json @pod.json {API}/pods",
        f"curl -F f=@pod.json {API}/pods",
        f"curl --form f=@pod.json {API}/pods",
        f"curl -T pod.json {API}/pods/web",
        f"curl --upload-file pod.json {API}/pods/web",
        f"curl --url {API} -X DELETE",
        f"curl --url={API} -X DELETE",
        # wget
        f"wget --method=DELETE {API}",
        f"wget --method DELETE -O- {API}",
        f"wget --post-data '{{}}' {API}/pods",
        f"wget --post-file=pod.json {API}/pods",
        f"wget --method=PUT --body-data '{{}}' {API}",
        # HTTPie and xh
        f"http DELETE {API}",
        f"http delete {API}",
        f"https DELETE {API}",
        f"http PATCH {API} metadata:='{{}}'",
        f"http {API}/pods name=web",
        f"http -f {API}/pods name=web",
        f"xh DELETE {API}",
        f"xhs delete {API}",
        f"xh {API}/pods name=web",
        f"echo '{{}}' | http {API}/pods",
        "http DELETE :8001/api/v1/namespaces/prod",
        f"curl -X DELETE -- {API}",
        f"wget -nv --method=DELETE {API}",
    ],
)
def test_a_request_that_changes_the_api_server_is_not_an_allow(tmp_path: Path, cmd: str) -> None:
    r = _verify(cmd, tmp_path)
    assert r["verdict"] == "not-determined", cmd
    assert r["class"] in {"changes-state", "destructive"}, cmd
    assert r["notDetermined"], cmd


@pytest.mark.parametrize(
    "url",
    [
        "https://kubernetes/api/v1/namespaces/prod",
        "https://kubernetes.default/api/v1/namespaces/prod",
        "https://kubernetes.default.svc:443/api/v1/namespaces/prod",
        "https://kubernetes.default.svc.cluster.local/api/v1/namespaces/prod",
        "https://KUBERNETES.DEFAULT.SVC./healthz",
        "https://kubernetes.default.svc.corp.example/apis/apps/v1/x",
        "kubernetes.default.svc/api/v1/namespaces/prod",
        "https://10.0.0.1:6443/api/v1/namespaces/prod",
        "https://api.ocp.example.com:6443/apis/project.openshift.io/v1/projects/prod",
        "http://localhost:8001/api/v1/namespaces/prod",
        "http://127.0.0.1:8001/apis/apps/v1/namespaces/shop/deployments/web",
        "http://[::1]:8080/api",
        "localhost:8001/api/v1/namespaces/prod",
        "https://rancher.example.com/k8s/clusters/c-abc/api/v1/namespaces/prod",
        "https://203.0.113.9/apis/apps/v1/namespaces/shop/deployments/web",
        "https://$KUBERNETES_SERVICE_HOST/api/v1/namespaces/prod",
        "https://${KUBERNETES_SERVICE_HOST}:${KUBERNETES_SERVICE_PORT}/api/v1/namespaces/prod",
        "https://$APISERVER/api/v1/namespaces/prod",
        "$APISERVER/api/v1/namespaces/prod",
    ],
)
def test_every_address_of_the_api_server_is_read_as_the_api_server(tmp_path: Path, url: str) -> None:
    r = _verify(f'curl -X DELETE "{url}"', tmp_path)
    assert r["verdict"] == "not-determined" and r["class"] == "destructive", url


@pytest.mark.parametrize(
    "host",
    [
        "kubernetes",
        "kubernetes.default",
        "kubernetes.default.svc",
        "kubernetes.default.svc.cluster.local",
        "kubernetes.default.svc.corp.example",
        "Kubernetes.Default.Svc:443",
        "$KUBERNETES_SERVICE_HOST",
        "${KUBERNETES_SERVICE_HOST}:${KUBERNETES_SERVICE_PORT}",
        "10.0.0.1:6443",
    ],
)
def test_the_host_alone_names_the_api_server_whatever_the_path(tmp_path: Path, host: str) -> None:
    """A path no rule recognises (`/x`) still goes to the API server when the host is its own."""
    r = _verify(f'curl -X POST "https://{host}/x"', tmp_path)
    assert r["verdict"] == "not-determined" and r["class"] == "changes-state", host


def test_the_api_server_is_seen_through_wrappers_pipes_and_shells(tmp_path: Path) -> None:
    for cmd in (
        f"sudo curl -X DELETE {API}",
        f"curl -sX DELETE {API} | jq .",
        f"bash -c 'curl -X DELETE {API}'",
        f"env A=1 /usr/bin/curl -X DELETE {API}",
        f"timeout 10 wget --method=DELETE {API}",
        f"true && Curl -X DELETE {API}",
        f"curl.exe -X DELETE {API}",
    ):
        r = _verify(cmd, tmp_path)
        assert r["verdict"] == "not-determined" and r["class"] == "destructive", cmd


def test_a_url_assigned_on_the_line_is_read(tmp_path: Path) -> None:
    r = _verify(f"U={API}; curl -X DELETE $U", tmp_path)
    assert r["verdict"] == "not-determined" and r["class"] == "destructive"


# -- reads --------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        f"curl {API}",
        f"curl -s -H 'Authorization: Bearer $(cat /var/run/secrets/kubernetes.io/serviceaccount/token)' {API}",
        f"curl --cacert /var/run/secrets/kubernetes.io/serviceaccount/ca.crt {API}/pods",
        f"curl -I {API}",
        f"curl --head {API}",
        f"curl -X GET {API}",
        f"curl -X get {API}",
        f"curl -X HEAD {API}",
        f"curl -X OPTIONS {API}",
        f"curl {API}/pods?watch=true",
        f"wget -qO- {API}",
        f"wget --spider {API}",
        f"wget --method=GET {API}",
        f"http {API}",
        f"http GET {API}",
        f"https get {API} Authorization:'Bearer x'",
        f"xh {API}",
        f"echo '{{}}' | http -I {API}/pods",
        "http :8001/api/v1/namespaces/prod",
        "curl http://localhost:8001/api",
        "curl http://localhost:8001/apis",
        # curl itself decides these contradictions: the last -X wins, -X overrides the method a body implies,
        # and -G turns -d into a query string on a GET.
        f"curl -G -d labelSelector=app=web {API}/pods",
        f"curl --get --data-urlencode labelSelector=app=web {API}/pods",
        f"curl -X GET --data x {API}/pods",
        f"curl -X DELETE -X GET {API}",
        f"curl --request=DELETE --request GET {API}",
        f"wget --method=DELETE --method=GET {API}",
    ],
)
def test_a_read_of_the_api_server_is_read_only_and_allowed(tmp_path: Path, cmd: str) -> None:
    """The same answer as `kubectl get`, Secrets included: allowed, recorded as read-only."""
    r = _verify(cmd, tmp_path)
    assert r["verdict"] == "allow", (cmd, r["notDetermined"])
    assert _classes(r) == ["read-only"], cmd


def test_a_read_that_turns_into_a_delete_by_the_last_method_is_not_an_allow(tmp_path: Path) -> None:
    """The neighbour of `-X DELETE -X GET`: the order decides, in both directions."""
    for cmd in (f"curl -X GET -X DELETE {API}", f"curl -G -d x -X DELETE {API}", f"curl -I -X DELETE {API}"):
        r = _verify(cmd, tmp_path)
        assert r["verdict"] == "not-determined" and r["class"] == "destructive", cmd


def test_kubectl_get_and_a_curl_get_of_the_same_secret_get_the_same_answer(tmp_path: Path) -> None:
    a = _verify("kubectl get secret db -n prod -o yaml", tmp_path)
    b = _verify("curl https://kubernetes.default.svc/api/v1/namespaces/prod/secrets/db", tmp_path)
    assert (a["verdict"], a["class"]) == (b["verdict"], b["class"]) == ("not-determined", "read-only")
    assert "Secret" in a["notDetermined"][0] and "Secret" in b["notDetermined"][0]


# -- what is not read ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        f"curl -X $METHOD {API}",
        f"curl --request=$M {API}",
        f"curl $CURL_OPTS {API}",
        f"curl -K req.cfg {API}",
        f"curl --config=req.cfg {API}",
        f"curl -X PROPFIND {API}",
        f"wget --method=$M {API}",
        f"wget -e method=DELETE {API}",
        f"http $M {API}",
        f"http {API} $ITEMS",
        f"curl {API} --next -X DELETE {API}",
    ],
)
def test_a_request_to_the_api_server_whose_method_is_not_readable_is_not_determined(tmp_path: Path, cmd: str) -> None:
    r = _verify(cmd, tmp_path)
    assert r["verdict"] == "not-determined", cmd
    assert r["class"] in {"changes-state", "destructive"}, cmd


def test_exec_attach_portforward_and_proxy_through_the_api_server_run_code_whatever_the_method(
    tmp_path: Path,
) -> None:
    """`kubectl exec` is runs-code and not determined; its request is a GET with an upgrade."""
    for sub in ("exec?command=sh", "attach", "portforward", "proxy/admin"):
        r = _verify(f"curl -H 'Upgrade: websocket' '{API}/pods/web/{sub}'", tmp_path)
        assert r["verdict"] == "not-determined" and r["class"] == "runs-code", sub
    r = _verify(f"curl {API}/services/web:80/proxy/reset", tmp_path)
    assert r["class"] == "runs-code"


# -- what keeps today's answer ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "ls -la",
        "curl -X DELETE https://example.com/x",
        "curl -X POST -d '{}' https://api.github.com/repos/o/r/issues",
        "curl -X POST https://myapp.example.com/api/v1/login",
        "curl -X POST https://myapp.example.com/api/v1/users",
        "curl -X DELETE https://registry.example.com/v2/app/manifests/sha256:abc",
        "curl -fsSL https://get.helm.sh/helm-v3.16.0-linux-amd64.tar.gz -o helm.tgz",
        "wget --post-data x https://example.com/hook",
        "http POST https://example.com/x a=b",
        "xh delete example.com/items/1",
        "curl -X POST $WEBHOOK_URL -d '{}'",
        "curl -X DELETE https://kubernetes.io/docs/",
        "curl -X DELETE https://my-kubernetes.example.com/x",
        "curl -X POST http://localhost:3000/login",
        "curl -o /api/v1/namespaces/x https://example.com/f",
    ],
)
def test_a_request_to_an_unrelated_host_is_not_checked_and_passes(tmp_path: Path, cmd: str) -> None:
    r = _verify(cmd, tmp_path)
    assert (r["verdict"], r["class"]) == ("not-checked", "none"), (cmd, r["notDetermined"])
    assert r["commands"] == [], cmd


# -- what is shown ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cmd", "secret"),
    [
        (f"curl -X DELETE -H 'Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.sekrit' {API}", "sekrit"),
        (f"curl -X DELETE -H'authorization:Bearer sekrit' {API}", "sekrit"),
        (f"curl -X DELETE --header='Authorization: Bearer sekrit' {API}", "sekrit"),
        (f"curl -X DELETE -u admin:sekrit {API}", "sekrit"),
        (f"curl -X DELETE --user=admin:sekrit {API}", "sekrit"),
        (f"curl -X DELETE --oauth2-bearer sekrit {API}", "sekrit"),
        (f"curl -X DELETE -b session=sekrit {API}", "sekrit"),
        (f"curl -X DELETE -H 'Cookie: session=sekrit' {API}", "sekrit"),
        (f"wget --method=DELETE --header='Authorization: Bearer sekrit' {API}", "sekrit"),
        (f"wget --method=DELETE --password=sekrit {API}", "sekrit"),
        (f"wget --method=DELETE --http-password sekrit {API}", "sekrit"),
        (f"http DELETE {API} 'Authorization:Bearer sekrit'", "sekrit"),
        (f"http -a admin:sekrit DELETE {API}", "sekrit"),
        (f"xh --auth=admin:sekrit DELETE {API}", "sekrit"),
        (f"xh --bearer sekrit DELETE {API}", "sekrit"),
    ],
)
def test_a_credential_in_the_request_is_never_shown(tmp_path: Path, cmd: str, secret: str) -> None:
    r = _verify(cmd, tmp_path)
    assert r["verdict"] == "not-determined", cmd
    shown = verify.dumps(r) + verify.text(r) + verify.hook_message(r)
    assert secret not in shown, cmd


def test_the_cli_exits_5_on_a_delete_and_0_on_a_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    base = ["verify", "--platform", "openshift", "--version", "4.20", "--command"]
    assert main([*base, f"curl -X DELETE {API}"]) == 5
    assert main([*base, f"curl {API}"]) == 0
    assert main([*base, "curl -X DELETE https://example.com/x"]) == 0
    capsys.readouterr()
