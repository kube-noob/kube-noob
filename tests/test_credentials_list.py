# ruff: noqa: E501 -- manifests are clearer on one line
"""`kube-noob credentials list`: one list of what lies open, without a value in it (G740)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import credentials
from kube_noob.build import secrets
from kube_noob.cli import main
from tests.test_vuln_scan import image

Obj = dict[str, Any]
PASSWORD, TOKEN = "Tr0ub4dor-and-3", "ghp_" + "a1B2" * 9


def config(name: str, **data: str) -> Obj:
    return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "namespace": "shop"}, "data": data}


def web(*env: Obj, **box: Any) -> Obj:
    held = {"name": "c", "image": "a/b:1", "env": list(env), **box}
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web", "namespace": "shop"},
            "spec": {"template": {"spec": {"containers": [held]}}}}  # fmt: skip


def look(tmp: Path, *objects: Obj, **images: Path) -> Obj:
    found = credentials.Found()
    if objects:
        credentials.text_or_objects("k8s/all.yaml", yaml.safe_dump_all(objects), found)
    for name, path in images.items():
        credentials.image(path, name, found)
    return credentials.report(found)


def test_one_password_in_three_places_is_one_entry(tmp_path: Path) -> None:
    layout = image(tmp_path / "i", {"app/settings.conf": f"db_password={PASSWORD}\n".encode()})
    r = look(tmp_path, config("app", DB_PASSWORD=PASSWORD), web({"name": "ORDERS_PASSWORD", "value": PASSWORD}),
             config("other", DB_PASSWORD="another-one-9"), web=layout)  # fmt: skip
    assert [len(x["places"]) for x in r["credentials"]] == [3, 1] and r["summary"]["inSeveralPlaces"] == 1
    where = " | ".join(p["where"] for p in r["credentials"][0]["places"])
    for part in ("ConfigMap shop/app", "variable ORDERS_PASSWORD", "image web, layer 1, /app/settings.conf"):
        assert part in where
    said = credentials.text(r) + json.dumps(r)
    assert PASSWORD not in said and "another-one" not in said
    assert not re.search(r"\b[0-9a-f]{32}\b", said), "what tells two values to be the same is not shown"


def test_what_makes_two_the_same_is_another_one_in_each_run(monkeypatch: pytest.MonkeyPatch) -> None:
    (one,) = secrets.scan_text(f"password={PASSWORD}", "x")
    monkeypatch.setattr(secrets, "_KEY", b"k" * 32)
    (two,) = secrets.scan_text(f"password={PASSWORD}", "x")
    assert one.same != two.same and "same" not in one.as_dict() and one.same not in repr(one)


@pytest.mark.parametrize(
    ("a", "b"),
    [
        (f"DB_PASSWORD={PASSWORD}", f'spring.datasource.password: "{PASSWORD}"'),
        (f"DB_PASSWORD={PASSWORD}", f"postgres://app:{PASSWORD}@db.shop/orders"),
        (f"GITHUB_TOKEN={TOKEN}", f"git clone https://x:{TOKEN}@github.com/a/b"),
    ],
)
def test_the_same_value_is_known_under_another_name_and_in_an_address(a: str, b: str) -> None:
    (x,), (y,) = secrets.scan_text(a, "a"), secrets.scan_text(b, "b")
    assert x.same == y.same


def test_two_private_keys_are_not_taken_for_one(tmp_path: Path) -> None:
    key = "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n"
    r = look(tmp_path, config("a", k=key.format("MIIa")), config("b", k=key.format("MIIb")))
    assert [len(x["places"]) for x in r["credentials"]] == [1, 1]


def test_the_values_of_a_secret_are_not_read_and_a_file_that_has_them_is_told(tmp_path: Path) -> None:
    secret = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": "db", "namespace": "shop"},
        "stringData": {"password": PASSWORD},
    }
    r = look(tmp_path, secret, config("app", DB_PASSWORD=PASSWORD))
    assert {len(x["places"]) for x in r["credentials"]} == {1}, "that they are the same would say what it is"
    assert "values of a Secret in a file" in credentials.text(r) and PASSWORD not in json.dumps(r)
    secret["metadata"] |= {"uid": "1", "annotations": {credentials._LAST: json.dumps(secret)}}
    r = look(tmp_path, secret)
    assert [x["kind"] for x in r["credentials"]] == ["values of a Secret in an annotation"]
    assert PASSWORD not in json.dumps(r)


@pytest.mark.parametrize(
    "harmless",
    [
        web({"name": "DB_PASSWORD_FILE", "value": "/run/secrets/db"}),
        web({"name": "DB_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "db", "key": "p"}}}),
        config("app", DB_HOST="db.shop.svc", LOG_LEVEL="debug", password="changeme-please"),
        config("app", **{"app.yaml": "password: ${DB_PASSWORD}\nurl: https://example.com/\n"}),
        {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "token-service-with-a-long-name"}, "spec": {}},
    ],
)
def test_what_only_points_at_a_credential_is_none(tmp_path: Path, harmless: Obj) -> None:
    assert look(tmp_path, harmless)["credentials"] == []


@pytest.mark.parametrize(
    ("where", "holder"),
    [
        ("args", web(args=["--api-key", f"--db-password={PASSWORD}"])),
        ("command", web(command=["sh", "-c", f"curl -H 'Authorization: {TOKEN}' https://a"])),
        (
            "annotations",
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "s", "annotations": {"hook": f"https://u:{PASSWORD}@ci.example.org"}},
            },
        ),
        (
            "spec.url",
            {
                "apiVersion": "a.io/v1",
                "kind": "Source",
                "metadata": {"name": "s"},
                "spec": {"url": f"https://u:{PASSWORD}@git.example.org/x"},
            },
        ),
    ],
)
def test_it_is_found_wherever_somebody_put_it(tmp_path: Path, where: str, holder: Obj) -> None:
    (x,) = look(tmp_path, holder)["credentials"]
    assert where in x["places"][0]["where"]


def test_a_report_of_trivy_is_in_the_same_list(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    doc = {"SchemaVersion": 2, "ArtifactName": "web:1", "ArtifactType": "container_image", "Metadata": {"DiffIDs": ["sha256:" + "a" * 64]},
           "Results": [{"Target": "/app/key", "Class": "secret", "Secrets": [
               {"RuleID": "github-pat", "Title": "GitHub Personal Access Token", "Severity": "CRITICAL", "StartLine": 3, "Match": "token=****",
                "Layer": {"DiffID": "sha256:" + "a" * 64}}]}]}  # fmt: skip
    (tmp_path / "t.json").write_text(json.dumps(doc))
    assert main(["credentials", "list", "-r", str(tmp_path / "t.json"), "--format", "text"]) == 1
    assert "/app/key" in capsys.readouterr().out


def test_a_report_without_a_secret_is_not_a_clean_image(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    doc = {"SchemaVersion": 2, "ArtifactName": "web:1", "ArtifactType": "container_image", "Metadata": {},
           "Results": [{"Target": "web:1 (debian 12)", "Class": "os-pkgs", "Type": "debian", "Packages": [{"Name": "bash", "Version": "5"}]}]}  # fmt: skip
    (tmp_path / "t.json").write_text(json.dumps(doc))
    assert main(["credentials", "list", "-r", str(tmp_path / "t.json"), "--format", "text"]) == 5
    assert "--image" in capsys.readouterr().out


def test_accepted_ones_are_shown_and_do_not_count(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    at = tmp_path / "a.yaml"
    at.write_text(yaml.safe_dump(config("app", DB_PASSWORD=PASSWORD)))
    line = ["credentials", "list", "-f", str(at), "--format", "json"]
    assert main(line) == 1
    (x,) = json.loads(capsys.readouterr().out)["credentials"]
    ident = x["places"][0]["id"]
    assert main([*line, "--accept", ident]) == 0
    assert json.loads(capsys.readouterr().out)["credentials"][0]["open"] is False
    # Another value in the same place is the same entry, and the id says nothing of the value
    at.write_text(yaml.safe_dump(config("app", DB_PASSWORD="something-else-7")))
    assert main([*line, "--accept", ident]) == 0
    assert main([*line, "--accept", "CR-0000000000"]) == 2


def test_nothing_looked_at_is_not_clean(tmp_path: Path) -> None:
    assert main(["credentials", "list"]) == 2
    (tmp_path / "e.yaml").write_text("")
    assert main(["credentials", "list", "-f", str(tmp_path / "e.yaml")]) != 0


# -- what the red team found -------------------------------------------------------------------------------------------

OTHER = "c0rrect-Horse-7"


def made(kind: str, spec: Obj, name: str = "x", ns: str | None = "shop") -> Obj:
    return {
        "apiVersion": "x.io/v1",
        "kind": kind,
        "metadata": {"name": name, **({"namespace": ns} if ns else {})},
        "spec": spec,
    }


@pytest.mark.parametrize("holder", [
    made("HelmRelease", {"values": {"env": {"GITHUB_TOKEN": TOKEN}}}),
    made("SparkApplication", {"driver": {"env": [{"name": "GITHUB_TOKEN", "value": TOKEN}]}}),
    made("HelmRelease", {"values": {"db": {"password": PASSWORD}}}), made("HelmRelease", {"values": {"db": {"password": 48151623}}}),
    {"db": {"password": PASSWORD}}, {"secretGenerator": [{"name": "db", "literals": [f"password={PASSWORD}"]}]},
    made("Application", {"source": {"helm": {"parameters": [{"name": "db.password", "value": PASSWORD}]}}}),
    config("a", **{"appsettings.json": json.dumps({"Db": {"Password": PASSWORD}})}),
    config("a", **{"appsettings.json": json.dumps({"Db": {"Password": PASSWORD}}, indent=1)}),
    web({"name": "CONFIG", "value": json.dumps({"Password": PASSWORD})}),
    config("a", **{"config.json": json.dumps({"auths": {"r.io": {"username": "u", "password": PASSWORD}}})}),
    web(args=["--password", PASSWORD]), web(command=["run", "--db-password", PASSWORD, "--port", "80"]),
    web({"name": "DB_PASS", "value": PASSWORD}), web({"name": "MYSQL_PWD", "value": PASSWORD}), config("a", DB_PASS=PASSWORD),
    web({"name": "PGPASSWORD", "value": "hunter2"}), config("a", dbPassword=PASSWORD), config("a", SECRET_KEY_BASE=PASSWORD),
    config("a", **{"app.conf": f"password={PASSWORD}\nca: |\n  -----BEGIN CERTIFICATE-----\n  MIIB\n  -----END CERTIFICATE-----\n"}),
    config("a", **{"min.json": '{"a":"' + "x" * 9_000 + f'","t":"{TOKEN}"}}'}),
])  # fmt: skip
def test_ordinary_places_and_spellings_are_seen(tmp_path: Path, holder: Obj) -> None:
    r = look(tmp_path, holder)
    assert r["summary"]["credentials"] == 1 and r["summary"]["places"] == 1, r
    assert PASSWORD not in json.dumps(r) and TOKEN not in json.dumps(r) + credentials.text(r)


@pytest.mark.parametrize("holder", [
    config("a", max_tokens="100000000", tokenizer="bert-base-uncased", secretName="db-credentials", password_hash_algorithm="bcrypt-sha256"),
    made("Ingress", {"tls": [{"secretName": "web-tls-certificate"}]}), made("X", {"passwordSecretRef": {"name": "db-password", "key": "password"}}),
    made("HelmRelease", {"values": {"auth": {"existingSecret": "db-credentials", "secretKey": "redis-password", "secret": "db-credentials"}}}),
    config("a", **{"policy.rego": "token := input.request.token\npassword = object.get(input, 'password', '')\n"}),
    config("a", password="true", token="null"), made("X", {"tokenTTL": "3600seconds", "passwordPolicy": "strong-enough"}),
    web({"name": "AUTH_TOKEN_URL", "value": "auth.example.org/token"}), web(args=["--token-ttl", "3600seconds", "--password", "--verbose"]),
])  # fmt: skip
def test_ordinary_settings_are_no_passwords(tmp_path: Path, holder: Obj) -> None:
    assert look(tmp_path, holder)["credentials"] == []


def test_two_credentials_in_one_line_are_two(tmp_path: Path) -> None:
    r = look(tmp_path, config("a", both=f"{TOKEN} glpat-abcdefghij0123456789"))
    assert r["summary"]["credentials"] == 2


def test_a_limit_that_is_reached_is_told(tmp_path: Path) -> None:
    some = "\n".join(f"password{n}=aB3dEfGh{n:04}" for n in range(60))
    assert look(tmp_path, config("a", f=some))["summary"]["credentials"] == 60
    many = "\n".join(f"password{n}=aB3dEfGh{n:04}" for n in range(300))
    r = look(tmp_path, config("a", f=many))
    assert r["summary"]["credentials"] == 200 and "more is in it" in " ".join(r["notDetermined"])


def test_an_id_is_of_one_credential(tmp_path: Path) -> None:
    dev, prod = made("X", {}, "app", None), made("X", {}, "app", None)
    for o, v in ((dev, PASSWORD), (prod, OTHER)):
        o |= {"kind": "ConfigMap", "data": {"DB_PASSWORD": v}}
    found = credentials.Found()
    for file, o in (("dev/app.yaml", dev), ("prod/app.yaml", prod)):
        credentials.text_or_objects(file, yaml.safe_dump(o), found)
    first, second = (x["places"][0]["id"] for x in credentials.report(found)["credentials"])
    assert first != second and credentials.report(found, [first])["summary"]["open"] == 1
    # Three in one value, and the same object in the exports of two clusters
    r = look(tmp_path, web({"name": "X", "value": f"password={PASSWORD} secret={OTHER} token=another-0ne-7"}))
    assert len({p["id"] for x in r["credentials"] for p in x["places"]}) == 3
    r = look(tmp_path, config("app", DB_PASSWORD=PASSWORD), config("app", DB_PASSWORD=OTHER))
    assert len({p["id"] for x in r["credentials"] for p in x["places"]}) == 2


def test_what_was_edited_away_is_still_in_the_annotation(tmp_path: Path) -> None:
    before = web({"name": "DB_PASSWORD", "value": PASSWORD})
    now = web({"name": "DB_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "db", "key": "p"}}})
    now["metadata"]["annotations"] = {credentials._LAST: json.dumps(before)}
    (x,) = look(tmp_path, now)["credentials"]
    assert "last-applied" in x["places"][0]["where"]
    same = web({"name": "DB_PASSWORD", "value": PASSWORD})
    same["metadata"]["annotations"] = {credentials._LAST: json.dumps(before)}
    assert look(tmp_path, same)["summary"]["places"] == 1


def test_an_export_of_a_secret_is_told_and_does_not_count(tmp_path: Path) -> None:
    exported = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": "db", "namespace": "shop", "uid": "1"},
        "data": {"p": "eA=="},
    }
    r = look(tmp_path, exported)
    assert r["summary"]["credentials"] == 0 and "as an export has" in credentials.text(r)


def test_a_bare_list_and_a_folder_are_looked_at(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "items.json").write_text(json.dumps([config("a", DB_PASSWORD=PASSWORD)]))
    assert main(["credentials", "list", "-f", str(tmp_path / "items.json"), "--format", "text"]) == 1
    k8s = tmp_path / "k8s"
    (k8s / "sub").mkdir(parents=True)
    (k8s / "ok.yaml").write_text(yaml.safe_dump(config("a", LEVEL="debug")))
    capsys.readouterr()
    assert main(["credentials", "list", "-f", str(k8s), "--format", "text"]) == 0
    (k8s / ".env").write_text(f"DB_PASSWORD={PASSWORD}\n")
    (k8s / "sub" / "app.tfvars").write_text(f'db_password = "{OTHER}"\n')
    (k8s / "sub" / "app.py").write_text("token = request.headers['x-token-of-it']\n")
    (k8s / "sub" / "chart.yaml").write_text("a: {{ .Values.x }}\n{{- if .b }}\n")
    capsys.readouterr()
    assert main(["credentials", "list", "-f", str(k8s), "--format", "json"]) == 1
    r = json.loads(capsys.readouterr().out)
    where = " ".join(p["where"] for x in r["credentials"] for p in x["places"])
    assert r["summary"]["credentials"] == 2 and ".env, line 1" in where and "app.tfvars, line 1" in where
    assert any("chart.yaml" in g for g in r["notDetermined"])


def test_files_of_an_image_without_an_ending_and_long_ones(tmp_path: Path) -> None:
    layout = image(tmp_path / "i", {"app/settings": f"password={PASSWORD}\n".encode(),
                                    "app/a.conf": b"x" * 1_100_000 + f"\npassword={OTHER}\n".encode()})  # fmt: skip
    r = look(tmp_path, web=layout)
    assert "/app/settings" in json.dumps(r["credentials"]) and "/app/a.conf" in " ".join(r["notDetermined"])


# -- and what the second one found -------------------------------------------------------------------------------------


@pytest.mark.parametrize("box", [
    {"command": ["mysqldump", "-uroot", "-pMyRootPass99", "shopdb"]}, {"command": ["sh", "-c", "mysql -h db -uroot -pMyRootPass99 -e 'select 1'"]},
])  # fmt: skip
def test_a_password_that_is_glued_to_its_option_is_found_and_not_shown(tmp_path: Path, box: Obj) -> None:
    r = look(tmp_path, web(**box))
    assert [x["kind"] for x in r["credentials"]] == ["password on a command line"] and "RootPass99" not in json.dumps(
        r
    ) + credentials.text(r)


def test_an_option_that_holds_something_is_never_a_name(tmp_path: Path) -> None:
    r = look(tmp_path, web(args=["-pS3cr3tMarkerB", f"postgres://app:{PASSWORD}@db/x"]))
    assert r["summary"]["credentials"] == 1 and "S3cr3tMarkerB" not in json.dumps(r) + credentials.text(r)


@pytest.mark.parametrize(("name", "body"), [
    ("compose.yaml", "services:\n  db:\n    environment:\n    - POSTGRES_PASSWORD=hunter2\n"),
    ("kustomization.yaml", "secretGenerator:\n- name: db\n  literals:\n  - password=hunter2\n"),
    (".env", "export DB_PASSWORD='hunter2'\n"), ("app.properties", "db.password = hunter2\n"),
    ("a.yaml", "replicas: 1\n# adminPassword: RealPassw0rd123\n"), ("b.yaml", f"replicas: 1\nx: 2\n  # token: {TOKEN}\n"),
    ("redis.txt", "url redis://:S3cretRedis99@redis:6379/0\n"),
    ("azure.txt", "DefaultEndpointsProtocol=https;AccountName=x;AccountKey=" + "a1B2" * 20 + "==;EndpointSuffix=core.windows.net\n"),
    ("settings.py", 'DEBUG = True\nDB_PASSWORD = "Sup3rS3cret9"\n'), ("main.go", 'const apiToken = "Sup3rS3cret9"\n'),
])  # fmt: skip
def test_short_ones_comments_and_other_forms_are_seen(tmp_path: Path, name: str, body: str) -> None:
    (tmp_path / name).write_text(body)
    found = credentials.Found()
    credentials.folder(tmp_path, found)
    r = credentials.report(found)
    assert r["summary"]["credentials"] == 1 and "hunter2" not in json.dumps(r), r


@pytest.mark.parametrize(("name", "body"), [
    ("s.yaml", yaml.safe_dump({"apiVersion": "bitnami.com/v1alpha1", "kind": "SealedSecret", "metadata": {"name": "a"}, "spec": {"encryptedData": {"password": "AgBy3i4OJSWK" * 9}}})),
    ("sops.yaml", "password: ENC[AES256_GCM,data:Tr7o=,iv:1=,tag:k=,type:str]\n"), ("sops.env", "PASSWORD=ENC[AES256_GCM,data:Tr7o=,type:str]\n"),
    ("es.yaml", yaml.safe_dump(made("ExternalSecret", {"data": [{"secretKey": "DB_PASSWORD"}, {"secretKey": "clientSecret"}]}))),
    ("package.json", json.dumps({"dependencies": {"jsonwebtoken": "^9.0.2", "csrf-token": "1.2.3"}}, indent=1)),
    ("main.py", "token = get_token()\npassword = args.password\nsecret: str = field(default='')\n"),
    ("api.yaml", "password: string\ntoken: required\n"), ("README.md", "Set the password: see below. The token = what you got.\n"),
])  # fmt: skip
def test_who_does_it_right_is_not_told_off(tmp_path: Path, name: str, body: str) -> None:
    (tmp_path / name).write_text(body)
    found = credentials.Found()
    credentials.folder(tmp_path, found)
    assert credentials.report(found)["credentials"] == []


def test_every_file_is_read_or_told(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    text = json.dumps({"Db": {"Password": PASSWORD}})
    (tmp_path / "appsettings.json").write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
    assert main(["credentials", "list", "-f", str(tmp_path / "appsettings.json"), "--format", "text"]) == 1
    assert main(["credentials", "list", "-f", str(tmp_path), "--format", "text"]) == 1
    (tmp_path / "appsettings.json").unlink()
    (tmp_path / "chart.tgz").write_bytes(b"\x1f\x8b\x00\x00packed")
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\x00")
    capsys.readouterr()
    assert main(["credentials", "list", "-f", str(tmp_path), "--format", "text"]) == 5
    said = capsys.readouterr().out
    assert "chart.tgz: no text" in said and "logo.png" not in said
    (tmp_path / "chart.tgz").unlink()
    (tmp_path / "shut.yaml").write_text("a: 1\n")
    real = Path.read_bytes
    monkeypatch.setattr(
        Path, "read_bytes", lambda p: (_ for _ in ()).throw(PermissionError()) if p.name == "shut.yaml" else real(p)
    )
    assert main(["credentials", "list", "-f", str(tmp_path), "--format", "text"]) == 5
    assert "shut.yaml: it cannot be read" in capsys.readouterr().out
    assert main(["credentials", "list", "-f", str(tmp_path / "gone.yaml")]) == 2


def test_an_image_with_text_as_windows_writes_it(tmp_path: Path) -> None:
    text = json.dumps({"Db": {"Password": PASSWORD}}).encode("utf-16-le")
    r = look(tmp_path, web=image(tmp_path / "i", {"app/appsettings.json": b"\xff\xfe" + text}))
    assert r["summary"]["credentials"] == 1


def test_many_in_one_place_are_told_apart_without_looking_at_all_of_them_each_time() -> None:
    places = [credentials.Place("k", "one place", "****", "manifest", same=f"{n}") for n in range(30_000)]
    credentials._tell_apart(places)
    assert len({p.id for p in places}) == 30_000
