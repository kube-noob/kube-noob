"""Kyverno's verifyImages rules, decided from files and written as an admission policy (G663).

The evidence is what real cosign binaries saved (``tests/data/cosign/layouts.json``, see ``test_cosign_verify.py``).
How an image reference is read is held to Kyverno's own Go code by ``scripts/verify_images_refs.py`` on twenty
thousand made-up references, and the written policy to an API server by ``scripts/verify_images_apiserver.py``; the
tests here keep a part of both tables.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import cosign_verify as cv
from kube_noob import kyverno_images as ki
from kube_noob import vap
from kube_noob.cli import main

DATA = Path(__file__).parent / "data" / "cosign"
LAYOUTS: dict[str, dict[str, str]] = json.loads((DATA / "layouts.json").read_text())
NOW = 1796083200  # 2026-12-01: after every test certificate has expired, as when a policy is checked months later
A, B = "sha256:" + "a" * 64, "sha256:" + "b" * 64
SLSA = "https://slsa.dev/provenance/v0.2"


def trust(name: str) -> str:
    return (DATA / "trust" / name).read_text()


def digest_of(layout: str) -> str:
    index = json.loads(LAYOUTS[layout]["index.json"])
    return str(next(m["digest"] for m in index["manifests"] if "image" in m["annotations"]["kind"]))


def save(root: Path, repository: str, layout: str) -> str:
    """A recorded layout put under ``root/<registry>/<repository>/``, as ``cosign save --dir`` would. Its image."""
    for relative, text in LAYOUTS[layout].items():
        path = root / repository / layout / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return f"{repository}@{digest_of(layout)}"


def keys(*names: str, **more: Any) -> dict[str, Any]:
    """An attestor set of public keys, with the log left out as it is when a signature was not uploaded to one."""
    return {
        "entries": [{"keys": {"publicKeys": trust(f"{n}.pub"), "rekor": {"ignoreTlog": True}}} for n in names],
        **more,
    }


def policy(*entries: dict[str, Any], action: str = "Enforce", name: str = "check", **rule: Any) -> dict[str, Any]:
    made = [{"mutateDigest": False, **e} for e in entries]
    return {
        "apiVersion": "kyverno.io/v1",
        "kind": "ClusterPolicy",
        "metadata": {"name": name},
        "spec": {
            "validationFailureAction": action,
            "background": False,
            "rules": [
                {"name": "images", "match": {"any": [{"resources": {"kinds": ["Pod"]}}]}, "verifyImages": made, **rule}
            ],
        },
    }


def pod(*images: str, name: str = "p", init: tuple[str, ...] = ()) -> dict[str, Any]:
    spec: dict[str, Any] = {"containers": [{"name": f"c{i}", "image": image} for i, image in enumerate(images)]}
    if init:
        spec["initContainers"] = [{"name": f"i{i}", "image": image} for i, image in enumerate(init)]
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": "default"}, "spec": spec}


def deployment(*images: str) -> dict[str, Any]:
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "d", "namespace": "default"},
        "spec": {
            "selector": {"matchLabels": {"a": "b"}},
            "template": {"metadata": {"labels": {"a": "b"}}, "spec": pod(*images)["spec"]},
        },
    }


def run(policies: Any, manifests: list[dict[str, Any]], root: Path | None, **more: Any) -> dict[str, Any]:
    ctx = ki.Context(
        cv.Evidence(root) if root else None, more.pop("trust", None), more.pop("now", NOW), more.pop("digests", {})
    )
    return ki.report(policies if isinstance(policies, list) else [policies], manifests, ctx, stamp="2026-12-01", **more)


def statuses(rep: dict[str, Any]) -> list[tuple[str, str]]:
    return [(r["status"], r.get("reason", "")) for r in rep["images"]]


# -- reading an image reference ----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("written", "reads"),
    [
        ("nginx", "docker.io/nginx:latest"),
        ("nginx:1.25", "docker.io/nginx:1.25"),
        ("library/nginx", "docker.io/library/nginx:latest"),
        ("docker.io/library/nginx", "docker.io/library/nginx:latest"),
        ("index.docker.io/nginx", "index.docker.io/nginx:latest"),
        (f"nginx@{A}", f"docker.io/nginx@{A}"),
        (f"nginx:1.25@{A}", f"docker.io/nginx@{A}"),
        ("ghcr.io/org/app:v1", "ghcr.io/org/app:v1"),
        ("localhost/app", "localhost/app:latest"),
        ("localhost:5000/app:1", "localhost:5000/app:1"),
        ("[::1]:5000/app", "[::1]:5000/app:latest"),
        ("Foo/bar", "Foo/bar:latest"),
        ("foo_bar/baz", "docker.io/foo_bar/baz:latest"),
        ("a.b_c/d", "a.b_c/d:latest"),
        ("app@sha512:" + "a" * 128, "docker.io/app@sha512:" + "a" * 128),
    ],
)
def test_an_image_is_read_as_kyverno_reads_it(written: str, reads: str) -> None:
    """The answers are Kyverno's ``GetImageInfo`` (``scripts/verify_images_refs.py`` asks the Go code itself)."""
    assert str(ki.parse_image(written)) == reads


@pytest.mark.parametrize(
    "written",
    [
        "",
        " nginx",
        "nginx ",
        "foo/Bar",
        "REGISTRY/app:",
        "app:",
        "app@sha256:abc",
        "app@sha256:" + "A" * 64,
        "app@sha256:" + "a" * 63,
        "app@md5:" + "a" * 32,
        "a..b/c",
        "nginx//app",
        "http://nginx",
        "x" * 256,
        "app:" + "t" * 129,
    ],
)
def test_what_kyverno_cannot_read_is_not_read_here_either(written: str) -> None:
    with pytest.raises(ki.BadImage):
        ki.parse_image(written)


def test_the_first_part_with_an_underscore_is_the_registry_to_kyverno() -> None:
    """Found by the Go oracle: such a part is no domain to the grammar, and Kyverno names it the registry anyway."""
    image = ki.parse_image("a.b_c/d/e")
    assert (image.registry, image.path) == ("a.b_c", "d/e")


def test_every_image_of_a_pod_and_of_each_controller_is_found() -> None:
    spec = {
        "initContainers": [{"name": "i", "image": "init:1"}],
        "containers": [{"name": "c", "image": "main:1"}],
        "ephemeralContainers": [{"name": "e", "image": "debug:1"}],
    }
    for kind, path in (
        ("Pod", "/spec"),
        ("Deployment", "/spec/template/spec"),
        ("DaemonSet", "/spec/template/spec"),
        ("StatefulSet", "/spec/template/spec"),
        ("Job", "/spec/template/spec"),
        ("ReplicaSet", "/spec/template/spec"),
        ("ReplicationController", "/spec/template/spec"),
        ("CronJob", "/spec/jobTemplate/spec/template/spec"),
    ):
        resource: dict[str, Any] = {"kind": kind}
        at = resource
        for key in path.strip("/").split("/"):
            at = at.setdefault(key, {})
        at.update(copy.deepcopy(spec))
        found = ki.images_of(resource)
        assert [f.written for f in found] == ["init:1", "main:1", "debug:1"], kind
        assert found[0].pointer == f"{path}/initContainers/0/image"
    assert ki.images_of({"kind": "Service", "spec": {}}) == []


def test_two_containers_of_one_name_are_one_image_and_a_bad_reference_is_an_error() -> None:
    twice = {"kind": "Pod", "spec": {"containers": [{"name": "c", "image": "a:1"}, {"name": "c", "image": "b:1"}]}}
    assert [f.written for f in ki.images_of(twice)] == ["b:1"]
    with pytest.raises(ki.ExtractError, match="invalid image"):
        ki.images_of(pod("Not A Reference"))
    blank = {"kind": "Pod", "spec": {"containers": [{"name": "c", "image": " "}, {"name": "d"}]}}
    assert ki.images_of(blank) == []


def test_an_image_extractor_finds_the_image_of_a_kind_that_is_no_pod() -> None:
    run_ = {"kind": "TaskRun", "spec": {"taskRef": {"name": "t", "bundle": "ghcr.io/org/tasks:v1"}}}
    by_key = {"TaskRun": [{"name": "taskruns", "path": "/spec/taskRef", "value": "bundle", "key": "name"}]}
    assert [(f.written, f.pointer) for f in ki.images_of(run_, by_key)] == [
        ("ghcr.io/org/tasks:v1", "/spec/taskRef/bundle")
    ]
    steps = {
        "kind": "TaskRun",
        "status": {"taskSpec": {"steps": [{"name": "a", "image": "x:1"}, {"name": "b", "image": "y:1"}]}},
    }
    every = {"TaskRun": [{"path": "/status/taskSpec/steps/*", "value": "image", "key": "name"}]}
    assert [f.written for f in ki.images_of(steps, every)] == ["x:1", "y:1"]


# -- reading a rule ----------------------------------------------------------------------------------------------------


def test_a_rule_is_read_with_the_defaults_the_api_server_fills_in() -> None:
    made = policy({"imageReferences": ["ghcr.io/org/*"], "attestors": [keys("a")]})
    del made["spec"]["rules"][0]["verifyImages"][0]["mutateDigest"]
    rules = ki.rules_of(made)
    assert [(r.name, r.source, r.refused) for r in rules] == [
        ("images", "images", ""),
        ("autogen-images", "images", ""),
        ("autogen-cronjob-images", "images", ""),
    ]
    entry = rules[0].entries[0]
    assert (entry.mutate_digest, entry.verify_digest, entry.required, entry.action) == (True, True, True, "Enforce")
    options = entry.attestors[0].entries[0].options
    assert options is not None and options.ignore_tlog is True and options.ignore_sct is False


def test_a_key_without_a_rekor_block_asks_for_a_log_entry_as_kyverno_does() -> None:
    """The library's verify-image rule names a key and nothing else. Kyverno then asks Rekor about the signature."""
    made = policy({"imageReferences": ["*"], "attestors": [{"entries": [{"keys": {"publicKeys": trust("a.pub")}}]}]})
    options = ki.rules_of(made)[0].entries[0].attestors[0].entries[0].options
    assert options is not None and options.ignore_tlog is False


def test_several_keys_in_one_text_are_several_attestors_and_the_old_fields_are_converted() -> None:
    both = trust("a.pub") + trust("b.pub")
    made = policy({"imageReferences": ["*"], "attestors": [{"count": 1, "entries": [{"keys": {"publicKeys": both}}]}]})
    one = ki.rules_of(made)[0].entries[0].attestors[0]
    assert (one.count, len(one.entries)) == (1, 2)
    old = policy({"image": "ghcr.io/org/*", "key": trust("a.pub")})
    entry = ki.rules_of(old)[0].entries[0]
    assert entry.references == ["ghcr.io/org/*"] and len(entry.attestors) == 1
    keyless = policy({"image": "ghcr.io/org/*", "issuer": "https://issuer.example", "subject": "me@example.com"})
    options = ki.rules_of(keyless)[0].entries[0].attestors[0].entries[0].options
    assert options is not None and (options.issuer, options.subject) == ("https://issuer.example", "me@example.com")


REFUSED: list[tuple[str, dict[str, Any], dict[str, Any]]] = [
    ("a context", {"imageReferences": ["*"]}, {"context": [{"name": "keys", "configMap": {"name": "k"}}]}),
    ("preconditions", {"imageReferences": ["*"]}, {"preconditions": {"all": []}}),
    (
        "a variable",
        {"imageReferences": ["*"], "attestors": [{"entries": [{"keys": {"publicKeys": "{{ k.data.x }}"}}]}]},
        {},
    ),
    ("a KMS", {"imageReferences": ["*"], "attestors": [{"entries": [{"keys": {"kms": "gcpkms://x"}}]}]}, {}),
    ("a Secret", {"imageReferences": ["*"], "attestors": [{"entries": [{"keys": {"secret": {"name": "s"}}}]}]}, {}),
    (
        "a reference",
        {"imageReferences": ["*"], "attestors": [{"entries": [{"keys": {"publicKeys": "k8s://ns/key"}}]}]},
        {},
    ),
    ("the type Notary", {"type": "Notary", "imageReferences": ["*"]}, {}),
    ("cosignOCI11", {"cosignOCI11": True, "imageReferences": ["*"]}, {}),
    ("a validate block", {"imageReferences": ["*"], "validate": {"deny": {}}}, {}),
    ("no image reference", {"attestors": []}, {}),
    ("mutateDigest", {"imageReferences": ["*"], "mutateDigest": True, "failureAction": "Audit"}, {}),
    (
        "a timestamp authority",
        {
            "imageReferences": ["*"],
            "attestors": [
                {"entries": [{"keys": {"publicKeys": "-----BEGIN PUBLIC KEY-----", "ctlog": {"tsaCertChain": "x"}}}]}
            ],
        },
        {},
    ),
    ("an attestation without attestors", {"imageReferences": ["*"], "attestations": [{"type": SLSA}]}, {}),
    ("an attestation without a type", {"imageReferences": ["*"], "attestations": [{"attestors": []}]}, {}),
    (
        "reads the request",
        {
            "imageReferences": ["*"],
            "attestations": [
                {
                    "type": SLSA,
                    "attestors": [{"entries": [{"keys": {"publicKeys": "-----BEGIN PUBLIC KEY-----"}}]}],
                    "conditions": [
                        {"all": [{"key": "{{ request.object.metadata.name }}", "operator": "Equals", "value": "x"}]}
                    ],
                }
            ],
        },
        {},
    ),
    (
        "a nested attestor under an attestation",
        {
            "imageReferences": ["*"],
            "attestations": [{"type": SLSA, "attestors": [{"entries": [{"attestor": {"entries": []}}]}]}],
        },
        {},
    ),
    ("an attestor with no key", {"imageReferences": ["*"], "attestors": [{"entries": [{}]}]}, {}),
    (
        "a count above",
        {
            "imageReferences": ["*"],
            "attestors": [{"count": 3, "entries": [{"keys": {"publicKeys": "-----BEGIN PUBLIC KEY-----"}}]}],
        },
        {},
    ),
    ("not Kyverno 1.19's", {"imageReferences": ["*"], "verifyDigests": True}, {}),
    ("verifyImages and validate", {"imageReferences": ["*"]}, {"validate": {"message": "x", "pattern": {}}}),
]


@pytest.mark.parametrize(("why", "entry", "rule"), REFUSED, ids=[r[0] for r in REFUSED])
def test_what_is_not_followed_is_refused_with_the_reason(why: str, entry: dict[str, Any], rule: dict[str, Any]) -> None:
    made = policy(entry, **rule)
    read = ki.rules_of(made)
    assert read and all(why in r.refused for r in read), [r.refused for r in read]
    rep = run(made, [pod("nginx")], None)
    assert rep["summary"]["notCompiled"] == len(read) and ki.exit_code(rep) == 1
    assert rep["images"] == [] and rep["notCovered"][0]["image"] == "nginx"  # said, not passed over


def test_audit_with_the_default_mutate_digest_is_a_policy_kyverno_does_not_store() -> None:
    made = policy({"imageReferences": ["*"], "attestors": [keys("a")]}, action="Audit")
    del made["spec"]["rules"][0]["verifyImages"][0]["mutateDigest"]
    assert "mutateDigest" in ki.rules_of(made)[0].refused
    assert ki.rules_of(made, "enforce")[0].refused == ""  # --action enforce: the rule as it would be enforced


LIBRARY = {
    "verify-flux-images": "",
    "verify-image": "",
    "verify-tekton-pipeline-bundle-signatures": "",
    "verify-sbom-cyclonedx": "mutateDigest",
    "verify-image-slsa": "mutateDigest",
    "verify-image-gcpkms": "mutateDigest",
    "require-vulnerability-scan": "mutateDigest",
    "verify-image-cve-2022-42889": "mutateDigest",
    "verify-tekton-taskrun-signatures": "mutateDigest",
    "verify-tekton-taskrun-vuln-scan": "mutateDigest",
    "verify-image-with-multi-keys": "a context",
}
#: The same eleven with every rule enforced, as ``--action enforce`` reads them.
LIBRARY_ENFORCED = {
    **dict.fromkeys(LIBRARY, ""),
    "verify-image-gcpkms": "KMS",
    "verify-image-with-multi-keys": "a context",
}


@pytest.mark.parametrize("name", sorted(LIBRARY))
def test_each_rule_of_kyvernos_library_is_followed_or_refused_for_a_stated_reason(name: str) -> None:
    """The eleven policies of kyverno/policies that have verifyImages, as they are in the library."""
    document = yaml.safe_load((DATA / "library" / f"{name}.yaml").read_text())
    written = [r for r in ki.rules_of(document) if not r.name.startswith("autogen-")]
    assert len(written) == 1
    assert (LIBRARY[name] in written[0].refused) and bool(written[0].refused) == bool(LIBRARY[name]), written[0].refused
    enforced = next(r for r in ki.rules_of(document, "enforce") if not r.name.startswith("autogen-"))
    assert bool(enforced.refused) == bool(LIBRARY_ENFORCED[name]) and LIBRARY_ENFORCED[name] in enforced.refused


def test_the_count_of_library_rules_followed_is_three_as_written_and_nine_enforced() -> None:
    assert sum(not why for why in LIBRARY.values()) == 3 and sum(not why for why in LIBRARY_ENFORCED.values()) == 9


# -- step one: verified, not verified, not determined ------------------------------------------------------------------


def test_each_image_is_verified_not_verified_or_not_determined_and_none_is_passed_over(tmp_path: Path) -> None:
    signed = save(tmp_path, "ghcr.io/org/app", "key-a")
    other = save(tmp_path, "ghcr.io/org/other", "key-ed")
    rule = policy({"imageReferences": ["ghcr.io/org/*"], "attestors": [keys("a")]})
    rep = run(rule, [pod(signed, other, "ghcr.io/org/app:v1", f"ghcr.io/org/app@{A}", "nginx", name="p")], tmp_path)
    assert statuses(rep) == [
        (ki.VERIFIED, ""),
        (ki.FAILED, cv.WRONG_KEY),
        (ki.FAILED, ki.NO_DIGEST),
        (ki.FAILED, cv.NO_SIGNATURE),
    ]
    assert [r["image"] for r in rep["notCovered"]] == ["nginx"]
    assert rep["summary"] | {"rules": 3} == rep["summary"] and ki.exit_code(rep) == 1
    only_good = run(rule, [pod(signed)], tmp_path)
    assert statuses(only_good) == [(ki.VERIFIED, "")] and ki.exit_code(only_good) == 0


def test_a_tag_is_not_determined_until_its_digest_is_given_and_then_it_is_said_that_a_tag_can_move(
    tmp_path: Path,
) -> None:
    signed = save(tmp_path, "ghcr.io/org/app", "key-a")
    rule = policy({"imageReferences": ["ghcr.io/org/*"], "mutateDigest": True, "attestors": [keys("a")]})
    rep = run(rule, [pod("ghcr.io/org/app:v1")], tmp_path)
    assert statuses(rep) == [(ki.UNDETERMINED, ki.NO_DIGEST)] and ki.exit_code(rep) == 5
    digests = {"ghcr.io/org/app:v1": digest_of("key-a")}
    rep = run(rule, [pod("ghcr.io/org/app:v1")], tmp_path, digests=digests)
    assert statuses(rep) == [(ki.VERIFIED, "")] and "a tag can move" in rep["images"][0]["resolved"]
    assert rep["digests"] == [{"image": "ghcr.io/org/app:v1", "pinned": signed}]
    moved = run(rule, [pod("ghcr.io/org/app:v1")], tmp_path, digests={"ghcr.io/org/app:v1": B})
    assert statuses(moved) == [(ki.FAILED, cv.NO_SIGNATURE)]


def test_the_rule_for_pods_is_held_to_the_controllers_kyverno_writes_it_for(tmp_path: Path) -> None:
    signed = save(tmp_path, "ghcr.io/org/app", "key-a")
    rule = policy({"imageReferences": ["ghcr.io/org/*"], "attestors": [keys("a")]})
    cron = {
        "apiVersion": "batch/v1",
        "kind": "CronJob",
        "metadata": {"name": "c", "namespace": "default"},
        "spec": {
            "schedule": "* * * * *",
            "jobTemplate": {"spec": {"template": {"spec": pod(f"ghcr.io/org/app@{A}")["spec"]}}},
        },
    }
    rep = run(rule, [deployment(signed), cron], tmp_path)
    assert [(r["kind"], r["rule"], r["status"]) for r in rep["images"]] == [
        ("Deployment", "autogen-images", ki.VERIFIED),
        ("CronJob", "autogen-cronjob-images", ki.FAILED),
    ]


def test_as_many_attestors_as_the_count_asks_for_and_a_nested_set(tmp_path: Path) -> None:
    one = save(tmp_path, "ghcr.io/org/one", "key-a")
    both = save(tmp_path, "ghcr.io/org/both", "key-ab")

    def said(attestors: dict[str, Any], image: str) -> tuple[str, str]:
        return statuses(run(policy({"imageReferences": ["*"], "attestors": [attestors]}), [pod(image)], tmp_path))[0]

    assert said(keys("a", "b", count=1), one) == (ki.VERIFIED, "")
    assert said(keys("b", "a", count=1), one) == (ki.VERIFIED, "")
    assert said(keys("a", "b", count=2), one) == (ki.FAILED, cv.TOO_FEW)
    assert said(keys("a", "b"), one) == (ki.FAILED, cv.TOO_FEW)  # no count: every attestor
    assert said(keys("a", "b"), both) == (ki.VERIFIED, "")
    nested = {"count": 2, "entries": [keys("a")["entries"][0], {"attestor": keys("b", "ed", count=1)}]}
    assert said(nested, both) == (ki.VERIFIED, "") and said(nested, one) == (ki.FAILED, cv.TOO_FEW)
    two_sets = policy({"imageReferences": ["*"], "attestors": [keys("a"), keys("b")]})
    assert statuses(run(two_sets, [pod(one), pod(both, name="q")], tmp_path)) == [
        (ki.FAILED, cv.WRONG_KEY),
        (ki.VERIFIED, ""),
    ]


def test_too_few_decided_attestors_is_not_determined_not_a_failure_and_never_a_pass(tmp_path: Path) -> None:
    one = save(tmp_path, "ghcr.io/org/one", "key-a")
    logged = {"entries": [{"keys": {"publicKeys": trust("a.pub")}}, keys("b")["entries"][0]], "count": 1}
    rep = run(policy({"imageReferences": ["*"], "attestors": [logged]}), [pod(one)], tmp_path)
    assert statuses(rep) == [(ki.UNDETERMINED, cv.LOG_ENTRY)] and ki.exit_code(rep) == 5


def test_an_attestation_is_held_to_its_type_its_attestor_and_its_conditions(tmp_path: Path) -> None:
    attested = save(tmp_path, "ghcr.io/org/app", "att")
    bare = save(tmp_path, "ghcr.io/org/bare", "key-a")

    def said(image: str, attestor: str = "a", kind: str = SLSA, **condition: Any) -> tuple[str, str]:
        attestation: dict[str, Any] = {"type": kind, "attestors": [keys(attestor)]}
        if condition:
            attestation["conditions"] = [{"all": [condition]}]
        return statuses(run(policy({"imageReferences": ["*"], "attestations": [attestation]}), [pod(image)], tmp_path))[
            0
        ]

    builder = {"key": "{{ builder.id }}", "operator": "Equals"}
    assert said(attested) == (ki.VERIFIED, "")
    assert said(attested, **builder, value="https://builder.example/v1") == (ki.VERIFIED, "")
    assert said(attested, **builder, value="https://other.example") == (ki.FAILED, cv.CONDITION_FALSE)
    assert said(attested, key="{{ nothing.here }}", operator="Equals", value="x") == (ki.FAILED, cv.CONDITION_FALSE)
    assert said(attested, kind="https://cyclonedx.org/bom") == (ki.FAILED, cv.NO_ATTESTATION)
    assert said(attested, kind="https://example.test/custom") == (ki.VERIFIED, "")
    assert said(attested, attestor="b") == (ki.FAILED, cv.WRONG_KEY)
    assert said(bare) == (ki.FAILED, cv.NO_ATTESTATION)
    # The library's require-vulnerability-scan asks how long ago a scan ended. Kyverno measures that from the moment
    # of the request, which no file holds, so the answer is not one kube-noob gives.
    week = {"key": "{{ time_since('', '{{ metadata.scanFinishedOn }}', '') }}", "operator": "LessThanOrEquals"}
    assert said(attested, kind="https://example.test/custom", **week, value="168h") == (
        ki.UNDETERMINED,
        cv.CONDITION_FALSE,
    )
    fixed = {"key": "{{ time_since('', '{{ metadata.scanFinishedOn }}', '2026-12-01T00:00:00Z') }}"}
    assert said(attested, kind="https://example.test/custom", **fixed, operator="LessThanOrEquals", value="168h") == (
        ki.VERIFIED,
        "",
    )
    # A set operator is one the reader of conditions does not follow: not determined, and not a pass.
    among = {"key": "{{ buildType }}", "operator": "AnyIn", "value": ["test"]}
    assert said(attested, **among) == (ki.UNDETERMINED, cv.CONDITION_FALSE)


def test_a_keyless_attestor_with_its_own_roots_and_log_keys_or_with_the_trusted_root_file(tmp_path: Path) -> None:
    signed = save(tmp_path, "ghcr.io/acme/app", "cert-leaf0-logged")
    subject = "https://github.com/acme/app/.github/workflows/*"
    issuer = "https://token.actions.githubusercontent.com"

    def rule(subject: str = subject, issuer: str = issuer, own: bool = True) -> dict[str, Any]:
        keyless: dict[str, Any] = {"subject": subject, "issuer": issuer}
        if own:
            keyless.update(
                roots=trust("root.crt"),
                rekor={"url": "https://rekor.test", "pubkey": trust("rekor.pub")},
                ctlog={"pubkey": trust("ct.pub")},
            )
        return policy({"imageReferences": ["ghcr.io/acme/*"], "attestors": [{"entries": [{"keyless": keyless}]}]})

    assert statuses(run(rule(), [pod(signed)], tmp_path)) == [(ki.VERIFIED, "")]
    assert statuses(run(rule(subject="https://github.com/other/*"), [pod(signed)], tmp_path)) == [
        (ki.FAILED, cv.WRONG_IDENTITY)
    ]
    assert statuses(run(rule(issuer="https://accounts.google.com"), [pod(signed)], tmp_path)) == [
        (ki.FAILED, cv.WRONG_ISSUER)
    ]
    # The library's rules name no roots and no keys: those are Fulcio's and Rekor's, which the file gives.
    assert statuses(run(rule(own=False), [pod(signed)], tmp_path)) == [(ki.UNDETERMINED, cv.CERTIFICATE)]
    given = cv.load_trusted_root(trust("trusted_root.json"))
    assert statuses(run(rule(own=False), [pod(signed)], tmp_path, trust=given)) == [(ki.VERIFIED, "")]
    late = save(tmp_path, "ghcr.io/acme/late", "cert-leaf0-logged-late")
    assert statuses(run(rule(own=False), [pod(late)], tmp_path, trust=given)) == [(ki.FAILED, cv.EXPIRED)]


def test_a_sigstore_bundle_rule_reads_the_bundles_and_a_cosign_rule_does_not(tmp_path: Path) -> None:
    bundled = save(tmp_path, "ghcr.io/org/app", "bundle-a")
    key = {"keys": {"publicKeys": trust("a.pub"), "rekor": {"ignoreTlog": True}, "ctlog": {"ignoreSCT": True}}}
    for kind, wanted in (("SigstoreBundle", (ki.VERIFIED, "")), ("Cosign", (ki.FAILED, cv.NO_SIGNATURE))):
        rule = policy({"type": kind, "imageReferences": ["*"], "attestors": [{"entries": [key]}]})
        assert statuses(run(rule, [pod(bundled)], tmp_path)) == [wanted]
    no_identity = policy(
        {
            "type": "SigstoreBundle",
            "imageReferences": ["*"],
            "attestors": [{"entries": [{"keyless": {"subject": "someone"}}]}],
        }
    )
    rep = run(no_identity, [pod(bundled)], tmp_path, trust=cv.load_trusted_root(trust("trusted_root.json")))
    assert statuses(rep) == [(ki.UNDETERMINED, cv.POLICY)] and "no identity" in rep["images"][0]["detail"]


def test_skipped_images_no_attestor_and_a_repository_of_the_signatures(tmp_path: Path) -> None:
    signed = save(tmp_path, "ghcr.io/sigs/store", "key-a")
    image = f"ghcr.io/org/app@{digest_of('key-a')}"
    elsewhere = policy(
        {"imageReferences": ["ghcr.io/org/*"], "repository": "ghcr.io/sigs/store", "attestors": [keys("a")]}
    )
    assert statuses(run(elsewhere, [pod(image)], tmp_path)) == [(ki.VERIFIED, "")]
    here = policy({"imageReferences": ["ghcr.io/org/*"], "attestors": [keys("a")]})
    assert statuses(run(here, [pod(image)], tmp_path)) == [(ki.FAILED, cv.NO_SIGNATURE)]
    skipping = policy(
        {"imageReferences": ["ghcr.io/*"], "skipImageReferences": ["ghcr.io/sigs/*"], "attestors": [keys("b")]}
    )
    assert statuses(run(skipping, [pod(signed)], tmp_path)) == [(ki.SKIPPED, "skipImageReferences")]
    digest_only = policy({"imageReferences": ["*"], "required": False})
    assert statuses(run(digest_only, [pod("nginx:1", f"nginx@{A}")], tmp_path)) == [
        (ki.FAILED, ki.NO_DIGEST),
        (ki.SKIPPED, "no attestor"),
    ]
    asks_nothing = policy({"imageReferences": ["*"]})
    assert statuses(run(asks_nothing, [pod(f"nginx@{A}")], tmp_path)) == [(ki.FAILED, cv.POLICY)]


def test_without_evidence_nothing_is_verified_and_unread_evidence_is_exit_5(tmp_path: Path) -> None:
    rule = policy({"imageReferences": ["*"], "attestors": [keys("a")]})
    rep = run(rule, [pod(f"nginx@{A}")], None)
    assert statuses(rep) == [(ki.UNDETERMINED, cv.EVIDENCE)] and ki.exit_code(rep) == 5
    signed = save(tmp_path, "ghcr.io/org/app", "key-a")
    broken = tmp_path / "ghcr.io/org/broken/x"
    broken.mkdir(parents=True)
    (broken / "oci-layout").write_text("{}")
    rep = run(rule, [pod(signed)], tmp_path)
    assert statuses(rep) == [(ki.VERIFIED, "")] and rep["summary"]["unreadEvidence"] == 1 and ki.exit_code(rep) == 5


def test_a_rule_in_one_namespace_and_a_selector_the_files_cannot_answer(tmp_path: Path) -> None:
    signed = save(tmp_path, "ghcr.io/org/app", "key-a")
    rule = policy({"imageReferences": ["*"], "attestors": [keys("b")]})
    rule["spec"]["rules"][0]["match"] = {"any": [{"resources": {"kinds": ["Pod"], "namespaces": ["prod-*"]}}]}
    assert run(rule, [pod(signed)], tmp_path)["images"] == []  # the pod is in default: the rule does not look at it
    by_label = copy.deepcopy(rule)
    by_label["spec"]["rules"][0]["match"] = {
        "any": [{"resources": {"kinds": ["Pod"], "namespaceSelector": {"matchLabels": {"env": "prod"}}}}]
    }
    rep = run(by_label, [pod(signed)], tmp_path)
    assert statuses(rep) == [(ki.UNDETERMINED, "match")]
    labelled = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default", "labels": {"env": "prod"}}}
    assert statuses(run(by_label, [labelled, pod(signed)], tmp_path)) == [(ki.FAILED, cv.WRONG_KEY)]


# -- step two: the admission policy ------------------------------------------------------------------------------------

HUB = {f"index.docker.io/library/app@{A}", f"ghcr.io/org/app@{A}", f"localhost/app@{B}"}
#: An image as written, and whether the written policy admits a pod with it. A part of the table that
#: ``scripts/verify_images_apiserver.py`` sends to an API server.
ADMITTED = [
    (f"app@{A}", True),
    (f"docker.io/app@{A}", True),
    (f"docker.io/library/app@{A}", True),
    (f"index.docker.io/app@{A}", True),
    (f"library/app@{A}", True),
    (f"app:1.2@{A}", True),
    (f"app@{B}", False),
    ("app", False),
    ("app:latest", False),
    ("docker.io/app:1.2", False),
    (f"ghcr.io/org/app@{A}", True),
    (f"ghcr.io/org/app:v1@{A}", True),
    (f"ghcr.io/org/app@{B}", False),
    ("ghcr.io/org/app:v1", False),
    (f"ghcr.io/org/app2@{A}", False),
    (f"localhost/app@{B}", True),
    ("localhost/app", False),
    (f"elsewhere.io/x@{B}", True),
    ("busybox", True),
    ("ghcr.io/org/app@sha512:" + "a" * 128, False),
    ("ghcr.io/org/app@sha256:" + "A" * 64, False),
    ("ghcr.io/org/app@sha256:abc", False),
    ("ghcr.io/org/App", False),
    (" ghcr.io/org/app", False),
    ("busy box", False),
    ("busybox:", False),
]
COVERED = ["docker.io/app*", "docker.io/library/app*", "index.docker.io/*", "ghcr.io/org/*", "localhost/*"]


def written(rule: dict[str, Any], verified: dict[int, set[str]], where: str = "auto") -> list[dict[str, Any]]:
    objects: list[dict[str, Any]] = []
    for one in ki.rules_of(rule):
        assert not one.refused, one.refused
        objects += ki.admission(one, verified, "2026-12-01", where, "kube-noob")[0]
    return objects


def decided(objects: list[dict[str, Any]], resource: dict[str, Any]) -> str:
    policies = [o for o in objects if o["kind"] == "ValidatingAdmissionPolicy"]
    bindings = [o for o in objects if o["kind"] == "ValidatingAdmissionPolicyBinding"]
    params = [o for o in objects if o["kind"] == "ConfigMap"]
    outcomes = {vap.decide(p, bindings, vap.Request(resource), params, complete=True).outcome for p in policies}
    return next(o for o in ("undetermined", "denied", "audited", "allowed", "not-matched") if o in outcomes)


@pytest.mark.parametrize("where", ["never", "always"])
@pytest.mark.parametrize(("image", "admitted"), ADMITTED, ids=[repr(i) for i, _ in ADMITTED])
def test_the_written_policy_admits_a_covered_image_by_a_verified_digest_alone(
    image: str, admitted: bool, where: str
) -> None:
    """The digests in the expression itself, and in a ConfigMap: one answer, whatever way the image is written."""
    objects = written(policy({"imageReferences": COVERED, "attestors": [keys("a")]}), {0: HUB}, where)
    assert decided(objects, pod(image)) == ("allowed" if admitted else "denied")
    assert decided(objects, deployment(image)) == ("allowed" if admitted else "denied")
    assert decided(objects, pod("busybox", init=(image,))) == ("allowed" if admitted else "denied")


def test_the_policy_names_the_image_it_refuses_and_when_the_list_was_made() -> None:
    objects = written(policy({"imageReferences": COVERED, "attestors": [keys("a")]}), {0: HUB})
    one = objects[0]
    d = vap.decide(one, objects[1:2], vap.Request(pod(f"ghcr.io/org/app@{A}", "ghcr.io/org/app:v2")))
    assert d.outcome == "denied"
    assert (
        "image ghcr.io/org/app:v2 is not among the images verified for rule images of policy check on 2026-12-01"
        in (d.violations[0].message)
    )
    assert one["metadata"]["annotations"]["kube-noob.com/verified-digests"] == "3"
    assert one["metadata"]["labels"] == {"app.kubernetes.io/managed-by": "kube-noob"}


def test_a_long_list_goes_into_a_configmap_and_without_it_nothing_is_admitted() -> None:
    many = {f"ghcr.io/org/app@sha256:{i:064x}" for i in range(700)}
    rule = policy({"imageReferences": ["ghcr.io/org/*"], "attestors": [keys("a")]})
    objects = written(rule, {0: many})
    maps = [o for o in objects if o["kind"] == "ConfigMap"]
    assert len(maps) == 3 and len(maps[0]["data"]) == 700 and maps[0]["metadata"]["namespace"] == "kube-noob"
    binding = next(o for o in objects if o["kind"] == "ValidatingAdmissionPolicyBinding")
    assert binding["spec"]["paramRef"]["parameterNotFoundAction"] == "Deny"
    listed = pod(f"ghcr.io/org/app@sha256:{5:064x}")
    assert decided(objects, listed) == "allowed" and decided(objects, pod(f"ghcr.io/org/app@{A}")) == "denied"
    without = [o for o in objects if o["kind"] != "ConfigMap"]
    assert decided(without, listed) != "allowed" and decided(without, pod("busybox")) != "allowed"
    small = written(rule, {0: {f"ghcr.io/org/app@{A}"}})
    assert [o["kind"] for o in small].count("ConfigMap") == 0
    for o in objects:
        for part in (o.get("spec") or {}).get("variables") or []:
            assert len(part["expression"]) < 100_000


def test_two_entries_each_ask_and_an_entry_without_attestors_asks_for_a_digest_alone() -> None:
    two = policy(
        {"imageReferences": ["ghcr.io/org/*"], "attestors": [keys("a")]},
        {"imageReferences": ["ghcr.io/org/b*"], "attestors": [keys("b")]},
    )
    objects = written(two, {0: {f"ghcr.io/org/a@{A}", f"ghcr.io/org/b@{A}"}, 1: {f"ghcr.io/org/b@{B}"}})
    assert decided(objects, pod(f"ghcr.io/org/a@{A}")) == "allowed"
    assert decided(objects, pod(f"ghcr.io/org/b@{A}")) == "denied"  # verified for the first entry alone
    assert decided(objects, pod(f"ghcr.io/org/b@{B}")) == "denied"
    digest = written(policy({"imageReferences": ["ghcr.io/org/*"], "required": False}), {})
    assert (
        decided(digest, pod(f"ghcr.io/org/x@{B}")) == "allowed" and decided(digest, pod("ghcr.io/org/x:1")) == "denied"
    )
    skipping = written(
        policy({"imageReferences": ["*"], "skipImageReferences": ["ghcr.io/skip/*"], "attestors": [keys("a")]}), {}
    )
    assert (
        decided(skipping, pod("ghcr.io/skip/x:1")) == "allowed"
        and decided(skipping, pod("ghcr.io/other/x:1")) == "denied"
    )


def test_an_audit_rule_only_records_and_what_the_policy_does_not_do_as_kyverno_is_said() -> None:
    audit = policy({"imageReferences": ["*"], "verifyDigest": False, "attestors": [keys("a")]}, action="Audit")
    rule = ki.rules_of(audit)[0]
    objects, notes = ki.admission(rule, {}, "2026-12-01")
    assert objects[1]["spec"]["validationActions"] == ["Audit"]
    assert decided(objects, pod("nginx")) == "audited"
    assert any("verifyDigest: false" in n and "refuses" in n for n in notes)
    assert any("an image signed since is refused" in n for n in notes)
    extractors = policy(
        {"imageReferences": ["*"], "attestors": [keys("a")]},
        imageExtractors={"TaskRun": [{"path": "/spec/taskRef", "value": "bundle"}]},
    )
    with pytest.raises(Exception, match="image extractors"):
        ki.admission(ki.rules_of(extractors)[0], {}, "2026-12-01")


def test_what_the_report_verified_is_what_the_written_policy_admits_and_nothing_else(tmp_path: Path) -> None:
    signed = save(tmp_path, "ghcr.io/org/app", "key-a")
    other = save(tmp_path, "ghcr.io/org/other", "key-ed")
    hub = save(tmp_path, "index.docker.io/library/tool", "key-ab")
    rule = policy({"imageReferences": ["ghcr.io/org/*", "docker.io/tool*"], "attestors": [keys("a")]})
    manifests = [
        pod(signed, name="one"),
        pod(other, name="two"),
        pod(hub.replace("index.docker.io/library/", ""), name="three"),
        deployment(signed),
        pod("ghcr.io/org/app:v1", name="four"),
        pod("busybox", name="five"),
    ]
    rep = run(rule, manifests, tmp_path, write=True)
    objects = rep["objects"]
    assert rep["summary"]["objects"] == 6 and all("notWritten" not in r for r in rep["rules"])
    for resource in manifests:
        rows = [r for r in rep["images"] if r["name"] == resource["metadata"]["name"] and r["kind"] == resource["kind"]]
        wanted = "allowed" if all(r["status"] == ki.VERIFIED for r in rows) else "denied"
        assert decided(objects, resource) == wanted, resource["metadata"]["name"]
    # The digest verified for the pod is on the list of the rule Kyverno writes for the Deployment too.
    assert decided(objects, deployment(signed)) == "allowed" and decided(objects, deployment(other)) == "denied"


# -- the command -------------------------------------------------------------------------------------------------------


def files(tmp_path: Path, rule: dict[str, Any], *resources: dict[str, Any]) -> tuple[str, str]:
    (tmp_path / "policy.yaml").write_text(yaml.safe_dump(rule))
    (tmp_path / "manifests.yaml").write_text(yaml.safe_dump_all(resources))
    return str(tmp_path / "policy.yaml"), str(tmp_path / "manifests.yaml")


def test_the_command_exits_0_1_and_5_and_writes_the_policy(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    evidence = tmp_path / "evidence"
    signed = save(evidence, "ghcr.io/org/app", "key-a")
    rule = policy({"imageReferences": ["ghcr.io/org/*"], "mutateDigest": True, "attestors": [keys("a")]})
    p, m = files(tmp_path, rule, pod(signed))
    out = tmp_path / "admission.yaml"
    assert main(["policy", "verify-images", "-p", p, "-f", m, "--evidence", str(evidence), "-o", str(out)]) == 0
    said = capsys.readouterr().out
    assert f"verified: {signed} of Pod/p in default (check / images)" in said and "1 verified, 0 not verified" in said
    assert "wrote 6 objects" in said and "BEGIN PUBLIC KEY" not in said
    kinds = [d["kind"] for d in yaml.safe_load_all(out.read_text())]
    assert kinds == ["ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"] * 3
    p, m = files(tmp_path, rule, pod(signed), pod(f"ghcr.io/org/app@{A}", name="q"))
    assert main(["policy", "verify-images", "-p", p, "-f", m, "--evidence", str(evidence)]) == 1
    assert "not verified: ghcr.io/org/app@sha256:aaaa" in capsys.readouterr().out
    p, m = files(tmp_path, rule, pod("ghcr.io/org/app:v1"))
    assert main(["policy", "verify-images", "-p", p, "-f", m, "--evidence", str(evidence)]) == 5
    assert "not determined: ghcr.io/org/app:v1" in capsys.readouterr().out
    (tmp_path / "digests.txt").write_text(f"# crane digest\nghcr.io/org/app:v1 {digest_of('key-a')}\n")
    argv = [
        "policy",
        "verify-images",
        "-p",
        p,
        "-f",
        m,
        "--evidence",
        str(evidence),
        "--digests",
        str(tmp_path / "digests.txt"),
    ]
    assert main(argv) == 0
    assert f"digest: ghcr.io/org/app:v1 -> {signed}" in capsys.readouterr().out
    assert main(["--format", "json", *argv]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["summary"]["verified"] == 1 and document["images"][0]["digest"] == digest_of("key-a")
    assert "objects" not in document and document["checkedAt"].endswith("Z")
    assert main(["policy", "verify-images", "-p", p, "-f", m]) == 5  # no evidence: nothing is verified
    capsys.readouterr()


def test_the_command_refuses_what_it_cannot_read_and_says_which(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rule = policy({"imageReferences": ["*"], "attestors": [keys("a")]})
    p, m = files(tmp_path, rule, pod(f"nginx@{A}"))
    base = ["policy", "verify-images", "-p", p, "-f", m]
    assert main([*base, "--evidence", str(tmp_path / "nowhere")]) == 2
    (tmp_path / "root.json").write_text('{"mediaType": "something else"}')
    assert main([*base, "--trusted-root", str(tmp_path / "root.json")]) == 4
    assert main([*base, "--now", "yesterday"]) == 2
    (tmp_path / "digests.txt").write_text("nginx:1 sha256:abc\n")
    assert main([*base, "--digests", str(tmp_path / "digests.txt")]) == 2
    (tmp_path / "digests.txt").write_text(f"nginx@{A} {A}\n")
    assert main([*base, "--digests", str(tmp_path / "digests.txt")]) == 2
    plain = {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": "x"}, "spec": {"rules": []}}
    (tmp_path / "plain.yaml").write_text(yaml.safe_dump(plain))
    assert main(["policy", "verify-images", "-p", str(tmp_path / "plain.yaml"), "-f", m]) == 2
    errors = capsys.readouterr().err
    assert "is not a directory" in errors and "trusted root" in errors and "no verifyImages rule" in errors


def test_a_rule_that_is_not_compiled_is_exit_1_and_listed_with_its_reason(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    document = yaml.safe_load((DATA / "library" / "verify-image-with-multi-keys.yaml").read_text())
    p, m = files(tmp_path, document, pod("ghcr.io/myorg/myimage:v1"))
    assert main(["policy", "verify-images", "-p", p, "-f", m]) == 1
    said = capsys.readouterr().out
    assert "not compiled: verify-image-with-multi-keys / check-image-with-two-keys: a context" in said
    assert "not covered by any rule: ghcr.io/myorg/myimage:v1" in said and "0 of 3 rules followed" in said
