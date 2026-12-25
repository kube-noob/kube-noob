"""A valid object is not a finding: CRD schemas and the names the API server accepts (G448).

Two false positives were measured on the Helm benchmark of 2026-11-28 (25 public charts, OpenShift 4.22).

**KN-V007 on every CustomResourceDefinition with a schema** -- 1,287 findings over the five charts that ship CRDs,
all of them `unknown field: 'description'`. The vendoring script dropped every mapping key called `description` to
keep the wheel small, and a key of a `properties` map is a FIELD NAME, not an annotation: four definitions lost a
real field (JSONSchemaProps, ExternalDocumentation, CustomResourceColumnDefinition, PriorityClass), and the strict
`additionalProperties: false` beside it then refused the field. Measured with `analyze` on one CRD:

| the CRD                                                     | before          | after                  |
|-------------------------------------------------------------|-----------------|------------------------|
| every JSONSchemaProps field, at five nesting positions      | KN-V007 (x5+)   | -                      |
| `description` on a printer column, on `externalDocs`        | KN-V007         | -                      |
| a PriorityClass with `description`                          | KN-V007         | -                      |
| unknown field in `spec`, in a version, in the schema root   | KN-V007         | KN-V007                |
| unknown field in `properties.x`, in `allOf[0]`, in `not`    | KN-V007         | KN-V007                |
| unknown field under `items` / `additionalProperties`        | -               | - (the note says so)   |
| wrong TYPE under `items` / `additionalProperties`           | -               | KN-V007                |
| `items: "x"`, `additionalProperties: "yes"`                 | -               | KN-V007                |
| no CRD in the input / a CRD with no schema                  | -, no note      | -, no note             |

`items`, `additionalProperties`, `additionalItems` and `dependencies` are decoded by the API server with a
non-strict decoder of their own (`JSONSchemaPropsOrBool.UnmarshalJSON` and its two siblings), so an unknown field
below them is dropped without an error while a value of the wrong type is still refused. The bundled schema had
`{}` there and judged nothing; it now has the same types without the strictness.

**KN-V009 on valid RBAC names** -- 51 findings (cert-manager 12, kyverno 35, metrics-server 4). The rule held every
kind to a DNS-1123 subdomain. Each row of `VALID` and `INVALID` below was read out of the API server's own
validation (kubernetes v1.35.0 `pkg/apis/*/validation`, openshift-apiserver and oauth-apiserver
`pkg/*/apis/*/validation`), and `kube_noob.audit.names` is keyed by group and kind:

| the object                                                   | before   | after                         |
|--------------------------------------------------------------|----------|-------------------------------|
| Role / ClusterRole / RoleBinding / ClusterRoleBinding `a:b`   | KN-V009  | -                             |
| the same four, `a/b`, `50%`, `.`, `..`                        | KN-V009  | KN-V009                       |
| APIService `v1beta1.metrics.k8s.io` matching its spec         | -        | -                             |
| APIService `v1.` (the legacy core group)                      | KN-V009  | -                             |
| APIService whose name is not `<version>.<group>`              | -        | KN-V009                       |
| CustomResourceDefinition `<plural>.<group>` / anything else   | - / -    | - / KN-V009                   |
| Deployment, ConfigMap, a custom resource: `Web_App`, `a:b`    | KN-V009  | KN-V009                       |
| a custom resource of kind `Role` in another group, `a:b`      | KN-V009  | KN-V009                       |
| StatefulSet `db.v2` or 64 characters; CronJob 53 characters   | -        | KN-V009                       |
| Identity `htpasswd:alice`, ImageStreamTag `app:latest`        | KN-V009  | -                             |
| User `alice@example.com`, Group, ClusterTrustBundle           | KN-V009  | declined by name, undetermined |
| no `metadata.name`                                            | - (KN-V001) | - (KN-V001)                |
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.audit import names
from kube_noob.audit.engine import analyze
from kube_noob.schemas.validate import CRD_SCHEMA_NOTE, schema_index

ROOT = Path(__file__).resolve().parents[1]
APIEXT = "io.k8s.apiextensions-apiserver.pkg.apis.apiextensions.v1."

#: One valid value for every field of JSONSchemaProps, as a CRD author would write it. The key set is held to
#: the bundled definition by `test_the_sample_names_every_field_the_bundled_schema_knows`.
EVERY_FIELD: dict[str, Any] = {
    "$ref": "#/definitions/x",
    "$schema": "http://json-schema.org/schema#",
    "additionalItems": True,
    "additionalProperties": {"type": "string", "description": "a value"},
    "allOf": [{"description": "one of all", "required": ["a"]}],
    "anyOf": [{"description": "one of any", "type": "integer"}, {"type": "string"}],
    "default": {"a": 1},
    "definitions": {"x": {"type": "string", "description": "a definition"}},
    "dependencies": {"a": ["b"], "b": {"description": "needs", "required": ["a"]}},
    "description": "what this is",
    "enum": ["a", 1, None, {"k": "v"}],
    "example": {"a": "b"},
    "exclusiveMaximum": True,
    "exclusiveMinimum": False,
    "externalDocs": {"description": "the manual", "url": "https://example.com/manual"},
    "format": "int64",
    "id": "x",
    "items": {"type": "string", "description": "an element"},
    "maxItems": 4,
    "maxLength": 63,
    "maxProperties": 8,
    "maximum": 10.5,
    "minItems": 1,
    "minLength": 1,
    "minProperties": 1,
    "minimum": 0,
    "multipleOf": 2,
    "not": {"description": "never this", "enum": ["no"]},
    "nullable": True,
    "oneOf": [{"description": "exactly one", "required": ["a"]}, {"required": ["b"]}],
    "pattern": "^[a-z]+$",
    "patternProperties": {"^x-": {"type": "string", "description": "an extension"}},
    "properties": {"a": {"type": "string", "description": "a field"}},
    "required": ["a"],
    "title": "Thing",
    "type": "object",
    "uniqueItems": False,
    "x-kubernetes-embedded-resource": False,
    "x-kubernetes-int-or-string": False,
    "x-kubernetes-list-map-keys": ["name"],
    "x-kubernetes-list-type": "map",
    "x-kubernetes-map-type": "granular",
    "x-kubernetes-preserve-unknown-fields": True,
    "x-kubernetes-validations": [
        {
            "rule": "self.a != ''",
            "message": "a is required",
            "messageExpression": "'a is required'",
            "reason": "FieldValueInvalid",
            "fieldPath": ".a",
            "optionalOldSelf": False,
        }
    ],
}


def crd(schema: Any, **spec: Any) -> dict[str, Any]:
    return {
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "backups.postgresql.cnpg.io"},
        "spec": {
            "group": "postgresql.cnpg.io",
            "names": {"kind": "Backup", "plural": "backups", "singular": "backup", "listKind": "BackupList"},
            "scope": "Namespaced",
            "versions": [{"name": "v1", "served": True, "storage": True, "schema": {"openAPIV3Schema": schema}}],
            **spec,
        },
    }


def v007(*objects: dict[str, Any]) -> list[tuple[str, str]]:
    report = analyze("\n---\n".join(yaml.safe_dump(o) for o in objects))
    return [(f.path or "", f.message) for f in report.findings if f.rule_id == "KN-V007"]


def notes(*objects: dict[str, Any]) -> list[str]:
    return analyze("\n---\n".join(yaml.safe_dump(o) for o in objects)).assumptions


SCHEMA = ("spec", "versions", 0, "schema", "openAPIV3Schema")
#: Where a JSONSchemaProps can stand inside another, and whether the API server decodes it strictly there.
STRICT_POSITIONS: dict[str, Any] = {
    "the root": lambda s: s,
    "properties.x": lambda s: {"type": "object", "properties": {"x": s}},
    "properties.x.properties.y": lambda s: {"type": "object", "properties": {"x": {"properties": {"y": s}}}},
    "allOf[0]": lambda s: {"type": "object", "allOf": [s]},
    "anyOf[0]": lambda s: {"type": "object", "anyOf": [s]},
    "oneOf[0]": lambda s: {"type": "object", "oneOf": [s]},
    "not": lambda s: {"type": "object", "not": s},
    "definitions.x": lambda s: {"type": "object", "definitions": {"x": s}},
    "patternProperties.x": lambda s: {"type": "object", "patternProperties": {"x": s}},
}
LENIENT_POSITIONS: dict[str, Any] = {
    "items": lambda s: {"type": "array", "items": s},
    "items[0]": lambda s: {"type": "array", "items": [s]},
    "additionalProperties": lambda s: {"type": "object", "additionalProperties": s},
    "additionalItems": lambda s: {"type": "array", "additionalItems": s},
    "dependencies.a": lambda s: {"type": "object", "dependencies": {"a": s}},
    "items.properties.x": lambda s: {"type": "array", "items": {"type": "object", "properties": {"x": s}}},
    "properties.x.items.allOf[0]": lambda s: {"type": "object", "properties": {"x": {"items": {"allOf": [s]}}}},
}


def test_the_sample_names_every_field_the_bundled_schema_knows() -> None:
    bundled = schema_index().definitions[APIEXT + "JSONSchemaProps"]["properties"]
    assert sorted(EVERY_FIELD) == sorted(bundled)


@pytest.mark.parametrize("position", [*STRICT_POSITIONS, *LENIENT_POSITIONS])
def test_every_field_of_a_crd_schema_is_accepted_wherever_a_schema_can_stand(position: str) -> None:
    wrap = {**STRICT_POSITIONS, **LENIENT_POSITIONS}[position]
    assert v007(crd(wrap(EVERY_FIELD))) == []


@pytest.mark.parametrize("field", sorted(EVERY_FIELD))
def test_each_field_of_a_crd_schema_is_accepted_on_its_own(field: str) -> None:
    assert v007(crd({"type": "object", "properties": {"x": {field: EVERY_FIELD[field]}}})) == []


def test_a_description_is_a_field_of_four_kinds_and_none_of_them_refuses_it() -> None:
    columns = [{"name": "Age", "type": "date", "jsonPath": ".metadata.creationTimestamp", "description": "its age"}]
    schema = {"type": "object", "description": "a backup", "externalDocs": {"description": "docs", "url": "https://e"}}
    c = crd(schema)
    c["spec"]["versions"][0]["additionalPrinterColumns"] = columns
    priority = {
        "apiVersion": "scheduling.k8s.io/v1",
        "kind": "PriorityClass",
        "metadata": {"name": "high"},
        "value": 1000,
        "description": "for the things that matter",
    }
    assert v007(c, priority) == []
    for name in ("JSONSchemaProps", "ExternalDocumentation", "CustomResourceColumnDefinition"):
        assert "description" in schema_index().definitions[APIEXT + name]["properties"], name
    assert "description" in schema_index().definitions["io.k8s.api.scheduling.v1.PriorityClass"]["properties"]


def test_no_bundled_definition_carries_a_description_annotation() -> None:
    """The size the strip was for is kept: the annotation goes, the field of that name stays."""

    def annotations(node: Any, is_schema: bool) -> int:
        if isinstance(node, list):
            return sum(annotations(x, is_schema) for x in node)
        if not isinstance(node, dict):
            return 0
        if not is_schema:  # a map of field name -> schema
            return sum(annotations(v, True) for v in node.values())
        found = int(isinstance(node.get("description"), str))
        return found + sum(
            annotations(v, k not in ("properties", "definitions", "patternProperties")) for k, v in node.items()
        )

    assert annotations(schema_index().definitions, False) == 0
    assert annotations(list(schema_index().crds.values()), True) == 0


def test_the_vendoring_script_strips_the_annotation_and_keeps_the_field() -> None:
    spec = importlib.util.spec_from_file_location("vendor_schemas", ROOT / "scripts" / "vendor_schemas.py")
    assert spec is not None and spec.loader is not None
    vendor = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vendor)
    upstream = {
        "description": "A thing.",
        "type": "object",
        "properties": {
            "description": {"description": "What the thing is.", "type": "string"},
            "properties": {"description": "Nested.", "type": "object", "additionalProperties": {"type": "string"}},
            "nested": {"description": "n", "properties": {"description": {"type": "string"}}},
        },
    }
    strict = vendor.strictify(upstream)
    assert strict == {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "description": {"type": "string"},
            "properties": {"type": "object", "additionalProperties": {"type": "string"}},
            "nested": {"additionalProperties": False, "properties": {"description": {"type": "string"}}},
        },
    }
    stripped = vendor.strip_descriptions(upstream)
    assert set(stripped["properties"]) == {"description", "properties", "nested"}
    assert "description" not in stripped and "description" not in stripped["properties"]["description"]


@pytest.mark.parametrize(
    ("where", "edit", "path"),
    [
        ("spec", lambda c: c["spec"].update(bogus=1), "spec.bogus"),
        ("a version", lambda c: c["spec"]["versions"][0].update(bogus=1), "spec.versions[0].bogus"),
        ("names", lambda c: c["spec"]["names"].update(bogus=1), "spec.names.bogus"),
        (
            "the validation",
            lambda c: c["spec"]["versions"][0]["schema"].update(bogus=1),
            "spec.versions[0].schema.bogus",
        ),
    ],
)
def test_an_unknown_field_outside_the_schema_is_still_a_finding(where: str, edit: Any, path: str) -> None:
    c = crd({"type": "object", "description": "fine"})
    edit(c)
    assert [(p, m.split(" (schema")[0]) for p, m in v007(c)] == [(path, "unknown field: 'bogus' was unexpected")]


@pytest.mark.parametrize("position", sorted(STRICT_POSITIONS))
def test_an_unknown_field_in_the_schema_is_a_finding_where_the_api_server_reads_strictly(position: str) -> None:
    found = v007(crd(STRICT_POSITIONS[position]({"type": "string", "descripton": "a typo"})))
    assert len(found) == 1, found
    assert found[0][0].endswith(".descripton") and "unknown field: 'descripton'" in found[0][1]


@pytest.mark.parametrize("position", sorted(LENIENT_POSITIONS))
def test_an_unknown_field_the_api_server_drops_is_not_a_finding_and_the_note_says_so(position: str) -> None:
    c = crd(LENIENT_POSITIONS[position]({"type": "string", "descripton": "a typo"}))
    assert v007(c) == []
    assert notes(c).count(CRD_SCHEMA_NOTE.format(n=1, s="")) == 1


@pytest.mark.parametrize("position", [*STRICT_POSITIONS, *LENIENT_POSITIONS])
@pytest.mark.parametrize(
    ("bad", "leaf"),
    [({"type": 5}, "type"), ({"required": "a"}, "required"), ({"maxLength": "long"}, "maxLength")],
)
def test_a_value_of_the_wrong_type_is_a_finding_wherever_a_schema_can_stand(
    position: str, bad: dict[str, Any], leaf: str
) -> None:
    wrap = {**STRICT_POSITIONS, **LENIENT_POSITIONS}[position]
    found = v007(crd(wrap(bad)))
    assert len(found) == 1, found
    assert found[0][0].endswith("." + leaf), found
    assert "is not of type" in found[0][1]


@pytest.mark.parametrize(
    ("schema", "path"),
    [
        ({"type": "array", "items": "strings"}, "items"),
        ({"type": "array", "items": 3}, "items"),
        ({"type": "object", "additionalProperties": "yes"}, "additionalProperties"),
        ({"type": "object", "additionalProperties": ["a"]}, "additionalProperties"),
        ({"type": "object", "dependencies": {"a": "b"}}, "dependencies.a"),
    ],
)
def test_a_nested_schema_that_is_not_a_schema_is_a_finding_in_a_fixed_phrase(schema: Any, path: str) -> None:
    found = v007(crd(schema))
    assert [p for p, _ in found] == ["spec.versions[0].schema.openAPIV3Schema." + path]
    assert found[0][1].startswith("the value is not one of the shapes this field takes"), found


def test_the_branch_that_read_furthest_names_the_error() -> None:
    """`dependencies.a: [1]` is a list, so the list branch got to its element; the finding is on the element."""
    found = v007(crd({"type": "object", "dependencies": {"a": [1]}}))
    assert [p for p, _ in found] == ["spec.versions[0].schema.openAPIV3Schema.dependencies.a[0]"]
    assert found[0][1].startswith("a number is not of type 'string'")


@pytest.mark.parametrize("value", [True, False, {"type": "string"}])
def test_additional_properties_takes_a_boolean_or_a_schema(value: Any) -> None:
    assert v007(crd({"type": "object", "additionalProperties": value})) == []


def test_a_crd_with_a_schema_says_what_was_not_judged_and_other_input_does_not() -> None:
    one, two = crd({"type": "object"}), crd({"type": "object"})
    two["metadata"]["name"] = "clusters.postgresql.cnpg.io"
    two["spec"]["names"] = {"kind": "Cluster", "plural": "clusters"}
    assert CRD_SCHEMA_NOTE.format(n=1, s="") in notes(one)
    assert CRD_SCHEMA_NOTE.format(n=2, s="s") in notes(one, two)
    for phrase in ("structural", "CEL", "default", "items", "not judged"):
        assert phrase in CRD_SCHEMA_NOTE
    deployment = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c"}, "data": {"a": "b"}}
    no_schema = crd({})
    del no_schema["spec"]["versions"][0]["schema"]
    for other in ([deployment], [no_schema]):
        assert not [n for n in notes(*other) if "openAPIV3Schema" in n]
    # A custom RESOURCE whose kind happens to be spelled the same is not a definition.
    lookalike = {**crd({"type": "object"}), "apiVersion": "example.com/v1"}
    assert not [n for n in notes(lookalike) if "openAPIV3Schema" in n]


def test_the_note_is_in_the_json_a_caller_reads() -> None:
    report = analyze(yaml.safe_dump(crd({"type": "object"})))
    assert CRD_SCHEMA_NOTE.format(n=1, s="") in json.loads(json.dumps(report.as_dict()))["assumptions"]


# --------------------------------------------------------------------------------------------------------------
# KN-V009: the name rule of each kind


def obj(api_version: str, kind: str, name: str, **extra: Any) -> dict[str, Any]:
    return {"apiVersion": api_version, "kind": kind, "metadata": {"name": name}, **extra}


def v009(o: dict[str, Any]) -> list[str]:
    return [f.message for f in analyze(yaml.safe_dump(o), schema=False).findings if f.rule_id == "KN-V009"]


RBAC = "rbac.authorization.k8s.io/v1"
OAUTHZ = "authorization.openshift.io/v1"
APISVC = {"spec": {"group": "metrics.k8s.io", "version": "v1beta1"}}
CRD_SPEC = {"spec": {"group": "postgresql.cnpg.io", "names": {"plural": "backups", "kind": "Backup"}}}
TOKEN = "sha256~" + "a" * 43

#: (apiVersion, kind, name, extra fields) the API server accepts.
VALID: list[tuple[str, str, str, dict[str, Any]]] = [
    *[(RBAC, k, n, {}) for k in names.RBAC_KINDS for n in ("system:metrics-server", "a:b", "Admin_Role", "...", "a b")],
    *[(OAUTHZ, k, "system:image-pullers", {}) for k in names.RBAC_KINDS],
    (RBAC, "Role", "cert-manager-cainjector:leaderelection", {}),
    ("apiregistration.k8s.io/v1", "APIService", "v1beta1.metrics.k8s.io", APISVC),
    ("apiregistration.k8s.io/v1", "APIService", "v1.", {"spec": {"version": "v1"}}),
    ("apiregistration.k8s.io/v1", "APIService", "v1.", {"spec": {"version": "v1", "group": ""}}),
    ("apiregistration.k8s.io/v1", "APIService", "v1beta1.metrics.k8s.io", {}),  # no spec: the schema's to report
    ("apiregistration.k8s.io/v1", "APIService", "v1beta1.metrics.k8s.io", {"spec": {"group": 7, "version": "v1"}}),
    ("certificates.k8s.io/v1", "CertificateSigningRequest", "system:node:Worker_1", {}),
    ("apiextensions.k8s.io/v1", "CustomResourceDefinition", "backups.postgresql.cnpg.io", CRD_SPEC),
    ("apiextensions.k8s.io/v1", "CustomResourceDefinition", "backups.postgresql.cnpg.io", {}),
    ("apiextensions.k8s.io/v1", "CustomResourceDefinition", "backups.postgresql.cnpg.io", {"spec": {"names": []}}),
    ("v1", "ConfigMap", "web-config", {}),
    ("v1", "ConfigMap", "a.b-c.d", {}),
    ("v1", "ConfigMap", "a" * 253, {}),
    ("v1", "Node", "ip-10-0-0-1.ec2.internal", {}),
    ("v1", "Service", "web-1", {}),
    ("v1", "Service", "a" * 63, {}),
    ("v1", "Namespace", "1-shop", {}),
    ("apps/v1", "Deployment", "web.v2", {}),
    ("apps/v1", "StatefulSet", "db-0", {}),
    ("apps/v1", "StatefulSet", "a" * 63, {}),
    ("batch/v1", "CronJob", "a" * 52, {}),
    ("batch/v1", "Job", "a" * 253, {}),
    ("example.com/v1", "Widget", "my.widget", {}),
    ("project.openshift.io/v1", "Project", "shop", {}),
    ("image.openshift.io/v1", "ImageStreamTag", "app:latest", {}),
    ("image.openshift.io/v1", "Image", "sha256:" + "a" * 64, {}),
    ("image.openshift.io/v1", "ImageSignature", "sha256:" + "a" * 64 + "@sig-1", {}),
    ("image.openshift.io/v1", "ImageTag", "app:latest", {}),
    ("image.openshift.io/v1", "ImageStream", "my_app.v2-x", {}),
    ("user.openshift.io/v1", "Identity", "htpasswd:alice", {}),
    ("user.openshift.io/v1", "Identity", "ldap:b64:YWxpY2U", {}),
    ("user.openshift.io/v1", "UserIdentityMapping", "htpasswd:alice", {}),
    ("user.openshift.io/v1", "User", "alice@example.com", {}),
    ("user.openshift.io/v1", "User", "b64:YWxpY2U6eA", {}),
    ("user.openshift.io/v1", "Group", "Platform Team", {}),
    ("oauth.openshift.io/v1", "OAuthAccessToken", TOKEN, {}),
    ("oauth.openshift.io/v1", "OAuthAuthorizeToken", TOKEN, {}),
    ("oauth.openshift.io/v1", "OAuthClientAuthorization", "alice:console", {}),
    (
        "oauth.openshift.io/v1",
        "OAuthClientAuthorization",
        "alice:console",
        {"userName": "alice", "clientName": "console"},
    ),
    ("oauth.openshift.io/v1", "OAuthClient", "console", {}),
    ("coordination.k8s.io/v1beta1", "LeaseCandidate", "Kube_Scheduler.a", {}),
    ("networking.k8s.io/v1", "IPAddress", "192.168.1.1", {}),
    ("networking.k8s.io/v1", "IPAddress", "2001:db8::1", {}),
    ("internal.apiserver.k8s.io/v1alpha1", "StorageVersion", "apps.deployments", {}),
    ("internal.apiserver.k8s.io/v1alpha1", "StorageVersion", "rbac.authorization.k8s.io.roles", {}),
    ("security.openshift.io/v1", "SecurityContextConstraints", "restricted-v2", {}),
]

#: (apiVersion, kind, name, extra fields, a phrase of the reason) the API server refuses.
INVALID: list[tuple[str, str, str, dict[str, Any], str]] = [
    *[(RBAC, k, n, {}, "may not contain") for k in names.RBAC_KINDS for n in ("a/b", "50%", "/", "a%2fb")],
    *[(RBAC, k, n, {}, "may not be") for k in names.RBAC_KINDS for n in (".", "..")],
    (OAUTHZ, "RoleBinding", "a/b", {}, "may not contain"),
    # The same kind NAME in a group that is not the API server's own is a custom resource: a DNS subdomain.
    ("iam.aws.upbound.io/v1beta1", "Role", "system:x", {}, "DNS-1123 subdomain"),
    ("apiregistration.k8s.io/v1", "APIService", "v1.metrics.k8s.io", APISVC, "spec.version + '.' + spec.group"),
    ("apiregistration.k8s.io/v1", "APIService", "metrics", APISVC, "spec.version + '.' + spec.group"),
    ("apiregistration.k8s.io/v1", "APIService", "a/b", APISVC, "may not contain"),
    ("certificates.k8s.io/v1", "CertificateSigningRequest", "a/b", {}, "may not contain"),
    ("apiextensions.k8s.io/v1", "CustomResourceDefinition", "backup.postgresql.cnpg.io", CRD_SPEC, "spec.names.plural"),
    ("apiextensions.k8s.io/v1", "CustomResourceDefinition", "Backups.postgresql.cnpg.io", {}, "DNS-1123 subdomain"),
    ("apiextensions.k8s.io/v1", "CustomResourceDefinition", "system:backups", CRD_SPEC, "DNS-1123 subdomain"),
    ("v1", "ConfigMap", "Web_Config", {}, "DNS-1123 subdomain"),
    ("v1", "ConfigMap", "system:config", {}, "DNS-1123 subdomain"),
    ("v1", "ConfigMap", "a" * 254, {}, "253"),
    ("v1", "ConfigMap", "-a", {}, "DNS-1123 subdomain"),
    ("v1", "ConfigMap", "a..b", {}, "DNS-1123 subdomain"),
    ("v1", "ConfigMap", "web\n", {}, "DNS-1123 subdomain"),
    ("v1", "ServiceAccount", "system:serviceaccount:a:b", {}, "DNS-1123 subdomain"),
    ("v1", "Service", "1web", {}, "DNS-1035 label"),
    ("v1", "Service", "a.b", {}, "DNS-1035 label"),
    ("v1", "Service", "a" * 64, {}, "63"),
    ("v1", "Namespace", "a.b", {}, "DNS-1123 label"),
    ("v1", "Namespace", "a" * 64, {}, "63"),
    ("apps/v1", "Deployment", "Web_App", {}, "DNS-1123 subdomain"),
    ("apps/v1", "Deployment", "system:web", {}, "DNS-1123 subdomain"),
    ("apps/v1", "StatefulSet", "db.v2", {}, "DNS-1123 label"),
    ("apps/v1", "StatefulSet", "a" * 64, {}, "63"),
    ("batch/v1", "CronJob", "a" * 53, {}, "52"),
    ("batch/v1", "CronJob", "Nightly", {}, "DNS-1123 subdomain"),
    ("example.com/v1", "Widget", "My:Widget", {}, "DNS-1123 subdomain"),
    ("project.openshift.io/v1", "Project", "a", {}, "at least 2"),
    ("project.openshift.io/v1", "Project", "a.b", {}, "DNS-1123 label"),
    ("image.openshift.io/v1", "ImageStreamTag", "app/latest", {}, "may not contain"),
    ("image.openshift.io/v1", "ImageTag", "app/latest", {}, "may not contain"),
    ("image.openshift.io/v1", "ImageStream", "App", {}, "[a-z0-9]+"),
    ("image.openshift.io/v1", "ImageStream", "app:latest", {}, "[a-z0-9]+"),
    ("user.openshift.io/v1", "Identity", "alice", {}, "<providerName>:<providerUserName>"),
    ("user.openshift.io/v1", "Identity", ":alice", {}, "<providerName>:<providerUserName>"),
    ("user.openshift.io/v1", "Identity", "a:b:c", {}, "<providerName>:<providerUserName>"),
    ("user.openshift.io/v1", "User", "ldap:alice", {}, 'must begin with "b64:"'),
    ("user.openshift.io/v1", "User", "~", {}, '"~"'),
    ("user.openshift.io/v1", "Group", "team:a", {}, 'may not contain ":"'),
    ("user.openshift.io/v1", "Group", "~", {}, '"~"'),
    ("oauth.openshift.io/v1", "OAuthAccessToken", "sha256~short", {}, "at least 32"),
    ("oauth.openshift.io/v1", "OAuthAccessToken", "a" * 43, {}, "sha256~"),
    ("oauth.openshift.io/v1", "OAuthClientAuthorization", "alice", {}, "<userName>:<clientName>"),
    (
        "oauth.openshift.io/v1",
        "OAuthClientAuthorization",
        "alice:console",
        {"userName": "bob", "clientName": "console"},
        "<userName>:<clientName>",
    ),
    ("oauth.openshift.io/v1", "OAuthClient", "system:console", {}, "DNS-1123 subdomain"),
    ("coordination.k8s.io/v1beta1", "LeaseCandidate", "a:b", {}, "'-', '_' or '.'"),
    ("coordination.k8s.io/v1beta1", "LeaseCandidate", "..a", {}, "'..'"),
    ("networking.k8s.io/v1", "IPAddress", "not-an-ip", {}, "IP address"),
    ("networking.k8s.io/v1", "IPAddress", "010.0.0.1", {}, "IP address"),
    ("networking.k8s.io/v1", "IPAddress", "2001:DB8::1", {}, "canonical"),
    ("networking.k8s.io/v1", "IPAddress", "::ffff:1.2.3.4", {}, "IPv4-mapped"),
    ("internal.apiserver.k8s.io/v1alpha1", "StorageVersion", "deployments", {}, "<group>.<resource>"),
    ("internal.apiserver.k8s.io/v1alpha1", "StorageVersion", "apps.Deployments", {}, "<group>.<resource>"),
    ("security.openshift.io/v1", "SecurityContextConstraints", "system:scc", {}, "DNS-1123 subdomain"),
]


@pytest.mark.parametrize(("api_version", "kind", "name", "extra"), VALID)
def test_a_name_the_api_server_accepts_is_not_a_finding(
    api_version: str, kind: str, name: str, extra: dict[str, Any]
) -> None:
    report = analyze(yaml.safe_dump(obj(api_version, kind, name, **extra)), schema=False)
    assert [f.message for f in report.findings if f.rule_id == "KN-V009"] == []
    assert "KN-V009" not in report.declined, "judged in full, not declined"


@pytest.mark.parametrize(("api_version", "kind", "name", "extra", "why"), INVALID)
def test_a_name_the_api_server_refuses_is_a_finding_that_says_why(
    api_version: str, kind: str, name: str, extra: dict[str, Any], why: str
) -> None:
    found = v009(obj(api_version, kind, name, **extra))
    assert len(found) == 1, found
    assert f"is not a valid name for {kind}" in found[0] and why in found[0], found


def test_the_two_names_the_benchmark_reported_are_valid_and_the_apiservice_still_is() -> None:
    text = """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: "cert-manager-cainjector:leaderelection", namespace: kube-system}
rules: []
---
apiVersion: apiregistration.k8s.io/v1
kind: APIService
metadata: {name: v1beta1.metrics.k8s.io}
spec: {group: metrics.k8s.io, version: v1beta1, groupPriorityMinimum: 100, versionPriority: 100,
       service: {name: metrics-server, namespace: kube-system}}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: "system:metrics-server"}
rules: []
"""
    report = analyze(text, platform="openshift", version="4.22")
    assert [f.resource for f in report.findings if f.rule_id in ("KN-V009", "KN-V007")] == []
    assert "KN-V009" in report.evaluated_rules


@pytest.mark.parametrize(
    ("api_version", "kind", "name"),
    [
        ("certificates.k8s.io/v1beta1", "ClusterTrustBundle", "example.com:signer:roots"),
        ("oauth.openshift.io/v1", "UserOAuthAccessToken", TOKEN),
    ],
)
def test_a_kind_whose_name_rule_is_not_carried_is_declined_by_name_and_never_clean(
    api_version: str, kind: str, name: str
) -> None:
    report = analyze(yaml.safe_dump(obj(api_version, kind, name)), schema=False)
    assert [f for f in report.findings if f.rule_id == "KN-V009"] == []
    entries = report.declined["KN-V009"]["entries"]
    assert entries == [{"resource": f"{kind}/{name}", "reason": names.NOT_CARRIED}]
    assert report.as_dict()["summary"]["verdict"] == "undetermined"
    # What every API server refuses is still a finding there, and a finding is a verdict: nothing is declined.
    bad = analyze(yaml.safe_dump(obj(api_version, kind, "a/b")), schema=False)
    assert ["may not contain" in f.message for f in bad.findings if f.rule_id == "KN-V009"] == [True]
    assert "KN-V009" not in bad.declined


def test_an_object_with_no_name_or_no_api_version_is_judged_by_what_it_has() -> None:
    assert v009({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {}}) == []  # KN-V001's, not this rule's
    # A list item read from a cluster carries no apiVersion: the kind alone names the rule when every group
    # that has the kind agrees on it, and is a DNS subdomain when it does not say.
    assert v009({"kind": "ClusterRole", "metadata": {"name": "system:admin"}}) == []
    assert len(v009({"kind": "ClusterRole", "metadata": {"name": "a/b"}})) == 1
    assert len(v009({"kind": "ConfigMap", "metadata": {"name": "system:admin"}})) == 1
    assert len(v009({"kind": "Service", "metadata": {"name": "a.b"}})) == 1


def test_every_kind_with_a_rule_of_its_own_is_in_a_table_row() -> None:
    """A kind added to `names.RULES` without a row here would be a rule nobody measured."""
    measured = {(a.rpartition("/")[0], k) for a, k, *_ in [*VALID, *INVALID]}
    assert set(names.RULES) - measured == set()
