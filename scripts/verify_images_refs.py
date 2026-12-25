#!/usr/bin/env python3
"""Hold kube-noob's reading of image references to Kyverno's own Go code (G663).

Three things read an image reference and must read it alike: Kyverno (``pkg/utils/image/infos.go`` over
github.com/distribution/reference, and ``ext/wildcard`` for ``imageReferences``), kube-noob's verifier
(`kyverno_images.parse_image`, `cosign_verify.wildcard`) and the admission policy kube-noob writes (CEL). This
builds a Go program from Kyverno's two source files as they are on disk -- only the configuration lookups are
replaced by Kyverno's defaults, ``docker.io`` and registry mutation on -- and asks it and the other two about
thousands of made-up references and patterns. It fails on a difference, when nothing was compared and when fewer
than ``--min`` were.

    python scripts/verify_images_refs.py --kyverno DIR --reference DIR --go-digest DIR --work DIR [--go PATH]

``--kyverno`` is a checkout of Kyverno 1.19.2, ``--reference`` of github.com/distribution/reference 0.6.0 and
``--go-digest`` of github.com/opencontainers/go-digest 1.0.0. Nothing is fetched.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from kube_noob import cosign_verify as cv
from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_images as ki
from kube_noob import vap

MAIN = """package main

import (
	"bufio"
	// Kyverno links these, and go-digest takes a digest only of an algorithm that is linked in.
	_ "crypto/sha256"
	_ "crypto/sha512"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"oracle/wildcard"
)

var _ = strings.ToLower

type question struct {
	Image   *string `json:"image"`
	Pattern *string `json:"pattern"`
	Name    string  `json:"name"`
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<20)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for in.Scan() {
		var q question
		if err := json.Unmarshal(in.Bytes(), &q); err != nil {
			panic(err)
		}
		answer := map[string]any{}
		if q.Image != nil {
			info, err := GetImageInfo(*q.Image)
			if err != nil {
				answer["error"] = true
			} else {
				answer["string"] = info.String()
				answer["registry"], answer["path"] = info.Registry, info.Path
				answer["tag"], answer["digest"] = info.Tag, info.Digest
			}
		} else {
			answer["match"] = wildcard.Match(*q.Pattern, q.Name)
		}
		line, _ := json.Marshal(answer)
		fmt.Fprintln(out, string(line))
	}
}
"""


def build(args: argparse.Namespace) -> Path:
    """The oracle, from Kyverno's files: `infos.go` with its two configuration lookups answered as the default
    configuration answers them, and `match.go` as it is."""
    work = Path(args.work).resolve()
    (work / "wildcard").mkdir(parents=True, exist_ok=True)
    kyverno = Path(args.kyverno)
    infos = (kyverno / "pkg/utils/image/infos.go").read_text()
    replaced = {
        "package image": "package main",
        '\t"github.com/kyverno/kyverno/pkg/config"\n': "",
        "config.Configuration.GetDefaultRegistry(cfg)": '"docker.io"',
        "config.Configuration.GetEnableDefaultRegistryMutation(cfg)": "true",
        "func GetImageInfo(image string, cfg config.Configuration)": "func GetImageInfo(image string)",
        "addDefaultRegistry(image, cfg)": "addDefaultRegistry(image)",
        "func addDefaultRegistry(name string, cfg config.Configuration)": "func addDefaultRegistry(name string)",
    }
    for old, new in replaced.items():
        if old not in infos:
            raise SystemExit(f"Kyverno's infos.go is not the file this was written for: {old!r} is not in it")
        infos = infos.replace(old, new)
    if "cfg" in re.sub(r"//.*", "", infos):
        raise SystemExit("Kyverno's infos.go reads its configuration somewhere this script does not answer")
    (work / "infos.go").write_text(infos)
    (work / "wildcard" / "match.go").write_text((kyverno / "ext/wildcard/match.go").read_text())
    (work / "main.go").write_text(MAIN)
    (work / "go.mod").write_text(
        "module oracle\n\ngo 1.21\n\nrequire github.com/distribution/reference v0.6.0\n\n"
        "require github.com/opencontainers/go-digest v1.0.0 // indirect\n\n"
        f"replace github.com/distribution/reference => {Path(args.reference).resolve()}\n\n"
        f"replace github.com/opencontainers/go-digest => {Path(args.go_digest).resolve()}\n"
    )
    env = {
        **os.environ,
        "GOFLAGS": "-mod=mod",
        "GOPROXY": "off",
        "GONOSUMDB": "*",
        "GONOSUMCHECK": "1",
        "GOFLAGS_": "",
        "CGO_ENABLED": "0",
        "GONOPROXY": "*",
        "GOSUMDB": "off",
    }
    done = subprocess.run(
        [args.go, "build", "-o", "oracle", "."], cwd=work, env=env, capture_output=True, text=True, check=False
    )
    if done.returncode:
        raise SystemExit(f"the oracle did not build:\n{done.stderr[-3000:]}")
    return work / "oracle"


def ask(oracle: Path, questions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    text = "".join(json.dumps(q) + "\n" for q in questions)
    done = subprocess.run([str(oracle)], input=text, capture_output=True, text=True, check=True)
    answers = [json.loads(line) for line in done.stdout.splitlines()]
    if len(answers) != len(questions):
        raise SystemExit(f"the oracle answered {len(answers)} of {len(questions)} questions")
    return answers


HEX = "0123456789abcdef"
WRITTEN = [
    "nginx",
    "nginx:latest",
    "nginx:1.25",
    "library/nginx",
    "docker.io/nginx",
    "docker.io/library/nginx",
    "index.docker.io/nginx",
    "index.docker.io/library/nginx:1",
    "nginx@sha256:" + "a" * 64,
    "nginx:1.25@sha256:" + "a" * 64,
    "docker.io/library/nginx:1.25@sha256:" + "b" * 64,
    "ghcr.io/org/app",
    "ghcr.io/org/app:v1",
    "ghcr.io/org/app@sha256:" + "c" * 64,
    "ghcr.io/org/app:v1@sha256:" + "c" * 64,
    "localhost/app",
    "localhost:5000/app",
    "localhost:5000/app:1",
    "127.0.0.1:5000/a/b/c:tag",
    "[::1]:5000/app:x",
    "[::1]/app",
    "registry.example.com:443/a",
    "Registry.Example.com/a",
    "REGISTRY/app",
    "Foo/bar",
    "foo/Bar",
    "foo_bar/baz",
    "a.b_c/d",
    "a__b/c",
    "a___b/c",
    "a-b/c",
    "a--b/c",
    "a.-b/c",
    "a..b/c",
    "a_b",
    "a/b_c:d_e",
    "app:",
    "app@",
    ":tag",
    "@sha256:" + "a" * 64,
    "app:tag:tag",
    "app@sha256:abc",
    "app@sha256:" + "A" * 64,
    "app@sha256:" + "a" * 63,
    "app@sha256:" + "a" * 65,
    "app@sha512:" + "a" * 128,
    "app@sha384:" + "a" * 96,
    "app@md5:" + "a" * 32,
    "app@sha256:" + "g" * 64,
    "app@sha256+b64:" + "a" * 64,
    "",
    " ",
    " nginx",
    "nginx ",
    "ngin x",
    "nginx\n",
    "http://nginx",
    "nginx//app",
    "/nginx",
    "nginx/",
    "a/b/",
    "x" * 255,
    "x" * 256,
    "h.io/" + "x" * 255,
    "h.io/" + "x" * 256,
    "app:" + "t" * 128,
    "app:" + "t" * 129,
    "app:-tag",
    "app:.tag",
    "app:_tag",
    "app:tag-",
    "UPPER",
    "upper:TAG",
    "a/b:TAG@sha256:" + "d" * 64,
    "localhost",
    "localhost:5000",
    "host.io",
    "host.io:5000",
    "host.io:5000/",
    "a:5000/b",
    "a.b/c@sha256:" + "e" * 64,
    "éa/b",
    "a/b:é",
    "docker.io/a_b/c",
    "sha256:" + "a" * 64,
    "0/0",
    "0",
    "a.b",
    "a.b:1",
    "-a/b",
    "a-/b",
    "a/-b",
    "a/b-",
]


def made_up(rng: random.Random) -> str:
    """A reference that is right, nearly right or wrong: built from the parts the grammar has, then sometimes
    damaged by one character."""
    part = lambda: "".join(rng.choice("abcxyz019") for _ in range(rng.randint(1, 6)))  # noqa: E731
    path_part = lambda: rng.choice(["", "", "", "_", "__", "-", "--", ".", "..", "A"]).join(  # noqa: E731
        part() for _ in range(rng.randint(1, 2))
    )
    host = rng.choice(
        [
            "",
            "",
            "docker.io/",
            "index.docker.io/",
            "ghcr.io/",
            "localhost/",
            "localhost:5000/",
            f"{part()}.{part()}/",
            f"{part()}:{rng.randint(1, 65535)}/",
            f"{part()}/",
            f"{part().upper()}/",
            "[::1]:5000/",
            "127.0.0.1/",
            f"{part()}_{part()}/",
            f"{part()}-{part()}.io/",
            f"-{part()}.io/",
        ]
    )
    path = "/".join(path_part() for _ in range(rng.randint(1, 3)))
    tag = rng.choice(["", "", ":latest", f":{part()}", ":v1.2.3", ":A_b-c.d", ":", ":-x", f":{part()}:{part()}"])
    digest = rng.choice(
        [
            "",
            "",
            "",
            "@sha256:" + "".join(rng.choice(HEX) for _ in range(64)),
            "@sha256:" + "".join(rng.choice(HEX) for _ in range(rng.choice([32, 63, 65]))),
            "@sha256:" + "".join(rng.choice(HEX + "ABCDEF") for _ in range(64)),
            "@sha512:" + "".join(rng.choice(HEX) for _ in range(128)),
            "@sha384:" + "".join(rng.choice(HEX) for _ in range(96)),
            "@",
            "@sha1:" + "a" * 40,
            "@" + "".join(rng.choice(HEX) for _ in range(64)),
        ]
    )
    text = host + path + tag + digest
    if text and rng.random() < 0.15:
        at = rng.randrange(len(text))
        text = text[:at] + rng.choice(["/", ":", "@", " ", "_", ".", "A", "", "*", "%"]) + text[at + 1 :]
    return text


def cel_reads(images: list[str]) -> list[dict[str, Any]]:
    """What the written admission policy's own expressions make of these images, worked out by kube-noob's CEL."""
    policy = {
        "apiVersion": kc.ADMISSION,
        "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": "p"},
        "spec": {
            "variables": [
                {"name": "images", "expression": ki._images_expression(["Pod"])},
                {"name": "refs", "expression": ki._reference_expression()},
            ],
            "validations": [{"expression": "true"}],
        },
    }
    read: list[dict[str, Any]] = []
    for start in range(0, len(images), 40):  # a pod of forty containers at a time: the evaluator counts its steps
        some = images[start : start + 40]
        pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "p", "namespace": "d"},
            "spec": {"containers": [{"name": f"c{i}", "image": image} for i, image in enumerate(some)]},
        }
        read += [dict(item) for item in vap.variables(policy, vap.Request(pod)).get("refs")]
    return read


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--kyverno", required=True)
    parser.add_argument("--reference", required=True)
    parser.add_argument("--go-digest", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--go", default="go")
    parser.add_argument("--count", type=int, default=20000)
    parser.add_argument("--min", type=int, default=10000)
    args = parser.parse_args()
    oracle = build(args)
    rng = random.Random(663)  # noqa: S311
    images = list(dict.fromkeys([*WRITTEN, *(made_up(rng) for _ in range(args.count))]))
    answers = ask(oracle, [{"image": i} for i in images])
    differ: list[str] = []
    valid = 0
    for image, theirs in zip(images, answers, strict=True):
        try:
            mine = ki.parse_image(image)
            got: dict[str, Any] = {
                "string": str(mine),
                "registry": mine.registry,
                "path": mine.path,
                "tag": mine.tag,
                "digest": mine.digest,
            }
        except ki.BadImage:
            got = {"error": True}
        valid += "error" not in theirs
        if got != theirs:
            differ.append(f"parse {image!r}: Kyverno {theirs}, kube-noob {got}")
    # The policy's CEL: only images a pod can hold (no empty text) and of a size the policy takes.
    asked = [i for i in images if i.strip() and "\n" not in i]
    read = cel_reads(asked)
    if len(read) != len(asked):
        differ.append(f"the policy's expression read {len(read)} of {len(asked)} images")
    by_image = dict(zip(images, answers, strict=True))
    cel_compared = stricter = keys = 0
    for ref in read:
        theirs = by_image[ref["image"]]
        cel_compared += 1
        if "error" in theirs:
            if ref["valid"]:
                differ.append(f"policy {ref['image']!r}: Kyverno cannot read it and the policy takes it")
        elif not ref["valid"]:
            # The one reading that is stricter by design: a name longer than 255 characters with its registry.
            if len(theirs["registry"]) + len(theirs["path"]) + 1 > ki.MAX_PATH:
                stricter += 1
            else:
                differ.append(f"policy {ref['image']!r}: Kyverno reads it and the policy does not")
        elif ref["name"] != theirs["string"] or ref["digest"] != theirs["digest"]:
            differ.append(f"policy {ref['image']!r}: Kyverno {theirs['string']}, the policy {ref['name']}")
        else:
            try:
                repository = cv.canonical_repository(f"{theirs['registry']}/{theirs['path']}")
            except ValueError:
                continue  # a name cosign cannot read is on no list of verified images
            keys += 1
            if ref["key"] != f"{repository}@{theirs['digest']}":
                differ.append(f"policy {ref['image']!r}: repository {repository}, the policy's key {ref['key']}")
    # Patterns against names: Kyverno's matcher, kube-noob's own, and the CEL kube-noob writes for a pattern.
    names = [str(ki.parse_image(i)) for i in WRITTEN if _reads(i)]
    patterns = [
        "*",
        "",
        "?",
        "**",
        "*/*",
        "ghcr.io/*",
        "docker.io/nginx*",
        "*:latest",
        "*@sha256:*",
        "ghcr.io/org/app:*",
        "ghcr.io/org/a?p*",
        "*nginx*",
        "docker.io/library/*",
        "index.docker.io/*",
        "*/app",
        "*/app:*",
        "ghcr.io/org/app@sha256:" + "c" * 64,
        "ghcr.io/*/app*",
        "?hcr.io/*",
        "*.io/*",
        "localhost*",
        "*:*",
        "*.*",
        "a*b*c",
        "[::1]*",
        "docker.io/nginx:1.25",
        "docker.io/nginx:?.25",
        "*@*",
        "ghcr.io/org/app:v1*",
    ]
    for _ in range(400):
        base = rng.choice(names)
        chars = list(base)
        for _ in range(rng.randint(0, 4)):
            at = rng.randrange(len(chars) + 1)
            chars[at : at + rng.randint(0, 3)] = rng.choice(["*", "?", "*", "", "x"])
        patterns.append("".join(chars))
    pairs = [(p, n) for p in dict.fromkeys(patterns) for n in rng.sample(names, 12)]
    matched = 0
    for (pattern, name), theirs in zip(pairs, ask(oracle, [{"pattern": p, "name": n} for p, n in pairs]), strict=True):
        matched += theirs["match"]
        if cv.wildcard(pattern, name) != theirs["match"]:
            differ.append(f"pattern {pattern!r} on {name!r}: Kyverno {theirs['match']}")
        expression = kc.wildcard(pattern, "object.metadata.name")
        policy = {
            "apiVersion": kc.ADMISSION,
            "kind": "ValidatingAdmissionPolicy",
            "metadata": {"name": "p"},
            "spec": {"variables": [{"name": "m", "expression": expression}], "validations": [{"expression": "true"}]},
        }
        about = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "namespace": "d"}}
        if vap.variables(policy, vap.Request(about)).get("m") != theirs["match"]:
            differ.append(f"pattern {pattern!r} on {name!r} in the policy: Kyverno {theirs['match']}")
    for line in differ[:25]:
        print("DIFFERS:", line[:300])
    print(
        f"{len(images)} references read by Kyverno's GetImageInfo and by kube-noob ({valid} that Kyverno reads, "
        f"{len(images) - valid} it refuses); {cel_compared} of them read by the written policy's expressions, "
        f"{stricter} refused there for their length alone, {keys} given the repository cosign names; "
        f"{len(pairs)} pattern and name pairs matched by Kyverno's "
        f"wildcard.Match, by kube-noob and by the policy ({matched} match); {len(differ)} differ"
    )
    too_few = len(images) < args.min or valid < 1000 or len(images) - valid < 1000 or matched < 100
    if too_few:
        print("too little was compared")
    return 1 if differ or too_few else 0


def _reads(image: str) -> bool:
    try:
        ki.parse_image(image)
    except ki.BadImage:
        return False
    return True


if __name__ == "__main__":
    sys.exit(main())
