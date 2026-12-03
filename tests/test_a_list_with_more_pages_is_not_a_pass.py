"""A list the API server said continues is one page of the objects, and one page is not a verdict (G464).

`kubectl get pods -o yaml --chunk-size=N`, a client paging with `limit`, and a list saved from the API all carry
`metadata.continue` (and usually `metadata.remainingItemCount`) when more objects are left on the server. The
reader opened `items` and dropped the wrapper's metadata, so the first page audited exactly as the whole
collection did: `score: 100`, exit 0, with nothing to show that the rest was never read. The objects on the page
are still audited and their findings stand; what the page cannot give is a verdict about the collection, so the
wrapper becomes a `notAudited` row and the verdict is undetermined, the same channel every other unread object
takes. A continue token that is not a string, and a `remainingItemCount` that is not a whole number, are shapes
this reader does not recognise and are read as "more pages", never as "complete".
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from kube_noob.audit.engine import analyze
from kube_noob.yamlio import load_documents

_POD = """\
  - apiVersion: v1
    kind: Pod
    metadata:
      name: apparently-safe
      namespace: production
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: app
          image: example.invalid/app@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            runAsNonRoot: true
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
          resources:
            requests: {cpu: 100m, memory: 64Mi}
            limits: {cpu: 200m, memory: 128Mi}
"""


def _list(meta: str, items: str = _POD) -> str:
    return f'apiVersion: v1\nkind: PodList\nmetadata:\n  resourceVersion: "123456"\n{meta}items:\n{items}'


WHOLE = _list("")
PAGED = _list('  continue: "opaque-next-page-token"\n  remainingItemCount: 41\n')


def _report(text: str) -> dict:
    return analyze(text, "kubernetes", None).as_dict()


def test_the_whole_list_reaches_a_verdict() -> None:
    summary = _report(WHOLE)["summary"]
    assert summary["score"] is not None
    assert "verdict" not in summary


def test_a_list_that_continues_is_undetermined_and_names_the_list() -> None:
    report = _report(PAGED)
    summary = report["summary"]
    assert summary["score"] is None
    assert summary["verdict"] == "undetermined"
    rows = [r for r in report["notAudited"] if r["kind"] == "PodList"]
    assert len(rows) == 1
    assert "more" in rows[0]["why"] and "41" in rows[0]["why"]
    assert rows[0]["line"] == 1


def test_the_objects_on_the_page_are_still_audited() -> None:
    """The page is read: a finding on it is reported, it does not vanish behind the undetermined verdict."""
    bad = _POD.replace("privileged: false", "privileged: true")
    report = _report(_list('  continue: "t"\n', bad))
    assert any(f["ruleId"] for f in report["findings"])
    assert report["summary"]["verdict"] == "undetermined"


@pytest.mark.parametrize(
    "meta",
    [
        '  continue: "next"\n',
        "  remainingItemCount: 3\n",
        "  continue: 12345\n",
        "  remainingItemCount: lots\n",
        "  continue: [a]\n",
    ],
)
def test_every_spelling_of_more_pages_is_read_as_more_pages(meta: str) -> None:
    assert _report(_list(meta))["summary"]["verdict"] == "undetermined"


@pytest.mark.parametrize("meta", ['  continue: ""\n', "  continue: null\n", "  remainingItemCount: 0\n"])
def test_the_last_page_says_nothing_continues(meta: str) -> None:
    """The API server writes an empty token (or none) on the last page, and 0 left is nothing left."""
    assert _report(_list(meta))["summary"]["score"] is not None


def test_an_empty_first_page_that_continues_is_not_a_clean_empty_list() -> None:
    """A field selector can return a page with no items and a token: the next page may hold every object."""
    report = _report(_list('  continue: "t"\n', "  []\n").replace("items:\n  []", "items: []"))
    assert report["summary"]["verdict"] == "undetermined"


def test_a_typed_list_nested_in_a_list_carries_its_own_continuation() -> None:
    nested = (
        "apiVersion: v1\nkind: List\nitems:\n"
        "  - apiVersion: v1\n    kind: PodList\n    metadata:\n      continue: t\n    items:\n"
        + "\n".join("    " + line if line else line for line in _POD.splitlines())
        + "\n"
    )
    assert [r["kind"] for r in _report(nested)["notAudited"]] == ["PodList"]


def test_one_row_per_list_whatever_its_size() -> None:
    report = _report(_list('  continue: "t"\n', _POD + _POD.replace("apparently-safe", "second")))
    assert len([r for r in report["notAudited"] if r["kind"] == "PodList"]) == 1


def test_the_continuation_survives_the_reader() -> None:
    docs = load_documents(PAGED)
    assert [d.continues for d in docs if d.continues] != []


def test_the_cli_exits_non_zero_on_a_page(tmp_path: Path) -> None:
    f = tmp_path / "paginated-pods.yaml"
    f.write_text(PAGED)
    proc = subprocess.run(
        [sys.executable, "-m", "kube_noob", "--format", "json", "audit", "-f", str(f)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1, proc.stderr
    assert json.loads(proc.stdout)["summary"]["verdict"] == "undetermined"
