"""The page on how right `vuln scan` is says what the run it was made from says (G734)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_the_page_is_what_the_run_gave() -> None:
    done = subprocess.run([sys.executable, str(ROOT / "scripts/scan_accuracy_doc.py"), "--check"], capture_output=True,
                          text=True, check=False)  # fmt: skip
    assert done.returncode == 0, done.stderr


def test_every_image_that_the_workflow_scans_is_in_the_run() -> None:
    """An image that could not be measured, or did badly, is not left out without a word."""
    run = json.loads((ROOT / "bench/scan-accuracy.json").read_text())
    flow = (ROOT / ".github/workflows/scan-accuracy.yml").read_text()
    step = flow[flow.index("python scripts/scan_accuracy_test.py") :].split("- uses:")[0]
    base = "public.ecr.aws/docker/library"
    asked = [w.replace("$r", base) for w in step.split() if w.startswith(("$r/", "registry."))]
    assert len(asked) > 15 and [r["asked"] for r in run["images"]] == asked
