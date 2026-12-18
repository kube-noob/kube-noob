"""The image audit's checks by id and title, apart from the detectors and fixes in :mod:`kube_noob.build.containerfile`.

The controls catalogue (`kube-noob posture controls`, the MCP tool `list_controls`) names each image check by its
title. The Claude plugin ships the catalogue but not the image audit, whose detectors and fixes spell out
download-and-execute and credential patterns a plugin reviewer should not have to read past; the titles are here so
both read one list (G538).
"""

from __future__ import annotations

TITLES: dict[str, str] = {
    "KN-B001": "Base image not pinned by digest",
    "KN-B002": "Image runs as root",
    "KN-B003": "Credential in ENV, ARG, LABEL or RUN",
    "KN-B004": "Credential file copied into the image",
    "KN-B005": "Download piped into a shell",
    "KN-B006": "Package manager cache left in the image",
    "KN-B007": "No HEALTHCHECK and no probes",
    "KN-B008": "Single-stage build ships its build tools",
    "KN-B009": "Credential in an image layer",
    "KN-B010": "Credential in the image config or history",
    "KN-B011": "WORKDIR under /proc",
}
