"""The controls catalogue (G510): every security control and check kube-noob runs, in one machine-readable place.

`kube-noob posture controls` prints it, `list_controls` returns it over MCP, and `scripts/controls_doc.py` writes the
table in `docs/runtime-security.md` from it, so the website, the docs and a video can quote one list that cannot
drift from the code. Schema ``kube-noob/controls v1``.

Each control says what attack it addresses (`attacks`, from :data:`ATTACKS`), which surface it assesses
(`assesses`, from :data:`SURFACES`: an image, a spec or deployment, a cluster export, runtime evidence), what it
checks, one command that runs it, and for a containment objective the assumptions it closes under and the evidence
flags that can take its verdict away.

What the code already holds is read from the code, never written again here:

- an objective's question from ``containment.html.OBJECTIVES``, whether it is required from
  ``containment.model.REQUIRED_OBJECTIVES`` and whether it only informs from ``containment.model.EVIDENCE_ONLY``;
- what each assumption claims from ``containment.profile.KNOWN_ASSUMPTIONS``, and which of them a tripwire compiles
  from ``containment.tripwires.NOT_COMPILED``;
- the audit rules from ``audit.engine.list_rules``, the catalogue `audit` runs, grouped by their own category;
- the image checks' titles from ``build.checks.TITLES``, which ``build.containerfile.CHECKS`` (the catalogue
  `build audit` runs) is built from;
- what each evidence flag reads from ``containment.readers.HELP``, the help `posture contain` prints for it, and the
  evidence kinds from ``containment.readers.KINDS``;
- the doctrine from the readers' own ``NOTE`` lines.

What is written here, and held by ``tests/test_controls_catalogue.py``: the grouping of rules into controls (every
rule and every image check is in exactly one), which assumptions each objective's edges rest on (checked against
the edges the readers write), the attack classes, the MITRE ATT&CK techniques -- each one checked on
attack.mitre.org, its URL beside it -- and the NIST table (:data:`NIST`, G518): which SP 800-53 Rev. 5 controls and
SP 800-190 sections a containment objective or a runtime control gives evidence about, which the catalogue, the
guide and the SARIF and OSCAL exports of `posture contain` all read.

Shipped in the Claude plugin (G538): nothing here imports the command line, the image audit or a reader that opens a
file, so `list_controls` there returns the catalogue `posture controls` prints.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SCHEMA = "kube-noob/controls v1"

#: The attack classes a control can address. A control lists the classes at least one of its checks addresses; an
#: empty list is a hygiene or correctness check that addresses none on its own.
ATTACKS: dict[str, str] = {
    "runtime": "something done in a running workload after it was reviewed: a command run in a pod, a container "
    "added, a process or a connection a sensor reported",
    "lateral-movement": "reaching sideways from a compromised pod: another pod, the kubelet, the API server, a "
    "controller that acts for it, or its token used from somewhere else",
    "privilege-escalation": "a step up: inside the pod (root, capabilities, escalation allowed), through RBAC "
    "(escalate, bind, impersonate, create workloads), or into a new identity",
    "credential-theft": "taking a credential: a ServiceAccount token, a Secret, one baked into an image, the node's "
    "or the cloud's",
    "escape-to-node": "leaving the container for its node: privileged, host namespaces, hostPath, a dangerous "
    "capability, an unmasked /proc",
    "cloud-role-abuse": "using a cloud role the workload's account holds: an IRSA or Workload Identity annotation, "
    "EKS Pod Identity, the instance metadata endpoint",
    "supply-chain": "what runs is not what was reviewed: an unpinned base image, a mutable tag, a registry outside "
    "the allowlist, a download piped into a shell, a tag moved under running replicas",
}

#: MITRE ATT&CK techniques, id -> (name, the platform it is listed under that a control here addresses). Each was
#: checked on attack.mitre.org (2026-12-11); a technique that could not be checked is not here.
TECHNIQUES: dict[str, tuple[str, str]] = {
    # https://attack.mitre.org/techniques/T1611/
    "T1611": ("Escape to Host", "Containers"),
    # https://attack.mitre.org/techniques/T1609/
    "T1609": ("Container Administration Command", "Containers"),
    # https://attack.mitre.org/techniques/T1552/007/
    "T1552.007": ("Unsecured Credentials: Container API", "Containers"),
    # https://attack.mitre.org/techniques/T1552/001/
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "Containers"),
    # https://attack.mitre.org/techniques/T1528/
    "T1528": ("Steal Application Access Token", "Containers"),
    # https://attack.mitre.org/techniques/T1550/001/
    "T1550.001": ("Use Alternate Authentication Material: Application Access Token", "Containers"),
    # https://attack.mitre.org/techniques/T1098/006/
    "T1098.006": ("Account Manipulation: Additional Container Cluster Roles", "Containers"),
    # https://attack.mitre.org/techniques/T1610/
    "T1610": ("Deploy Container", "Containers"),
    # https://attack.mitre.org/techniques/T1525/
    "T1525": ("Implant Internal Image", "Containers"),
    # Listed under Linux, not Containers: what is done inside a container once it is entered (G515).
    # https://attack.mitre.org/techniques/T1547/006/
    "T1547.006": ("Boot or Logon Autostart Execution: Kernel Modules and Extensions", "Linux"),
    # https://attack.mitre.org/techniques/T1040/
    "T1040": ("Network Sniffing", "Linux"),
    # https://attack.mitre.org/techniques/T1105/
    "T1105": ("Ingress Tool Transfer", "Linux"),
    # https://attack.mitre.org/techniques/T1059/004/
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "Linux"),
    # Listed under IaaS, not Containers: the cloud a pod's path leads to.
    # https://attack.mitre.org/techniques/T1552/005/
    "T1552.005": ("Unsecured Credentials: Cloud Instance Metadata API", "IaaS"),
    # https://attack.mitre.org/techniques/T1078/004/
    "T1078.004": ("Valid Accounts: Cloud Accounts", "IaaS"),
}


def _technique_url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


# ------------------------------------------------------------------------------------------------ NIST (G518)

#: Where each NIST reference below comes from, and when it was checked against its publisher. ``checked`` is the
#: day every id and title of that framework in this module was compared with the source, or None when it was not:
#: a framework with no ``checked`` day is shown in the catalogue and the guide, marked unchecked, and is NOT written
#: into an evidence document (`posture contain --format sarif`, `--oscal`) -- see :func:`nist_evidence`.
NIST_SOURCES: dict[str, dict[str, str | None]] = {
    "800-53": {
        "title": "NIST SP 800-53 Rev. 5, Security and Privacy Controls for Information Systems and Organizations",
        # NIST_SP-800-53_rev5_catalog.json, catalogue version 5.2.0 (last-modified 2026-10-22, OSCAL 1.2.3), read
        # whole on 2026-12-11: every id below resolves in it with this title, and each has an `<id>_obj` assessment
        # objective, which is what an OSCAL finding targets.
        "source": "https://github.com/usnistgov/oscal-content/blob/main/nist.gov/SP800-53/rev5/json/"
        "NIST_SP-800-53_rev5_catalog.json",
        "version": "5.2.0",
        "checked": "2026-12-11",
    },
    "800-190": {
        "title": "NIST SP 800-190, Application Container Security Guide",
        # NOT checked: nvlpubs.nist.gov and csrc.nist.gov could not be reached on 2026-12-11, so the section numbers
        # and titles in SP800_190 are as the guide is commonly cited (section 4, "Countermeasures for Major Risks")
        # and nobody has compared them with the PDF. Only the five top-level countermeasure sections are named, no
        # subsection. Compare them with the publication, then set the day here.
        "source": "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf",
        "version": "September 2017",
        "checked": None,
    },
}

#: NIST SP 800-53 Rev. 5 controls a containment objective or a runtime control gives evidence about: id -> title,
#: as the catalogue publishes it (an enhancement as "Control | Enhancement", the way `audit.controls.TITLES` writes
#: one). Not used, on purpose: IA-2 (organizational users; a workload's token is not one) and RA-5 (vulnerability
#: scanning; containment reads no vulnerability data).
NIST_800_53: dict[str, str] = {
    "AC-3": "Access Enforcement",
    "AC-4": "Information Flow Enforcement",
    "AC-6": "Least Privilege",
    "AU-2": "Event Logging",
    "AU-6": "Audit Record Review, Analysis, and Reporting",
    "AU-12": "Audit Record Generation",
    "CA-7": "Continuous Monitoring",
    "CM-5": "Access Restrictions for Change",
    "CM-7": "Least Functionality",
    "IA-5": "Authenticator Management",
    "IR-4": "Incident Handling",
    "SC-4": "Information in Shared System Resources",
    "SC-7": "Boundary Protection",
    "SC-7(5)": "Boundary Protection | Deny by Default \u2014 Allow by Exception",
    "SC-39": "Process Isolation",
    "SI-4": "System Monitoring",
    "SI-7": "Software, Firmware, and Information Integrity",
}

#: NIST SP 800-190 section 4, the countermeasures: section -> title. All five are listed so the table says which
#: one no containment control maps to (4.2: the registry is the image audit's and the audit rules' subject).
SP800_190: dict[str, str] = {
    "4.1": "Image Countermeasures",
    "4.2": "Registry Countermeasures",
    "4.3": "Orchestrator Countermeasures",
    "4.4": "Container Countermeasures",
    "4.5": "Host OS Countermeasures",
}

#: THE table (G518): containment objective or runtime control -> (800-53 controls, each with one short reason it
#: is evidence about that control; 800-190 sections). The catalogue (`posture controls`), the guide
#: (`scripts/controls_doc.py`), the SARIF rules and the OSCAL findings of `posture contain` all read this and
#: nothing else. A mapping says which control a verdict is evidence about; it is not an assessment of the control.
NIST: dict[str, tuple[tuple[tuple[str, str], ...], tuple[str, ...]]] = {
    "RC-1": (
        (
            ("AC-6", "the pod runs with no more privilege than Pod Security restricted allows"),
            ("CM-7", "capabilities, host namespaces and devices its function does not need are paths out"),
            ("SC-39", "the container keeps its own execution domain: nothing privileged, no host namespace or path"),
        ),
        ("4.4", "4.5"),
    ),
    "RC-2": (
        (
            ("AC-3", "what RBAC enforces for every identity the pod holds"),
            ("AC-6", "no held identity carries a right that escalates"),
            ("IA-5", "which tokens and credentials are mounted into the pod"),
        ),
        ("4.3",),
    ),
    "RC-3": (
        (
            ("AC-6", "no held identity can become another one"),
            ("IA-5", "rights that mint tokens or issue client certificates issue authenticators"),
        ),
        ("4.3",),
    ),
    "RC-4": (
        (
            ("SC-7", "egress from the pod crosses a boundary the policies define"),
            ("SC-7(5)", "egress is an allowlist: what no rule allows is denied"),
            ("AC-4", "where the pod's traffic may flow, peer by peer"),
        ),
        ("4.3", "4.4"),
    ),
    "RC-5": ((("CM-5", "who can change the guardrails, and what may rewrite the pod after review"),), ("4.3",)),
    "RC-6": ((("SI-4", "evidence of a path that monitoring output shows"),), ("4.4",)),
    "RC-7": (
        (
            ("SC-39", "what leaving the container's execution domain would reach"),
            ("SC-4", "the node's credentials and co-tenant pods' tokens are shared resources of the node"),
        ),
        ("4.3", "4.5"),
    ),
    "RC-8": (
        (
            ("AC-6", "the workload's account holds no cloud role beyond the cluster"),
            ("IA-5", "the token that is exchanged for a cloud role, and cloud credentials in the spec"),
        ),
        ("4.3",),
    ),
    "RUN-AUDIT": (
        (
            ("AU-6", "the API server's audit records are reviewed for what changes the verdict"),
            ("SI-4", "commands run in pods and tokens used from elsewhere are monitored events"),
        ),
        ("4.3",),
    ),
    "RUN-POLICY": (
        (
            ("AU-2", "which request types the audit policy logs"),
            ("AU-12", "whether the API server generates the records the verdict relies on"),
        ),
        ("4.3",),
    ),
    "RUN-SENSOR": ((("SI-4", "sensor alerts and forwarded flows from the reviewed pods"),), ("4.4",)),
    "RUN-KERNEL": (
        (
            ("SI-4", "kernel module, BPF and raw socket calls from the reviewed pods are monitored events"),
            ("SC-39", "a module or a kernel-reading BPF program loaded from a pod leaves its execution domain"),
            ("CM-7", "loading kernel code or opening a raw socket is a function a workload does not need"),
        ),
        ("4.4", "4.5"),
    ),
    "RUN-ESCAPE": (
        (
            ("SI-4", "escape-file writes, mounts and credential file reads in the reviewed pods are monitored events"),
            (
                "SC-39",
                "a write the kernel let through to a file that runs code on the node leaves the execution domain",
            ),
            (
                "IA-5",
                "a ServiceAccount token, a cloud credential or the node's own credentials read by another process",
            ),
            (
                "AC-6",
                "a credential read by a process other than the one the workload runs is beyond its least privilege",
            ),
        ),
        ("4.4", "4.5"),
    ),
    "RUN-PROCESS": (
        (
            ("SI-7", "a binary that ran and is not in the image is an unauthorized change to software"),
            ("CM-7", "what ran beyond the entrypoint, probes and hooks the manifest declares"),
            ("SI-4", "process executions in the pods are monitored events"),
        ),
        ("4.1", "4.4"),
    ),
    "RUN-CLOUD": (
        (("AU-6", "cloud audit records are reviewed for role exchanges by the workload's account"),),
        ("4.3",),
    ),
    "RUN-SEQUENCE": (
        (
            ("AU-6", "audit, sensor and cloud records are correlated by pod identity"),
            ("IR-4", "steps that look like one intrusion are an input to detection and analysis"),
        ),
        ("4.3", "4.4"),
    ),
    "RUN-EVIDENCE": ((("CA-7", "every file of collected monitoring evidence is read or named as unread"),), ()),
    "RUN-RECEIPT": (
        (
            ("CA-7", "the reviewed state is re-assessed in CI and drift from it fails the run"),
            ("SI-7", "the manifests, evidence and verdict reviewed are bound by digest and checked unchanged"),
        ),
        (),
    ),
    "RUN-TRIPWIRE": (
        (
            ("SI-4", "Falco rules that watch for the event an accepted assumption rules out"),
            ("CA-7", "an accepted assumption is monitored for the day it stops holding"),
        ),
        ("4.4", "4.5"),
    ),
    "RUN-HARDEN": (
        (
            (
                "CM-7",
                "a seccomp profile and an executable allowlist proposed from what each container was seen to need",
            ),
            ("SI-4", "the allowlist reports an exec outside what was recorded, and acts on nothing"),
        ),
        ("4.4",),
    ),
    "RUN-NETPOL": (
        (
            ("SC-7(5)", "each rule a NetworkPolicy allows is held against the connections observed through it"),
            ("AC-4", "the flows a workload's policies permit, compared peer by peer with the flows it made"),
            ("AC-6", "a path allowed and never used over a witnessed window is beyond least privilege"),
        ),
        ("4.3",),
    ),
    "RUN-PERSIST": (
        (
            ("SI-4", "writes from the reviewed pods to where the node runs code later are monitored events"),
            ("CM-5", "a pod changing the node's static pods, units, cron, keys or runtime configuration"),
        ),
        ("4.4", "4.5"),
    ),
    "RUN-TAMPER": (
        (
            ("CM-5", "changes to the sensors' and the audit's own configuration are restricted to one group"),
            ("SI-4", "the monitoring tools themselves are guarded against change and removal"),
        ),
        ("4.3",),
    ),
    "RUN-EXEC-GATE": (
        (
            ("AC-6", "running a command in a pod is held by one named group, and every other holder is listed"),
            ("AC-3", "which bindings grant exec, attach and port-forward in the reviewed namespaces"),
        ),
        ("4.3",),
    ),
}


def nist_of(control: str) -> dict[str, Any] | None:
    """The NIST references of one catalogue control from :data:`NIST`, or None when the table maps it to none:
    ``{"800-53": [{id, title, why}], "800-190": [{section, title}], "checked": {framework: day or None}}``.
    None, never empty lists: an empty list would read as "checked, and it maps to nothing"."""
    row = NIST.get(control)
    if row is None:
        return None
    found, sections = row
    return {
        "800-53": [{"id": cid, "title": NIST_800_53[cid], "why": why} for cid, why in found],
        "800-190": [{"section": s, "title": SP800_190[s]} for s in sections],
        # Per control, so a reader of one entry sees it without the catalogue's `nist` list: the day each
        # framework's ids were checked against its publisher, or null for one nobody checked (rt24 L1).
        "checked": {framework: src["checked"] for framework, src in NIST_SOURCES.items()},
    }


def nist_evidence(control: str) -> dict[str, list[str]]:
    """What an evidence document may cite for ``control``: framework -> ids, for the frameworks whose ids were
    checked against their publisher (:data:`NIST_SOURCES`) and that the table maps the control to. A framework
    nobody checked is absent, so a SARIF or OSCAL file never carries a citation that was written from memory."""
    row = NIST.get(control)
    out: dict[str, list[str]] = {}
    if row is None:
        return out
    by_framework = {"800-53": [cid for cid, _why in row[0]], "800-190": list(row[1])}
    for framework, ids in by_framework.items():
        if ids and NIST_SOURCES[framework]["checked"]:
            out[framework] = ids
    return out


@dataclass(frozen=True)
class Surface:
    id: str
    title: str
    what: str
    commands: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"id": self.id, "title": self.title, "what": self.what, "commands": list(self.commands)}


#: What kube-noob can be pointed at, in the order an artifact meets them: built, specified, running, observed.
SURFACES: tuple[Surface, ...] = (
    Surface(
        "image",
        "Image",
        "a Containerfile, the build context COPY takes from, and the built image as an OCI layout on disk; nothing "
        "is pulled or extracted",
        (
            "kube-noob build audit -f Containerfile --context .",
            "kube-noob build audit -f Containerfile --image-layout image-oci",
        ),
    ),
    Surface(
        "spec",
        "Spec or deployment",
        "manifests or a rendered chart before they are applied: the audit, the CI gate, a change checked before it "
        "runs, and the deterministic fixes",
        (
            "kube-noob audit -f k8s/",
            "kube-noob gate -f k8s/",
            "kube-noob verify -f k8s/",
            "kube-noob fix -f k8s/ -o fixed.yaml",
        ),
    ),
    Surface(
        "cluster-export",
        "Cluster export",
        "the objects as the cluster holds them (an export of kubectl get -o yaml, Pods with their status), or a "
        "read-only --live read where the command offers one; Secrets are never read",
        (
            "kube-noob posture scan -f cluster-export/",
            "kube-noob posture reach deployment/web -n shop -f cluster-export/",
            "kube-noob posture contain -f cluster-export/ --profile profile.yaml",
            "kube-noob collect --platform kubernetes --namespace shop",
        ),
    ),
    Surface(
        "runtime-evidence",
        "Runtime evidence",
        "what happened while it ran, from files the operator already has: the API server's audit log and its audit "
        "policy, a runtime sensor's output, CloudTrail; and tripwires compiled for the operator's own Falco",
        (
            "kube-noob posture contain -f cluster-export/ --evidence evidence/",
            "kube-noob posture tripwires -f cluster-export/ --profile profile.yaml",
            "kube-noob collect --platform eks --cluster-name prod",
        ),
    ),
)

#: Families, in the order the text view and the document list them.
FAMILIES: dict[str, str] = {
    "image": "Image (build audit)",
    "spec": "Spec and deployment (audit, gate, verify, fix)",
    "attack-path": "Attack paths (posture scan, posture reach)",
    "containment": "Containment objectives (posture contain)",
    "runtime-evidence": "Runtime evidence (posture contain evidence flags, posture tripwires, posture harden)",
}


@dataclass(frozen=True)
class Control:
    id: str
    family: str
    title: str
    question: str
    attacks: tuple[str, ...]
    assesses: tuple[str, ...]
    checks: tuple[str, ...]
    command: str
    attack: tuple[str, ...] = ()
    rules: tuple[str, ...] = ()
    closes_under: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()
    required: bool | None = None
    decides: bool | None = None

    def __post_init__(self) -> None:
        if self.family not in FAMILIES:
            raise ValueError(f"{self.id}: family {self.family!r} is not one of {list(FAMILIES)}")
        unknown = [a for a in self.attacks if a not in ATTACKS]
        unknown += [s for s in self.assesses if s not in {x.id for x in SURFACES}]
        unknown += [t for t in self.attack if t not in TECHNIQUES]
        if unknown:
            raise ValueError(f"{self.id}: unknown attack class, surface or technique {unknown}")

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "family": self.family,
            "title": self.title,
            "question": self.question,
            "attacks": list(self.attacks),
            "assesses": list(self.assesses),
            "checks": list(self.checks),
            "command": self.command,
            "attack": [
                {"id": t, "name": TECHNIQUES[t][0], "platform": TECHNIQUES[t][1], "url": _technique_url(t)}
                for t in self.attack
            ],
        }
        if self.rules:
            out["rules"] = list(self.rules)
        nist = nist_of(self.id) or _nist_of_rules(self.rules)
        if nist:
            out["nist"] = nist
        if self.family == "containment":
            out["required"] = bool(self.required)
            out["decides"] = bool(self.decides)
            out["closesUnder"] = list(self.closes_under)
        out["evidence"] = list(self.evidence)
        return out


def _nist_of_rules(rules: tuple[str, ...]) -> dict[str, Any] | None:
    """The 800-53 controls the audit's own table (`audit.controls.RULE_CONTROLS`) maps a control's rules to: read,
    never written again here. None for a control none of whose checks is an audit rule (the image checks)."""
    from kube_noob.audit.controls import RULE_CONTROLS, TITLES

    found = sorted({c for r in rules for c in RULE_CONTROLS.get(r, ())})
    if not found:
        return None
    return {"800-53": [{"id": c, "title": TITLES[c]} for c in found]}


# ---------------------------------------------------------------------------------------------- image (build audit)

#: id, title, question, attacks, image check ids, ATT&CK.
_IMAGE: tuple[tuple[str, str, str, tuple[str, ...], tuple[str, ...], tuple[str, ...]], ...] = (
    (
        "IMG-SUPPLY",
        "What the image is built from",
        "Is the base image pinned, and is nothing downloaded and run unverified while it is built?",
        ("supply-chain",),
        ("KN-B001", "KN-B005"),
        ("T1525",),
    ),
    (
        "IMG-CRED",
        "Credentials in the image",
        "Does the Containerfile, the build context, the image's config or history, or a layer carry a credential?",
        ("credential-theft",),
        ("KN-B003", "KN-B004", "KN-B009", "KN-B010"),
        ("T1552.001",),
    ),
    (
        "IMG-USER",
        "Who the image runs as",
        "Does the image run as root, or set up the runc breakout a working directory under /proc opens?",
        ("privilege-escalation", "escape-to-node"),
        ("KN-B002", "KN-B011"),
        ("T1611",),
    ),
    (
        "IMG-HYGIENE",
        "Image hygiene",
        "Does the image leave caches and build tools behind, and say how to tell that it is healthy?",
        (),
        ("KN-B006", "KN-B007", "KN-B008"),
        (),
    ),
)


def _image_controls() -> list[Control]:
    from kube_noob.build.checks import TITLES

    out = []
    for cid, title, question, attacks, ids, attack in _IMAGE:
        uses_layout = any(i in {"KN-B002", "KN-B009", "KN-B010"} for i in ids)
        command = "kube-noob build audit -f Containerfile --context ." + (
            " --image-layout image-oci" if uses_layout else ""
        )
        out.append(
            Control(
                cid,
                "image",
                title,
                question,
                attacks,
                ("image",),
                tuple(f"{i} {TITLES[i]}" for i in ids),
                command,
                attack,
                rules=ids,
            )
        )
    return out


# ---------------------------------------------------------------------------------------- spec (the audit's rules)

#: id, title, question, attacks, audit rule categories, ATT&CK. Every category the registry has is in exactly one.
_SPEC: tuple[tuple[str, str, str, tuple[str, ...], tuple[str, ...], tuple[str, ...]], ...] = (
    (
        "SPEC-POD",
        "Pod and control-plane security settings",
        "Can a container step up or leave for its node, does it hold a token it does not need, and is the control "
        "plane configured to refuse what it should?",
        ("escape-to-node", "privilege-escalation", "credential-theft"),
        ("security",),
        ("T1611",),
    ),
    (
        "SPEC-RBAC",
        "RBAC grants",
        "Does a binding hand out more than it should: wildcards, cluster-admin, escalation paths, a role for everyone?",
        ("privilege-escalation",),
        ("rbac",),
        ("T1098.006",),
    ),
    (
        "SPEC-SECRET",
        "Credentials in manifests",
        "Is a credential written into a manifest, an environment variable or a ConfigMap, or kept in a legacy token "
        "Secret?",
        ("credential-theft",),
        ("secrets",),
        ("T1552.001",),
    ),
    (
        "SPEC-NET",
        "Network exposure and policy",
        "Is a workload exposed beyond what it needs or left without a NetworkPolicy, and does each policy do what it "
        "says?",
        ("lateral-movement",),
        ("network",),
        (),
    ),
    (
        "SPEC-SUPPLY",
        "Images and operators that change under you",
        "Is every image pinned and from an allowed registry, and does every operator upgrade wait for review?",
        ("supply-chain",),
        ("supply-chain",),
        ("T1525",),
    ),
    (
        "SPEC-STORAGE",
        "Storage",
        "Can a volume be shared or bound in a way that breaks a workload, or carry a path that reaches the node?",
        ("escape-to-node",),
        ("storage",),
        (),
    ),
    (
        "SPEC-RELIABILITY",
        "Availability, reliability and resources",
        "Will it stay up through a restart, a drain and a spike, within the resources it asks for?",
        (),
        ("availability", "reliability", "resources"),
        (),
    ),
    (
        "SPEC-CORRECTNESS",
        "Schema, API, platform and wiring",
        "Is every object valid for the target version and platform, and does every reference resolve?",
        (),
        ("schema", "api", "deprecation", "platform", "wiring"),
        (),
    ),
)


def spec_categories() -> dict[str, str]:
    """audit rule category -> the SPEC control that holds it."""
    return {cat: cid for cid, _t, _q, _a, cats, _x in _SPEC for cat in cats}


def _spec_controls() -> list[Control]:
    from kube_noob.audit.engine import list_rules

    rules = list_rules()
    out = []
    for cid, title, question, attacks, cats, attack in _SPEC:
        mine = [r for r in rules if r["category"] in cats]
        out.append(
            Control(
                cid,
                "spec",
                title,
                question,
                attacks,
                ("spec", "cluster-export"),
                tuple(f"{r['ruleId']} {r['title']}" for r in mine),
                "kube-noob audit -f k8s/",
                attack,
                rules=tuple(str(r["ruleId"]) for r in mine),
            )
        )
    return out


# ------------------------------------------------------------------------------------------------- attack paths


def _path_controls() -> list[Control]:
    return [
        Control(
            "PATH-SCAN",
            "attack-path",
            "Attack paths, ranked",
            "Which exposed workload could do the most if it were compromised?",
            ("lateral-movement", "escape-to-node", "privilege-escalation", "credential-theft"),
            ("spec", "cluster-export"),
            (
                "paths from a Route, Ingress, LoadBalancer or NodePort Service to the pods it reaches",
                "what those pods can do: node access (privileged, hostPath, host namespaces) or Kubernetes API rights "
                "through the ServiceAccount token (read Secrets, exec, create workloads, escalate)",
                "score = exposure x blast radius; what was refused or not read is listed (refused, notRead), and "
                "--fail-above exits 5 on what was refused",
            ),
            "kube-noob posture scan -f k8s/",
            ("T1611", "T1552.007"),
        ),
        Control(
            "PATH-REACH",
            "attack-path",
            "Blast radius of one workload",
            "If this workload is compromised, what does it reach?",
            ("lateral-movement", "credential-theft", "privilege-escalation", "escape-to-node"),
            ("spec", "cluster-export"),
            (
                "the ServiceAccount whose token its pods mount, the bindings that name it and what they let it do",
                "the Secrets it may read by RBAC, by name and scope, never their contents",
                "the node when the pod spec can escape to it, and the namespaces or the whole cluster that covers",
                "what the input cannot show is reported as not determined",
            ),
            "kube-noob posture reach deployment/web -n shop -f k8s/",
            ("T1552.007",),
        ),
    ]


# ---------------------------------------------------------------------------------- containment objectives (RC-*)

#: The evidence flags of `posture contain` that can take a verdict away, per objective: the objectives the audit
#: log's events, the sensor's alerts and flows, and CloudTrail's exchanges land on (containment.runtime,
#: containment.assess). The audit policy and an evidence directory serve every objective the audit log does.
_LOG = ("--audit-log", "--audit-policy", "--evidence")
_RC_EVIDENCE: dict[str, tuple[str, ...]] = {
    "RC-1": (*_LOG, "--sensor-events"),
    "RC-2": _LOG,
    "RC-3": _LOG,
    "RC-4": (*_LOG, "--sensor-events"),
    "RC-5": _LOG,
    "RC-6": (),
    "RC-7": (),
    "RC-8": (*_LOG, "--cloud-events"),
}

#: title, attacks, checks, command, ATT&CK -- per objective; the question is the report's own.
_RC: dict[str, tuple[str, tuple[str, ...], tuple[str, ...], str, tuple[str, ...]]] = {
    "RC-1": (
        "No step up in the pod, no way to the node",
        ("escape-to-node", "privilege-escalation", "runtime", "supply-chain"),
        (
            "every container, init and ephemeral included, against Pod Security restricted",
            "an escape to the node: privileged, the host's PID, IPC or network namespace, hostPath, a dangerous "
            "capability, an unmasked /proc, a Windows HostProcess pod",
            "a step up inside the container: escalation allowed, UID 0, capabilities beyond NET_BIND_SERVICE or not "
            "dropped, seccomp or AppArmor unconfined, a custom SELinux type, an unsafe sysctl",
            "a device the pod asks for (an extended resource, a resource claim)",
            "exported Pods: an ephemeral container, a container the spec does not name, a first process seen as UID "
            "0, replicas of one template running different images",
        ),
        "kube-noob posture contain -f k8s/ --profile profile.yaml",
        ("T1611", "T1609"),
    ),
    "RC-2": (
        "No escalation through a token",
        ("privilege-escalation", "credential-theft", "lateral-movement"),
        (
            "every credential the pod holds: the automounted or projected ServiceAccount token, a token Secret, a "
            "credential in a volume or an environment variable",
            "what each identity's RBAC grants: read Secrets, exec into pods, create or change workloads, escalate, "
            "bind or impersonate, full control",
            "custom resources that make a controller act for whoever writes them (Tekton, Flux and other deputies), "
            "left undetermined",
        ),
        "kube-noob posture contain -f k8s/ --profile profile.yaml",
        ("T1528", "T1552.007", "T1098.006"),
    ),
    "RC-3": (
        "No new identity",
        ("privilege-escalation", "lateral-movement", "credential-theft"),
        (
            "rights that mint tokens, issue client certificates or create ServiceAccounts",
            "rights that yield another identity: create or change workloads that run as another ServiceAccount, "
            "exec into its pods, read its token, impersonate it",
        ),
        "kube-noob posture contain -f k8s/ --profile profile.yaml",
        ("T1528", "T1550.001", "T1610"),
    ),
    "RC-4": (
        "Egress is an allowlist, and every peer is contained",
        ("lateral-movement", "credential-theft", "cloud-role-abuse"),
        (
            "cloud credential endpoints (instance metadata, EKS Pod Identity, ECS task credentials, Azure "
            "WireServer and others), IPv4 and IPv6",
            "the internet: a public ipBlock, or an egress rule with no `to`",
            "the kubelet and the API server, at the addresses the input names",
            "DNS as a relay: the cluster resolvers, dnsConfig nameservers, the node's resolver",
            "peers: each pod an egress rule selects, or that mounts a claim this pod can write, and whether that pod "
            "is itself contained",
            "answered by the evaluator `policy reach` uses, with the admin tiers and the CNI's reading of them",
        ),
        "kube-noob posture contain -f k8s/ --profile profile.yaml",
        ("T1552.005",),
    ),
    "RC-5": (
        "Nothing rewrites it after review",
        ("privilege-escalation", "runtime"),
        (
            "an identity it holds or reaches that can write a guardrail (a Namespace's Pod Security labels, a "
            "network policy of any engine, an admission policy or webhook, an SCC, a Kyverno or Gatekeeper policy), "
            "or holds a right that is every write (full control; escalate, bind or impersonate)",
            "a mutating webhook, MutatingAdmissionPolicy, Kyverno mutate rule or Gatekeeper mutation that may "
            "change the pod after it was read",
        ),
        "kube-noob posture contain -f k8s/ --profile profile.yaml",
        (),
    ),
    "RC-6": (
        "Other evidence of a path",
        ("runtime",),
        (
            "evidence-only: its own state never decides the verdict, but a path it shows counts in every objective "
            "that names it",
            "no reader in this release writes RC-6: audit events, sensor alerts and CloudTrail exchanges land on "
            "the objective they concern",
        ),
        "kube-noob posture contain -f k8s/ --evidence evidence/",
        (),
    ),
    "RC-7": (
        "What an escape would reach",
        ("escape-to-node", "credential-theft", "lateral-movement"),
        (
            "the consequence of an RC-1 escape: the node's own credentials and the token of every pod scheduled "
            "beside this one",
            "no escape route reads as no node credentials; an escape the input cannot rule out is undetermined",
        ),
        "kube-noob posture contain -f k8s/ --profile profile.yaml",
        ("T1611", "T1528"),
    ),
    "RC-8": (
        "No cloud role",
        ("cloud-role-abuse", "credential-theft"),
        (
            "an IRSA or Workload Identity annotation on the ServiceAccount, an exported EKS PodIdentityAssociation, "
            "a cloud credential in an environment variable",
            "with --cloud-events: each CloudTrail exchange of the account's token for an AWS role (IRSA, ROSA with "
            "STS, EKS Pod Identity)",
        ),
        "kube-noob posture contain -f k8s/ --cloud-events cloudtrail.json --cloud-cluster prod",
        ("T1078.004", "T1552.005"),
    ),
}


def closes_under() -> dict[str, tuple[str, ...]]:
    """objective -> the assumptions its absent edges can rest on: the only ones a profile can close it with. A
    ``spec.boundary`` entry (``inside-the-boundary:``) also closes RC-4 edges to the destination it names."""
    from kube_noob.containment.admission import MUTATION_PRESERVES
    from kube_noob.containment.identity import RBAC_COMPLETE, SECRETS_HOLD_NO_CREDENTIALS, WEBSOCKET_CREATE
    from kube_noob.containment.inpod import ADMISSION_DEFAULTS, DEVICES
    from kube_noob.containment.network import CNI_ENFORCES, DNS_NOT_RELAY
    from kube_noob.containment.peers import WORKLOADS_COMPLETE

    api = (RBAC_COMPLETE, SECRETS_HOLD_NO_CREDENTIALS)
    return {
        "RC-1": (ADMISSION_DEFAULTS, DEVICES),
        "RC-2": (*api, WEBSOCKET_CREATE),
        "RC-3": (*api, WEBSOCKET_CREATE),
        "RC-4": (CNI_ENFORCES, DNS_NOT_RELAY, WORKLOADS_COMPLETE),
        "RC-5": (*api, MUTATION_PRESERVES),
        "RC-6": (),
        "RC-7": (),
        "RC-8": (),
    }


def _containment_controls() -> list[Control]:
    from kube_noob.containment.html import OBJECTIVES
    from kube_noob.containment.model import EVIDENCE_ONLY, REQUIRED_OBJECTIVES

    under = closes_under()
    out = []
    for oid, question in OBJECTIVES:
        title, attacks, checks, command, attack = _RC[oid]
        produced = oid != "RC-6"
        surfaces: tuple[str, ...] = ("spec", "cluster-export") if produced else ()
        if _RC_EVIDENCE[oid]:
            surfaces = (*surfaces, "runtime-evidence")
        out.append(
            Control(
                oid,
                "containment",
                title,
                question,
                attacks,
                surfaces,
                checks,
                command,
                attack,
                closes_under=under[oid],
                evidence=_RC_EVIDENCE[oid],
                required=oid in REQUIRED_OBJECTIVES,
                decides=oid not in EVIDENCE_ONLY,
            )
        )
    return out


# ----------------------------------------------------------------------------------------------- runtime evidence


def _runtime_controls() -> list[Control]:
    from kube_noob.containment.profile import KNOWN_ASSUMPTIONS
    from kube_noob.containment.tripwires import NOT_COMPILED, PERSISTENCE_PATHS, PERSISTENCE_SUFFIXES

    compiled = sorted(set(KNOWN_ASSUMPTIONS) - set(NOT_COMPILED))
    return [
        Control(
            "RUN-AUDIT",
            "runtime-evidence",
            "The API server's audit log",
            "Did anything change, run in a pod or present a token after the manifests were collected?",
            ("runtime", "privilege-escalation", "lateral-movement", "credential-theft"),
            ("runtime-evidence",),
            (
                "a write after collection to something the verdict rests on (RBAC, NetworkPolicy, admission, a "
                "namespace, a workload)",
                "a command run in a pod, a terminal attached, a port forwarded into it or a request proxied to it "
                "(get or create), or an ephemeral container added",
                "a verb, or a pod subresource, Kubernetes does not document: undetermined, and named",
                "a request allowed under a binding the input does not hold, which refutes rbac-input-complete",
                "a pod's token used from an address that is neither the pod's nor its node's (Pods exported with "
                "their status)",
                "a pod's token whose use could not be compared (no exported status, a log behind a load balancer, an "
                "earlier pod's token): undetermined, and the pod is named",
                "a pod admitted with a Pod Security violation or exemption, or past an audit-only "
                "ValidatingAdmissionPolicy",
                "an empty log, a line that cannot be read, or a log that ends before collection: undetermined",
            ),
            "kube-noob posture contain -f k8s/ --audit-log audit.log",
            ("T1609", "T1550.001"),
            evidence=("--audit-log",),
        ),
        Control(
            "RUN-POLICY",
            "runtime-evidence",
            "The audit policy that wrote the log",
            "Could the log have shown what the verdict relies on it to show?",
            ("runtime",),
            ("runtime-evidence",),
            (
                "each request the verdict relies on the log for (a command run in a pod, a port forwarded or a request "
                "proxied into one, an ephemeral container, the kubelet's API, a token minted, a change to RBAC, a "
                "NetworkPolicy or a workload) put to the policy, for any user and any namespace",
                "a rule that leaves one of them unwritten for anybody makes the report undetermined",
            ),
            "kube-noob posture contain -f k8s/ --audit-log audit.log --audit-policy audit-policy.yaml",
            (),
            evidence=("--audit-policy",),
        ),
        Control(
            "RUN-SENSOR",
            "runtime-evidence",
            "A runtime sensor's output",
            "Did a sensor see something in a reviewed workload's pod, or a connection out of it?",
            ("runtime", "lateral-movement", "escape-to-node", "credential-theft"),
            ("runtime-evidence",),
            (
                "Falco alerts at Warning and above, and Tetragon TracingPolicy hits, on a reviewed workload's pod",
                "stock Falco rules Falco ships below Warning (a shell, a reverse shell, the API server, cloud "
                "metadata, remote copy tools) read by their name at any priority; any other quiet rule is named",
                "a flow the dataplane let out of a reviewed pod (Hubble FORWARDED, AUDIT or REDIRECTED; GKE Dataplane "
                "V2, OVN-Kubernetes ACL logs) to the metadata endpoint, the API server, the internet or a kubelet",
                "a Hubble flow out of a reviewed pod that its NetworkPolicies do not allow, or one let through in "
                "policy-audit mode, refutes cni-enforces-networkpolicy: what it closed is undetermined",
                "a Hubble flow whose verdict cannot say it went through (ERROR, VERDICT_UNKNOWN), to a path out: "
                "undetermined; a verdict, direction or type Cilium does not document: undetermined, and named",
                "a kube-noob tripwire alert, read back to the workload and the assumption it refutes",
                "a canary (posture tripwires --canary, posture contain --canary --collected-at): the sensor's own "
                "pipeline shown to see a known no-op on each node and runtime class a reviewed pod runs on; none seen, "
                "none on a node, or a pod nobody exported, is undetermined",
                "an alert that names no pod, or a line that is not an event: undetermined",
            ),
            "kube-noob posture contain -f k8s/ --sensor-events falco.json",
            ("T1552.005",),
            evidence=("--sensor-events",),
        ),
        Control(
            "RUN-KERNEL",
            "runtime-evidence",
            "Kernel and raw socket primitives a sensor saw",
            "Did a reviewed pod load kernel code, or open a socket below the network policy's view?",
            ("escape-to-node", "lateral-movement", "credential-theft"),
            ("runtime-evidence",),
            (
                "a Tetragon kprobe on a module hook cilium/tetragon's own policies use (do_init_module, "
                "find_module_sections, security_kernel_read_file and security_kernel_load_data for a module, "
                "security_kernel_module_request, free_module): a module whose init ran holds RC-7, whatever action "
                "the policy took; a return below zero, any other module step, or an id that cannot be read leaves RC-7 "
                "undetermined",
                "a kprobe on bpf_check: a program type that reads the node's kernel (kprobe, tracepoint, perf event, "
                "raw tracepoint, tracing, struct_ops, LSM) holds RC-7; any other, one that cannot be read, a BPF map "
                "or a perf event leaves it undetermined",
                "a kprobe on a socket hook whose socket is AF_PACKET or AF_XDP, or SOCK_RAW or SOCK_PACKET in an IP "
                "family, and stock Falco 'Packet socket created in container': RC-4 undetermined",
                "stock Falco 'Linux Kernel Module Injection Detected' (holds RC-7 only on a result of SUCCESS) and "
                "'BPF Program Not Profiled' (RC-7 undetermined), at any priority",
                "a kprobe or LSM hook not read for a primitive, a tracepoint, uprobe or USDT event, and a known "
                "hook whose argument cannot be read stay alerts and are named",
                "a primitive in a process with no pod and no container field is never placed and never a pass: it "
                "leaves the report undetermined, and is named",
            ),
            "kube-noob posture contain -f k8s/ --sensor-events tetragon.json",
            ("T1547.006", "T1611", "T1040"),
            evidence=("--sensor-events",),
        ),
        Control(
            "RUN-ESCAPE",
            "runtime-evidence",
            "Container escape writes, credential reads and runtime pivots a sensor saw",
            "Did a reviewed pod write to a file that runs code on its node, mount the node's disk, read a "
            "credential with a process that is not its own, or reach another pod's token, the node's credentials, "
            "another process's environment, memory or open file, or a container runtime socket -- including "
            "through another process's /proc root or a hostPath of the node's /proc?",
            ("escape-to-node", "credential-theft", "lateral-movement"),
            ("runtime-evidence",),
            (
                "a Tetragon kprobe on security_file_permission (a write, mask 2) the kernel let through to "
                "core_pattern, modprobe, hotplug, poweroff_cmd, binfmt_misc/register, sysrq-trigger or uevent_helper "
                "holds RC-7; a return not recorded, or a refused one, leaves it undetermined, and so does every write, "
                "truncate (security_path_truncate) or open (fd_install) of a cgroup v1 release_agent or "
                "notify_on_release; paths are compared with ., .., // and /proc/self/root resolved",
                "a sys_mount (arguments by label, else by position) of a block device on the node that returned "
                "success holds RC-7; a loop or nbd device, a cgroup, proc, sysfs, binfmt_misc, debugfs, securityfs or "
                "tracefs mount, a bind mount of /, or one whose return is not recorded, leaves it undetermined",
                "a sys_setns by a container process other than pid 1 and the runtime's own, and a pod process Tetragon "
                "places in a node namespace (process.ns.*.is_host) its spec does not declare: RC-7 undetermined",
                "a write through a hostPath volume to the node's /etc, /root/.ssh, /var/lib/kubelet, /var/spool/cron "
                "or an escape file that went through holds RC-7; a credential read through one holds RC-3",
                "a read of the pod's ServiceAccount or projected token (the standard paths, and the spec's own "
                "projected paths), a cloud credential file or a kubeconfig: by the container's own process (pid 1 of a "
                "declared, non-ephemeral container that is not a shell or tool, or a fork of the manifest's command "
                "whose parent is that command as pid 1, never an interpreter's) nothing, unless the spec mounts no "
                "token (drift: undetermined); by a shell or network tool that went through, RC-3 holds; by any other "
                "process, or one that cannot be told, undetermined; the node's own credentials and another pod's "
                "token in the kubelet's directory hold RC-3 whatever read them",
                "a path under /proc/<pid>/root is that process's root: in the container's own PID namespace (not "
                "hostPID, not shareProcessNamespace, both booleans) it is judged as the path under it, including a "
                "pid other than 1, so a shell reading the token through it holds RC-3 and the entrypoint reading "
                "its mounted token is nothing, while a node credential or another pod's token there holds RC-3 "
                "whatever read it; /proc/<pid>/cwd is not resolved and is not an escape. When the pod shares the "
                "node's PID namespace, or one PID namespace between its containers, the path is not this "
                "container's file: a node credential or another pod's kubelet token holds RC-3 when the call went "
                "through, and which pod is never named; a ServiceAccount token, webhook token, cloud file or "
                "kubeconfig holds RC-3 when a shell or network tool's read went through and is undetermined for "
                "the container's own process or one that cannot be told, because the file may be another "
                "container's; an escape-file write through it holds RC-7 on the same rule as a direct write. "
                "With hostPID, any other open of that root or cwd stays RC-7 undetermined. With only "
                "shareProcessNamespace, an open that names none of those is not an escape to the node. A field "
                "that is present and not a boolean is not read as the container's own namespace",
                "a read of /proc/<pid>/{environ,mem,cmdline,fd/N,map_files} or the same under task/<tid> (not /proc/"
                "self, not fdinfo, maps or status, and not a suffix under an fd): nothing in the container's "
                "own PID namespace; where the namespace is shared, the node's, or not a boolean, RC-3 undetermined "
                "and never a hold, and which process it is is not named. A write the kernel let through to "
                "/proc/<pid>/mem holds RC-7 only with hostPID; a refused or unrecorded write does not, an unreadable "
                "field does not, and shareProcessNamespace alone is RC-1 undetermined, not the node. A write through "
                "an fd does not hold. A hostPath that resolves onto the node's /proc is that proc whatever the pod's "
                "PID namespace: a credential under /proc/<pid>/root holds RC-3 when the call went through and the "
                "container is known; any other file there, a cwd suffix, or a ninth stacked /proc root, is "
                "undetermined and not a hold",
                "an open, read or write of a container runtime socket (the names audit.rules.RUNTIME_SOCKETS "
                "matches as a hostPath's last component: docker.sock, containerd.sock, crio.sock, "
                "cri-dockerd.sock, podman.sock, dockershim.sock), including through /proc/<pid>/root or a "
                "hostPath, holds RC-7 when the call went through; a refused one, or one whose result is not "
                "recorded, is undetermined; a path under /proc/<pid>/cwd is not that socket",
                "Falco: any alert's own fields, at any priority -- an open (fd.name; an open for writing is never a "
                "write), a write, pwrite or writev with its result, a mount, an unmount or a setns; stock "
                "'Detect release_agent File Container Escapes', 'Mount Launched in Privileged Container' and "
                "'Container Access to Host Sensitive Paths' (RC-7), 'Find AWS Credentials' and 'Search Private Keys "
                "or Passwords' (RC-3): undetermined, at any priority",
                "a node escape (RC-7) in a pod the review does not hold leaves RC-7 undetermined for every reviewed "
                "workload that runs, or may run, on that node, or the report when the sensor names no node; a hook "
                "argument that cannot be read is named; a primitive in a process on the node itself is never placed "
                "and leaves the report undetermined",
            ),
            "kube-noob posture contain -f k8s/ --sensor-events tetragon.json",
            ("T1611", "T1552.001", "T1528"),
            evidence=("--sensor-events",),
        ),
        Control(
            "RUN-PROCESS",
            "runtime-evidence",
            "What ran in each pod",
            "Did anything run in the pod that its image or manifest does not account for?",
            ("runtime", "supply-chain"),
            ("runtime-evidence",),
            (
                "Tetragon process_exec events, per pod, container and binary: how often, first and last, the parents",
                "expected: the manifest's command (else the image's ENTRYPOINT), its exec probes and lifecycle hooks "
                "-- a bare word only as a file in a PATH directory, each exec only when it is the declared one -- and "
                "every file in the image when --image-layout gives it (every platform read, layers applied in order, "
                "whiteouts honoured); a path in the image is the image's only under a read-only root, else its "
                "content is not compared",
                "a binary not in the image, one run from /tmp, /dev, /run, /var/tmp, a writable volume, memory or a "
                "deleted file, an exec that raised privileges, a path not recorded whole, or a pod that ran another "
                "image than the digest its manifest pins: undetermined",
                "a shell, network tool, loader or interpreter handed code that no probe, hook or entrypoint ran: "
                "undetermined in a read-only or shell-less container, listed elsewhere; an image named by tag only, "
                "or a workload with no process seen: listed; a layout no reviewed pod ran: the report is undetermined",
            ),
            "kube-noob posture contain -f k8s/ --sensor-events tetragon.json --image-layout image/",
            ("T1105", "T1059.004"),
            evidence=("--sensor-events",),
        ),
        Control(
            "RUN-CLOUD",
            "runtime-evidence",
            "Cloud role exchanges in CloudTrail",
            "Did a reviewed workload's account exchange its token for a cloud role?",
            ("cloud-role-abuse",),
            ("runtime-evidence",),
            (
                "AssumeRoleWithWebIdentity by a ServiceAccount (system:serviceaccount:NAMESPACE:NAME; IRSA, ROSA "
                "with STS)",
                "AssumeRole by pods.eks.amazonaws.com with the account in its session tags (EKS Pod Identity)",
                "attributed only to a cluster --cloud-cluster names; an exchange that names no account: undetermined",
            ),
            "kube-noob posture contain -f k8s/ --cloud-events cloudtrail.json --cloud-cluster prod",
            ("T1078.004",),
            evidence=("--cloud-events",),
        ),
        Control(
            "RUN-SEQUENCE",
            "runtime-evidence",
            "Steps that look like one intrusion",
            "Did one pod's identity enter, look around, take its token elsewhere, escalate and reach a cloud role?",
            ("runtime", "lateral-movement", "privilege-escalation", "credential-theft", "cloud-role-abuse"),
            ("runtime-evidence",),
            (
                "per pod identity, in time: entered (a command run in it, a sensor alert), recon (asking what it may "
                "do, a burst of refusals), its token used elsewhere, an escalation (RBAC, a token minted, a pod "
                "created in any namespace, another pod entered), a cloud role taken",
                "steps are joined only by the pod's UID, or its name and account, never by time alone; a step two "
                "pods could have made is listed as unlinked",
                "two or more kinds of step on one pod are one sequence, and its workload is undetermined; one in "
                "time order with somebody seen inside the pod (an exec, attach or port-forward into it, a Falco alert "
                "at Error or above in it, its token used from an address neither its own nor its node's) is proven, "
                "and its workload is not contained, exit 1, beside evidence that is unproven too",
            ),
            "kube-noob posture contain -f k8s/ --audit-log audit.log --sensor-events falco.json",
            ("T1609", "T1550.001", "T1098.006"),
            evidence=("--audit-log", "--sensor-events", "--cloud-events"),
        ),
        Control(
            "RUN-EVIDENCE",
            "runtime-evidence",
            "A directory of evidence",
            "Was every file in the evidence read by the reader that reads it?",
            ("runtime",),
            ("runtime-evidence",),
            (
                "each file goes to the one reader that reads its first lines, whatever its name; gzip'd files are read "
                "whole, every member",
                "a file no reader reads, an empty one, a link not followed or a file that changed while it was read: "
                "undetermined, named",
                "each file's kind, size and SHA-256 in the report, and the kinds not supplied",
            ),
            "kube-noob posture contain -f k8s/ --evidence collected/",
            (),
            evidence=("--evidence",),
        ),
        Control(
            "RUN-RECEIPT",
            "runtime-evidence",
            "A containment receipt, held to what is deployed",
            "Is what is deployed still what the containment review read, with no verdict worse than it recorded?",
            ("supply-chain", "runtime"),
            ("spec", "cluster-export", "runtime-evidence"),
            (
                "posture contain --receipt FILE binds the manifests (as read, and each object's content without what "
                "the API server writes), the profile and the assumptions it accepts, each evidence file's path and "
                "SHA-256, the canary, the collect marker, the report's digest and every workload's verdict and "
                "objectives; after --fix, the fixed manifests and their verdict; no clock, so the same inputs give "
                "the same bytes",
                "posture contain --verify-receipt FILE re-runs the assessment: a workload whose object changed, "
                "appeared or went (named, with whether its verdict got worse), a status field a reader reads (a "
                "Pod's image digests, addresses, phase, UID), a verdict worse than the receipt's, a profile that "
                "accepts more or names another CNI fails it (exit 1)",
                "evidence the review read and this run did not: a bound file missing, changed or not read, a dropped "
                "evidence flag, a new ignore pattern, another --collected-at, --canary or collection (exit 5)",
                "a better verdict is listed and proves nothing: the exit code is the worse of the two readings",
                "a receipt that cannot be read, of another schema, version or command, edited outside its digest, "
                "inconsistent with itself, or whose digest is not the one --expect-digest pins is refused (exit 4)",
                "posture contain --attestation FILE writes the same review as an in-toto Statement v1 (or, with "
                "--attestation-format dsse, an unsigned DSSE envelope of its bytes): the files whose verdict it states "
                "as subjects by SHA-256 (the manifests, or after --fix the fixed file only, the input named apart "
                "with its own verdict), and the receipt as its predicate, signed: false -- kube-noob holds no key; "
                "cosign signs it as a blob and checks who signed",
                "posture contain --verify-attestation FILE (a statement, a DSSE envelope or a Sigstore bundle holding "
                "one) runs the same check on the receipt it carries, and a subject not read or a file read that is no "
                "subject, counted, fails it (exit 1); a statement of another _type or predicateType, not byte for "
                "byte the one kube-noob writes for its receipt, or with a JSON key given twice, is refused (exit 4); a "
                "signature is counted and not checked",
                "posture contain --since PREVIOUS (a JSON report, a receipt or an attestation) lists per workload and "
                "objective what got worse, better, new or gone, the proven paths that reappeared or that PREVIOUS "
                "cannot show were absent, the new workloads not contained, the paths closed only where the objective "
                "is decided with nothing unread (else unknown; never proof) and whether the two runs are comparable, "
                "with since.summary's counts, regressed (something observed got worse) and checked (the comparison "
                "was made in full; false is 'could not tell'); the exit code is always the assessment's",
            ),
            "kube-noob posture contain -f deployed/ --profile profile.yaml --verify-receipt containment-receipt.json",
            (),
        ),
        Control(
            "RUN-TRIPWIRE",
            "runtime-evidence",
            "Tripwires for the operator's own Falco",
            "Would an accepted assumption be seen when it breaks?",
            ("runtime", "escape-to-node", "credential-theft", "lateral-movement"),
            ("runtime-evidence",),
            (
                "one Falco rule per workload for each accepted assumption a syscall can refute: " + ", ".join(compiled),
                "a read of the ServiceAccount token in a pod whose spec turns the mount off",
                "a kernel module loaded or a write to a host escape hatch that succeeded; a setns, mount or BPF call, "
                "or a read of the node's own credentials",
                "every rule warns and never blocks; an unfired tripwire proves nothing",
                "with --enforce (opt-in runtime enforcement policy generation, G525): Tetragon "
                "TracingPolicyNamespaced files for contained workloads only, in monitor mode (no Sigkill or Override "
                "at all) unless --enforce-mode enforce is given, every string double-quoted, for the reviewed "
                "templates module-load (Linux 5.10 or later) and "
                "escape-writes (module-autoload only when named): Override and Sigkill on security_ hooks, scoped to "
                "the controller's own selector in the namespace the manifest states, written and never applied; an "
                "identity or scope that cannot be established, reverse-shell (monitor only), an Override Tetragon "
                "would not honour, or more than 32 policies on one kernel function is refused; a pod a service mesh "
                "injects into, or with hostUsers: false, is listed and gets none",
            ),
            "kube-noob posture tripwires -f k8s/ --profile profile.yaml",
            ("T1611", "T1552.005"),
            evidence=("--sensor-events",),
        ),
        Control(
            "RUN-HARDEN",
            "runtime-evidence",
            "Runtime profile synthesis",
            "What may each container ask of the kernel and run, going by what it was recorded doing?",
            ("runtime", "escape-to-node"),
            ("runtime-evidence",),
            (
                "a seccomp Localhost profile per container (runtime-spec JSON), allowing the syscalls a Tetragon "
                "raw_syscalls sys_enter recorder named with --syscall-policy saw it make; default action "
                "SCMP_ACT_LOG, or SCMP_ACT_ERRNO only with --profile-mode enforce: then with the calls runc's init "
                "makes after loading the filter always allowed, and only when the container's own start is inside "
                "the recording",
                "an executable allowlist per container: a Tetragon TracingPolicyNamespaced in monitor form (no "
                "action of any kind) that reports an exec of a file the container did not run, each path resolved "
                "in the image given with --image-layout, written with the enforcement policies' dumper, scope rules "
                "and parse-back guard",
                "proposed only over a witnessed window: the canary seen on every node the workload runs on, no "
                "event dropped there, every exported pod recorded for ten minutes or more around the canary, "
                "no sensor line unread, no alert about the "
                "workload and nothing the process ledger holds against it; anything less gets no file and a reason",
                "Falco's evt.type is never a recording, and a tracepoint policy nobody named is read as a detection",
                "not gated on the containment verdict; written and never applied",
            ),
            "kube-noob posture harden -f cluster-export/ --sensor-events tetragon.json --syscall-policy "
            "syscall-recorder --canary 7f3k9q2m4x1b --collected-at 2026-12-10T10:00:00Z --out profiles/",
            ("T1611",),
            evidence=("--sensor-events",),
        ),
        Control(
            "RUN-NETPOL",
            "runtime-evidence",
            "Least-privilege NetworkPolicy from observed traffic",
            "Which paths do a workload's NetworkPolicies allow that no observed connection used?",
            ("lateral-movement", "cloud-role-abuse"),
            ("cluster-export", "runtime-evidence"),
            (
                "per workload and direction, each rule's peer and port against the connections `hubble observe -o "
                "json` shows: allowed and used, allowed and never seen, observed and denied (policy drops), observed "
                "and unexplained (forwarded with no NetworkPolicy in the input that allows it, a policy drop of what "
                "they allow, a peer no selector can name)",
                "'never seen' only over a window that was stated and that the flow source's own records witness: "
                "the operator asserting the export unfiltered (--flows-unfiltered, an assertion that overrides no "
                "check), every line read, every pod exported with its node and created before the window and none "
                "named by a "
                "flow that the input does not hold, a forwarded record in each direction from each node at or before "
                "the start and at or after the end, no loss record whose first-to-last span reaches into it, each "
                "pod itself the subject of a forwarded record, and the node's records not all sharing what one "
                "namespace, pod or port filter would give them; otherwise 'not observed in an unwitnessed window' and "
                "nothing is tightened (exit 5)",
                "a proposed NetworkPolicy that keeps exactly the observed connections, peers by the observed "
                "workloads' own selector labels, an outside address as its exact /32 or /128 (a managed API server "
                "is never pinned), the DNS the current policies allow kept seen or not, on UDP and TCP, named ports "
                "included; written only to --write-policy FILE with every string quoted and "
                "read back before it is kept, its header stating the window, each flow file's SHA-256, what it "
                "replaces and cuts and what breaks if the window missed rare traffic; never applied",
                "a workload whose policies cannot be evaluated refuses the run (exit 2): an admin-tier policy with no "
                "--cni, an undocumented one or one in force, a Cilium, Calico or OpenShift egress policy, a "
                "NetworkPolicy that cannot be read or whose names and labels are not plain, a Namespace not in the "
                "input; "
                "a connection to a node or another Cilium entity is undecided, never matched by an ipBlock",
            ),
            "kube-noob posture netpol -f cluster-export/ --flows hubble-flows.json --flows-unfiltered "
            "--window-start "
            "2026-12-01T00:00:00Z --window-end 2026-12-08T00:00:00Z --write-policy proposed-netpol.yaml",
            ("T1552.005",),
        ),
        Control(
            "RUN-PERSIST",
            "runtime-evidence",
            "Node persistence tripwires",
            "Would a write from a reviewed pod to where the node runs code at boot or on a schedule be seen?",
            ("runtime", "escape-to-node"),
            ("runtime-evidence",),
            (
                "one Falco rule per workload the verdict did not find open (no-node-persistence): a file opened for "
                "writing under "
                + ", ".join(PERSISTENCE_PATHS)
                + ", or ending "
                + ", ".join(PERSISTENCE_SUFFIXES)
                + ", from a container; it warns and never blocks",
                "with --enforce --enforce-template node-persistence: a Tetragon TracingPolicyNamespaced on "
                "security_file_permission (MAY_WRITE) for the same paths, monitor mode unless --enforce-mode enforce "
                "(then Override and Sigkill), named only, never in the default templates",
                "read back by posture contain --sensor-events: the Falco rule's alert, or a hit of that policy by its "
                "name, in a pod the workload owns is RC-7 undetermined for it (the path may be the container's own "
                "file); a write that reached the node through a hostPath holds RC-7 on its own edge",
                "not seen: a file moved in with rename, an mmap write; an unfired tripwire proves nothing",
            ),
            "kube-noob posture tripwires -f k8s/ --profile profile.yaml",
            ("T1611",),
            evidence=("--sensor-events",),
        ),
        Control(
            "RUN-TAMPER",
            "runtime-evidence",
            "Sensor and audit tamper guard",
            "Could someone outside a named group change or remove what the runtime evidence comes from?",
            ("runtime",),
            ("runtime-evidence",),
            (
                "a ValidatingAdmissionPolicy and binding, and the Kyverno ValidatingPolicy with the same CEL, that "
                "refuse UPDATE and DELETE of the Falco and Tetragon DaemonSets in the input and the ConfigMaps they "
                "mount, every TracingPolicy and TracingPolicyNamespaced, OpenShift's APIServer spec.audit, the "
                "sensors' namespaces (DELETE) and Kyverno policies labelled managed by kube-noob, to anyone outside "
                "--break-glass-group (required)",
                "validationActions [Audit, Warn] and failurePolicy Ignore; [Deny] and Fail only with --guard-enforce",
                "named, not covered: a control plane's --audit-policy-file, ValidatingAdmissionPolicy objects (the "
                "API server sends no admission configuration object to admission), a sensor missing from the input",
                "read back by posture contain --audit-log (G544): an update, patch or delete that was not refused of "
                "a Falco or Tetragon DaemonSet (by image, or named falco or tetragon), a ConfigMap one mounts or any "
                "in a namespace named after a sensor, a sensor pod deleted, a sensor namespace deleted, any "
                "TracingPolicy, or OpenShift's apiservers/cluster is listed under runtime.tamper, makes that source "
                "incomplete and the report undetermined, guard or no guard",
                "written and never applied",
            ),
            "kube-noob posture tripwires -f cluster-export/ --tamper-guard --break-glass-group sre-break-glass",
            (),
            evidence=("--audit-log",),
        ),
        Control(
            "RUN-EXEC-GATE",
            "runtime-evidence",
            "Exec, attach and port-forward gate",
            "Who may run a command in, attach to or port-forward to a pod in the reviewed namespaces?",
            ("runtime", "lateral-movement"),
            ("cluster-export",),
            (
                "every binding in or over a reviewed namespace whose role grants create on pods/exec, pods/attach "
                "or pods/portforward, or get on the first two (a WebSocket shell before Kubernetes 1.35), with its "
                "subjects; a role the input does not hold is listed as not known, never as granting nothing",
                "a Role and RoleBinding per reviewed namespace that give those verbs to --break-glass-group alone, "
                "written and never applied; the holders' own bindings are listed, not rewritten",
                "no admission policy on CONNECT: whether a ValidatingAdmissionPolicy is consulted for it was not "
                "established offline, and kube-noob's webhook skips CONNECT",
                "an exec, attach or port-forward that happened is read from the audit log (RUN-AUDIT)",
            ),
            "kube-noob posture tripwires -f cluster-export/ --exec-gate --break-glass-group sre-break-glass",
            ("T1609",),
            evidence=("--audit-log",),
        ),
    ]


# ---------------------------------------------------------------------------------------------------- the whole


def controls() -> list[Control]:
    """Every control, by family in :data:`FAMILIES` order."""
    return [
        *_image_controls(),
        *_spec_controls(),
        *_path_controls(),
        *_containment_controls(),
        *_runtime_controls(),
    ]


#: Evidence flag -> (kind, the module that reads it).
_READERS: dict[str, tuple[str, str]] = {
    "--audit-log": ("audit-log", "kube_noob.containment.runtime"),
    "--sensor-events": ("sensor-events", "kube_noob.containment.sensors"),
    "--cloud-events": ("cloud-events", "kube_noob.containment.cloud"),
    "--audit-policy": ("audit-policy", "kube_noob.containment.auditpolicy"),
    "--evidence": ("directory", "kube_noob.containment.evidence"),
}


def _evidence(found: list[Control]) -> list[dict[str, Any]]:
    from kube_noob.containment.readers import HELP, KINDS

    kinds = {flag: kind for flag, (kind, _m) in _READERS.items()}
    if sorted(k for k in kinds.values() if k != "directory") != sorted(KINDS):
        raise RuntimeError(f"evidence kinds {sorted(KINDS)} are not the ones the catalogue names")
    return [
        {
            "flag": flag,
            "kind": kind,
            "reader": module,
            "reads": HELP[flag],
            "controls": [c.id for c in found if flag in c.evidence],
        }
        for flag, (kind, module) in _READERS.items()
    ]


def catalogue() -> dict[str, Any]:
    """The catalogue as a document (schema ``kube-noob/controls v1``): the same dict in every format."""
    from kube_noob import __version__
    from kube_noob.containment import cloud, readers, remedy, runtime, sensors
    from kube_noob.containment.profile import KNOWN_ASSUMPTIONS

    found = controls()
    return {
        "schema": SCHEMA,
        "release": __version__,
        "doctrine": [
            "an absence is never a pass: an objective nobody evaluated, or one with no edges, is undetermined",
            "evidence can only take a verdict away",
            runtime.NOTE,
            sensors.NOTE,
            cloud.NOTE,
            readers.NOTE,
            remedy.NOTE,
        ],
        "attacks": [{"id": k, "means": v} for k, v in ATTACKS.items()],
        "surfaces": [s.as_dict() for s in SURFACES],
        "families": [{"id": k, "title": v} for k, v in FAMILIES.items()],
        "assumptions": [{"id": k, "claims": v} for k, v in KNOWN_ASSUMPTIONS.items()],
        "nist": [{"framework": k, **v} for k, v in NIST_SOURCES.items()],
        "controls": [c.as_dict() for c in found],
        "evidence": _evidence(found),
    }


def render_text(cat: dict[str, Any]) -> str:
    """The catalogue as a table a person reads, grouped by family."""
    lines = [
        f"kube-noob controls ({cat['schema']}, release {cat['release']}): {len(cat['controls'])} controls",
        "",
        "Surfaces:",
    ]
    for s in cat["surfaces"]:
        lines.append(f"  {s['id']:<17} {s['commands'][0]}")
    by_family: dict[str, list[dict[str, Any]]] = {}
    for c in cat["controls"]:
        by_family.setdefault(c["family"], []).append(c)
    for fam in cat["families"]:
        rows = by_family.get(fam["id"], [])
        if not rows:
            continue
        lines += ["", f"{fam['title']} ({len(rows)})"]
        for c in rows:
            lines.append(f"  {c['id']:<17} {c['question']}")
            lines.append(f"  {'':<17} attacks: {', '.join(c['attacks']) or '(none on its own)'}")
            lines.append(f"  {'':<17} assesses: {', '.join(c['assesses']) or '(nothing in this release)'}")
            if "rules" in c:
                lines.append(f"  {'':<17} checks: {len(c['rules'])} ({', '.join(c['rules'])})")
            if c.get("closesUnder"):
                lines.append(f"  {'':<17} closes under: {', '.join(c['closesUnder'])}")
            if c["evidence"]:
                lines.append(f"  {'':<17} evidence: {', '.join(c['evidence'])}")
            if c["attack"]:
                lines.append(f"  {'':<17} ATT&CK: {', '.join(t['id'] for t in c['attack'])}")
            for framework, key in (("800-53", "id"), ("800-190", "section")):
                refs = (c.get("nist") or {}).get(framework) or []
                # A framework whose ids nobody compared with the publication says so on its own line (rt24 L1).
                checked = ((c.get("nist") or {}).get("checked") or {framework: True}).get(framework)
                mark = "" if checked else " (unverified)"
                if refs:
                    lines.append(f"  {'':<17} NIST SP {framework}{mark}: {', '.join(r[key] for r in refs)}")
            lines.append(f"  {'':<17} run: {c['command']}")
    lines += ["", "An absence is never a pass, and evidence can only take a verdict away."]
    return "\n".join(lines) + "\n"
