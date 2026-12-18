"""What each evidence flag of `posture contain` reads, in the words its help gives, and the kinds `--evidence` routes.

The command line's parser, the evidence-directory reader and the controls catalogue (`posture controls`, the MCP tool
`list_controls`) all read these. They live apart from the readers that open files so that the catalogue can be built
without the command line or `--evidence DIR`'s directory walk, neither of which the Claude plugin ships (G538).
"""

from __future__ import annotations

#: The kinds of file `--evidence` routes to a reader, one per flag below but `--evidence` itself.
KINDS = ("audit-log", "sensor-events", "cloud-events", "audit-policy")
#: How `--evidence` decides which reader reads a file.
NOTE = (
    "each file's kind is told from its first lines by the one reader that reads them all; that reader then reads "
    "every line, and evidence not supplied can take nothing away"
)
#: `posture contain`'s evidence flags -> their help.
HELP: dict[str, str] = {
    "--audit-log": (
        "the API server's audit log (JSON lines, or AKS and EKS exports of it) since the manifests were "
        "collected; repeat for each API server. "
        "A change to what the verdict rests on, a command run in a pod (or a port forwarded or a request proxied into "
        "one), or a pod's token used from an address that is "
        "neither the pod's nor its node's (Pods exported with their status), a pod admitted with a Pod Security "
        "violation or exemption or past an audit-only ValidatingAdmissionPolicy, takes the verdict away; a log that "
        "shows "
        "nothing never improves it"
    ),
    "--sensor-events": (
        "a runtime sensor's JSON output (Falco with json_output, Tetragon's export, `hubble observe -o json`, GKE "
        "Dataplane V2's policy_action.log or its Cloud Logging export, OVN-Kubernetes' acl-audit-log.log): "
        "a Hubble flow Cilium let out of a reviewed pod (FORWARDED, AUDIT, REDIRECTED) to the metadata endpoint, the "
        "API server, the internet or a kubelet is a path out that was used, and one its NetworkPolicies do not allow "
        "refutes cni-enforces-networkpolicy; each alert about a reviewed "
        "workload's pod (Falco Warning and above, a Tetragon TracingPolicy hit) takes its verdict away; an alert that "
        "names no pod, or a line that is not one, leaves the report undetermined. A sensor's silence improves nothing"
    ),
    "--cloud-events": (
        "CloudTrail records (the trail's own files, a JSON array, or one record per line): each time a reviewed "
        "workload's ServiceAccount exchanged its token for an AWS role (IRSA, ROSA with STS, EKS Pod Identity) puts "
        "that role on its RC-8, whatever the manifests show. Without --cloud-cluster no exchange can be attributed "
        "and the report is undetermined. A trail with no exchange improves nothing"
    ),
    "--audit-policy": (
        "the audit policy (audit.k8s.io/v1 Policy) that wrote --audit-log: every request the verdict relies on "
        "the log to show, and the policy leaves unwritten for anybody, makes the report undetermined"
    ),
    "--evidence": (
        "a directory (or file) of evidence to read as the flags above would: each file goes to the one reader "
        "that reads its first lines (an audit log, a sensor's output, CloudTrail records, a gzip'd one of those, or "
        "an audit policy), whatever its name; repeat for several. A file no reader reads, or a link not followed, "
        "makes the report undetermined; the manifests, the profile and files given with their own flag are skipped. "
        "The report lists each file with its kind and SHA-256, and the kinds not supplied"
    ),
}
