# Containment fixtures

Bundles for `kube-noob posture contain`, each a directory holding `manifests.yaml` and the `profile.yaml` it is read
with, run from inside the directory (`-f manifests.yaml --profile profile.yaml`). The containment video
(`demos/video/stage/videos.json`, `containment`, G511) is drawn from these runs: `demos/video/facts.py` runs the
command on each and refuses to render if a bundle stops telling the story below
(`tests/test_video_facts.py::test_the_containment_video_refuses_to_render_a_story_the_command_no_longer_tells`).

- `stepup/` — privilege step-up: a privileged container sharing the host's process namespace with escalation
  allowed, no egress policy, and a Role that may escalate, bind and mint tokens. Not contained, exit 1. Its profile
  accepts every assumption but `cni-enforces-networkpolicy`, so `--fix FILE` closes the pod's own paths, leaves the
  role's open (no fix to a pod changes a role) and makes the network paths only undetermined: the egress policy it
  writes counts only once somebody vouches that the CNI enforces it.
- `lateral/` — lateral movement: `web` holds no token and may call only `db` on 8080, and `db` shares its node's
  process namespace. `db` is not contained, and `web` is undetermined (not contained) until the profile accepts
  `db` inside the boundary. Exit 1.
- `runtime/` — a Pod exported with its status, contained on its own (exit 0). `evidence/` holds what happened while
  it ran: an audit log with a command run in the pod and its token used from another address, a Falco alert, a
  CloudTrail role exchange, and the audit policy that wrote the log. Read with `--evidence evidence --cloud-cluster
  oidc.eks.eu-west-1.amazonaws.com/id/0A1B2C3D4E5F60718293A4B5C6D7E8F9 --collected-at 2026-12-08T10:00:00Z`, each
  file goes to the reader that reads it and each takes the verdict away: undetermined, exit 5.
