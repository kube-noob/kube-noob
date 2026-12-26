# Recorded attacks on Kubernetes

Twenty-one attacks and one stretch of ordinary work, as the audit log of a real API server shows them. Each file is one
recording: `kube-noob posture detections --export DIR` writes them out as plain JSON lines.

- `index.json` says for each recording what was done, as the commands that were run, and under `attack` the `auditID` of
  every request that the attacker made. The other lines are what the cluster and other people did meanwhile.
- `audit-policy.yaml` is the audit policy they were written with: the object of every change, and never what a Secret, a
  ConfigMap or a token holds.
- `rules.yml` has a Sigma rule for each attack, which sees it. How often each fires on the ordinary work is printed by
  `kube-noob posture detections -r rules.yml`.
- `techniques` are ids of MITRE ATT&CK's matrix for containers. Where none fits there is none.

`scripts/record_attacks.py` makes them on a throwaway cluster of kind, with accounts, names and addresses that exist
nowhere else. The attacker mostly holds the token of a build account that may do everything, which is how it often is.
Nothing in them is an exploit.

They are under the licence of kube-noob, Apache-2.0: use them to test any tool.
