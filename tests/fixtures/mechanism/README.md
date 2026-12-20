# Mechanism fixtures

Each bundle is a **directory**, not a loose file, and that is the point.

`cli._partial_input` takes a directory to be the whole namespace and one file to be a fragment, which is the
same decision `audit` has always made: `audit -f deployment.yaml` cannot tell "this namespace has no
NetworkPolicy" from "you did not pass it". A walk inherits that, and on a walk the difference is not a softer
count but the opposite verdict — on a fragment the hop `policy-admits-the-packet` is `cannot judge` and the
walk stops at exit 5; on a whole namespace the same hop can hold, fail, and let the walk reach its end.

So `holds` and `broken` are only reachable from a directory. A single-file version of these fixtures would
stop at the policy hop and could never demonstrate either, which is what made them wrong before (G394).

- `complete/` — every observable hop holds; the walk reaches the end. Exit 0.
- `broken/` — the same bundle with the Ingress on `nginx`, which KN-V019 retires. One hop BROKEN, the walk
  still reaches the end. Exit 1.

## `rbac/` -- the RBAC and ServiceAccounts walk (`mech-sec-rbac-and-serviceaccounts`, G401)

- `rbac/complete/` — a ServiceAccount, a Deployment that turns the automatic token mount off and asks for a
  projected one, a Role with `get` on one named ConfigMap, its RoleBinding, and an empty Opaque Secret. Six
  observable hops hold, the authorizer hop is not checked. Exit 0.
- `rbac/broken/` — the same bundle with a second rule on the Role granting `*` on `secrets`. KN-S015 breaks the
  wildcard hop and KN-S017 the escalation hop; the walk still reaches the end. Exit 1.

These are directories for consistency, but on this path it changes nothing, and that is measured rather than
assumed: none of its six rules fires because another object is absent, so `rbac/complete/bundle.yaml` as a
single file walks to the same answer as its directory (`tests/test_rbac_walk.py` compares the two documents).
Every object in `rbac/complete/` is there because removing it stops the walk: the Secret is empty and still
needed, since with no Secret in the input KN-S027 abstains and the last observable hop cannot be judged.

## `foothold/` -- the lateral-movement walk (`mech-sec-one-pod-is-a-foothold`, G481)

- `foothold/complete/` — two workloads that mount no token, a narrow Role, and a policy under which `web` may call `db`
  and cluster DNS. Four observable hops hold, two are not checked. Exit 0.
- `foothold/broken/` — the same bundle with `hostPID: true` on `db` (KN-S009) and `pods/exec` on the Role (KN-S017).
  Exit 1.

## `stepup/` -- the privilege step-up walk (`mech-sec-a-pod-steps-up`, G511)

- `stepup/complete/` — one workload that cannot gain privileges, drops every capability, is not the node and mounts
  no token, and a Role that reads one named ConfigMap. Five observable hops hold, one is not checked. Exit 0.
- `stepup/broken/` — the same bundle with `allowPrivilegeEscalation: true` (KN-S002), `SYS_ADMIN` added (KN-S005),
  and `escalate`/`bind` on roles plus `create` on `serviceaccounts/token` on the Role (KN-S017 reads the first).
  Exit 1.

## `service/`, `networkpolicy/`, `deploy/`, `autoscaling/` -- one pair per lesson (G420, G421, G422, G435)

- `service/complete/` and `service/broken/` — `mech-net-pod-calls-a-service`. Broken: an Egress policy with no
  route to port 53 (KN-N013) and a numeric targetPort no container declares (KN-V023). Exit 0 and 1.
- `networkpolicy/complete/` and `networkpolicy/broken/` — `mech-net-network-policy`. Broken: a policy whose
  podSelector matches no pod here (KN-N012) and one with the empty ingress rule (KN-N007). Exit 0 and 1.
- `deploy/complete/` and `deploy/broken/` — `mech-cp-deploy-an-app`. Broken: a ConfigMap name that is not here
  beside one that is (KN-C017), a `:latest` image (KN-S012) and no readiness probe (KN-C001). Exit 0 and 1.
- `autoscaling/complete/` and `autoscaling/broken/` — `mech-cp-autoscaling` (G435). Broken: no CPU request under
  a CPU utilization target (KN-C012), `spec.replicas` beside the autoscaler (KN-C014) and a floor of one
  (KN-C007). Exit 0 and 1.

## `rollout/` -- the rolling-update walk (`mech-cp-roll-out-a-new-version`, G554)

- `rollout/complete/` — one Deployment that surges one pod and takes none away until it is ready: its selector matches
  its template, its image is a digest, its liveness probe gives a cold start room, it declares a readiness probe and
  its pods get 45 seconds to finish. Five observable hops hold, three are not checked. Exit 0.
- `rollout/broken/` — the same Deployment with a version tag (KN-S012, at INFO), a liveness probe every second that
  gives up after one miss (KN-C003) and `terminationGracePeriodSeconds: 0` (KN-C011). Exit 1.

Every rule on this path reads the Deployment in front of it, so `rollout/complete/bundle.yaml` as a single file walks
to the same answer as its directory (`tests/test_rollout_walk.py`).

Each lesson names its own pair under `examples:` in `src/kube_noob/data/curriculum.yaml`, relative to
`tests/fixtures`, and `tests/test_a_lesson_names_its_examples.py` holds every entry to a directory that exists
and walks to a verdict (G423). `mech-cp-a-node-goes-dark` borrows `complete/` and `broken/` above and reaches
`broken` on both; a bundle that walks it to the end is not written yet.

## Exit 5

For the request-path lesson there are two different causes, and neither needs a fixture of its own: pass `complete/bundle.yaml`
as a single file (a fragment, so the policy hop cannot be judged), or drop an unreadable file into a copy of
`complete/` (a refused read, so nothing is answered about the rest).
