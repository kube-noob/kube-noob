# Stop a pull request that would break what runs now

`kubectl diff` shows which lines change. This shows what the change does: which Service goes dark, which pods a quota
refuses, which connection a NetworkPolicy cuts. It needs a kube-noob later than 0.17.0.

## Try it, without a cluster

`cluster.yaml` is a small shop that runs. Both changes below are valid manifests, and both set a new image.

```bash
kube-noob plan -f cluster.yaml --complete 'kubectl -n shop apply -f passes'
kube-noob plan -f cluster.yaml --complete 'kubectl -n shop apply -f fails'
```

The first is an allow, exit 0. The second is a deny, exit 1:

```text
breaks:
  - Service shop/web loses its last ready endpoint (3 now)
  - Ingress shop/web (shop.example.com) sends traffic to web
```

`fails/web.yaml` renames the container's port from `http` to `web`. The Service still sends to `http`.

## Put it in front of your pull requests

1. Make the account it reads with: `reader.yaml` says how. It can list and nothing else, and it cannot read Secrets or
   ConfigMaps.
2. Make a kubeconfig with that token, and store it as the repository secret `KUBECONFIG_READER`.
3. Copy `plan-gate.yml` to `.github/workflows/` and set `MANIFESTS` and `NAMESPACE`.

| Exit | What the workflow does |
|---|---|
| 0 | Passes: nothing that runs is lost |
| 1 | Fails: something breaks, and the job summary says what |
| 5 | Warns: part of the change is not judged. `UNKNOWN: fail` makes this fail as well |

What to know:

- The runner must be able to reach the API server.
- GitHub gives no secrets to a pull request from a fork, so there the job fails and says that nothing was checked. Do not
  change the trigger to `pull_request_target` to get around that.
- Whoever can push a branch to the repository can use that secret. That is why the account can only list; give its token
  an end date.
- It reads the cluster at that moment. A cluster that changes before the merge may answer differently.
- Whether the new image starts is not judged.
