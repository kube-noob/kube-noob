# Public outages, rebuilt

Each folder is an outage that a company wrote about, rebuilt as a small cluster from what they wrote. `kube-noob` is asked
about it as it would have been on that day.

```bash
kube-noob lab
kube-noob lab grafana-2019-priorities
```

| Outage | Asked with | What kube-noob sees |
|---|---|---|
| [Grafana Labs, July 2019](https://grafana.com/blog/2019/07/24/how-a-production-outage-was-caused-using-kubernetes-pod-priorities/): a new cluster's pods pushed out production | `plan` | All of it, the chain of evictions included |
| [Jetstack, 2019](https://jetstack-website.pages.dev/blog/gke-webhook-outage): a policy webhook that did not answer took the cluster with it | `policy outage` | The lock and the nodes that go NotReady. Not that the platform then makes them anew |
| [Moonlight, January 2019](https://updates.moonlightwork.com/outage-post-mortem-87370): three copies of the site on one node | `rehearse` | That one node carries the site, as a warning. Not the crash |
| [DevOps Hof, 2019](https://www.devops-hof.de/kubernetes-load-balancer-konfiguration-beware-when-draining-nodes/): the old nodes were drained and the ingress stayed on them | `rehearse` | The budget that holds it there. Not what the load balancer does |
| [Skyscanner, August 2021](https://medium.com/@SkyscannerEng/how-a-couple-of-characters-brought-down-our-site-356ccaf1fbc3): every namespace deleted | `plan` | What the deletion does. Not the template, nor Argo CD |
| [InfluxData, 2022](https://thenewstack.io/deleting-production-in-a-few-easy-steps-and-how-to-fix-it/): production deleted, some volumes with it | `plan` | Which volumes are lost and which are kept. Not the clash of names |

## Read this before you quote it

- We knew how each one ended when we rebuilt it. It shows that the rule fits the story. That the rules are right is
  measured on real clusters, in [docs/accuracy.md](../../docs/accuracy.md); each outage names the case with the same rule.
- What is ours and not in the source (names, numbers of pods, the webhook's settings) is said under `rebuilt`.
- At Skyscanner and InfluxData the mistake was in a file that Argo CD applied by itself. There kube-noob helps only if the
  pipeline asks it, as in [examples/plan-gate](../plan-gate).

## Not rebuilt

- [Reddit, March 2023](https://www.reddit.com/r/RedditEng/comments/11xx5o0/you_broke_reddit_the_piday_outage/): an upgrade
  took away a node label that Calico's own objects selected on. kube-noob does not read those.
- [Helix, 2026](https://helix.ml/blog/ai-agent-deleted-our-ci-system): an AI agent deleted their CI system. The post does
  not say with which command, so there is nothing to rebuild.

Know one that belongs here? Open an issue with the link.
