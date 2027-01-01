# The recording behind the film

A break-in that was done on 31 December 2026 on one Linux machine, for [the film](../../../film/). Nothing in it is a customer's.

- `web` is busybox's web server in a real container (runc on overlayfs), with a page that runs what is written into its
  address. `redis` is a real Redis with a made-up password and one made-up key. Both had addresses of their own, on a
  bridge without a network plugin, so nothing enforced the NetworkPolicy. That is the point of the scene.
- `sysupdate` was a stand-in written for this: it logs in to Redis, asks for one key, starts itself again from memory
  and sleeps. It is not in the repository.
- `programs.log` is what `kube-noob posture sensor` wrote, `db.pcap` was taken at Redis, and `node.txt` is what
  `kube-noob posture threads --script` printed.
- `shop.yaml` and `pods.yaml` were written for it, with the addresses, names and times of the run. The digests in them
  are made up.
- `blocked/` is the same attack with `--refuse shop`.
- `attack.txt` has the requests, written shorter than they were sent, and what came back. 203.0.113.50 is an address for
  examples (RFC 5737).
