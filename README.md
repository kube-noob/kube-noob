<p align="center">
  <img src="https://raw.githubusercontent.com/kube-noob/kube-noob/main/docs/brand/social-preview.png" alt="kube-noob - No AI inside. Works with yours." width="720">
</p>

# kube-noob

<!-- mcp-name: io.github.kube-noob/kube-noob -->

[![ci](https://github.com/kube-noob/kube-noob/actions/workflows/ci.yml/badge.svg)](https://github.com/kube-noob/kube-noob/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/kube-noob/kube-noob/badge)](https://securityscorecards.dev/viewer/?uri=github.com/kube-noob/kube-noob)
[![PyPI](https://img.shields.io/pypi/v/kube-noob)](https://pypi.org/project/kube-noob/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/kube-noob/kube-noob/blob/main/LICENSE)

**No AI inside. Works with yours.** Before your coding agent changes a Kubernetes or OpenShift cluster, kube-noob
answers allow, deny or "I can't tell". It decides by rules, offline, and never runs the command.

<p align="center">
  <img src="https://raw.githubusercontent.com/kube-noob/kube-noob/main/docs/brand/readme-recording.svg" alt="An agent is about to run kubectl delete ns shop. kube-noob verify is not sure, so the hook asks. kube-noob plan says deny: 2 Services, an Ingress and 4 running pods would go." width="820">
</p>

```bash
kube-noob hook install --write
kube-noob verify --command 'kubectl delete ns shop'
```

The first line installs it for Claude Code and Codex. It blocks a deny; when it can't tell, Claude Code asks you and
Codex, which can't ask, is blocked. `kube-noob --cluster-enabled plan 'kubectl delete ns shop'` lists the pods, Services,
routes and volumes you would lose. An agent with a shell can get round a hook, so enforce on the server as well
([SECURITY.md](https://github.com/kube-noob/kube-noob/blob/main/SECURITY.md)).

It is also a Helm, ROSA HCP and RHACS/StackRox expert in a box, as CLI or MCP tools. Two more questions it answers:

```bash
kube-noob examples copy examples
kube-noob policy reach --from web/frontend --to shop/payments --port 9090 -f examples/netpol-admin-tiers.yaml
kube-noob policy explain -f examples/denial-multi.txt
```

Before `examples copy` (0.9.3):

```bash
curl --create-dirs -fsSL -o examples/netpol-admin-tiers.yaml https://raw.githubusercontent.com/kube-noob/kube-noob/main/examples/netpol-admin-tiers.yaml -o examples/denial-multi.txt https://raw.githubusercontent.com/kube-noob/kube-noob/main/examples/denial-multi.txt
```

**Which policy governs this traffic?** `AdminNetworkPolicy` → `NetworkPolicy` → `BaselineAdminNetworkPolicy`, naming
the tier and rule that decided.
**Which system denied this pod?** Pod Security, SCC, Kyverno, Gatekeeper, VAP or RHACS, with the smallest fix.
`reach` exits 1 when denied; both say what they could not determine.

Also: 107 rules with strict schemas and 9 red-team scenarios; 67 offline playbooks, read-only steps first;
must-gather triage; hardened manifests and admission policies; 6 tracks, 26 lessons; a CI gate with SARIF; a 7-step
protocol for designs; [runtime containment](docs/runtime-security.md). All of it: [use-cases.md](docs/use-cases.md).

## Who does the thinking

| You use | Who answers | What leaves your machine |
|---|---|---|
| The Claude plugin, or any MCP client | That client's model, calling kube-noob's tools | What you send that client; kube-noob sends nothing |
| The CLI | kube-noob's rules, no model | Nothing |
| `kube-noob ask` (optional) | A model you configure | Your question, to that model only |

## Quick start

```bash
brew tap kube-noob/kube-noob https://github.com/kube-noob/kube-noob
brew trust --formula kube-noob/kube-noob/kube-noob
brew install kube-noob
kube-noob demo --list
kube-noob audit -f your-manifests/
kube-noob doctor
```

No Homebrew: `uv tool install kube-noob` (Python 3.11.4+); [install help](https://github.com/kube-noob/kube-noob/blob/main/docs/install.md).

## Use with Claude or any MCP client

Claude plugin, in Claude Code (needs [uv](https://docs.astral.sh/uv/)):

```
/plugin marketplace add kube-noob/kube-noob
/plugin install kube-noob@kube-noob
```

Desktop, claude.ai, the plugin directory, Agent Skill: [install.md](https://github.com/kube-noob/kube-noob/blob/main/docs/install.md). Any MCP client:

```json
{"mcpServers": {"kube-noob": {"command": "uvx", "args": ["--from", "kube-noob==0.17.0", "kube-noob", "mcp"]}}}
```

## Run on OpenShift

As a token-protected service, loopback-only sidecar or Lightspeed tool:
[docs/openshift.md](https://github.com/kube-noob/kube-noob/blob/main/docs/openshift.md). The chart ships
NetworkPolicies, written for `restricted-v2`.

## Safe by default

Off until you turn it on: web lookups, live cluster access (read-only, never Secrets), and any model at all. An
admin `offline: true` lock overrides every one of them and nothing later in the config chain can lift it. Config
never comes from the current directory. `kube-noob doctor` shows what the process can reach and exits 1 if the
configuration contradicts the lock; every key is in [kube-noob.example.yaml](https://github.com/kube-noob/kube-noob/blob/main/kube-noob.example.yaml), and the
generated [safety contract](https://github.com/kube-noob/kube-noob/blob/main/docs/safety-contract.md) lists what each capability tier can do.

## Docs

Everything is at **[kube-noob.com](https://kube-noob.com)**, and in [docs/](https://github.com/kube-noob/kube-noob/blob/main/docs/): [use cases](https://github.com/kube-noob/kube-noob/blob/main/docs/use-cases.md),
[architecture](https://github.com/kube-noob/kube-noob/blob/main/docs/architecture.md), [accuracy](https://github.com/kube-noob/kube-noob/blob/main/docs/evals/supported-technologies.md),
[guidance](https://github.com/kube-noob/kube-noob/blob/main/docs/guidance.md), [learning](https://github.com/kube-noob/kube-noob/blob/main/docs/learning.md), [privacy](https://github.com/kube-noob/kube-noob/blob/main/PRIVACY.md), [security](https://github.com/kube-noob/kube-noob/blob/main/SECURITY.md),
[contributing](https://github.com/kube-noob/kube-noob/blob/main/CONTRIBUTING.md), [limits](https://github.com/kube-noob/kube-noob/blob/main/docs/limits.md), [roadmap](https://github.com/kube-noob/kube-noob/blob/main/docs/roadmap.md), [maintenance](https://github.com/kube-noob/kube-noob/blob/main/MAINTENANCE.md), [governance](https://github.com/kube-noob/kube-noob/blob/main/GOVERNANCE.md).


## Credits

Notices: [THIRD_PARTY_NOTICES.md](https://github.com/kube-noob/kube-noob/blob/main/THIRD_PARTY_NOTICES.md). Kubernetes, Helm, OpenShift, ROSA, RHACS, StackRox,
OpenShift Lightspeed, Claude, Anthropic, GitHub and AWS are trademarks of their respective owners; kube-noob is
independent and not endorsed by them. License: [Apache-2.0](https://github.com/kube-noob/kube-noob/blob/main/LICENSE).
