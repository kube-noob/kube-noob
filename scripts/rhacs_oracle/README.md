# Building the two oracles of `scripts/rhacs_parity.py`

Both are small programs around somebody else's code. Neither runs a cluster, Central or a sensor.

**StackRox's policy engine.** `stackrox/` is a command that reads policies, objects and events and prints what
`pkg/detection` and `pkg/booleanpolicy` say of them. Workloads go through StackRox's own converters. `roles.go` and the
exposure of Services and Routes in `world.go` follow the sensor's code, which is `internal` and cannot be imported.

```bash
git clone --depth 1 https://github.com/stackrox/stackrox
mkdir stackrox/cmd_oracle && cp scripts/rhacs_oracle/stackrox/*.go stackrox/cmd_oracle/
(cd stackrox && go build -o ../stackrox-oracle ./cmd_oracle)
python scripts/rhacs_parity.py --stackrox ./stackrox-oracle --seed 1 --cases 2000
python scripts/rhacs_parity.py --stackrox ./stackrox-oracle --images --seed 1 --cases 2000
```

**The API server's CEL code.** `kubernetes/` compiles the variables, conditions and validations of a
ValidatingAdmissionPolicy with `k8s.io/apiserver/pkg/admission/plugin/cel` and asks them about a request, within the
budget that the API server gives.

```bash
mkdir kn-cel && cp scripts/rhacs_oracle/kubernetes/main.go kn-cel/
(cd kn-cel && go mod init kn-cel && go get k8s.io/apiserver@v0.37.4 && go mod tidy && go build -o ../kubernetes-oracle .)
python scripts/rhacs_parity.py --kubernetes ./kubernetes-oracle --seed 1 --cases 2000
```

The answers in `tests/data/rhacs/` were recorded with StackRox at d28ffe96 (31 December 2026) and Kubernetes 1.37.4.
