# Pod Security test cases

`cases.json.gz` holds 513 of the 4,241 pods Kubernetes tests its own Pod Security admission with: the levels `baseline`
and `restricted` at v1.18, v1.24, v1.33 and v1.35, each marked `pass` or `fail`.

Source: `staging/src/k8s.io/pod-security-admission/test/testdata` of kubernetes/kubernetes at v1.35.0. Copyright The
Kubernetes Authors, Apache License 2.0. The pods were converted from YAML to JSON, and only annotations and `spec` kept.
