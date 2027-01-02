package main

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"sort"

	"github.com/stackrox/rox/generated/storage"
	"github.com/stackrox/rox/pkg/booleanpolicy"
	"github.com/stackrox/rox/pkg/booleanpolicy/augmentedobjs"
	"github.com/stackrox/rox/pkg/detection"
	"github.com/stackrox/rox/pkg/images/types"
	"github.com/stackrox/rox/pkg/jsonutil"
	"github.com/stackrox/rox/pkg/policies"
	"google.golang.org/protobuf/encoding/protojson"
)

type Case struct {
	Policies []json.RawMessage
	Objects  []json.RawMessage
	Events   []Ev
	// What Central holds of the images (storage.Image). A container has the one that its name picks.
	Images []json.RawMessage
	Show   bool
}
type Ev struct {
	Kind, Deployment string
	Process          json.RawMessage // storage.ProcessIndicator
	Kube             json.RawMessage // storage.KubernetesEvent
	File             json.RawMessage // storage.FileAccess
	Odd              bool
}
type Out struct {
	Error   string            `json:"error,omitempty"`
	Applies map[string]bool   `json:"applies,omitempty"`
	Deploy  map[string]string `json:"deploy,omitempty"`
	Build   []string          `json:"build,omitempty"`
	Events  []string          `json:"events,omitempty"`
}

func yes(v booleanpolicy.Violations, err error) string {
	if err != nil {
		return "error: " + err.Error()
	}
	if v.ProcessViolation != nil || len(v.AlertViolations) > 0 {
		return "yes"
	}
	return "no"
}

// pick is the image of a container: the same rule as in scripts/rhacs_parity.py.
func pick(images []*storage.Image, k *storage.Container) *storage.Image {
	if len(images) == 0 {
		return types.ToImage(k.GetImage())
	}
	n := 0
	for _, b := range []byte(k.GetName()) {
		n += int(b)
	}
	i := images[n%len(images)].CloneVT()
	i.Id, i.Name = k.GetImage().GetId(), k.GetImage().GetName()
	return i
}

func main() {
	if len(os.Args) > 1 {
		dump()
		return
	}
	dec := json.NewDecoder(bufio.NewReader(os.Stdin))
	enc := json.NewEncoder(os.Stdout)
	ctx := context.Background()
	for dec.More() {
		var c Case
		if err := dec.Decode(&c); err != nil {
			panic(err)
		}
		w := &world{roles: map[string]rolePermissionLevel{}}
		bad := ""
		for _, o := range c.Objects {
			if err := w.add(o); err != nil {
				bad = err.Error()
			}
		}
		w.finish()
		if bad != "" {
			enc.Encode(map[string]string{"bad": bad})
			continue
		}
		var images []*storage.Image
		for _, raw := range c.Images {
			i := &storage.Image{}
			if err := jsonutil.JSONBytesToProto(raw, i); err != nil {
				panic(err)
			}
			images = append(images, i)
		}
		by := map[string]booleanpolicy.EnhancedDeployment{}
		var names []string
		for _, d := range w.deps {
			var imgs []*storage.Image
			for _, k := range d.GetContainers() {
				imgs = append(imgs, pick(images, k))
			}
			by[d.Id] = booleanpolicy.EnhancedDeployment{Deployment: d, Images: imgs, NetworkPoliciesApplied: w.policies(d)}
			names = append(names, d.Id)
		}
		sort.Strings(names)
		outs := []Out{}
		for _, raw := range c.Policies {
			p := &storage.Policy{}
			if err := jsonutil.JSONBytesToProto(raw, p); err != nil {
				outs = append(outs, Out{Error: "json: " + err.Error()})
				continue
			}
			if err := booleanpolicy.Validate(p); err != nil {
				outs = append(outs, Out{Error: "validate: " + err.Error()})
				continue
			}
			cp, err := detection.CompilePolicy(p, nil, nil)
			if err != nil {
				outs = append(outs, Out{Error: "compile: " + err.Error()})
				continue
			}
			o := Out{Applies: map[string]bool{}, Deploy: map[string]string{}}
			for _, n := range names {
				o.Applies[n] = cp.AppliesTo(ctx, by[n].Deployment)
				if policies.AppliesAtDeployTime(p) {
					o.Deploy[n] = yes(cp.MatchAgainstDeployment(nil, by[n]))
				}
			}
			if policies.AppliesAtBuildTime(p) {
				for _, i := range images {
					s := yes(cp.MatchAgainstImage(nil, i))
					if s == "yes" && !cp.AppliesTo(ctx, i) {
						s = "excluded"
					}
					o.Build = append(o.Build, s)
				}
			}
			for _, e := range c.Events {
				r := "none"
				switch e.Kind {
				case "process":
					pi := &storage.ProcessIndicator{}
					if err := jsonutil.JSONBytesToProto(e.Process, pi); err != nil {
						panic(err)
					}
					if policies.AppliesAtRunTime(p) && p.GetEventSource() == storage.EventSource_DEPLOYMENT_EVENT {
						r = yes(cp.MatchAgainstDeploymentAndProcess(nil, by[e.Deployment], pi, e.Odd))
					}
				case "kube":
					k := &storage.KubernetesEvent{}
					if err := jsonutil.JSONBytesToProto(e.Kube, k); err != nil {
						panic(err)
					}
					if policies.AppliesAtRunTime(p) && p.GetEventSource() == storage.EventSource_DEPLOYMENT_EVENT {
						r = yes(cp.MatchAgainstKubeResourceAndEvent(nil, k, by[e.Deployment]))
					}
				case "flow":
					f := &augmentedobjs.NetworkFlowDetails{SrcEntityType: storage.NetworkEntityInfo_DEPLOYMENT, DstEntityType: storage.NetworkEntityInfo_DEPLOYMENT, NotInNetworkBaseline: e.Odd}
					if policies.AppliesAtRunTime(p) && p.GetEventSource() == storage.EventSource_DEPLOYMENT_EVENT {
						r = yes(cp.MatchAgainstDeploymentAndNetworkFlow(nil, by[e.Deployment], f))
					}
				case "file":
					f := &storage.FileAccess{}
					if err := jsonutil.JSONBytesToProto(e.File, f); err != nil {
						panic(err)
					}
					if policies.AppliesAtRunTime(p) && p.GetEventSource() == storage.EventSource_DEPLOYMENT_EVENT {
						r = yes(cp.MatchAgainstDeploymentAndFileAccess(nil, by[e.Deployment], f))
					}
				case "audit":
					k := &storage.KubernetesEvent{}
					if err := jsonutil.JSONBytesToProto(e.Kube, k); err != nil {
						panic(err)
					}
					if p.GetEventSource() == storage.EventSource_AUDIT_LOG_EVENT {
						r = yes(cp.MatchAgainstAuditLogEvent(nil, k))
						if r == "yes" && !cp.AppliesTo(ctx, k) {
							r = "excluded"
						}
					}
				}
				o.Events = append(o.Events, r)
			}
			outs = append(outs, o)
		}
		res := map[string]interface{}{"policies": outs}
		if c.Show {
			ds := []json.RawMessage{}
			for _, n := range names {
				b, _ := protojson.MarshalOptions{EmitUnpopulated: true}.Marshal(by[n].Deployment)
				ds = append(ds, b)
			}
			res["deployments"] = ds
		}
		enc.Encode(res)
	}
}
