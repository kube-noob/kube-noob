package main

import (
	"encoding/json"
	"fmt"

	openshiftAppsV1 "github.com/openshift/api/apps/v1"
	routeV1 "github.com/openshift/api/route/v1"
	"github.com/stackrox/rox/generated/storage"
	"github.com/stackrox/rox/pkg/booleanpolicy/augmentedobjs"
	nppkg "github.com/stackrox/rox/pkg/booleanpolicy/networkpolicy"
	"github.com/stackrox/rox/pkg/containers"
	"github.com/stackrox/rox/pkg/kubernetes"
	npconv "github.com/stackrox/rox/pkg/protoconv/networkpolicy"
	"github.com/stackrox/rox/pkg/protoconv/resources"
	appsV1 "k8s.io/api/apps/v1"
	batchV1 "k8s.io/api/batch/v1"
	v1 "k8s.io/api/core/v1"
	netV1 "k8s.io/api/networking/v1"
	rbacV1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
)

type portRef struct {
	Port     intstr.IntOrString
	Protocol v1.Protocol
}

func portRefOf(p v1.ServicePort) portRef {
	pr := portRef{Port: p.TargetPort, Protocol: p.Protocol}
	if (pr.Port == intstr.IntOrString{}) {
		pr.Port = intstr.FromInt32(p.Port)
	}
	if pr.Protocol == "" {
		pr.Protocol = v1.ProtocolTCP
	}
	return pr
}

type world struct {
	deps   []*storage.Deployment
	nps    []*storage.NetworkPolicy
	svcs   []*v1.Service
	routes []*routeV1.Route
	roles  map[string]rolePermissionLevel
	binds  []bind
}
type bind struct {
	ns, role string
	cluster  bool
	subjects []rbacV1.Subject
}

func (w *world) add(raw json.RawMessage) error {
	var t struct {
		Kind     string
		Metadata struct{ Namespace, Name string }
	}
	if err := json.Unmarshal(raw, &t); err != nil {
		return err
	}
	var o interface{}
	switch t.Kind {
	case "Deployment":
		o = &appsV1.Deployment{}
	case "DaemonSet":
		o = &appsV1.DaemonSet{}
	case "StatefulSet":
		o = &appsV1.StatefulSet{}
	case "ReplicaSet":
		o = &appsV1.ReplicaSet{}
	case "ReplicationController":
		o = &v1.ReplicationController{}
	case "Job":
		o = &batchV1.Job{}
	case "CronJob":
		o = &batchV1.CronJob{}
	case "Pod":
		o = &v1.Pod{}
	case "DeploymentConfig":
		o = &openshiftAppsV1.DeploymentConfig{}
	case "NetworkPolicy":
		np := &netV1.NetworkPolicy{}
		if err := json.Unmarshal(raw, np); err != nil {
			return err
		}
		if np.Namespace == "" {
			np.Namespace = "default"
		}
		r := npconv.KubernetesNetworkPolicyWrap{NetworkPolicy: np}.ToRoxNetworkPolicy()
		r.Id = np.Namespace + "/" + np.Name
		w.nps = append(w.nps, r)
		return nil
	case "Service":
		s := &v1.Service{}
		if err := json.Unmarshal(raw, s); err != nil {
			return err
		}
		if s.Namespace == "" {
			s.Namespace = "default"
		}
		w.svcs = append(w.svcs, s)
		return nil
	case "Route":
		s := &routeV1.Route{}
		if err := json.Unmarshal(raw, s); err != nil {
			return err
		}
		if s.Namespace == "" {
			s.Namespace = "default"
		}
		w.routes = append(w.routes, s)
		return nil
	case "Role", "ClusterRole":
		s := &rbacV1.Role{}
		if err := json.Unmarshal(raw, s); err != nil {
			return err
		}
		ns := s.Namespace
		if ns == "" {
			ns = "default"
		}
		if t.Kind == "ClusterRole" {
			ns = ""
		}
		w.roles[ns+"/"+s.Name] = maxPermissionLevel(s.Rules)
		return nil
	case "RoleBinding", "ClusterRoleBinding":
		s := &rbacV1.RoleBinding{}
		if err := json.Unmarshal(raw, s); err != nil {
			return err
		}
		ns := s.Namespace
		if ns == "" {
			ns = "default"
		}
		rn := ns
		if s.RoleRef.Kind == "ClusterRole" || t.Kind == "ClusterRoleBinding" {
			rn = ""
		}
		w.binds = append(w.binds, bind{ns: ns, role: rn + "/" + s.RoleRef.Name, cluster: t.Kind == "ClusterRoleBinding", subjects: s.Subjects})
		return nil
	default:
		return nil
	}
	if err := json.Unmarshal(raw, o); err != nil {
		return err
	}
	if m, ok := o.(interface{ GetAnnotations() map[string]string }); ok {
		_ = m
	}
	d, err := resources.NewDeploymentFromStaticResource(o, t.Kind, "", "")
	if err != nil {
		return err
	}
	if d != nil {
		switch x := o.(type) {
		case *v1.Pod:
			d.PodLabels = x.Labels
		case *batchV1.CronJob:
			d.PodLabels = x.Spec.JobTemplate.Spec.Template.Labels
		case *openshiftAppsV1.DeploymentConfig:
			if x.Spec.Template != nil {
				d.PodLabels = x.Spec.Template.Labels
			}
		}
		d.Id = t.Kind + "/" + d.Namespace + "/" + d.Name
		w.deps = append(w.deps, d)
	}
	return nil
}

func (w *world) level(ns, sa string) storage.PermissionLevel {
	best := storage.PermissionLevel_NONE
	for _, b := range w.binds {
		rl, ok := w.roles[b.role]
		if !ok {
			continue
		}
		for _, s := range b.subjects {
			if s.Kind != "ServiceAccount" || s.Name != sa || s.Namespace != ns {
				continue
			}
			var l storage.PermissionLevel
			if b.cluster {
				switch rl {
				case permissionWriteAllResources:
					l = storage.PermissionLevel_CLUSTER_ADMIN
				case permissionNone:
					l = storage.PermissionLevel_NONE
				default:
					l = storage.PermissionLevel_ELEVATED_CLUSTER_WIDE
				}
			} else {
				switch rl {
				case permissionWriteAllResources, permissionWriteSomeResource, permissionListSomeResource:
					l = storage.PermissionLevel_ELEVATED_IN_NAMESPACE
				case permissionGetOrWatchSomeResource:
					l = storage.PermissionLevel_DEFAULT
				default:
					l = storage.PermissionLevel_NONE
				}
			}
			if l > best {
				best = l
			}
		}
	}
	return best
}

func portMatch(port intstr.IntOrString) func(p *v1.ServicePort) bool {
	if port.Type == intstr.String {
		return func(p *v1.ServicePort) bool { return p.Name == port.StrVal }
	}
	return func(p *v1.ServicePort) bool { return p.Port == port.IntVal }
}

func (w *world) exposure(s *v1.Service) map[portRef][]*storage.PortConfig_ExposureInfo {
	if s.Spec.Type == v1.ServiceTypeExternalName {
		return nil
	}
	lvl := storage.PortConfig_INTERNAL
	if s.Spec.Type == v1.ServiceTypeNodePort {
		lvl = storage.PortConfig_NODE
	} else if s.Spec.Type == v1.ServiceTypeLoadBalancer {
		lvl = storage.PortConfig_EXTERNAL
	}
	out := map[portRef][]*storage.PortConfig_ExposureInfo{}
	mk := func(l storage.PortConfig_ExposureLevel, p v1.ServicePort) *storage.PortConfig_ExposureInfo {
		return &storage.PortConfig_ExposureInfo{Level: l, ServiceName: s.Name, ServicePort: p.Port, NodePort: p.NodePort}
	}
	for _, p := range s.Spec.Ports {
		r := portRefOf(p)
		out[r] = append(out[r], mk(lvl, p))
	}
	for _, rt := range w.routes {
		if rt.Namespace != s.Namespace || rt.Spec.To.Name != s.Name || (rt.Spec.To.Kind != "" && rt.Spec.To.Kind != "Service") {
			continue
		}
		if rt.Spec.Port != nil {
			f := portMatch(rt.Spec.Port.TargetPort)
			for i, p := range s.Spec.Ports {
				if !f(&s.Spec.Ports[i]) {
					continue
				}
				r := portRefOf(p)
				out[r] = append(out[r], mk(storage.PortConfig_ROUTE, p))
				break
			}
		} else {
			for _, p := range s.Spec.Ports {
				r := portRefOf(p)
				out[r] = append(out[r], mk(storage.PortConfig_ROUTE, p))
			}
		}
	}
	return out
}

func (w *world) finish() {
	for _, d := range w.deps {
		d.ServiceAccountPermissionLevel = w.level(d.Namespace, d.ServiceAccount)
		pc := map[portRef]*storage.PortConfig{}
		for _, c := range d.GetContainers() {
			for _, p := range c.GetPorts() {
				pc[portRef{intstr.FromInt32(p.ContainerPort), v1.Protocol(p.Protocol)}] = p
				if p.Name != "" {
					pc[portRef{intstr.FromString(p.Name), v1.Protocol(p.Protocol)}] = p
				}
			}
		}
		for _, s := range w.svcs {
			if s.Namespace != d.Namespace || len(s.Spec.Selector) == 0 || !labels.SelectorFromSet(s.Spec.Selector).Matches(labels.Set(d.GetPodLabels())) {
				continue
			}
			for ref, infos := range w.exposure(s) {
				p := pc[ref]
				if p == nil {
					if ref.Port.Type == intstr.String {
						continue
					}
					p = &storage.PortConfig{ContainerPort: ref.Port.IntVal, Protocol: string(ref.Protocol)}
					d.Ports = append(d.Ports, p)
					pc[ref] = p
				}
				p.ExposureInfos = append(p.ExposureInfos, infos...)
				for _, i := range infos {
					if containers.CompareExposureLevel(p.GetExposure(), i.GetLevel()) < 0 {
						p.Exposure = i.GetLevel()
					}
				}
			}
		}
	}
}

func (w *world) policies(d *storage.Deployment) *augmentedobjs.NetworkPoliciesApplied {
	var in []*storage.NetworkPolicy
	for _, n := range w.nps {
		if n.Namespace == d.Namespace {
			in = append(in, n)
		}
	}
	return nppkg.GenerateNetworkPoliciesAppliedObj(nppkg.FilterForDeployment(in, d))
}

var _ = fmt.Sprint
var _ = kubernetes.Pod
