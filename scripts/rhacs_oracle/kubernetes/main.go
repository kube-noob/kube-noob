package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/google/cel-go/cel"
	admissionv1 "k8s.io/api/admission/v1"
	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/version"
	"k8s.io/apiserver/pkg/admission"
	plugincel "k8s.io/apiserver/pkg/admission/plugin/cel"
	"k8s.io/apiserver/pkg/cel/environment"
)

type variable struct{ Name, Expression string }

func (v *variable) GetExpression() string { return v.Expression }
func (v *variable) GetName() string       { return v.Name }

type cond struct{ Expression string }

func (c *cond) GetExpression() string { return c.Expression }

func (v *variable) ReturnTypes() []*cel.Type { return []*cel.Type{cel.AnyType, cel.DynType} }
func (c *cond) ReturnTypes() []*cel.Type     { return []*cel.Type{cel.BoolType} }

type in struct {
	Variables  []variable
	Expression string
	Conditions []string
	Object     map[string]any
	Namespace  corev1.Namespace
	Sub        string
	Operation  string
	User       authv1.UserInfo
	Name       string
}

func main() {
	env := environment.MustBaseEnvSet(version.MajorMinor(1, 30))
	r := bufio.NewReaderSize(os.Stdin, 1<<26)
	d := json.NewDecoder(r)
	for d.More() {
		var i in
		if err := d.Decode(&i); err != nil {
			panic(err)
		}
		fmt.Println(one(env, &i))
	}
}

func one(env *environment.EnvSet, i *in) string {
	c, err := plugincel.NewCompositedCompiler(env)
	if err != nil {
		panic(err)
	}
	opts := plugincel.OptionalVariableDeclarations{HasAuthorizer: false}
	for k := range i.Variables {
		res := c.CompileAndStoreVariable(&i.Variables[k], opts, environment.NewExpressions)
		if res.Error != nil {
			return "compile " + i.Variables[k].Name + ": " + res.Error.Detail
		}
	}
	exprs := []plugincel.ExpressionAccessor{&cond{i.Expression}}
	for _, x := range i.Conditions {
		exprs = append(exprs, &cond{x})
	}
	e := c.CompileCondition(exprs, opts, environment.NewExpressions)
	if errs := e.CompilationErrors(); len(errs) > 0 {
		return "compile: " + errs[0].Error()
	}
	u := &unstructured.Unstructured{Object: i.Object}
	gvk := u.GroupVersionKind()
	a := admission.NewAttributesRecord(u, nil, gvk, i.Namespace.Name, i.Name, schema.GroupVersionResource{}, i.Sub, admission.Operation(i.Operation), nil, false, nil)
	va := &admission.VersionedAttributes{Attributes: a, VersionedObject: admission.NewLazyObject(u), VersionedKind: gvk}
	req := &admissionv1.AdmissionRequest{Namespace: i.Namespace.Name, Name: i.Name, SubResource: i.Sub, Operation: admissionv1.Operation(i.Operation), UserInfo: i.User}
	ctx := c.CreateContext(context.Background())
	got, left, err := e.ForInput(ctx, va, req, plugincel.OptionalVariableBindings{}, &i.Namespace, 10000000)
	if err != nil {
		return "error " + err.Error()
	}
	s := ""
	for _, g := range got {
		if g.Error != nil {
			s += "error:" + g.Error.Error() + " "
			continue
		}
		s += fmt.Sprint(g.EvalResult.Value()) + " "
	}
	return s + fmt.Sprint(10000000-left)
}
