package main

import (
	"encoding/json"
	"github.com/stackrox/rox/pkg/booleanpolicy"
	"os"
)

func dump() {
	json.NewEncoder(os.Stdout).Encode(map[string]interface{}{"paths": booleanpolicy.DumpPaths(), "fields": booleanpolicy.DumpFields()})
}
