package compiler

import (
	"slices"

	"github.com/cuhawk/AegisMesh/internal/intent"
)

func fileGuardPolicy(w intent.Workload) object {
	paths := slices.Clone(w.FileGuard.DenyPaths)
	slices.Sort(paths)
	action := object{"action": "Override", "argError": -13}
	if w.FileGuard.Action == "Sigkill" {
		action = object{"action": "Sigkill"}
	}
	selector := object{
		"matchArgs": []object{{
			"index":    0,
			"operator": "Prefix",
			"values":   paths,
		}},
		"matchActions": []object{action},
	}
	if len(w.FileGuard.AllowBinaries) != 0 {
		bins := slices.Clone(w.FileGuard.AllowBinaries)
		slices.Sort(bins)
		selector["matchBinaries"] = []object{{
			"operator": "NotIn",
			"values":   bins,
		}}
	}
	return manifest("cilium.io/v1alpha1", "TracingPolicyNamespaced", w.ID+"-fileguard", w.Namespace, object{
		"podSelector": object{"matchLabels": object{"aegismesh.io/workload": w.ID}},
		"kprobes": []object{{
			"call":      "security_file_open",
			"syscall":   false,
			"args":      []object{{"index": 0, "type": "file"}},
			"selectors": []object{selector},
		}},
	})
}
