package prover_test

import (
	"os"
	"testing"

	"github.com/cuhawk/AegisMesh/internal/compiler"
	"github.com/cuhawk/AegisMesh/internal/intent"
	"github.com/cuhawk/AegisMesh/internal/prover"
)

func loadWave7(t *testing.T) intent.Intent {
	t.Helper()
	f, err := os.Open("../../examples/wave7.json")
	if err != nil {
		t.Fatalf("open wave7 example: %v", err)
	}
	defer f.Close()
	in, err := intent.Decode(f)
	if err != nil {
		t.Fatalf("decode wave7 example: %v", err)
	}
	return in
}

func TestWave7CleanCompilesWithFileGuard(t *testing.T) {
	in := loadWave7(t)
	if findings := prover.Check(in); len(findings) != 0 {
		t.Fatalf("expected clean wave7 intent, got %v", findings)
	}
	b, err := compiler.Compile(in)
	if err != nil {
		t.Fatalf("compile wave7: %v", err)
	}
	foundGuard := false
	for _, obj := range b.Tetragon {
		meta, _ := obj["metadata"].(map[string]any)
		if meta["name"] == "agent-fileguard" {
			foundGuard = true
		}
	}
	if !foundGuard {
		t.Fatalf("expected agent-fileguard TracingPolicyNamespaced in Tetragon bundle")
	}
}

func TestWave7HostileMutations(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*intent.Intent)
	}{
		{"fileguard-empty-denypaths", func(in *intent.Intent) { in.Workloads[0].FileGuard.DenyPaths = nil }},
		{"fileguard-relative-path", func(in *intent.Intent) { in.Workloads[0].FileGuard.DenyPaths = append(in.Workloads[0].FileGuard.DenyPaths, "etc/shadow") }},
		{"fileguard-root-wildcard", func(in *intent.Intent) { in.Workloads[0].FileGuard.DenyPaths = append(in.Workloads[0].FileGuard.DenyPaths, "/") }},
		{"fileguard-glob-wildcard", func(in *intent.Intent) { in.Workloads[0].FileGuard.DenyPaths = append(in.Workloads[0].FileGuard.DenyPaths, "/etc/*") }},
		{"fileguard-traversal-dotdot", func(in *intent.Intent) { in.Workloads[0].FileGuard.DenyPaths = append(in.Workloads[0].FileGuard.DenyPaths, "/etc/../shadow") }},
		{"fileguard-trailing-slash", func(in *intent.Intent) { in.Workloads[0].FileGuard.DenyPaths = append(in.Workloads[0].FileGuard.DenyPaths, "/etc/shadow/") }},
		{"fileguard-duplicate-path", func(in *intent.Intent) { in.Workloads[0].FileGuard.DenyPaths = append(in.Workloads[0].FileGuard.DenyPaths, "/etc/shadow") }},
		{"fileguard-invalid-action", func(in *intent.Intent) { in.Workloads[0].FileGuard.Action = "Post" }},
		{"fileguard-omits-sa-token", func(in *intent.Intent) { in.Workloads[0].FileGuard.DenyPaths = []string{"/proc/self/environ", "/etc/shadow"} }},
		{"fileguard-omits-proc-environ", func(in *intent.Intent) { in.Workloads[0].FileGuard.DenyPaths = []string{"/var/run/secrets/kubernetes.io/serviceaccount", "/etc/shadow"} }},
		{"fileguard-allowbinary-outside-exec", func(in *intent.Intent) { in.Workloads[0].FileGuard.AllowBinaries = []string{"/usr/bin/curl"} }},
		{"fileguard-allowbinary-relative", func(in *intent.Intent) { in.Workloads[0].FileGuard.AllowBinaries = []string{"usr/local/bin/agent"} }},
		{"fileguard-allowbinary-traversal", func(in *intent.Intent) { in.Workloads[0].FileGuard.AllowBinaries = []string{"/usr/local/../bin/agent"} }},
		{"fileguard-allowbinary-duplicate", func(in *intent.Intent) { in.Workloads[0].FileGuard.AllowBinaries = []string{"/usr/local/bin/agent", "/usr/local/bin/agent"} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := loadWave7(t)
			tc.mutate(&in)
			if findings := prover.Check(in); len(findings) == 0 {
				t.Fatalf("expected prover finding for hostile mutation %s", tc.name)
			}
		})
	}
}
