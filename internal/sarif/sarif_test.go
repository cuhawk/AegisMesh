package sarif_test

import (
	"encoding/json"
	"testing"

	"github.com/cuhawk/AegisMesh/internal/drift"
	"github.com/cuhawk/AegisMesh/internal/prover"
	"github.com/cuhawk/AegisMesh/internal/sarif"
)

func TestFromFindingsSARIF(t *testing.T) {
	findings := []prover.Finding{
		{Property: "Lethal Trifecta secret reachable", Witness: []string{"agent", "vault"}},
		{Property: "untrusted fileGuard omits serviceaccount token path", Witness: []string{"agent"}},
	}
	doc := sarif.FromFindings("examples/wave7.json", findings)
	if doc.Version != "2.1.0" || doc.Schema != sarif.SchemaURI {
		t.Fatalf("unexpected sarif header: %+v", doc)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 2 || len(doc.Runs[0].Tool.Driver.Rules) != 2 {
		t.Fatalf("unexpected sarif counts: %+v", doc)
	}
	if doc.Runs[0].Results[0].RuleID != "AEGIS-001" || doc.Runs[0].Results[1].RuleID != "AEGIS-006" {
		t.Fatalf("unexpected rule classification: %+v", doc.Runs[0].Results)
	}
	raw, err := json.Marshal(doc)
	if err != nil || !json.Valid(raw) {
		t.Fatalf("invalid sarif json: %v", err)
	}
}

func TestFromDriftSARIF(t *testing.T) {
	doc := sarif.FromDrift("live.json", []drift.Change{{Action: "delete", Object: "cilium.io/CiliumNetworkPolicy/prod/rogue"}})
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 1 || doc.Runs[0].Results[0].RuleID != "AEGIS-DRIFT-001" {
		t.Fatalf("unexpected drift sarif: %+v", doc)
	}
	empty := sarif.FromDrift("live.json", nil)
	if len(empty.Runs[0].Results) != 0 || len(empty.Runs[0].Tool.Driver.Rules) != 0 {
		t.Fatalf("expected empty sarif run for clean drift: %+v", empty)
	}
}
