// Package sarif emits SARIF 2.1.0 documents for AegisMesh prover and drift outputs.
package sarif

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cuhawk/AegisMesh/internal/drift"
	"github.com/cuhawk/AegisMesh/internal/prover"
)

const (
	SchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	Version   = "2.1.0"
	ToolName  = "AegisMesh"
	ToolVer   = "1.1.0"
	ToolURI   = "https://github.com/cuhawk/AegisMesh"
)

type Document struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

type Driver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri"`
	Rules          []Rule `json:"rules"`
}

type Rule struct {
	ID                   string             `json:"id"`
	Name                 string             `json:"name"`
	ShortDescription     Message            `json:"shortDescription"`
	DefaultConfiguration RuleConfiguration  `json:"defaultConfiguration"`
	Properties           map[string]any     `json:"properties,omitempty"`
}

type RuleConfiguration struct {
	Level string `json:"level"`
}

type Result struct {
	RuleID     string         `json:"ruleId"`
	Level      string         `json:"level"`
	Message    Message        `json:"message"`
	Locations  []Location     `json:"locations"`
	Properties map[string]any `json:"properties,omitempty"`
}

type Message struct {
	Text string `json:"text"`
}

type Location struct {
	PhysicalLocation PhysicalLocation  `json:"physicalLocation"`
	LogicalLocations []LogicalLocation `json:"logicalLocations,omitempty"`
}

type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
}

type ArtifactLocation struct {
	URI string `json:"uri"`
}

type LogicalLocation struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type ruleSpec struct {
	id       string
	name     string
	severity string
	desc     string
}

func classifyFinding(property string) ruleSpec {
	p := strings.ToLower(property)
	switch {
	case strings.Contains(p, "lethal trifecta"):
		return ruleSpec{"AEGIS-001", "LethalTrifectaExposure", "9.8", "Untrusted workload can reach both sensitive data and unauthorized egress."}
	case strings.Contains(p, "metadata"):
		return ruleSpec{"AEGIS-002", "MetadataSSRFExposure", "9.6", "Ingress or untrusted workload can reach cloud instance metadata endpoints."}
	case strings.Contains(p, "cross-tenant") || strings.Contains(p, "cross-domain"):
		return ruleSpec{"AEGIS-003", "CrossTenantOrDomainViolation", "9.1", "Workload reachability violates tenant or federated trust-domain boundaries."}
	case strings.Contains(p, "deputy") || strings.Contains(p, "tool"):
		return ruleSpec{"AEGIS-004", "ConfusedDeputyToolEscalation", "9.0", "Workload reaches a scoped tool or deputy capability without direct authorization."}
	case strings.Contains(p, "mcp"):
		return ruleSpec{"AEGIS-005", "MCPGatewayIsolationViolation", "9.1", "MCP agent boundary violates gateway mediation, admission, or method/path constraints."}
	case strings.Contains(p, "fileguard"):
		return ruleSpec{"AEGIS-006", "RuntimeFileGuardViolation", "8.8", "Workload Tetragon eBPF credential-file guard is invalid or incomplete."}
	case strings.Contains(p, "neverreach"):
		return ruleSpec{"AEGIS-007", "NeverReachInvariantViolation", "8.6", "Shortest capability graph path violates an explicit neverReach constraint."}
	case strings.Contains(p, "admission") || strings.Contains(p, "registry"):
		return ruleSpec{"AEGIS-008", "AdmissionPolicyViolation", "8.4", "Workload admission policy omits required image registry or PodSecurity invariants."}
	case strings.Contains(p, "gcp") || strings.Contains(p, "perimeter"):
		return ruleSpec{"AEGIS-009", "CloudPerimeterViolation", "8.5", "Cloud IAM or VPC Service Controls perimeter configuration is unsafe."}
	default:
		return ruleSpec{"AEGIS-010", "PolicyInvariantViolation", "8.0", "Declarative intent violates AegisMesh static security invariants."}
	}
}

func normalizeURI(p string) string {
	if p == "" {
		return "intent.json"
	}
	return filepath.ToSlash(filepath.Clean(p))
}

// FromFindings converts prover findings into a deterministic SARIF 2.1.0 document.
func FromFindings(intentPath string, findings []prover.Finding) Document {
	uri := normalizeURI(intentPath)
	rulesByID := make(map[string]Rule)
	results := make([]Result, 0, len(findings))
	for _, f := range findings {
		spec := classifyFinding(f.Property)
		if _, ok := rulesByID[spec.id]; !ok {
			rulesByID[spec.id] = Rule{
				ID:                   spec.id,
				Name:                 spec.name,
				ShortDescription:     Message{Text: spec.desc},
				DefaultConfiguration: RuleConfiguration{Level: "error"},
				Properties: map[string]any{
					"security-severity": spec.severity,
					"tags":              []string{"security", "aegismesh", "policy-as-code"},
				},
			}
		}
		var logical []LogicalLocation
		if len(f.Witness) > 0 {
			logical = []LogicalLocation{{Name: f.Witness[0], Kind: "workload"}}
		}
		results = append(results, Result{
			RuleID:  spec.id,
			Level:   "error",
			Message: Message{Text: f.String()},
			Locations: []Location{{
				PhysicalLocation: PhysicalLocation{ArtifactLocation: ArtifactLocation{URI: uri}},
				LogicalLocations: logical,
			}},
			Properties: map[string]any{
				"property": f.Property,
				"witness":  f.Witness,
			},
		})
	}
	ruleIDs := make([]string, 0, len(rulesByID))
	for id := range rulesByID {
		ruleIDs = append(ruleIDs, id)
	}
	slices.Sort(ruleIDs)
	rules := make([]Rule, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		rules = append(rules, rulesByID[id])
	}
	return Document{
		Schema:  SchemaURI,
		Version: Version,
		Runs: []Run{{
			Tool: Tool{Driver: Driver{
				Name: ToolName, Version: ToolVer, InformationURI: ToolURI, Rules: rules,
			}},
			Results: results,
		}},
	}
}

// FromDrift converts Kubernetes policy drift changes into a SARIF 2.1.0 document.
func FromDrift(livePath string, changes []drift.Change) Document {
	uri := normalizeURI(livePath)
	rules := []Rule{}
	results := make([]Result, 0, len(changes))
	if len(changes) > 0 {
		rules = append(rules, Rule{
			ID:                   "AEGIS-DRIFT-001",
			Name:                 "LivePolicyDrift",
			ShortDescription:     Message{Text: "Live cluster policy deviates from compiled AegisMesh intent."},
			DefaultConfiguration: RuleConfiguration{Level: "error"},
			Properties: map[string]any{
				"security-severity": "7.8",
				"tags":              []string{"security", "aegismesh", "drift"},
			},
		})
	}
	for _, ch := range changes {
		results = append(results, Result{
			RuleID:  "AEGIS-DRIFT-001",
			Level:   "error",
			Message: Message{Text: fmt.Sprintf("Policy drift (%s): %s", ch.Action, ch.Object)},
			Locations: []Location{{
				PhysicalLocation: PhysicalLocation{ArtifactLocation: ArtifactLocation{URI: uri}},
				LogicalLocations: []LogicalLocation{{Name: ch.Object, Kind: "kubernetes-resource"}},
			}},
			Properties: map[string]any{"action": ch.Action, "object": ch.Object},
		})
	}
	return Document{
		Schema:  SchemaURI,
		Version: Version,
		Runs: []Run{{
			Tool: Tool{Driver: Driver{
				Name: ToolName, Version: ToolVer, InformationURI: ToolURI, Rules: rules,
			}},
			Results: results,
		}},
	}
}
