package audit

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/xiangma9712/facet/cmd/facet/internal/compiler"
	authzv1 "github.com/xiangma9712/facet/gen/proto/facet/authz/v1"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// Finding describes a static governance, authz-coverage, or data-lineage finding.
type Finding struct {
	Severity string `json:"severity"` // "error" or "warning"
	Code     string `json:"code"`
	Target   string `json:"target"`
	Message  string `json:"message"`
}

// RPCCoverageEntry records whether a Core RPC declares (facet.authz.v1.rule).
type RPCCoverageEntry struct {
	Service       string `json:"service"`
	Method        string `json:"method"`
	HasRule       bool   `json:"has_rule"`
	Scope         string `json:"scope,omitempty"`
	ResourceCheck string `json:"resource_check,omitempty"`
	AIAgentPolicy string `json:"ai_agent_policy,omitempty"`
	Public        bool   `json:"public,omitempty"`
}

// FieldExposureEntry records one Core proto field projected by a surface operation.
type FieldExposureEntry struct {
	Field       string `json:"field"`
	Sensitivity string `json:"sensitivity"`
	Surface     string `json:"surface"`
	Operation   string `json:"operation"`
	OutputField string `json:"output_field"`
	ViaView     string `json:"via_view,omitempty"`
	Guarded     bool   `json:"guarded"`
	AuthMode    string `json:"auth_mode"`
}

// ExposureDiff captures Data Lineage changes between a baseline and candidate audit Report.
type ExposureDiff struct {
	Added        []FieldExposureEntry `json:"added,omitempty"`
	Removed      []FieldExposureEntry `json:"removed,omitempty"`
	GuardRemoved []FieldExposureEntry `json:"guard_removed,omitempty"`
	NewPII       []FieldExposureEntry `json:"new_pii,omitempty"`
}

// IsEmpty reports whether there are no exposure changes between baseline and candidate.
func (d *ExposureDiff) IsEmpty() bool {
	return d == nil || (len(d.Added) == 0 && len(d.Removed) == 0 && len(d.GuardRemoved) == 0)
}

// Options configures static audit scanning.
type Options struct {
	// ExcludePackages lists additional protobuf package prefixes to skip during RPC coverage
	// and sensitive-field scanning (google.protobuf, facet.authz., grpc.health., and grpc.reflection.
	// are always excluded).
	ExcludePackages []string
}

// Report aggregates Core RPC authz coverage, surface data lineage, static findings, and optional PR diff.
type Report struct {
	RPCCoverage    []RPCCoverageEntry   `json:"rpc_coverage"`
	FieldExposures []FieldExposureEntry `json:"field_exposures"`
	Findings       []Finding            `json:"findings"`
	Diff           *ExposureDiff        `json:"diff,omitempty"`
}

// HasErrors reports whether any finding has severity "error".
func (r *Report) HasErrors() bool {
	for _, f := range r.Findings {
		if f.Severity == "error" {
			return true
		}
	}
	return false
}

// HasWarnings reports whether any finding has severity "warning".
func (r *Report) HasWarnings() bool {
	for _, f := range r.Findings {
		if f.Severity == "warning" {
			return true
		}
	}
	return false
}

var defaultExcludedPackages = []string{
	"google.protobuf",
	"facet.authz.",
	"grpc.health.",
	"grpc.reflection.",
}

func isExcludedPackage(pkg string, extra []string) bool {
	for _, p := range defaultExcludedPackages {
		if strings.HasPrefix(pkg, p) {
			return true
		}
	}
	for _, p := range extra {
		if p != "" && strings.HasPrefix(pkg, p) {
			return true
		}
	}
	return false
}

// Analyze inspects Core protobuf descriptors and compiled surfaces with default options.
func Analyze(files *protoregistry.Files, surfaces []*compiler.CompiledSurface) *Report {
	return AnalyzeWithOptions(files, surfaces, Options{})
}

// AnalyzeWithOptions inspects Core protobuf descriptors and compiled surfaces to produce
// an authz-coverage and leaf-field data-lineage report.
func AnalyzeWithOptions(files *protoregistry.Files, surfaces []*compiler.CompiledSurface, opts Options) *Report {
	rep := &Report{}

	// 1. Scan Core RPC authz coverage and detect unannotated sensitive-looking message fields.
	scannedMsgs := map[protoreflect.FullName]struct{}{}
	files.RangeFiles(func(fd protoreflect.FileDescriptor) bool {
		if isExcludedPackage(string(fd.Package()), opts.ExcludePackages) {
			return true
		}
		svcs := fd.Services()
		for i := range svcs.Len() {
			sd := svcs.Get(i)
			methods := sd.Methods()
			for j := range methods.Len() {
				md := methods.Get(j)
				entry := RPCCoverageEntry{
					Service: string(sd.FullName()),
					Method:  string(md.Name()),
				}
				rule, err := compiler.ExtractAuthzRule(md)
				if err != nil {
					rep.Findings = append(rep.Findings, Finding{
						Severity: "error",
						Code:     "invalid_authz_rule",
						Target:   string(md.FullName()),
						Message:  err.Error(),
					})
				} else if rule == nil {
					rep.Findings = append(rep.Findings, Finding{
						Severity: "error",
						Code:     "missing_authz_rule",
						Target:   string(md.FullName()),
						Message:  "Core RPC has no (facet.authz.v1.rule) option (default-deny will reject calls)",
					})
				} else {
					entry.HasRule = true
					entry.Scope = rule.GetScope()
					entry.ResourceCheck = rule.GetResourceCheck().String()
					entry.AIAgentPolicy = rule.GetAiAgentPolicy().String()
					entry.Public = rule.GetPublic()
				}
				rep.RPCCoverage = append(rep.RPCCoverage, entry)
			}
		}

		msgs := fd.Messages()
		for i := range msgs.Len() {
			collectMessageSensitiveWarnings(msgs.Get(i), scannedMsgs, rep)
		}
		return true
	})

	// 2. Build noise-free leaf Data Lineage Matrix across all compiled surfaces.
	for _, cs := range surfaces {
		for _, op := range cs.Operations {
			for _, out := range op.Output {
				if cs.Spec.Surface == "mcp" && out.IsViewList && out.MaxItems <= 0 {
					rep.Findings = append(rep.Findings, Finding{
						Severity: "warning",
						Code:     "mcp_unbounded_list",
						Target:   fmt.Sprintf("%s.%s.%s", cs.Spec.Surface, op.Spec.Name, out.Name),
						Message:  "MCP repeated view output has no max_items cap (risk of unbounded LLM context usage)",
					})
				}

				for _, fd := range compiler.ExtractOutputLeafFieldRefs(cs.Views, op, out) {
					sens, _ := compiler.ExtractFieldSensitivity(fd)
					guarded := out.WhenExpr != nil
					rep.FieldExposures = append(rep.FieldExposures, FieldExposureEntry{
						Field:       string(fd.FullName()),
						Sensitivity: shortSensitivity(sens),
						Surface:     cs.Spec.Surface,
						Operation:   op.Spec.Name,
						OutputField: out.Name,
						ViaView:     out.ViewName,
						Guarded:     guarded,
						AuthMode:    op.AuthMode,
					})
					if sens == authzv1.FieldSensitivity_FIELD_SENSITIVITY_PII && cs.Spec.Surface != "internal" && !guarded {
						rep.Findings = append(rep.Findings, Finding{
							Severity: "warning",
							Code:     "unguarded_pii",
							Target:   fmt.Sprintf("%s.%s.%s", cs.Spec.Surface, op.Spec.Name, out.Name),
							Message:  fmt.Sprintf("PII field %s is exposed on surface %q without a when: guard", fd.FullName(), cs.Spec.Surface),
						})
					}
				}
			}
		}
	}

	sort.Slice(rep.RPCCoverage, func(i, j int) bool {
		if rep.RPCCoverage[i].Service != rep.RPCCoverage[j].Service {
			return rep.RPCCoverage[i].Service < rep.RPCCoverage[j].Service
		}
		return rep.RPCCoverage[i].Method < rep.RPCCoverage[j].Method
	})
	sortExposures(rep.FieldExposures)
	sort.Slice(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if a.Severity != b.Severity {
			return a.Severity < b.Severity
		}
		if a.Code != b.Code {
			return a.Code < b.Code
		}
		return a.Target < b.Target
	})

	return rep
}

type exposureKey struct {
	field, surface, operation, outputField string
}

func keyOf(e FieldExposureEntry) exposureKey {
	return exposureKey{
		field:       e.Field,
		surface:     e.Surface,
		operation:   e.Operation,
		outputField: e.OutputField,
	}
}

// Diff compares a baseline Report against a current Report and returns newly exposed fields,
// removed exposures, guard regressions (when: removed), and newly exposed/unguarded PII fields.
func Diff(baseline, current *Report) *ExposureDiff {
	baseMap := make(map[exposureKey]FieldExposureEntry, len(baseline.FieldExposures))
	for _, e := range baseline.FieldExposures {
		baseMap[keyOf(e)] = e
	}
	currMap := make(map[exposureKey]FieldExposureEntry, len(current.FieldExposures))
	for _, e := range current.FieldExposures {
		currMap[keyOf(e)] = e
	}

	d := &ExposureDiff{}
	for k, ce := range currMap {
		be, existed := baseMap[k]
		if !existed {
			d.Added = append(d.Added, ce)
			if ce.Sensitivity == "PII" {
				d.NewPII = append(d.NewPII, ce)
			}
			continue
		}
		if be.Guarded && !ce.Guarded {
			d.GuardRemoved = append(d.GuardRemoved, ce)
			if ce.Sensitivity == "PII" {
				d.NewPII = append(d.NewPII, ce)
			}
		}
	}
	for k, be := range baseMap {
		if _, exists := currMap[k]; !exists {
			d.Removed = append(d.Removed, be)
		}
	}

	sortExposures(d.Added)
	sortExposures(d.Removed)
	sortExposures(d.GuardRemoved)
	sortExposures(d.NewPII)
	return d
}

func sortExposures(entries []FieldExposureEntry) {
	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if a.Field != b.Field {
			return a.Field < b.Field
		}
		if a.Surface != b.Surface {
			return a.Surface < b.Surface
		}
		if a.Operation != b.Operation {
			return a.Operation < b.Operation
		}
		return a.OutputField < b.OutputField
	})
}

var sensitiveFieldTokens = []string{"ssn", "secret", "password", "token", "internal_", "private_key"}

func collectMessageSensitiveWarnings(md protoreflect.MessageDescriptor, seen map[protoreflect.FullName]struct{}, rep *Report) {
	if _, ok := seen[md.FullName()]; ok {
		return
	}
	seen[md.FullName()] = struct{}{}

	fields := md.Fields()
	for i := range fields.Len() {
		fd := fields.Get(i)
		sens, err := compiler.ExtractFieldSensitivity(fd)
		if err != nil {
			continue
		}
		if sens == authzv1.FieldSensitivity_FIELD_SENSITIVITY_UNSPECIFIED {
			lower := strings.ToLower(string(fd.Name()))
			for _, tok := range sensitiveFieldTokens {
				if strings.Contains(lower, tok) {
					rep.Findings = append(rep.Findings, Finding{
						Severity: "warning",
						Code:     "unannotated_sensitive_field",
						Target:   string(fd.FullName()),
						Message:  fmt.Sprintf("field name matches sensitive pattern %q but has no (facet.authz.v1.sensitivity) annotation", tok),
					})
					break
				}
			}
		}
	}

	nested := md.Messages()
	for i := range nested.Len() {
		collectMessageSensitiveWarnings(nested.Get(i), seen, rep)
	}
}

func shortSensitivity(s authzv1.FieldSensitivity) string {
	switch s {
	case authzv1.FieldSensitivity_FIELD_SENSITIVITY_PUBLIC:
		return "PUBLIC"
	case authzv1.FieldSensitivity_FIELD_SENSITIVITY_INTERNAL:
		return "INTERNAL"
	case authzv1.FieldSensitivity_FIELD_SENSITIVITY_PII:
		return "PII"
	case authzv1.FieldSensitivity_FIELD_SENSITIVITY_SECRET:
		return "SECRET"
	default:
		return "UNSPECIFIED"
	}
}

// FormatText renders a concise human-readable audit report.
func (r *Report) FormatText() string {
	var b strings.Builder
	covered := 0
	for _, rc := range r.RPCCoverage {
		if rc.HasRule {
			covered++
		}
	}
	fmt.Fprintf(&b, "Facet Audit Report\n")
	fmt.Fprintf(&b, "  Core RPC Authz Coverage: %d/%d\n", covered, len(r.RPCCoverage))
	fmt.Fprintf(&b, "  Field Exposures Tracked: %d\n", len(r.FieldExposures))
	fmt.Fprintf(&b, "  Findings: %d\n", len(r.Findings))

	if len(r.FieldExposures) > 0 {
		b.WriteString("\nData Lineage (Exposed Leaf Fields):\n")
		for _, fe := range r.FieldExposures {
			via := ""
			if fe.ViaView != "" {
				via = " via " + fe.ViaView
			}
			guard := ""
			if fe.Guarded {
				guard = " [guarded]"
			}
			fmt.Fprintf(&b, "  - %-48s [%-11s] -> %s.%s.%s%s%s\n",
				fe.Field, fe.Sensitivity, fe.Surface, fe.Operation, fe.OutputField, via, guard)
		}
	}

	if r.Diff != nil {
		b.WriteString("\nExposure Diff vs Baseline:\n")
		if r.Diff.IsEmpty() {
			b.WriteString("  No exposure changes.\n")
		} else {
			for _, fe := range r.Diff.Added {
				fmt.Fprintf(&b, "  [+] %s [%s] -> %s.%s.%s\n", fe.Field, fe.Sensitivity, fe.Surface, fe.Operation, fe.OutputField)
			}
			for _, fe := range r.Diff.GuardRemoved {
				fmt.Fprintf(&b, "  [!] GUARD REMOVED: %s [%s] -> %s.%s.%s\n", fe.Field, fe.Sensitivity, fe.Surface, fe.Operation, fe.OutputField)
			}
			for _, fe := range r.Diff.Removed {
				fmt.Fprintf(&b, "  [-] %s [%s] -> %s.%s.%s\n", fe.Field, fe.Sensitivity, fe.Surface, fe.Operation, fe.OutputField)
			}
		}
	}

	if len(r.Findings) > 0 {
		b.WriteString("\nFindings:\n")
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "  [%s] %s (%s): %s\n", strings.ToUpper(f.Severity), f.Code, f.Target, f.Message)
		}
	} else {
		b.WriteString("\nOK: no governance findings.\n")
	}
	return b.String()
}

// FormatMarkdown renders a PR-comment-friendly Markdown audit report.
func (r *Report) FormatMarkdown() string {
	var b strings.Builder
	covered := 0
	for _, rc := range r.RPCCoverage {
		if rc.HasRule {
			covered++
		}
	}
	b.WriteString("## Facet Audit Report\n\n")
	fmt.Fprintf(&b, "- **Core RPC Authz Coverage:** `%d/%d`\n", covered, len(r.RPCCoverage))
	fmt.Fprintf(&b, "- **Field Exposures Tracked:** `%d`\n", len(r.FieldExposures))
	fmt.Fprintf(&b, "- **Findings:** `%d`\n\n", len(r.Findings))

	if r.Diff != nil {
		b.WriteString("### Exposure Diff vs Baseline\n\n")
		if r.Diff.IsEmpty() {
			b.WriteString("No exposure changes detected.\n\n")
		} else {
			if len(r.Diff.NewPII) > 0 {
				fmt.Fprintf(&b, "> **Attention:** `%d` newly exposed or unguarded PII field(s).\n\n", len(r.Diff.NewPII))
			}
			b.WriteString("| Change | Core Field | Sensitivity | Surface | Operation | Output | Guarded |\n")
			b.WriteString("|---|---|---|---|---|---|---|\n")
			writeRow := func(kind string, fe FieldExposureEntry) {
				guarded := "no"
				if fe.Guarded {
					guarded = "yes"
				}
				fmt.Fprintf(&b, "| %s | `%s` | `%s` | `%s` | `%s` | `%s` | %s |\n",
					kind, fe.Field, fe.Sensitivity, fe.Surface, fe.Operation, fe.OutputField, guarded)
			}
			for _, fe := range r.Diff.Added {
				writeRow("Added", fe)
			}
			for _, fe := range r.Diff.GuardRemoved {
				writeRow("Guard Removed", fe)
			}
			for _, fe := range r.Diff.Removed {
				writeRow("Removed", fe)
			}
			b.WriteString("\n")
		}
	}

	b.WriteString("### Core RPC Authz Coverage\n\n")
	b.WriteString("| Service | Method | Rule | Scope | Resource Check | AI Policy |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	for _, rc := range r.RPCCoverage {
		ruleMark := "MISSING"
		if rc.HasRule {
			ruleMark = "OK"
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | %s | `%s` | `%s` | `%s` |\n",
			rc.Service, rc.Method, ruleMark, rc.Scope, rc.ResourceCheck, rc.AIAgentPolicy)
	}

	if len(r.FieldExposures) > 0 {
		b.WriteString("\n### Data Lineage (Exposed Leaf Fields)\n\n")
		b.WriteString("| Core Field | Sensitivity | Surface | Operation | Output | View | Guarded |\n")
		b.WriteString("|---|---|---|---|---|---|---|\n")
		for _, fe := range r.FieldExposures {
			guarded := "no"
			if fe.Guarded {
				guarded = "yes"
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | `%s` | `%s` | `%s` | %s |\n",
				fe.Field, fe.Sensitivity, fe.Surface, fe.Operation, fe.OutputField, fe.ViaView, guarded)
		}
	}

	b.WriteString("\n### Findings\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("No findings.\n")
	} else {
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "- **[%s]** `%s` (`%s`): %s\n", strings.ToUpper(f.Severity), f.Code, f.Target, f.Message)
		}
	}
	return b.String()
}

// FormatJSON renders the audit report as indented JSON.
func (r *Report) FormatJSON() ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}
