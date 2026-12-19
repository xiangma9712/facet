package breaking

import (
	"fmt"
	"strings"

	"github.com/xiangma9712/facet/cmd/facet/internal/compiler"
)

// Change describes a backwards-incompatible change between two CompiledSurface versions.
type Change struct {
	Rule    string
	Target  string
	Message string
}

func (c Change) String() string {
	return fmt.Sprintf("[%s] %s: %s", c.Rule, c.Target, c.Message)
}

// FormatMarkdown renders breaking-change results as PR-comment-friendly Markdown.
func FormatMarkdown(surface string, changes []Change) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Facet Breaking Changes (`%s`)\n\n", surface)
	if len(changes) == 0 {
		b.WriteString("No breaking changes detected.\n")
		return b.String()
	}
	b.WriteString("| Rule | Target | Message |\n|---|---|---|\n")
	for _, ch := range changes {
		fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", ch.Rule, ch.Target, ch.Message)
	}
	return b.String()
}

// Check compares an older (prev) CompiledSurface against a newer (curr) CompiledSurface
// and returns all backwards-incompatible surface contract changes.
func Check(prev, curr *compiler.CompiledSurface) []Change {
	var changes []Change

	if prev.Spec.Transport.Type != curr.Spec.Transport.Type {
		changes = append(changes, Change{
			Rule:    "TRANSPORT_CHANGED",
			Target:  prev.Spec.Surface,
			Message: fmt.Sprintf("transport changed from %q to %q", prev.Spec.Transport.Type, curr.Spec.Transport.Type),
		})
	}

	// 1. Check Named Views for removed fields or changed field types.
	for vname, prevView := range prev.Views {
		currView, ok := curr.Views[vname]
		if !ok {
			changes = append(changes, Change{
				Rule:    "VIEW_REMOVED",
				Target:  "view." + vname,
				Message: fmt.Sprintf("view %q was removed", vname),
			})
			continue
		}
		currFields := map[string]string{}
		for _, f := range currView.Fields {
			currFields[f.OutputName] = f.GoType
		}
		for _, pf := range prevView.Fields {
			ct, ok := currFields[pf.OutputName]
			if !ok {
				changes = append(changes, Change{
					Rule:    "VIEW_FIELD_REMOVED",
					Target:  fmt.Sprintf("view.%s.%s", vname, pf.OutputName),
					Message: fmt.Sprintf("field %q removed from view %q", pf.OutputName, vname),
				})
			} else if ct != pf.GoType {
				changes = append(changes, Change{
					Rule:    "VIEW_FIELD_TYPE_CHANGED",
					Target:  fmt.Sprintf("view.%s.%s", vname, pf.OutputName),
					Message: fmt.Sprintf("field type changed from %s to %s", pf.GoType, ct),
				})
			}
		}
	}

	// 2. Check Operations.
	currOps := map[string]*compiler.CompiledOperation{}
	for _, op := range curr.Operations {
		currOps[op.Spec.Name] = op
	}

	for _, prevOp := range prev.Operations {
		name := prevOp.Spec.Name
		currOp, ok := currOps[name]
		if !ok {
			changes = append(changes, Change{
				Rule:    "OPERATION_REMOVED",
				Target:  "operation." + name,
				Message: fmt.Sprintf("operation %q was removed", name),
			})
			continue
		}

		// HTTP route/method stability.
		if prevOp.Spec.HTTP != nil && currOp.Spec.HTTP != nil {
			if !strings.EqualFold(prevOp.Spec.HTTP.Method, currOp.Spec.HTTP.Method) || prevOp.Spec.HTTP.Path != currOp.Spec.HTTP.Path {
				changes = append(changes, Change{
					Rule:    "HTTP_ROUTE_CHANGED",
					Target:  "operation." + name,
					Message: fmt.Sprintf("route changed from %s %s to %s %s", prevOp.Spec.HTTP.Method, prevOp.Spec.HTTP.Path, currOp.Spec.HTTP.Method, currOp.Spec.HTTP.Path),
				})
			}
		}

		// Auth mode tightening (e.g. public -> required breaks unauthenticated callers).
		if authRank(currOp.AuthMode) > authRank(prevOp.AuthMode) {
			changes = append(changes, Change{
				Rule:    "AUTH_STRICTER",
				Target:  "operation." + name,
				Message: fmt.Sprintf("auth mode tightened from %q to %q", prevOp.AuthMode, currOp.AuthMode),
			})
		}

		// Inputs: changing existing input type or adding a new required input is breaking.
		prevInputs := map[string]string{}
		for _, in := range prevOp.Inputs {
			prevInputs[in.Name] = in.SpecType
		}
		currInputs := map[string]string{}
		for _, in := range currOp.Inputs {
			currInputs[in.Name] = in.SpecType
			if pt, existed := prevInputs[in.Name]; !existed {
				changes = append(changes, Change{
					Rule:    "INPUT_FIELD_ADDED",
					Target:  fmt.Sprintf("operation.%s.input.%s", name, in.Name),
					Message: fmt.Sprintf("new input field %q (%s) breaks existing callers/MCP schemas", in.Name, in.SpecType),
				})
			} else if pt != in.SpecType {
				changes = append(changes, Change{
					Rule:    "INPUT_TYPE_CHANGED",
					Target:  fmt.Sprintf("operation.%s.input.%s", name, in.Name),
					Message: fmt.Sprintf("input type changed from %s to %s", pt, in.SpecType),
				})
			}
		}

		// Outputs: removing or changing type of any existing output field is breaking.
		currOutputs := map[string]*compiler.CompiledOutputField{}
		for _, out := range currOp.Output {
			currOutputs[out.Name] = out
		}
		for _, po := range prevOp.Output {
			co, ok := currOutputs[po.Name]
			if !ok {
				changes = append(changes, Change{
					Rule:    "OUTPUT_FIELD_REMOVED",
					Target:  fmt.Sprintf("operation.%s.output.%s", name, po.Name),
					Message: fmt.Sprintf("output field %q was removed", po.Name),
				})
			} else if co.GoType != po.GoType {
				changes = append(changes, Change{
					Rule:    "OUTPUT_TYPE_CHANGED",
					Target:  fmt.Sprintf("operation.%s.output.%s", name, po.Name),
					Message: fmt.Sprintf("output type changed from %s to %s", po.GoType, co.GoType),
				})
			}
		}
	}

	return changes
}

func authRank(mode string) int {
	switch mode {
	case "public":
		return 0
	case "optional":
		return 1
	default:
		return 2
	}
}
