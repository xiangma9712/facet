package codegen

import (
	"bytes"
	"fmt"
	"go/format"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	celast "cel.dev/cel-go/common/ast"
	"github.com/xiangma9712/facet/cmd/facet/internal/compiler"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// ClientTarget selects which client/runtime dependency profile generated Go code uses.
type ClientTarget string

const (
	// ClientConnect emits BFF code wired to connectrpc.com/connect and Facet's pkg/auth + pkg/runtime (default).
	ClientConnect ClientTarget = "connect"
	// ClientMinimal emits zero-lock-in Go code with NO dependency on facet/pkg/* or connectrpc.com/connect.
	// It generates pure Go client interfaces, local ValidationError/StepObserver types, stdlib HTTP routing,
	// or MCPToolDef definitions ready for standard google.golang.org/grpc or official MCP SDKs.
	ClientMinimal ClientTarget = "minimal"
)

// GoGenOptions configures Go BFF code generation.
type GoGenOptions struct {
	Client ClientTarget
}

// GenerateGo renders a reflection-free, idiomatic Go BFF package using the default Connect target.
func GenerateGo(cs *compiler.CompiledSurface) ([]byte, error) {
	return GenerateGoWithOptions(cs, GoGenOptions{Client: ClientConnect})
}

// GenerateGoWithOptions renders a reflection-free Go BFF package for the selected ClientTarget.
func GenerateGoWithOptions(cs *compiler.CompiledSurface, opts GoGenOptions) ([]byte, error) {
	if opts.Client == "" {
		opts.Client = ClientConnect
	}
	if opts.Client != ClientConnect && opts.Client != ClientMinimal {
		return nil, fmt.Errorf("unsupported client target %q (expected %q or %q)", opts.Client, ClientConnect, ClientMinimal)
	}
	minimal := opts.Client == ClientMinimal

	var body bytes.Buffer
	usesErrors := cs.HasCustom
	usesTime := minimal // minimal StepEvent includes time.Duration
	usesErrgroup := false
	usesCapabilities := false
	usesAuth := false
	usesJSON := false
	usesHTTP := false
	usesConnect := false
	usesRuntime := !minimal // minimal target emits local StepObserver & ValidationError types
	usesRegexp := false
	usesFmt := false
	usesSlices := false
	usesStrconv := false
	usesHasScope := false
	usesIsAuth := false

	for _, op := range cs.Operations {
		for _, in := range op.Inputs {
			if in.Pattern != "" {
				usesRegexp = true
			}
			if in.Min != nil || in.Max != nil || in.MinLength != nil || in.MaxLength != nil {
				usesFmt = true
			}
			if len(in.Enum) > 0 {
				usesSlices = true
			}
			if minimal && cs.Spec.Transport.Type == "http" && (in.GoType == "int64" || in.GoType == "bool" || in.GoType == "float64") {
				usesStrconv = true
			}
		}
		if op.IsCustom {
			continue
		}
		for _, w := range op.Waves {
			if len(w) > 1 {
				usesErrgroup = true
			}
			for _, st := range w {
				usesTime = true
				if st.Kind == compiler.StepKindRPC && !minimal {
					usesConnect = true
				}
				if st.Kind == compiler.StepKindCapabilities {
					usesCapabilities = true
					if !minimal {
						usesConnect = true
					}
				}
			}
		}
		for _, out := range op.Output {
			if out.WhenExpr != nil {
				if minimal {
					hs, ia := detectAuthChecks(out.WhenExpr.AST.NativeRep().Expr())
					if hs {
						usesHasScope = true
					}
					if ia {
						usesIsAuth = true
					}
				} else {
					usesAuth = true
				}
			}
		}
	}

	switch cs.Spec.Transport.Type {
	case "http":
		usesHTTP = true
		usesJSON = true
		if minimal {
			usesErrors = true
		} else {
			usesAuth = true
		}
	case "mcp":
		usesJSON = true
		if !minimal {
			usesAuth = true
		}
	}

	// Collect proto & connect imports.
	protoImports := map[string]string{}   // alias -> importPath
	connectImports := map[string]string{} // alias -> importPath
	for _, svc := range cs.Services {
		protoImports[svc.GoPackageAlias] = svc.GoImportPath
		if !minimal {
			connectImports[svc.ConnectAlias] = svc.ConnectPkgPath
		}
	}
	for _, v := range cs.Views {
		protoImports[v.GoPkgAlias] = v.GoImportPath
	}
	if usesCapabilities {
		protoImports["authzv1"] = "github.com/xiangma9712/facet/gen/proto/facet/authz/v1"
		if !minimal {
			connectImports["authzv1connect"] = "github.com/xiangma9712/facet/gen/proto/facet/authz/v1/authzv1connect"
		}
	}

	// In minimal mode, emit ultra-thin local contract types (zero facet/pkg/* dependency).
	if minimal {
		emitMinimalTypes(&body, cs, usesHTTP, usesCapabilities)
	}

	// ScopeCeiling function (single source of truth for Token Exchange wiring).
	fmt.Fprintf(&body, "// ScopeCeiling returns the compile-time enforced maximum scopes for the %q surface.\n", cs.Spec.Surface)
	fmt.Fprintf(&body, "func ScopeCeiling() []string {\n\treturn []string{")
	for i, s := range cs.Spec.Auth.ScopeCeiling {
		if i > 0 {
			body.WriteString(", ")
		}
		body.WriteString(strconv.Quote(s))
	}
	body.WriteString("}\n}\n\n")

	// Clients struct (separate-process gRPC clients only; never holds direct Core DB/Policy deps!).
	if minimal {
		emitMinimalClientInterfaces(&body, cs, usesCapabilities)
	}
	body.WriteString("// Clients holds typed gRPC/Connect clients for the Core services invoked by this surface.\n")
	body.WriteString("type Clients struct {\n")
	for _, svc := range cs.Services {
		if minimal {
			fmt.Fprintf(&body, "\t%s %sClient\n", svc.ServiceName, svc.ServiceName)
		} else {
			fmt.Fprintf(&body, "\t%s %s.%sClient\n", svc.ServiceName, svc.ConnectAlias, svc.ServiceName)
		}
	}
	if usesCapabilities {
		if minimal {
			body.WriteString("\tCapabilityService CapabilityServiceClient\n")
		} else {
			body.WriteString("\tCapabilityService authzv1connect.CapabilityServiceClient\n")
		}
	}
	body.WriteString("}\n\n")

	// CustomHandlers Escape Hatch interface (emitted when any operation sets handler: custom).
	if cs.HasCustom {
		body.WriteString("// CustomHandlers is the Escape Hatch interface implemented by application Go code\n")
		body.WriteString("// for operations marked `handler: custom` in the Surface Spec.\n")
		body.WriteString("// Routing, Token Exchange, Confirmation verification, and JSON/MCP wiring remain handled by Facet.\n")
		body.WriteString("type CustomHandlers interface {\n")
		for _, op := range cs.Operations {
			if !op.IsCustom {
				continue
			}
			opPascal := goExported(op.Spec.Name)
			fmt.Fprintf(&body, "\t%s(ctx context.Context, clients Clients, in %sInput) (%sOutput, error)\n", opPascal, opPascal, opPascal)
		}
		body.WriteString("}\n\n")
	}

	// BFF struct & constructor.
	fmt.Fprintf(&body, "// BFF is the generated %q surface server.\n", cs.Spec.Surface)
	body.WriteString("type BFF struct {\n")
	body.WriteString("\tClients   Clients\n")
	if minimal {
		if usesHTTP {
			body.WriteString("\tAuthenticator RequestAuthenticator\n")
			body.WriteString("\tErrorWriter   ErrorWriter\n")
		}
		if usesHasScope {
			body.WriteString("\tHasScope func(ctx context.Context, scope string) bool\n")
		}
		if usesIsAuth {
			body.WriteString("\tIsAuthenticated func(ctx context.Context) bool\n")
		}
		body.WriteString("\tObserver StepObserver\n")
	} else {
		body.WriteString("\tAdapter       auth.AuthAdapter\n")
		body.WriteString("\tExchanger     auth.TokenExchanger\n")
		body.WriteString("\tAuthenticator runtime.RequestAuthenticator\n")
		body.WriteString("\tObserver      runtime.StepObserver\n")
	}
	if cs.HasCustom {
		body.WriteString("\tCustom    CustomHandlers\n")
	}
	body.WriteString("}\n\n")

	if minimal {
		if cs.HasCustom {
			body.WriteString("func NewBFF(clients Clients, custom CustomHandlers) *BFF {\n")
			body.WriteString("\treturn &BFF{Clients: clients, Custom: custom}\n")
			body.WriteString("}\n\n")
		} else {
			body.WriteString("func NewBFF(clients Clients) *BFF {\n")
			body.WriteString("\treturn &BFF{Clients: clients}\n")
			body.WriteString("}\n\n")
		}
		if usesHTTP {
			body.WriteString("func (b *BFF) writeHTTPError(w http.ResponseWriter, r *http.Request, err error) {\n")
			body.WriteString("\tif b.ErrorWriter != nil {\n")
			body.WriteString("\t\tb.ErrorWriter(w, r, err)\n")
			body.WriteString("\t\treturn\n")
			body.WriteString("\t}\n")
			body.WriteString("\twriteError(w, r, err)\n")
			body.WriteString("}\n\n")
		}
	} else if cs.HasCustom {
		body.WriteString("func NewBFF(clients Clients, adapter auth.AuthAdapter, exchanger auth.TokenExchanger, custom CustomHandlers) *BFF {\n")
		body.WriteString("\treturn &BFF{Clients: clients, Adapter: adapter, Exchanger: exchanger, Custom: custom}\n")
		body.WriteString("}\n\n")
	} else {
		body.WriteString("func NewBFF(clients Clients, adapter auth.AuthAdapter, exchanger auth.TokenExchanger) *BFF {\n")
		body.WriteString("\treturn &BFF{Clients: clients, Adapter: adapter, Exchanger: exchanger}\n")
		body.WriteString("}\n\n")
	}

	// Emit Named Views + exported single & slice projection helpers.
	viewNames := make([]string, 0, len(cs.Views))
	for name := range cs.Views {
		viewNames = append(viewNames, name)
	}
	sort.Strings(viewNames)
	for _, vname := range viewNames {
		v := cs.Views[vname]
		fmt.Fprintf(&body, "type %s struct {\n", v.Name)
		for _, f := range v.Fields {
			fmt.Fprintf(&body, "\t%s %s `json:%q`\n", goExported(f.OutputName), f.GoType, f.OutputName)
		}
		body.WriteString("}\n\n")

		fmt.Fprintf(&body, "// Project%s maps a Core %s proto message into the whitelisted %s view.\n", v.Name, v.SourceMessage.Name(), v.Name)
		fmt.Fprintf(&body, "func Project%s(src *%s.%s) %s {\n", v.Name, v.GoPkgAlias, v.SourceMessage.Name(), v.Name)
		fmt.Fprintf(&body, "\tif src == nil {\n\t\treturn %s{}\n\t}\n", v.Name)
		fmt.Fprintf(&body, "\treturn %s{\n", v.Name)
		for _, f := range v.Fields {
			fmt.Fprintf(&body, "\t\t%s: src%s,\n", goExported(f.OutputName), getterChain(f.Path))
		}
		body.WriteString("\t}\n}\n\n")

		fmt.Fprintf(&body, "// Project%sList projects a slice of Core %s messages with optional maxItems capping.\n", v.Name, v.SourceMessage.Name())
		fmt.Fprintf(&body, "func Project%sList(items []*%s.%s, maxItems int) []%s {\n", v.Name, v.GoPkgAlias, v.SourceMessage.Name(), v.Name)
		fmt.Fprintf(&body, "\tn := len(items)\n\tif maxItems > 0 && n > maxItems {\n\t\tn = maxItems\n\t}\n")
		fmt.Fprintf(&body, "\tout := make([]%s, n)\n\tfor i := range n {\n\t\tout[i] = Project%s(items[i])\n\t}\n\treturn out\n}\n\n", v.Name, v.Name)
	}

	// Emit Operations.
	for _, op := range cs.Operations {
		opPascal := goExported(op.Spec.Name)

		// Input struct
		fmt.Fprintf(&body, "type %sInput struct {\n", opPascal)
		for _, in := range op.Inputs {
			fmt.Fprintf(&body, "\t%s %s `json:%q`\n", goExported(in.Name), in.GoType, in.Name)
		}
		body.WriteString("}\n\n")

		// Input validation method
		emitValidateMethod(&body, opPascal, op.Inputs, minimal)

		// Output struct
		fmt.Fprintf(&body, "type %sOutput struct {\n", opPascal)
		for _, out := range op.Output {
			fieldType := out.GoType
			jsonTag := out.Name
			if out.IsNullable {
				fieldType = "*" + fieldType
				jsonTag += ",omitempty"
			}
			fmt.Fprintf(&body, "\t%s %s `json:%q`\n", goExported(out.Name), fieldType, jsonTag)
		}
		body.WriteString("}\n\n")

		// Escape Hatch custom operation delegates cleanly to b.Custom.
		if op.IsCustom {
			fmt.Fprintf(&body, "// %s delegates to CustomHandlers.%s (Escape Hatch).\n", opPascal, opPascal)
			fmt.Fprintf(&body, "func (b *BFF) %s(ctx context.Context, in %sInput) (%sOutput, error) {\n", opPascal, opPascal, opPascal)
			fmt.Fprintf(&body, "\tif b.Custom == nil {\n\t\treturn %sOutput{}, errors.New(\"custom handler not configured for %s\")\n\t}\n", opPascal, op.Spec.Name)
			fmt.Fprintf(&body, "\treturn b.Custom.%s(ctx, b.Clients, in)\n}\n\n", opPascal)
			continue
		}

		// Compiled DAG execution method.
		fmt.Fprintf(&body, "// %s executes the compiled DAG for operation %q.\n", opPascal, op.Spec.Name)
		fmt.Fprintf(&body, "func (b *BFF) %s(ctx context.Context, in %sInput) (%sOutput, error) {\n", opPascal, opPascal, opPascal)
		needsPrincipal := false
		for _, out := range op.Output {
			if out.WhenExpr != nil {
				needsPrincipal = true
			}
		}
		if needsPrincipal && !minimal {
			body.WriteString("\tprincipal, _ := auth.PrincipalFromContext(ctx)\n")
		}

		// Declare step result variables.
		for _, stSpec := range op.Spec.Steps {
			st := op.Steps[stSpec.ID]
			if st.Kind == compiler.StepKindRPC {
				fmt.Fprintf(&body, "\tvar step%s *%s.%s\n", goExported(st.ID), st.ServiceRef.GoPackageAlias, st.Method.Output().Name())
			} else {
				fmt.Fprintf(&body, "\tvar step%s map[string]bool\n", goExported(st.ID))
			}
		}

		// Emit execution waves (topologically ordered, parallel within each wave).
		for wi, wave := range op.Waves {
			fmt.Fprintf(&body, "\n\t// Wave %d\n", wi)
			if len(wave) == 1 {
				if err := emitStepCall(&body, cs.Spec.Surface, op.Spec.Name, wave[0], opPascal, "\t", false, minimal); err != nil {
					return nil, err
				}
			} else {
				fmt.Fprintf(&body, "\t{\n\t\tg, waveCtx := errgroup.WithContext(ctx)\n")
				for _, st := range wave {
					fmt.Fprintf(&body, "\t\tg.Go(func() error {\n")
					if err := emitStepCall(&body, cs.Spec.Surface, op.Spec.Name, st, opPascal, "\t\t\t", true, minimal); err != nil {
						return nil, err
					}
					body.WriteString("\t\t\treturn nil\n\t\t})\n")
				}
				fmt.Fprintf(&body, "\t\tif err := g.Wait(); err != nil {\n\t\t\treturn %sOutput{}, err\n\t\t}\n\t}\n", opPascal)
			}
		}

		// Assemble Output.
		fmt.Fprintf(&body, "\n\tvar out %sOutput\n", opPascal)
		for _, out := range op.Output {
			var rhs string
			var err error
			if out.IsView {
				fromGo, err := celToGoMode(out.FromExpr.AST.NativeRep().Expr(), "", minimal)
				if err != nil {
					return nil, fmt.Errorf("op %q output %q from: %w", op.Spec.Name, out.Name, err)
				}
				if out.IsViewList {
					rhs = fmt.Sprintf("Project%sList(%s, %d)", out.ViewName, fromGo, out.MaxItems)
				} else {
					rhs = fmt.Sprintf("Project%s(%s)", out.ViewName, fromGo)
				}
			} else {
				rhs, err = celToGoMode(out.ValueExpr.AST.NativeRep().Expr(), out.GoType, minimal)
				if err != nil {
					return nil, fmt.Errorf("op %q output %q: %w", op.Spec.Name, out.Name, err)
				}
			}

			if out.WhenExpr != nil {
				condGo, err := celToGoMode(out.WhenExpr.AST.NativeRep().Expr(), "bool", minimal)
				if err != nil {
					return nil, fmt.Errorf("op %q output %q when: %w", op.Spec.Name, out.Name, err)
				}
				fmt.Fprintf(&body, "\tif %s {\n\t\tv := %s\n\t\tout.%s = &v\n\t}\n", condGo, rhs, goExported(out.Name))
			} else {
				fmt.Fprintf(&body, "\tout.%s = %s\n", goExported(out.Name), rhs)
			}
		}

		body.WriteString("\treturn out, nil\n}\n\n")
	}

	// Emit Transport Registration.
	switch cs.Spec.Transport.Type {
	case "http":
		emitHTTPRegistration(&body, cs, minimal)
	case "mcp":
		emitMCPRegistration(&body, cs, minimal)
	}

	// Assemble final file with header + imports.
	var file bytes.Buffer
	file.WriteString("// Code generated by facet. DO NOT EDIT.\n\n")
	fmt.Fprintf(&file, "package %s\n\n", cs.Spec.Package)
	file.WriteString("import (\n")
	file.WriteString("\t\"context\"\n")
	if usesJSON {
		file.WriteString("\t\"encoding/json\"\n")
	}
	if usesErrors {
		file.WriteString("\t\"errors\"\n")
	}
	if usesFmt {
		file.WriteString("\t\"fmt\"\n")
	}
	if usesHTTP {
		file.WriteString("\t\"net/http\"\n")
	}
	if usesRegexp {
		file.WriteString("\t\"regexp\"\n")
	}
	if usesSlices {
		file.WriteString("\t\"slices\"\n")
	}
	if usesStrconv {
		file.WriteString("\t\"strconv\"\n")
	}
	if usesTime {
		file.WriteString("\t\"time\"\n")
	}
	file.WriteString("\n")
	if usesConnect {
		file.WriteString("\t\"connectrpc.com/connect\"\n")
	}
	if usesErrgroup {
		file.WriteString("\t\"golang.org/x/sync/errgroup\"\n")
	}
	if usesAuth {
		file.WriteString("\t\"github.com/xiangma9712/facet/pkg/auth\"\n")
	}
	if usesRuntime {
		file.WriteString("\t\"github.com/xiangma9712/facet/pkg/runtime\"\n")
	}
	for _, alias := range sortedMapKeys(protoImports) {
		fmt.Fprintf(&file, "\t%s %q\n", alias, protoImports[alias])
	}
	for _, alias := range sortedMapKeys(connectImports) {
		fmt.Fprintf(&file, "\t%s %q\n", alias, connectImports[alias])
	}
	file.WriteString(")\n\n")
	file.Write(body.Bytes())

	formatted, err := format.Source(file.Bytes())
	if err != nil {
		return file.Bytes(), fmt.Errorf("gofmt generated code: %w\n--- raw ---\n%s", err, file.String())
	}
	return formatted, nil
}

func emitValidateMethod(buf *bytes.Buffer, opPascal string, inputs []*compiler.CompiledInputField, minimal bool) {
	hasRule := false
	for _, in := range inputs {
		if in.Required || in.Min != nil || in.Max != nil || in.MinLength != nil || in.MaxLength != nil || in.Pattern != "" || len(in.Enum) > 0 {
			hasRule = true
			break
		}
	}
	fmt.Fprintf(buf, "// Validate checks declarative input constraints from the Surface Spec.\n")
	fmt.Fprintf(buf, "func (in %sInput) Validate() error {\n", opPascal)
	if !hasRule {
		buf.WriteString("\treturn nil\n}\n\n")
		return
	}
	buf.WriteString("\tvar errs map[string]string\n")
	buf.WriteString("\taddErr := func(field, msg string) {\n\t\tif errs == nil {\n\t\t\terrs = make(map[string]string)\n\t\t}\n\t\terrs[field] = msg\n\t}\n")
	for _, in := range inputs {
		fieldGo := goExported(in.Name)
		if in.GoType == "string" {
			if in.Required {
				fmt.Fprintf(buf, "\tif in.%s == \"\" {\n\t\taddErr(%q, \"required\")\n\t}\n", fieldGo, in.Name)
			}
			if in.MinLength != nil {
				fmt.Fprintf(buf, "\tif in.%s != \"\" && len(in.%s) < %d {\n\t\taddErr(%q, fmt.Sprintf(\"length must be >= %d\"))\n\t}\n", fieldGo, fieldGo, *in.MinLength, in.Name, *in.MinLength)
			}
			if in.MaxLength != nil {
				fmt.Fprintf(buf, "\tif len(in.%s) > %d {\n\t\taddErr(%q, fmt.Sprintf(\"length must be <= %d\"))\n\t}\n", fieldGo, *in.MaxLength, in.Name, *in.MaxLength)
			}
			if len(in.Enum) > 0 {
				quoted := make([]string, len(in.Enum))
				for i, v := range in.Enum {
					quoted[i] = strconv.Quote(v)
				}
				fmt.Fprintf(buf, "\tif in.%s != \"\" && !slices.Contains([]string{%s}, in.%s) {\n\t\taddErr(%q, \"must be one of: %s\")\n\t}\n",
					fieldGo, strings.Join(quoted, ", "), fieldGo, in.Name, strings.Join(in.Enum, ", "))
			}
			if in.Pattern != "" {
				fmt.Fprintf(buf, "\tif in.%s != \"\" {\n\t\tif ok, _ := regexp.MatchString(%q, in.%s); !ok {\n\t\t\taddErr(%q, \"does not match required pattern\")\n\t\t}\n\t}\n",
					fieldGo, in.Pattern, fieldGo, in.Name)
			}
		} else if in.GoType == "int64" || in.GoType == "float64" {
			if in.Required {
				fmt.Fprintf(buf, "\tif in.%s == 0 {\n\t\taddErr(%q, \"required\")\n\t}\n", fieldGo, in.Name)
			}
			if in.Min != nil {
				fmt.Fprintf(buf, "\tif in.%s != 0 && float64(in.%s) < %v {\n\t\taddErr(%q, fmt.Sprintf(\"must be >= %v\"))\n\t}\n", fieldGo, fieldGo, *in.Min, in.Name, *in.Min)
			}
			if in.Max != nil {
				fmt.Fprintf(buf, "\tif float64(in.%s) > %v {\n\t\taddErr(%q, fmt.Sprintf(\"must be <= %v\"))\n\t}\n", fieldGo, *in.Max, in.Name, *in.Max)
			}
		} else if strings.HasPrefix(in.GoType, "[]") && in.Required {
			fmt.Fprintf(buf, "\tif len(in.%s) == 0 {\n\t\taddErr(%q, \"required\")\n\t}\n", fieldGo, in.Name)
		}
	}
	if minimal {
		buf.WriteString("\tif len(errs) > 0 {\n\t\treturn &ValidationError{Fields: errs}\n\t}\n\treturn nil\n}\n\n")
	} else {
		buf.WriteString("\tif len(errs) > 0 {\n\t\treturn &runtime.ValidationError{Fields: errs}\n\t}\n\treturn nil\n}\n\n")
	}
}

func emitStepCall(buf *bytes.Buffer, surfaceName, opName string, st *compiler.CompiledStep, opPascal string, indent string, inErrgroup bool, minimal bool) error {
	ctxVar := "ctx"
	if inErrgroup {
		ctxVar = "waveCtx"
	}
	if st.Timeout > 0 {
		fmt.Fprintf(buf, "%sstepCtx, cancel := context.WithTimeout(%s, %d*time.Millisecond)\n", indent, ctxVar, st.Timeout.Milliseconds())
		fmt.Fprintf(buf, "%sdefer cancel()\n", indent)
		ctxVar = "stepCtx"
	}

	stepVar := "step" + goExported(st.ID)
	fmt.Fprintf(buf, "%sstepStart := time.Now()\n", indent)

	// Capabilities step calls Core's gRPC facet.authz.v1.CapabilityService over the wire!
	if st.Kind == compiler.StepKindCapabilities {
		resGo, err := celToGoMode(st.CapResource.AST.NativeRep().Expr(), "string", minimal)
		if err != nil {
			return err
		}
		actionsLit := make([]string, len(st.CapActions))
		for i, a := range st.CapActions {
			actionsLit[i] = strconv.Quote(a)
		}
		if minimal {
			fmt.Fprintf(buf, "%scapResp, err := b.Clients.CapabilityService.EvaluateCapabilities(%s, &authzv1.EvaluateCapabilitiesRequest{\n", indent, ctxVar)
			fmt.Fprintf(buf, "%s\tResource: %s,\n", indent, resGo)
			fmt.Fprintf(buf, "%s\tActions:  []string{%s},\n", indent, strings.Join(actionsLit, ", "))
			fmt.Fprintf(buf, "%s})\n", indent)
			emitObserveStep(buf, indent, ctxVar, surfaceName, opName, st.ID, "capabilities", "facet.authz.v1.CapabilityService/EvaluateCapabilities", st.Optional, minimal)
			if st.Optional {
				fmt.Fprintf(buf, "%sif err == nil && capResp != nil {\n%s\t%s = capResp.GetAllowed()\n%s}\n", indent, indent, stepVar, indent)
			} else if inErrgroup {
				fmt.Fprintf(buf, "%sif err != nil {\n%s\treturn err\n%s}\n%s%s = capResp.GetAllowed()\n", indent, indent, indent, indent, stepVar)
			} else {
				fmt.Fprintf(buf, "%sif err != nil {\n%s\treturn %sOutput{}, err\n%s}\n%s%s = capResp.GetAllowed()\n", indent, indent, opPascal, indent, indent, stepVar)
			}
			return nil
		}
		fmt.Fprintf(buf, "%scapResp, err := b.Clients.CapabilityService.EvaluateCapabilities(%s, connect.NewRequest(&authzv1.EvaluateCapabilitiesRequest{\n", indent, ctxVar)
		fmt.Fprintf(buf, "%s\tResource: %s,\n", indent, resGo)
		fmt.Fprintf(buf, "%s\tActions:  []string{%s},\n", indent, strings.Join(actionsLit, ", "))
		fmt.Fprintf(buf, "%s}))\n", indent)
		emitObserveStep(buf, indent, ctxVar, surfaceName, opName, st.ID, "capabilities", "facet.authz.v1.CapabilityService/EvaluateCapabilities", st.Optional, minimal)
		if st.Optional {
			fmt.Fprintf(buf, "%sif err == nil && capResp != nil {\n%s\t%s = capResp.Msg.GetAllowed()\n%s}\n", indent, indent, stepVar, indent)
		} else {
			if inErrgroup {
				fmt.Fprintf(buf, "%sif err != nil {\n%s\treturn err\n%s}\n%s%s = capResp.Msg.GetAllowed()\n", indent, indent, indent, indent, stepVar)
			} else {
				fmt.Fprintf(buf, "%sif err != nil {\n%s\treturn %sOutput{}, err\n%s}\n%s%s = capResp.Msg.GetAllowed()\n", indent, indent, opPascal, indent, indent, stepVar)
			}
		}
		return nil
	}

	// RPC Step
	reqType := fmt.Sprintf("%s.%s", st.ServiceRef.GoPackageAlias, st.Method.Input().Name())
	target := st.ServiceRef.FullName + "/" + string(st.Method.Name())
	fmt.Fprintf(buf, "%sreq := &%s{\n", indent, reqType)
	for _, fieldName := range sortedMapKeys(st.With) {
		ce := st.With[fieldName]
		exprGo, err := celToGoMode(ce.AST.NativeRep().Expr(), "", minimal)
		if err != nil {
			return err
		}
		if fd, ok := st.WithFields[fieldName]; ok {
			exprGo = castToProtoFieldType(fd, exprGo)
		}
		fmt.Fprintf(buf, "%s\t%s: %s,\n", indent, protoCamel(fieldName), exprGo)
	}
	fmt.Fprintf(buf, "%s}\n", indent)
	if minimal {
		fmt.Fprintf(buf, "%sresp, err := b.Clients.%s.%s(%s, req)\n",
			indent, st.ServiceRef.ServiceName, st.Method.Name(), ctxVar)
		emitObserveStep(buf, indent, ctxVar, surfaceName, opName, st.ID, "rpc", target, st.Optional, minimal)
		if st.Optional {
			fmt.Fprintf(buf, "%sif err == nil && resp != nil {\n%s\t%s = resp\n%s}\n", indent, indent, stepVar, indent)
		} else if inErrgroup {
			fmt.Fprintf(buf, "%sif err != nil {\n%s\treturn err\n%s}\n%s%s = resp\n", indent, indent, indent, indent, stepVar)
		} else {
			fmt.Fprintf(buf, "%sif err != nil {\n%s\treturn %sOutput{}, err\n%s}\n%s%s = resp\n",
				indent, indent, opPascal, indent, indent, stepVar)
		}
		return nil
	}
	fmt.Fprintf(buf, "%sresp, err := b.Clients.%s.%s(%s, connect.NewRequest(req))\n",
		indent, st.ServiceRef.ServiceName, st.Method.Name(), ctxVar)
	emitObserveStep(buf, indent, ctxVar, surfaceName, opName, st.ID, "rpc", target, st.Optional, minimal)

	if st.Optional {
		fmt.Fprintf(buf, "%sif err == nil && resp != nil {\n%s\t%s = resp.Msg\n%s}\n", indent, indent, stepVar, indent)
	} else {
		if inErrgroup {
			fmt.Fprintf(buf, "%sif err != nil {\n%s\treturn err\n%s}\n%s%s = resp.Msg\n", indent, indent, indent, indent, stepVar)
		} else {
			fmt.Fprintf(buf, "%sif err != nil {\n%s\treturn %sOutput{}, err\n%s}\n%s%s = resp.Msg\n",
				indent, indent, opPascal, indent, indent, stepVar)
		}
	}
	return nil
}

func emitObserveStep(buf *bytes.Buffer, indent, ctxVar, surface, op, stepID, kind, target string, optional bool, minimal bool) {
	evtType := "runtime.StepEvent"
	if minimal {
		evtType = "StepEvent"
	}
	fmt.Fprintf(buf, "%sif b.Observer != nil {\n", indent)
	fmt.Fprintf(buf, "%s\tb.Observer.ObserveStep(%s, %s{\n", indent, ctxVar, evtType)
	fmt.Fprintf(buf, "%s\t\tSurface: %q, Operation: %q, StepID: %q, Kind: %q, Target: %q,\n", indent, surface, op, stepID, kind, target)
	fmt.Fprintf(buf, "%s\t\tOptional: %v, Degraded: %v && err != nil, Duration: time.Since(stepStart), Err: err,\n", indent, optional, optional)
	fmt.Fprintf(buf, "%s\t})\n%s}\n", indent, indent)
}

func castToProtoFieldType(fd protoreflect.FieldDescriptor, exprGo string) string {
	switch fd.Kind() {
	case protoreflect.Int32Kind, protoreflect.Sint32Kind:
		return "int32(" + exprGo + ")"
	case protoreflect.Uint32Kind:
		return "uint32(" + exprGo + ")"
	case protoreflect.FloatKind:
		return "float32(" + exprGo + ")"
	default:
		return exprGo
	}
}

func emitHTTPRegistration(buf *bytes.Buffer, cs *compiler.CompiledSurface, minimal bool) {
	if minimal {
		buf.WriteString("// RegisterHTTP mounts all compiled HTTP routes using stdlib net/http with zero facet/pkg/* dependency.\n")
	} else {
		buf.WriteString("// RegisterHTTP mounts all compiled HTTP routes with automatic W3C Trace Context, Token Exchange, Query/Header binding, validation, and sanitized errors.\n")
	}
	buf.WriteString("func (b *BFF) RegisterHTTP(mux *http.ServeMux) {\n")
	for _, op := range cs.Operations {
		opPascal := goExported(op.Spec.Name)
		method := strings.ToUpper(op.Spec.HTTP.Method)
		pattern := fmt.Sprintf("%s %s", method, op.Spec.HTTP.Path)
		pathParams := extractPathParams(op.Spec.HTTP.Path)
		successStatus := op.Spec.HTTP.Status
		if successStatus == 0 {
			successStatus = http.StatusOK
		}

		fmt.Fprintf(buf, "\tmux.HandleFunc(%q, func(w http.ResponseWriter, r *http.Request) {\n", pattern)
		if minimal {
			fmt.Fprintf(buf, "\t\tctx := r.Context()\n")
		} else {
			fmt.Fprintf(buf, "\t\tctx, _ := runtime.StartHTTPTrace(w, r)\n")
		}
		if op.Spec.HTTP.Deprecated {
			fmt.Fprintf(buf, "\t\tw.Header().Set(\"Deprecation\", \"true\")\n")
		}
		if op.Spec.HTTP.Sunset != "" {
			fmt.Fprintf(buf, "\t\tw.Header().Set(\"Sunset\", %q)\n", op.Spec.HTTP.Sunset)
		}
		switch op.AuthMode {
		case "public":
			// no edge auth
		case "optional":
			if minimal {
				fmt.Fprintf(buf, "\t\tif b.Authenticator != nil {\n")
				fmt.Fprintf(buf, "\t\t\tvar err error\n")
				fmt.Fprintf(buf, "\t\t\tctx, err = b.Authenticator(ctx, r, true)\n")
				fmt.Fprintf(buf, "\t\t\tif err != nil {\n\t\t\t\twriteAuthError(w, err)\n\t\t\t\treturn\n\t\t\t}\n")
				fmt.Fprintf(buf, "\t\t}\n")
			} else {
				fmt.Fprintf(buf, "\t\tvar err error\n")
				fmt.Fprintf(buf, "\t\tif b.Authenticator != nil {\n")
				fmt.Fprintf(buf, "\t\t\tctx, err = b.Authenticator(ctx, r, true)\n")
				fmt.Fprintf(buf, "\t\t} else {\n")
				fmt.Fprintf(buf, "\t\t\tctx, _, err = runtime.ExchangeOptionalRequestContext(ctx, r, b.Adapter, b.Exchanger, auth.ExchangeOptions{})\n")
				fmt.Fprintf(buf, "\t\t}\n")
				fmt.Fprintf(buf, "\t\tif err != nil {\n\t\t\truntime.WriteAuthError(w, err)\n\t\t\treturn\n\t\t}\n")
			}
		default:
			if minimal {
				fmt.Fprintf(buf, "\t\tif b.Authenticator != nil {\n")
				fmt.Fprintf(buf, "\t\t\tvar err error\n")
				fmt.Fprintf(buf, "\t\t\tctx, err = b.Authenticator(ctx, r, false)\n")
				fmt.Fprintf(buf, "\t\t\tif err != nil {\n\t\t\t\twriteAuthError(w, err)\n\t\t\t\treturn\n\t\t\t}\n")
				fmt.Fprintf(buf, "\t\t}\n")
			} else {
				fmt.Fprintf(buf, "\t\tvar err error\n")
				fmt.Fprintf(buf, "\t\tif b.Authenticator != nil {\n")
				fmt.Fprintf(buf, "\t\t\tctx, err = b.Authenticator(ctx, r, false)\n")
				fmt.Fprintf(buf, "\t\t} else {\n")
				fmt.Fprintf(buf, "\t\t\tctx, _, err = runtime.ExchangeRequestContext(ctx, r, b.Adapter, b.Exchanger, auth.ExchangeOptions{})\n")
				fmt.Fprintf(buf, "\t\t}\n")
				fmt.Fprintf(buf, "\t\tif err != nil {\n\t\t\truntime.WriteAuthError(w, err)\n\t\t\treturn\n\t\t}\n")
			}
		}
		fmt.Fprintf(buf, "\t\tvar in %sInput\n", opPascal)
		if method != httpMethodGet && method != httpMethodDelete {
			fmt.Fprintf(buf, "\t\tif r.Body != nil {\n\t\t\t_ = json.NewDecoder(r.Body).Decode(&in)\n\t\t}\n")
		}
		qInt := "runtime.QueryInt64"
		qBool := "runtime.QueryBool"
		qFloat := "runtime.QueryFloat64"
		writeErr := "runtime.WriteError(w, ctx, err)"
		writeJSON := "runtime.WriteJSON"
		if minimal {
			qInt = "queryInt64"
			qBool = "queryBool"
			qFloat = "queryFloat64"
			writeErr = "b.writeHTTPError(w, r, err)"
			writeJSON = "writeJSON"
		}
		for _, in := range op.Inputs {
			fieldGo := goExported(in.Name)
			// 1. Path parameter binding
			if slices.Contains(pathParams, in.Name) && in.GoType == "string" {
				fmt.Fprintf(buf, "\t\tif v := r.PathValue(%q); v != \"\" {\n\t\t\tin.%s = v\n\t\t}\n", in.Name, fieldGo)
				continue
			}
			// 2. Explicit HTTP header binding (e.g. Idempotency-Key)
			if hdrName, ok := op.Spec.HTTP.Headers[in.Name]; ok && in.GoType == "string" {
				fmt.Fprintf(buf, "\t\tif v := r.Header.Get(%q); v != \"\" {\n\t\t\tin.%s = v\n\t\t}\n", hdrName, fieldGo)
				continue
			}
			// 3. Query parameter binding (explicit http.query OR automatic for GET/DELETE)
			isQuery := slices.Contains(op.Spec.HTTP.Query, in.Name) || method == httpMethodGet || method == httpMethodDelete
			if isQuery {
				switch in.GoType {
				case "string":
					fmt.Fprintf(buf, "\t\tif v := r.URL.Query().Get(%q); v != \"\" {\n\t\t\tin.%s = v\n\t\t}\n", in.Name, fieldGo)
				case "int64":
					fmt.Fprintf(buf, "\t\tif r.URL.Query().Has(%q) {\n\t\t\tin.%s = %s(r, %q)\n\t\t}\n", in.Name, fieldGo, qInt, in.Name)
				case "bool":
					fmt.Fprintf(buf, "\t\tif r.URL.Query().Has(%q) {\n\t\t\tin.%s = %s(r, %q)\n\t\t}\n", in.Name, fieldGo, qBool, in.Name)
				case "float64":
					fmt.Fprintf(buf, "\t\tif r.URL.Query().Has(%q) {\n\t\t\tin.%s = %s(r, %q)\n\t\t}\n", in.Name, fieldGo, qFloat, in.Name)
				}
			}
		}
		fmt.Fprintf(buf, "\t\tif err := in.Validate(); err != nil {\n\t\t\t%s\n\t\t\treturn\n\t\t}\n", writeErr)
		fmt.Fprintf(buf, "\t\tout, err := b.%s(ctx, in)\n", opPascal)
		fmt.Fprintf(buf, "\t\tif err != nil {\n\t\t\t%s\n\t\t\treturn\n\t\t}\n", writeErr)
		if op.Spec.HTTP.CacheControl != "" {
			fmt.Fprintf(buf, "\t\tw.Header().Set(\"Cache-Control\", %q)\n", op.Spec.HTTP.CacheControl)
		}
		fmt.Fprintf(buf, "\t\t%s(w, %d, out)\n", writeJSON, successStatus)
		fmt.Fprintf(buf, "\t})\n")
	}
	buf.WriteString("}\n\n")
}

const (
	httpMethodGet    = "GET"
	httpMethodDelete = "DELETE"
)

func emitMCPRegistration(buf *bytes.Buffer, cs *compiler.CompiledSurface, minimal bool) {
	if minimal {
		buf.WriteString("// Tools returns strongly-typed MCP tool definitions ready to register with the official MCP Go SDK or any custom server.\n")
		buf.WriteString("func (b *BFF) Tools() []MCPToolDef {\n")
		buf.WriteString("\treturn []MCPToolDef{\n")
	} else {
		buf.WriteString("// RegisterMCP registers all compiled operations as strongly-typed MCP tools.\n")
		buf.WriteString("func (b *BFF) RegisterMCP(srv *runtime.MCPServer) {\n")
	}
	for _, op := range cs.Operations {
		opPascal := goExported(op.Spec.Name)
		var readOnly, destructive, idempotent, reqConfirm bool
		if op.Spec.MCP != nil {
			readOnly = op.Spec.MCP.ReadOnly
			destructive = op.Spec.MCP.Destructive
			idempotent = op.Spec.MCP.Idempotent
			reqConfirm = op.Spec.MCP.RequireConfirmation
		}

		if minimal {
			buf.WriteString("\t{\n")
		} else {
			fmt.Fprintf(buf, "\tsrv.RegisterTool(runtime.MCPTool{\n")
		}
		fmt.Fprintf(buf, "\t\tName:        %q,\n", op.Spec.Name)
		fmt.Fprintf(buf, "\t\tDescription: %q,\n", op.Spec.Description)
		fmt.Fprintf(buf, "\t\tAuthMode:    %q,\n", op.AuthMode)
		if len(op.RequiredScopes) > 0 {
			quoted := make([]string, len(op.RequiredScopes))
			for i, s := range op.RequiredScopes {
				quoted[i] = strconv.Quote(s)
			}
			fmt.Fprintf(buf, "\t\tRequiredScopes: []string{%s},\n", strings.Join(quoted, ", "))
		}
		if minimal {
			buf.WriteString("\t\tAnnotations: MCPToolAnnotations{\n")
		} else {
			fmt.Fprintf(buf, "\t\tAnnotations: runtime.MCPToolAnnotations{\n")
		}
		fmt.Fprintf(buf, "\t\t\tReadOnlyHint:    %v,\n", readOnly)
		fmt.Fprintf(buf, "\t\t\tDestructiveHint: %v,\n", destructive)
		fmt.Fprintf(buf, "\t\t\tIdempotentHint:  %v,\n", idempotent)
		fmt.Fprintf(buf, "\t\t},\n")
		fmt.Fprintf(buf, "\t\tRequireConfirmation: %v,\n", reqConfirm)
		fmt.Fprintf(buf, "\t\tInputSchema: map[string]any{\n")
		fmt.Fprintf(buf, "\t\t\t\"type\": \"object\",\n")
		fmt.Fprintf(buf, "\t\t\t\"properties\": map[string]any{\n")
		reqFields := make([]string, 0, len(op.Inputs))
		for _, in := range op.Inputs {
			fmt.Fprintf(buf, "\t\t\t\t%q: %s,\n", in.Name, mcpInputPropertyLiteral(in))
			reqFields = append(reqFields, strconv.Quote(in.Name))
		}
		fmt.Fprintf(buf, "\t\t\t},\n")
		fmt.Fprintf(buf, "\t\t\t\"required\": []string{%s},\n", strings.Join(reqFields, ", "))
		fmt.Fprintf(buf, "\t\t},\n")
		fmt.Fprintf(buf, "\t\tHandler: func(ctx context.Context, rawArgs json.RawMessage) (any, error) {\n")
		fmt.Fprintf(buf, "\t\t\tvar in %sInput\n", opPascal)
		fmt.Fprintf(buf, "\t\t\tif len(rawArgs) > 0 {\n\t\t\t\tif err := json.Unmarshal(rawArgs, &in); err != nil {\n\t\t\t\t\treturn nil, err\n\t\t\t\t}\n\t\t\t}\n")
		fmt.Fprintf(buf, "\t\t\tif err := in.Validate(); err != nil {\n\t\t\t\treturn nil, err\n\t\t\t}\n")
		fmt.Fprintf(buf, "\t\t\treturn b.%s(ctx, in)\n", opPascal)
		fmt.Fprintf(buf, "\t\t},\n")
		if minimal {
			buf.WriteString("\t},\n")
		} else {
			fmt.Fprintf(buf, "\t})\n")
		}
	}
	if minimal {
		buf.WriteString("\t}\n")
	}
	buf.WriteString("}\n\n")
}

func mcpInputPropertyLiteral(in *compiler.CompiledInputField) string {
	var parts []string
	if in.JSONType == "array" {
		parts = append(parts, fmt.Sprintf("\"type\": \"array\", \"items\": map[string]any{\"type\": %q}", in.JSONItemsType))
	} else {
		parts = append(parts, fmt.Sprintf("\"type\": %q", in.JSONType))
	}
	if in.Min != nil {
		parts = append(parts, fmt.Sprintf("\"minimum\": %v", *in.Min))
	}
	if in.Max != nil {
		parts = append(parts, fmt.Sprintf("\"maximum\": %v", *in.Max))
	}
	if in.MinLength != nil {
		parts = append(parts, fmt.Sprintf("\"minLength\": %d", *in.MinLength))
	}
	if in.MaxLength != nil {
		parts = append(parts, fmt.Sprintf("\"maxLength\": %d", *in.MaxLength))
	}
	if in.Pattern != "" {
		parts = append(parts, fmt.Sprintf("\"pattern\": %q", in.Pattern))
	}
	if len(in.Enum) > 0 {
		q := make([]string, len(in.Enum))
		for i, v := range in.Enum {
			q[i] = strconv.Quote(v)
		}
		parts = append(parts, fmt.Sprintf("\"enum\": []string{%s}", strings.Join(q, ", ")))
	}
	return "map[string]any{" + strings.Join(parts, ", ") + "}"
}

// celToGoMode compiles a statically type-checked CEL AST into pure, zero-reflection Go code.
func celToGoMode(e celast.Expr, expectedGoType string, minimal bool) (string, error) {
	switch e.Kind() {
	case celast.LiteralKind:
		v := e.AsLiteral().Value()
		switch lit := v.(type) {
		case string:
			return strconv.Quote(lit), nil
		case int64:
			return strconv.FormatInt(lit, 10), nil
		case uint64:
			return strconv.FormatUint(lit, 10), nil
		case bool:
			return strconv.FormatBool(lit), nil
		case float64:
			return strconv.FormatFloat(lit, 'g', -1, 64), nil
		default:
			return "", fmt.Errorf("unsupported literal type %T", v)
		}

	case celast.IdentKind:
		return e.AsIdent(), nil

	case celast.SelectKind:
		sel := e.AsSelect()
		if sel.IsTestOnly() {
			chain, err := selectChainMode(sel, minimal)
			if err != nil {
				return "", err
			}
			return chain, nil
		}
		if sel.Operand().Kind() == celast.IdentKind {
			root := sel.Operand().AsIdent()
			switch root {
			case "input":
				return "in." + goExported(sel.FieldName()), nil
			case "steps":
				return "step" + goExported(sel.FieldName()), nil
			}
		}
		opGo, err := celToGoMode(sel.Operand(), "", minimal)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%s.Get%s()", opGo, protoCamel(sel.FieldName())), nil

	case celast.CallKind:
		call := e.AsCall()
		fn := call.FunctionName()
		if call.IsMemberFunction() {
			if call.Target().Kind() == celast.IdentKind && call.Target().AsIdent() == "auth" {
				if fn == "has_scope" && len(call.Args()) == 1 {
					argGo, err := celToGoMode(call.Args()[0], "string", minimal)
					if err != nil {
						return "", err
					}
					if minimal {
						return fmt.Sprintf("(b.HasScope != nil && b.HasScope(ctx, %s))", argGo), nil
					}
					return fmt.Sprintf("principal.HasScope(%s)", argGo), nil
				}
				if fn == "is_authenticated" && len(call.Args()) == 0 {
					if minimal {
						return "(b.IsAuthenticated != nil && b.IsAuthenticated(ctx))", nil
					}
					return "(principal != nil)", nil
				}
			}
			return "", fmt.Errorf("unsupported member call %q", fn)
		}

		args := call.Args()
		switch fn {
		case "_+_":
			l, err := celToGoMode(args[0], "", minimal)
			if err != nil {
				return "", err
			}
			r, err := celToGoMode(args[1], "", minimal)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("(%s + %s)", l, r), nil
		case "_==_", "_!=_", "_&&_", "_||_", "_<_", "_<=_", "_>_", "_>=_":
			op := strings.Trim(fn, "_")
			l, err := celToGoMode(args[0], "", minimal)
			if err != nil {
				return "", err
			}
			r, err := celToGoMode(args[1], "", minimal)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("(%s %s %s)", l, op, r), nil
		case "!_":
			a, err := celToGoMode(args[0], "bool", minimal)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("(!%s)", a), nil
		case "_[_]":
			target, err := celToGoMode(args[0], "", minimal)
			if err != nil {
				return "", err
			}
			key, err := celToGoMode(args[1], "", minimal)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("%s[%s]", target, key), nil
		case "_?_:_":
			cond, err := celToGoMode(args[0], "bool", minimal)
			if err != nil {
				return "", err
			}
			thenBranch, err := celToGoMode(args[1], expectedGoType, minimal)
			if err != nil {
				return "", err
			}
			elseBranch, err := celToGoMode(args[2], expectedGoType, minimal)
			if err != nil {
				return "", err
			}
			retType := expectedGoType
			if retType == "" {
				retType = "any"
			}
			return fmt.Sprintf("func() %s { if %s { return %s }; return %s }()", retType, cond, thenBranch, elseBranch), nil
		default:
			return "", fmt.Errorf("unsupported CEL function %q", fn)
		}

	default:
		return "", fmt.Errorf("unsupported CEL expression kind %v", e.Kind())
	}
}

func selectChainMode(sel celast.SelectExpr, minimal bool) (string, error) {
	opGo, err := celToGoMode(sel.Operand(), "", minimal)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("(%s != nil && %s.Get%s() != nil)", opGo, opGo, protoCamel(sel.FieldName())), nil
}

func detectAuthChecks(e celast.Expr) (hasScope, isAuth bool) {
	var walk func(expr celast.Expr)
	walk = func(expr celast.Expr) {
		switch expr.Kind() {
		case celast.CallKind:
			call := expr.AsCall()
			if call.IsMemberFunction() && call.Target().Kind() == celast.IdentKind && call.Target().AsIdent() == "auth" {
				switch call.FunctionName() {
				case "has_scope":
					hasScope = true
				case "is_authenticated":
					isAuth = true
				}
			}
			if call.IsMemberFunction() {
				walk(call.Target())
			}
			for _, a := range call.Args() {
				walk(a)
			}
		case celast.SelectKind:
			walk(expr.AsSelect().Operand())
		}
	}
	walk(e)
	return hasScope, isAuth
}

func emitMinimalTypes(buf *bytes.Buffer, cs *compiler.CompiledSurface, usesHTTP, _ bool) {
	buf.WriteString("// ValidationError reports per-field request validation failures generated by Input.Validate().\n")
	buf.WriteString("type ValidationError struct {\n\tFields map[string]string\n}\n\n")
	buf.WriteString("func (e *ValidationError) Error() string {\n\treturn \"request validation failed\"\n}\n\n")
	buf.WriteString("// StepEvent describes the execution result of a single compiled DAG step.\n")
	buf.WriteString("type StepEvent struct {\n\tSurface   string\n\tOperation string\n\tStepID    string\n\tKind      string\n\tTarget    string\n\tOptional  bool\n\tDegraded  bool\n\tDuration  time.Duration\n\tErr       error\n}\n\n")
	buf.WriteString("// StepObserver receives per-step execution telemetry from the generated BFF.\n")
	buf.WriteString("type StepObserver interface {\n\tObserveStep(ctx context.Context, evt StepEvent)\n}\n\n")

	if usesHTTP {
		buf.WriteString("// RequestAuthenticator authenticates an incoming HTTP request without coupling to a specific token stack.\n")
		buf.WriteString("type RequestAuthenticator func(ctx context.Context, r *http.Request, optional bool) (context.Context, error)\n\n")
		buf.WriteString("// ErrorWriter formats operation and validation errors as HTTP responses.\n")
		buf.WriteString("// Override BFF.ErrorWriter to map domain/gRPC status codes (403, 404, 409, ...) or include trace IDs.\n")
		buf.WriteString("type ErrorWriter func(w http.ResponseWriter, r *http.Request, err error)\n\n")
		buf.WriteString("func writeJSON(w http.ResponseWriter, status int, v any) {\n\tw.Header().Set(\"Content-Type\", \"application/json\")\n\tw.WriteHeader(status)\n\t_ = json.NewEncoder(w).Encode(v)\n}\n\n")
		buf.WriteString("func writeAuthError(w http.ResponseWriter, _ error) {\n\twriteJSON(w, http.StatusUnauthorized, map[string]any{\"error\": map[string]any{\"code\": \"unauthenticated\", \"message\": \"authentication failed\"}})\n}\n\n")
		buf.WriteString("func writeError(w http.ResponseWriter, _ *http.Request, err error) {\n\tif ve, ok := errors.AsType[*ValidationError](err); ok {\n\t\twriteJSON(w, http.StatusBadRequest, map[string]any{\"error\": map[string]any{\"code\": \"invalid_argument\", \"message\": ve.Error(), \"fields\": ve.Fields}})\n\t\treturn\n\t}\n\twriteJSON(w, http.StatusInternalServerError, map[string]any{\"error\": map[string]any{\"code\": \"internal\", \"message\": \"internal server error\"}})\n}\n\n")
		needQuery := false
		for _, op := range cs.Operations {
			for _, in := range op.Inputs {
				if in.GoType == "int64" || in.GoType == "bool" || in.GoType == "float64" {
					needQuery = true
				}
			}
		}
		if needQuery {
			buf.WriteString("func queryInt64(r *http.Request, name string) int64 {\n\tn, err := strconv.ParseInt(r.URL.Query().Get(name), 10, 64)\n\tif err != nil {\n\t\treturn 0\n\t}\n\treturn n\n}\n\n")
			buf.WriteString("func queryBool(r *http.Request, name string) bool {\n\tb, _ := strconv.ParseBool(r.URL.Query().Get(name))\n\treturn b\n}\n\n")
			buf.WriteString("func queryFloat64(r *http.Request, name string) float64 {\n\tf, _ := strconv.ParseFloat(r.URL.Query().Get(name), 64)\n\treturn f\n}\n\n")
		}
	}

	if cs.Spec.Transport.Type == "mcp" {
		buf.WriteString("// MCPToolAnnotations describes MCP tool behavioral hints for AI agents and clients.\n")
		buf.WriteString("type MCPToolAnnotations struct {\n\tReadOnlyHint    bool `json:\"readOnlyHint,omitempty\"`\n\tDestructiveHint bool `json:\"destructiveHint,omitempty\"`\n\tIdempotentHint  bool `json:\"idempotentHint,omitempty\"`\n}\n\n")
		buf.WriteString("// MCPToolDef is a framework-agnostic MCP tool definition ready for the official MCP Go SDK or custom servers.\n")
		buf.WriteString("type MCPToolDef struct {\n\tName                string                                                       `json:\"name\"`\n\tDescription         string                                                       `json:\"description\"`\n\tInputSchema         map[string]any                                               `json:\"inputSchema\"`\n\tAnnotations         MCPToolAnnotations                                           `json:\"annotations\"`\n\tAuthMode            string                                                       `json:\"-\"`\n\tRequiredScopes      []string                                                     `json:\"-\"`\n\tRequireConfirmation bool                                                         `json:\"-\"`\n\tHandler             func(ctx context.Context, args json.RawMessage) (any, error) `json:\"-\"`\n}\n\n")
	}
}

func emitMinimalClientInterfaces(buf *bytes.Buffer, cs *compiler.CompiledSurface, usesCapabilities bool) {
	// Collect unique methods called on each Core service.
	methodsBySvc := map[string]map[string]protoreflect.MethodDescriptor{}
	svcRefByName := map[string]*compiler.CompiledServiceRef{}
	for _, op := range cs.Operations {
		for _, st := range op.Steps {
			if st.Kind != compiler.StepKindRPC || st.Method == nil || st.ServiceRef == nil {
				continue
			}
			sn := st.ServiceRef.ServiceName
			if methodsBySvc[sn] == nil {
				methodsBySvc[sn] = map[string]protoreflect.MethodDescriptor{}
				svcRefByName[sn] = st.ServiceRef
			}
			methodsBySvc[sn][string(st.Method.Name())] = st.Method
		}
	}
	for _, svc := range cs.Services {
		fmt.Fprintf(buf, "// %sClient is a minimal transport-agnostic client interface for %s.\n", svc.ServiceName, svc.FullName)
		fmt.Fprintf(buf, "type %sClient interface {\n", svc.ServiceName)
		mMap := methodsBySvc[svc.ServiceName]
		ref := svcRefByName[svc.ServiceName]
		for _, mName := range sortedMapKeys(mMap) {
			md := mMap[mName]
			fmt.Fprintf(buf, "\t%s(ctx context.Context, req *%s.%s) (*%s.%s, error)\n",
				md.Name(), ref.GoPackageAlias, md.Input().Name(), ref.GoPackageAlias, md.Output().Name())
		}
		buf.WriteString("}\n\n")
	}
	if usesCapabilities {
		buf.WriteString("// CapabilityServiceClient is a minimal transport-agnostic client interface for facet.authz.v1.CapabilityService.\n")
		buf.WriteString("type CapabilityServiceClient interface {\n")
		buf.WriteString("\tEvaluateCapabilities(ctx context.Context, req *authzv1.EvaluateCapabilitiesRequest) (*authzv1.EvaluateCapabilitiesResponse, error)\n")
		buf.WriteString("}\n\n")
	}
}

func getterChain(path []protoreflect.FieldDescriptor) string {
	var b strings.Builder
	for _, fd := range path {
		fmt.Fprintf(&b, ".Get%s()", protoCamel(string(fd.Name())))
	}
	return b.String()
}

func extractPathParams(path string) []string {
	var params []string
	for seg := range strings.SplitSeq(path, "/") {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			params = append(params, strings.TrimSuffix(strings.TrimPrefix(seg, "{"), "}"))
		}
	}
	return params
}

// protoCamel converts snake_case to protoc-gen-go's exact GoCamelCase (e.g. customer_id -> CustomerId).
func protoCamel(s string) string {
	var b strings.Builder
	upperNext := true
	for _, r := range s {
		if r == '_' {
			upperNext = true
			continue
		}
		if upperNext {
			b.WriteRune(unicode.ToUpper(r))
			upperNext = false
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func goExported(s string) string {
	return protoCamel(s)
}

func sortedMapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
