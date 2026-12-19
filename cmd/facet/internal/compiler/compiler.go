package compiler

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"cel.dev/cel-go/cel"
	celast "cel.dev/cel-go/common/ast"
	"github.com/bufbuild/protocompile"
	"github.com/xiangma9712/facet/cmd/facet/internal/spec"
	authzv1 "github.com/xiangma9712/facet/gen/proto/facet/authz/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

const synthPkg = "facet.synth.v1"

// LoadProtoFiles compiles all .proto files under protoDir using protocompile
// without requiring an external protoc binary.
func LoadProtoFiles(ctx context.Context, protoDir string) (*protoregistry.Files, error) {
	absDir, err := filepath.Abs(protoDir)
	if err != nil {
		return nil, err
	}

	var relFiles []string
	err = filepath.WalkDir(absDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".proto") {
			return nil
		}
		rel, err := filepath.Rel(absDir, path)
		if err != nil {
			return err
		}
		relFiles = append(relFiles, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk proto dir %s: %w", protoDir, err)
	}
	if len(relFiles) == 0 {
		return nil, fmt.Errorf("no .proto files found under %s", protoDir)
	}
	sort.Strings(relFiles)

	comp := protocompile.Compiler{
		Resolver: protocompile.WithStandardImports(&protocompile.SourceResolver{
			ImportPaths: []string{absDir},
		}),
	}
	compiled, err := comp.Compile(ctx, relFiles...)
	if err != nil {
		return nil, fmt.Errorf("compile protos: %w", err)
	}

	files := new(protoregistry.Files)
	var register func(fd protoreflect.FileDescriptor) error
	register = func(fd protoreflect.FileDescriptor) error {
		if _, err := files.FindFileByPath(fd.Path()); err == nil {
			return nil
		}
		imports := fd.Imports()
		for i := 0; i < imports.Len(); i++ {
			if err := register(imports.Get(i).FileDescriptor); err != nil {
				return err
			}
		}
		return files.RegisterFile(fd)
	}
	for _, f := range compiled {
		if err := register(f); err != nil {
			return nil, fmt.Errorf("register descriptor %s: %w", f.Path(), err)
		}
	}
	return files, nil
}

// LoadProtoSource loads Core protobuf descriptors from either a directory of .proto files
// or a prebuilt binary FileDescriptorSet (.binpb from `buf build -o core.binpb`).
func LoadProtoSource(ctx context.Context, path string) (*protoregistry.Files, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat proto source %s: %w", path, err)
	}
	if info.IsDir() {
		return LoadProtoFiles(ctx, path)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: path is an explicit proto descriptor (.binpb) CLI input
	if err != nil {
		return nil, fmt.Errorf("read descriptor set %s: %w", path, err)
	}
	var fds descriptorpb.FileDescriptorSet
	if err := proto.Unmarshal(raw, &fds); err != nil {
		return nil, fmt.Errorf("unmarshal FileDescriptorSet %s: %w", path, err)
	}
	files, err := protodesc.NewFiles(&fds)
	if err != nil {
		return nil, fmt.Errorf("build descriptor registry from %s: %w", path, err)
	}
	return files, nil
}

// Compile statically validates a SurfaceSpec against Core protobuf descriptors (directory or .binpb),
// verifies Core authz contracts vs surface scope_ceiling/AI policy, builds DAG execution waves,
// and type-checks every CEL expression.
func Compile(ctx context.Context, protoSource string, s *spec.SurfaceSpec) (*CompiledSurface, error) {
	files, err := LoadProtoSource(ctx, protoSource)
	if err != nil {
		return nil, err
	}
	return CompileWithFiles(files, s)
}

// CompileWithFiles compiles a SurfaceSpec against an already-loaded protoregistry.Files.
func CompileWithFiles(files *protoregistry.Files, s *spec.SurfaceSpec) (*CompiledSurface, error) {
	out := &CompiledSurface{
		Spec:  s,
		Views: make(map[string]*CompiledView, len(s.Views)),
	}
	svcMap := make(map[string]*CompiledServiceRef)

	// 1. Validate Views (strict whitelist field paths over Core messages).
	viewNames := sortedKeys(s.Views)
	for _, vname := range viewNames {
		vs := s.Views[vname]
		cv, err := compileView(files, s.Surface, vname, vs)
		if err != nil {
			return nil, err
		}
		out.Views[vname] = cv
	}

	// 2. Compile each Operation.
	for _, op := range s.Operations {
		cop, err := compileOperation(files, s, out.Views, svcMap, op)
		if err != nil {
			return nil, fmt.Errorf("operation %q: %w", op.Name, err)
		}
		if cop.IsCustom {
			out.HasCustom = true
		}
		out.Operations = append(out.Operations, cop)
	}

	// Sort referenced services deterministically.
	svcKeys := sortedKeys(svcMap)
	for _, k := range svcKeys {
		out.Services = append(out.Services, svcMap[k])
	}

	return out, nil
}

func compileView(files *protoregistry.Files, surface, name string, vs spec.ViewSpec) (*CompiledView, error) {
	desc, err := files.FindDescriptorByName(protoreflect.FullName(vs.Source))
	if err != nil {
		return nil, fmt.Errorf("view %q: source message %q not found: %w", name, vs.Source, err)
	}
	md, ok := desc.(protoreflect.MessageDescriptor)
	if !ok {
		return nil, fmt.Errorf("view %q: %q is not a protobuf message", name, vs.Source)
	}

	impPath, pkgAlias := goPackageFromFile(md.ParentFile())
	cv := &CompiledView{
		Name:          name,
		SourceMessage: md,
		GoImportPath:  impPath,
		GoPkgAlias:    pkgAlias,
	}

	pickKeys := sortedKeys(vs.Pick)
	for _, outField := range pickKeys {
		srcPath := vs.Pick[outField]
		chain, err := resolveFieldPath(md, srcPath)
		if err != nil {
			return nil, fmt.Errorf("view %q field %q: %w", name, outField, err)
		}
		for _, fd := range chain {
			if err := checkFieldSensitivityForSurface(surface, fd, fmt.Sprintf("view %q field %q", name, outField)); err != nil {
				return nil, err
			}
		}
		leaf := chain[len(chain)-1]
		goType, err := protoFieldGoType(leaf)
		if err != nil {
			return nil, fmt.Errorf("view %q field %q: %w", name, outField, err)
		}
		cv.Fields = append(cv.Fields, &CompiledViewField{
			OutputName: outField,
			Path:       chain,
			GoType:     goType,
		})
	}
	return cv, nil
}

func compileOperation(
	files *protoregistry.Files,
	s *spec.SurfaceSpec,
	views map[string]*CompiledView,
	svcMap map[string]*CompiledServiceRef,
	op spec.OperationSpec,
) (*CompiledOperation, error) {
	authMode := op.Auth
	if authMode == "" {
		authMode = "required"
	}
	cop := &CompiledOperation{
		Spec:     op,
		AuthMode: authMode,
		IsCustom: op.Handler == "custom",
		Steps:    make(map[string]*CompiledStep, len(op.Steps)),
	}

	// Compile inputs (supports scalars, primitive arrays like string[], and validation constraints).
	for _, inName := range sortedKeys(op.Input) {
		inf := op.Input[inName]
		goType, jsonType, itemsType, err := specValueTypes(inf.Type)
		if err != nil {
			return nil, fmt.Errorf("input %q: %w", inName, err)
		}
		cop.Inputs = append(cop.Inputs, &CompiledInputField{
			Name:          inName,
			SpecType:      inf.Type,
			GoType:        goType,
			JSONType:      jsonType,
			JSONItemsType: itemsType,
			Required:      inf.Required,
			Min:           inf.Min,
			Max:           inf.Max,
			MinLength:     inf.MinLength,
			MaxLength:     inf.MaxLength,
			Pattern:       inf.Pattern,
			Enum:          append([]string(nil), inf.Enum...),
		})
	}

	// Escape Hatch: custom Go handler skips DAG steps/CEL and declares typed Output directly.
	if cop.IsCustom {
		for _, outName := range sortedKeys(op.Output) {
			ofs := op.Output[outName]
			cof := &CompiledOutputField{Name: outName}
			if ofs.View != "" {
				cv, ok := views[ofs.View]
				if !ok {
					return nil, fmt.Errorf("output.%s: unknown view %q", outName, ofs.View)
				}
				cof.IsView = true
				cof.ViewName = ofs.View
				if ofs.List {
					cof.IsViewList = true
					cof.GoType = "[]" + cv.Name
					cof.JSONType = "array"
					cof.JSONItemsType = "object"
				} else {
					cof.GoType = cv.Name
					cof.JSONType = "object"
				}
			} else {
				typeSpec := ofs.Type
				if typeSpec == "" {
					typeSpec = ofs.Expr
				}
				goType, jsonType, itemsType, err := specValueTypes(typeSpec)
				if err != nil {
					return nil, fmt.Errorf("output.%s: %w", outName, err)
				}
				cof.GoType = goType
				cof.JSONType = jsonType
				cof.JSONItemsType = itemsType
			}
			cop.Output = append(cop.Output, cof)
		}
		return cop, nil
	}

	// Resolve steps & validate Core authz rules against surface ceiling / AI policy / auth mode.
	reqScopeSet := map[string]struct{}{}
	for _, st := range op.Steps {
		cs := &CompiledStep{
			ID:       st.ID,
			Optional: st.OnError == "optional",
		}
		if st.Timeout != "" {
			d, err := time.ParseDuration(st.Timeout)
			if err != nil {
				return nil, fmt.Errorf("step %q invalid timeout %q: %w", st.ID, st.Timeout, err)
			}
			cs.Timeout = d
		}

		if st.Capabilities != nil {
			if authMode == "public" {
				return nil, fmt.Errorf("step %q: public operation cannot evaluate authenticated capabilities", st.ID)
			}
			cs.Kind = StepKindCapabilities
			cs.CapActions = append([]string(nil), st.Capabilities.Actions...)
			if len(cs.CapActions) == 0 {
				return nil, fmt.Errorf("step %q capabilities requires at least one action", st.ID)
			}
		} else {
			cs.Kind = StepKindRPC
			md, svcRef, err := resolveRPC(files, st.Call)
			if err != nil {
				return nil, fmt.Errorf("step %q: %w", st.ID, err)
			}
			rule, err := ExtractAuthzRule(md)
			if err != nil {
				return nil, fmt.Errorf("step %q (%s): %w", st.ID, st.Call, err)
			}
			if err := validateSurfaceAuthz(s, op, authMode, st.Call, rule); err != nil {
				return nil, fmt.Errorf("step %q (%s): %w", st.ID, st.Call, err)
			}
			if rule != nil && rule.GetScope() != "" {
				reqScopeSet[rule.GetScope()] = struct{}{}
			}
			cs.Method = md
			cs.ServiceRef = svcRef
			cs.AuthzRule = rule
			cs.With = make(map[string]*CompiledExpr, len(st.With))
			cs.WithFields = make(map[string]protoreflect.FieldDescriptor, len(st.With))
			svcMap[svcRef.FullName] = svcRef
		}
		cop.Steps[st.ID] = cs
	}
	cop.RequiredScopes = sortedKeys(reqScopeSet)

	// Build a CEL environment containing the real Core proto descriptors plus
	// synthetic typed descriptors for `input`, `steps`, and `auth`.
	env, err := buildCELEnv(files, cop)
	if err != nil {
		return nil, fmt.Errorf("build cel env: %w", err)
	}

	// Compile and type-check every step's expressions, and discover DAG dependencies.
	for _, st := range op.Steps {
		cs := cop.Steps[st.ID]
		depSet := map[string]struct{}{}

		if cs.Kind == StepKindCapabilities {
			ce, err := compileCELExpr(env, st.Capabilities.Resource, cel.StringType)
			if err != nil {
				return nil, fmt.Errorf("step %q capabilities.resource: %w", st.ID, err)
			}
			cs.CapResource = ce
			collectStepDeps(ce.AST, depSet)
		} else {
			reqDesc := cs.Method.Input()
			for _, fieldName := range sortedKeys(st.With) {
				fd := reqDesc.Fields().ByName(protoreflect.Name(fieldName))
				if fd == nil {
					return nil, fmt.Errorf("step %q with.%s: field %q does not exist on %s", st.ID, fieldName, fieldName, reqDesc.FullName())
				}
				expectedType, err := protoFieldCELType(fd)
				if err != nil {
					return nil, fmt.Errorf("step %q with.%s: %w", st.ID, fieldName, err)
				}
				ce, err := compileCELExpr(env, st.With[fieldName], expectedType)
				if err != nil {
					return nil, fmt.Errorf("step %q with.%s: %w", st.ID, fieldName, err)
				}
				cs.With[fieldName] = ce
				cs.WithFields[fieldName] = fd
				collectStepDeps(ce.AST, depSet)
			}
		}

		for dep := range depSet {
			if dep == st.ID {
				return nil, fmt.Errorf("step %q cannot depend on itself", st.ID)
			}
			if _, ok := cop.Steps[dep]; !ok {
				return nil, fmt.Errorf("step %q references unknown step %q", st.ID, dep)
			}
			cs.Deps = append(cs.Deps, dep)
		}
		sort.Strings(cs.Deps)
	}

	// Compute parallel execution waves via topological sort (also detects cycles).
	waves, err := computeWaves(op.Steps, cop.Steps)
	if err != nil {
		return nil, err
	}
	cop.Waves = waves

	// Compile and type-check every output field.
	for _, outName := range sortedKeys(op.Output) {
		ofs := op.Output[outName]
		cof := &CompiledOutputField{Name: outName}

		if ofs.When != "" {
			whenCE, err := compileCELExpr(env, ofs.When, cel.BoolType)
			if err != nil {
				return nil, fmt.Errorf("output.%s.when: %w", outName, err)
			}
			cof.WhenExpr = whenCE
			cof.IsNullable = true
		}

		if ofs.View != "" {
			cv, ok := views[ofs.View]
			if !ok {
				return nil, fmt.Errorf("output.%s: unknown view %q", outName, ofs.View)
			}
			if ofs.From == "" {
				return nil, fmt.Errorf("output.%s: view %q requires 'from' expression", outName, ofs.View)
			}
			fromCE, err := compileCELExpr(env, ofs.From, nil)
			if err != nil {
				return nil, fmt.Errorf("output.%s.from: %w", outName, err)
			}
			singleMsg := cel.ObjectType(string(cv.SourceMessage.FullName()))
			listMsg := cel.ListType(singleMsg)
			cof.IsView = true
			cof.ViewName = ofs.View
			cof.FromExpr = fromCE
			cof.MaxItems = ofs.MaxItems
			switch {
			case fromCE.OutputType.IsExactType(singleMsg):
				cof.GoType = cv.Name
				cof.JSONType = "object"
			case fromCE.OutputType.IsExactType(listMsg):
				cof.IsViewList = true
				cof.GoType = "[]" + cv.Name
				cof.JSONType = "array"
				cof.JSONItemsType = "object"
			default:
				return nil, fmt.Errorf("output.%s.from: cel type mismatch for %q: got %s, expected %s or %s",
					outName, ofs.From, fromCE.OutputType.String(), singleMsg.String(), listMsg.String())
			}
		} else {
			if ofs.Expr == "" {
				return nil, fmt.Errorf("output.%s: must specify either expr or view+from", outName)
			}
			valCE, err := compileCELExpr(env, ofs.Expr, nil)
			if err != nil {
				return nil, fmt.Errorf("output.%s: %w", outName, err)
			}
			goType, jsonType, err := celOutputGoType(valCE.OutputType)
			if err != nil {
				return nil, fmt.Errorf("output.%s: %w", outName, err)
			}
			cof.ValueExpr = valCE
			cof.GoType = goType
			cof.JSONType = jsonType
		}

		for _, fd := range ExtractOutputFieldRefs(views, cop, cof) {
			if err := checkFieldSensitivity(s.Surface, authMode, cof.WhenExpr != nil, fd, "output."+outName); err != nil {
				return nil, err
			}
		}

		cop.Output = append(cop.Output, cof)
	}

	return cop, nil
}

func validateSurfaceAuthz(s *spec.SurfaceSpec, op spec.OperationSpec, authMode string, rpcCall string, rule *authzv1.AuthzRule) error {
	if rule == nil {
		return fmt.Errorf("default-deny: Core RPC %s has no (facet.authz.v1.rule) option", rpcCall)
	}
	if rule.GetPublic() {
		return nil
	}
	if authMode == "public" {
		return fmt.Errorf("public auth violation: public operation %q cannot call authenticated Core RPC %s", op.Name, rpcCall)
	}
	if reqScope := rule.GetScope(); reqScope != "" && len(s.Auth.ScopeCeiling) > 0 {
		if !slices.Contains(s.Auth.ScopeCeiling, reqScope) {
			return fmt.Errorf("scope ceiling violation: RPC requires scope %q which is outside surface %q scope_ceiling %v", reqScope, s.Surface, s.Auth.ScopeCeiling)
		}
	}
	if s.Surface == "mcp" {
		switch rule.GetAiAgentPolicy() {
		case authzv1.AIAgentPolicy_AI_AGENT_POLICY_DENY:
			return fmt.Errorf("AI agent policy violation: MCP surface cannot expose RPC %s marked AI_AGENT_POLICY_DENY", rpcCall)
		case authzv1.AIAgentPolicy_AI_AGENT_POLICY_REQUIRE_CONFIRMATION:
			if op.MCP == nil || !op.MCP.RequireConfirmation {
				return fmt.Errorf("AI agent policy violation: MCP operation %q calls %s (AI_AGENT_POLICY_REQUIRE_CONFIRMATION) without setting mcp.require_confirmation: true", op.Name, rpcCall)
			}
		}
	}
	return nil
}

// ExtractAuthzRule extracts the (facet.authz.v1.rule) MethodOptions extension from md.
func ExtractAuthzRule(md protoreflect.MethodDescriptor) (*authzv1.AuthzRule, error) {
	opts := md.Options()
	if opts == nil {
		return nil, nil
	}
	// Because protocompile loads dynamic descriptors while authzv1.E_Rule is generated,
	// we marshal/unmarshal the raw MethodOptions bytes so the generated extension parses cleanly.
	raw, err := proto.Marshal(opts)
	if err != nil {
		return nil, fmt.Errorf("marshal method options: %w", err)
	}
	var concrete descriptorpb.MethodOptions
	if err := proto.Unmarshal(raw, &concrete); err != nil {
		return nil, fmt.Errorf("unmarshal method options: %w", err)
	}
	if !proto.HasExtension(&concrete, authzv1.E_Rule) {
		return nil, nil
	}
	ext := proto.GetExtension(&concrete, authzv1.E_Rule)
	rule, _ := ext.(*authzv1.AuthzRule)
	return rule, nil
}

// ExtractFieldSensitivity extracts the (facet.authz.v1.sensitivity) FieldOptions extension from fd.
func ExtractFieldSensitivity(fd protoreflect.FieldDescriptor) (authzv1.FieldSensitivity, error) {
	opts := fd.Options()
	if opts == nil {
		return authzv1.FieldSensitivity_FIELD_SENSITIVITY_UNSPECIFIED, nil
	}
	raw, err := proto.Marshal(opts)
	if err != nil {
		return authzv1.FieldSensitivity_FIELD_SENSITIVITY_UNSPECIFIED, fmt.Errorf("marshal field options for %s: %w", fd.FullName(), err)
	}
	var concrete descriptorpb.FieldOptions
	if err := proto.Unmarshal(raw, &concrete); err != nil {
		return authzv1.FieldSensitivity_FIELD_SENSITIVITY_UNSPECIFIED, fmt.Errorf("unmarshal field options for %s: %w", fd.FullName(), err)
	}
	if !proto.HasExtension(&concrete, authzv1.E_Sensitivity) {
		return authzv1.FieldSensitivity_FIELD_SENSITIVITY_UNSPECIFIED, nil
	}
	ext := proto.GetExtension(&concrete, authzv1.E_Sensitivity)
	sens, _ := ext.(authzv1.FieldSensitivity)
	return sens, nil
}

func checkFieldSensitivityForSurface(surface string, fd protoreflect.FieldDescriptor, location string) error {
	sens, err := ExtractFieldSensitivity(fd)
	if err != nil {
		return fmt.Errorf("%s: %w", location, err)
	}
	switch sens {
	case authzv1.FieldSensitivity_FIELD_SENSITIVITY_SECRET:
		return fmt.Errorf("field sensitivity violation: %s exposes SECRET field %s", location, fd.FullName())
	case authzv1.FieldSensitivity_FIELD_SENSITIVITY_INTERNAL:
		if surface != "internal" {
			return fmt.Errorf("field sensitivity violation: %s exposes INTERNAL field %s on surface %q", location, fd.FullName(), surface)
		}
	}
	return nil
}

func checkFieldSensitivity(surface, authMode string, guarded bool, fd protoreflect.FieldDescriptor, location string) error {
	if err := checkFieldSensitivityForSurface(surface, fd, location); err != nil {
		return err
	}
	sens, err := ExtractFieldSensitivity(fd)
	if err != nil {
		return fmt.Errorf("%s: %w", location, err)
	}
	if sens == authzv1.FieldSensitivity_FIELD_SENSITIVITY_PII {
		if authMode == "public" {
			return fmt.Errorf("field sensitivity violation: %s exposes PII field %s on auth: public operation", location, fd.FullName())
		}
		if surface == "mcp" && !guarded {
			return fmt.Errorf("field sensitivity violation: %s exposes PII field %s on MCP surface without a when: guard", location, fd.FullName())
		}
	}
	return nil
}

// ExtractOutputFieldRefs returns all Core proto FieldDescriptors referenced by an operation output field
// (either via a View whitelist or via CEL select chains rooted at steps.<stepID>).
func ExtractOutputFieldRefs(views map[string]*CompiledView, op *CompiledOperation, out *CompiledOutputField) []protoreflect.FieldDescriptor {
	return extractOutputFieldRefs(views, op, out, false)
}

// ExtractOutputLeafFieldRefs returns only the leaf Core proto FieldDescriptors projected by an output field,
// plus any intermediate message fields explicitly annotated with a non-UNSPECIFIED sensitivity.
// This keeps Data Lineage audit reports free of noisy response/wrapper fields like GetCustomerResponse.customer.
func ExtractOutputLeafFieldRefs(views map[string]*CompiledView, op *CompiledOperation, out *CompiledOutputField) []protoreflect.FieldDescriptor {
	return extractOutputFieldRefs(views, op, out, true)
}

func extractOutputFieldRefs(views map[string]*CompiledView, op *CompiledOperation, out *CompiledOutputField, leafOnly bool) []protoreflect.FieldDescriptor {
	var refs []protoreflect.FieldDescriptor
	seen := map[protoreflect.FullName]struct{}{}
	add := func(fd protoreflect.FieldDescriptor) {
		if fd == nil {
			return
		}
		if _, ok := seen[fd.FullName()]; ok {
			return
		}
		seen[fd.FullName()] = struct{}{}
		refs = append(refs, fd)
	}
	addChain := func(chain []protoreflect.FieldDescriptor) {
		if len(chain) == 0 {
			return
		}
		if !leafOnly {
			for _, fd := range chain {
				add(fd)
			}
			return
		}
		for i, fd := range chain {
			if i == len(chain)-1 {
				add(fd)
				continue
			}
			if sens, err := ExtractFieldSensitivity(fd); err == nil && sens != authzv1.FieldSensitivity_FIELD_SENSITIVITY_UNSPECIFIED {
				add(fd)
			}
		}
	}
	if out.IsView {
		if cv, ok := views[out.ViewName]; ok {
			for _, f := range cv.Fields {
				addChain(f.Path)
			}
		}
		return refs
	}
	if out.ValueExpr == nil || out.ValueExpr.AST == nil {
		return refs
	}
	var walk func(e celast.Expr)
	walk = func(e celast.Expr) {
		switch e.Kind() {
		case celast.SelectKind:
			if fields := resolveCELStepSelect(op, e); len(fields) > 0 {
				addChain(fields)
				return
			}
			walk(e.AsSelect().Operand())
		case celast.CallKind:
			call := e.AsCall()
			if call.IsMemberFunction() {
				walk(call.Target())
			}
			for _, arg := range call.Args() {
				walk(arg)
			}
		case celast.ListKind:
			for _, el := range e.AsList().Elements() {
				walk(el)
			}
		case celast.StructKind:
			for _, f := range e.AsStruct().Fields() {
				walk(f.AsStructField().Value())
			}
		case celast.MapKind:
			for _, ent := range e.AsMap().Entries() {
				me := ent.AsMapEntry()
				walk(me.Key())
				walk(me.Value())
			}
		case celast.ComprehensionKind:
			comp := e.AsComprehension()
			walk(comp.IterRange())
			walk(comp.AccuInit())
			walk(comp.LoopCondition())
			walk(comp.LoopStep())
			walk(comp.Result())
		}
	}
	walk(out.ValueExpr.AST.NativeRep().Expr())
	return refs
}

func resolveCELStepSelect(op *CompiledOperation, e celast.Expr) []protoreflect.FieldDescriptor {
	var names []string
	cur := e
	for cur.Kind() == celast.SelectKind {
		sel := cur.AsSelect()
		if sel.IsTestOnly() {
			return nil
		}
		names = append(names, sel.FieldName())
		cur = sel.Operand()
	}
	if cur.Kind() != celast.IdentKind || cur.AsIdent() != "steps" || len(names) < 2 {
		return nil
	}
	slices.Reverse(names)
	st, ok := op.Steps[names[0]]
	if !ok || st.Kind != StepKindRPC || st.Method == nil {
		return nil
	}
	msg := st.Method.Output()
	var chain []protoreflect.FieldDescriptor
	for i := 1; i < len(names); i++ {
		fd := msg.Fields().ByName(protoreflect.Name(names[i]))
		if fd == nil {
			return chain
		}
		chain = append(chain, fd)
		if fd.Kind() == protoreflect.MessageKind && !fd.IsList() && !fd.IsMap() {
			msg = fd.Message()
		} else {
			break
		}
	}
	return chain
}

func buildCELEnv(files *protoregistry.Files, cop *CompiledOperation) (*cel.Env, error) {
	synthFile, err := buildSynthDescriptor(files, cop)
	if err != nil {
		return nil, err
	}

	// Copy files into a per-operation registry that includes the synthetic descriptor.
	opFiles := new(protoregistry.Files)
	files.RangeFiles(func(fd protoreflect.FileDescriptor) bool {
		_ = opFiles.RegisterFile(fd)
		return true
	})
	if err := opFiles.RegisterFile(synthFile); err != nil {
		return nil, fmt.Errorf("register synthetic descriptor: %w", err)
	}

	authType := cel.ObjectType(synthPkg + ".Auth")

	return cel.NewEnv(
		cel.TypeDescs(opFiles),
		cel.Variable("input", cel.ObjectType(synthPkg+".Input")),
		cel.Variable("steps", cel.ObjectType(synthPkg+".Steps")),
		cel.Variable("auth", authType),
		cel.Function("has_scope",
			cel.MemberOverload("facet_auth_has_scope_string",
				[]*cel.Type{authType, cel.StringType},
				cel.BoolType,
			),
		),
		cel.Function("is_authenticated",
			cel.MemberOverload("facet_auth_is_authenticated",
				[]*cel.Type{authType},
				cel.BoolType,
			),
		),
	)
}

func buildSynthDescriptor(files *protoregistry.Files, cop *CompiledOperation) (protoreflect.FileDescriptor, error) {
	deps := map[string]struct{}{}

	inputMsg := &descriptorpb.DescriptorProto{Name: new("Input")}
	for i, in := range cop.Inputs {
		ft, label, err := specTypeToProtoFieldType(in.SpecType)
		if err != nil {
			return nil, err
		}
		inputMsg.Field = append(inputMsg.Field, &descriptorpb.FieldDescriptorProto{
			Name:     new(in.Name),
			Number:   new(int32(i + 1)),
			Label:    label.Enum(),
			Type:     ft.Enum(),
			JsonName: new(in.Name),
		})
	}

	stepsMsg := &descriptorpb.DescriptorProto{Name: new("Steps")}
	for i, st := range cop.Spec.Steps {
		cs := cop.Steps[st.ID]
		if cs.Kind == StepKindRPC {
			outDesc := cs.Method.Output()
			deps[outDesc.ParentFile().Path()] = struct{}{}
			stepsMsg.Field = append(stepsMsg.Field, &descriptorpb.FieldDescriptorProto{
				Name:     new(cs.ID),
				Number:   new(int32(i + 1)),
				Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
				Type:     descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(),
				TypeName: new("." + string(outDesc.FullName())),
				JsonName: new(cs.ID),
			})
		} else {
			entryName := mapEntryName(cs.ID)
			stepsMsg.NestedType = append(stepsMsg.NestedType, &descriptorpb.DescriptorProto{
				Name:    new(entryName),
				Options: &descriptorpb.MessageOptions{MapEntry: new(true)},
				Field: []*descriptorpb.FieldDescriptorProto{
					{
						Name:   new("key"),
						Number: proto.Int32(1),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
					},
					{
						Name:   new("value"),
						Number: proto.Int32(2),
						Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
						Type:   descriptorpb.FieldDescriptorProto_TYPE_BOOL.Enum(),
					},
				},
			})
			stepsMsg.Field = append(stepsMsg.Field, &descriptorpb.FieldDescriptorProto{
				Name:     new(cs.ID),
				Number:   new(int32(i + 1)),
				Label:    descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum(),
				Type:     descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(),
				TypeName: new("." + synthPkg + ".Steps." + entryName),
				JsonName: new(cs.ID),
			})
		}
	}

	authMsg := &descriptorpb.DescriptorProto{Name: new("Auth")}

	depList := sortedKeys(deps)
	fdp := &descriptorpb.FileDescriptorProto{
		Name:        new(fmt.Sprintf("facet_synth_%s.proto", cop.Spec.Name)),
		Package:     new(synthPkg),
		Syntax:      new("proto3"),
		Dependency:  depList,
		MessageType: []*descriptorpb.DescriptorProto{inputMsg, stepsMsg, authMsg},
	}

	return protodesc.NewFile(fdp, files)
}

func compileCELExpr(env *cel.Env, raw string, expected *cel.Type) (*CompiledExpr, error) {
	ast, iss := env.Compile(raw)
	if iss.Err() != nil {
		return nil, fmt.Errorf("cel compile %q: %w", raw, iss.Err())
	}
	outType := ast.OutputType()
	if expected != nil && !outType.IsExactType(expected) {
		return nil, fmt.Errorf("cel type mismatch for %q: got %s, expected %s", raw, outType.String(), expected.String())
	}
	return &CompiledExpr{
		Raw:        raw,
		AST:        ast,
		OutputType: outType,
	}, nil
}

func collectStepDeps(a *cel.Ast, deps map[string]struct{}) {
	var walk func(e celast.Expr)
	walk = func(e celast.Expr) {
		if e == nil {
			return
		}
		switch e.Kind() {
		case celast.SelectKind:
			sel := e.AsSelect()
			if sel.Operand().Kind() == celast.IdentKind && sel.Operand().AsIdent() == "steps" {
				deps[sel.FieldName()] = struct{}{}
				return
			}
			walk(sel.Operand())
		case celast.CallKind:
			call := e.AsCall()
			if call.IsMemberFunction() {
				walk(call.Target())
			}
			for _, arg := range call.Args() {
				walk(arg)
			}
		case celast.ListKind:
			for _, el := range e.AsList().Elements() {
				walk(el)
			}
		case celast.MapKind:
			for _, entry := range e.AsMap().Entries() {
				me := entry.AsMapEntry()
				walk(me.Key())
				walk(me.Value())
			}
		}
	}
	walk(a.NativeRep().Expr())
}

func computeWaves(orderedSpecs []spec.StepSpec, steps map[string]*CompiledStep) ([][]*CompiledStep, error) {
	inDegree := make(map[string]int, len(steps))
	dependents := make(map[string][]string, len(steps))
	for _, st := range orderedSpecs {
		cs := steps[st.ID]
		inDegree[cs.ID] = len(cs.Deps)
		for _, dep := range cs.Deps {
			dependents[dep] = append(dependents[dep], cs.ID)
		}
	}

	var waves [][]*CompiledStep
	scheduled := 0
	for scheduled < len(steps) {
		var wave []*CompiledStep
		for _, st := range orderedSpecs {
			if inDegree[st.ID] == 0 {
				wave = append(wave, steps[st.ID])
			}
		}
		if len(wave) == 0 {
			return nil, fmt.Errorf("cyclic dependency detected among steps")
		}
		for _, cs := range wave {
			inDegree[cs.ID] = -1
			scheduled++
			for _, next := range dependents[cs.ID] {
				inDegree[next]--
			}
		}
		waves = append(waves, wave)
	}
	return waves, nil
}

func resolveRPC(files *protoregistry.Files, call string) (protoreflect.MethodDescriptor, *CompiledServiceRef, error) {
	parts := strings.Split(call, "/")
	if len(parts) != 2 {
		return nil, nil, fmt.Errorf("invalid RPC call %q (expected pkg.Service/Method)", call)
	}
	svcFull := parts[0]
	methodName := parts[1]
	desc, err := files.FindDescriptorByName(protoreflect.FullName(svcFull))
	if err != nil {
		return nil, nil, fmt.Errorf("service %q not found: %w", svcFull, err)
	}
	sd, ok := desc.(protoreflect.ServiceDescriptor)
	if !ok {
		return nil, nil, fmt.Errorf("%q is not a protobuf service", svcFull)
	}
	md := sd.Methods().ByName(protoreflect.Name(methodName))
	if md == nil {
		return nil, nil, fmt.Errorf("method %q not found on service %q", methodName, svcFull)
	}
	impPath, pkgAlias := goPackageFromFile(sd.ParentFile())
	ref := &CompiledServiceRef{
		FullName:       string(sd.FullName()),
		PackageName:    string(sd.ParentFile().Package()),
		ServiceName:    string(sd.Name()),
		GoImportPath:   impPath,
		GoPackageAlias: pkgAlias,
		ConnectPkgPath: impPath + "/" + pkgAlias + "connect",
		ConnectAlias:   pkgAlias + "connect",
	}
	return md, ref, nil
}

func resolveFieldPath(md protoreflect.MessageDescriptor, dotted string) ([]protoreflect.FieldDescriptor, error) {
	parts := strings.Split(dotted, ".")
	var chain []protoreflect.FieldDescriptor
	cur := md
	for i, part := range parts {
		fd := cur.Fields().ByName(protoreflect.Name(part))
		if fd == nil {
			return nil, fmt.Errorf("field %q not found on message %s", part, cur.FullName())
		}
		chain = append(chain, fd)
		if i < len(parts)-1 {
			if fd.Kind() != protoreflect.MessageKind || fd.IsList() || fd.IsMap() {
				return nil, fmt.Errorf("field %q on %s is not a singular message", part, cur.FullName())
			}
			cur = fd.Message()
		}
	}
	return chain, nil
}

func goPackageFromFile(fd protoreflect.FileDescriptor) (importPath string, alias string) {
	opts, _ := fd.Options().(*descriptorpb.FileOptions)
	if opts != nil && opts.GoPackage != nil {
		gp := opts.GetGoPackage()
		if before, after, ok := strings.CutLast(gp, ";"); ok {
			return before, after
		}
		parts := strings.Split(gp, "/")
		return gp, parts[len(parts)-1]
	}
	pkg := strings.ReplaceAll(string(fd.Package()), ".", "_")
	return string(fd.Package()), pkg
}

func specValueTypes(t string) (goType, jsonType, itemsType string, err error) {
	if base, ok := strings.CutSuffix(t, "[]"); ok {
		bGo, bJSON, _, err := specValueTypes(base)
		if err != nil {
			return "", "", "", fmt.Errorf("unsupported array type %q: %w", t, err)
		}
		return "[]" + bGo, "array", bJSON, nil
	}
	switch t {
	case "string":
		return "string", "string", "", nil
	case "int64":
		return "int64", "integer", "", nil
	case "bool":
		return "bool", "boolean", "", nil
	case "double":
		return "float64", "number", "", nil
	default:
		return "", "", "", fmt.Errorf("unsupported type %q (expected string, int64, bool, double, or [] array)", t)
	}
}

func specTypeToProtoFieldType(t string) (descriptorpb.FieldDescriptorProto_Type, descriptorpb.FieldDescriptorProto_Label, error) {
	label := descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL
	if base, ok := strings.CutSuffix(t, "[]"); ok {
		t = base
		label = descriptorpb.FieldDescriptorProto_LABEL_REPEATED
	}
	switch t {
	case "string":
		return descriptorpb.FieldDescriptorProto_TYPE_STRING, label, nil
	case "int64":
		return descriptorpb.FieldDescriptorProto_TYPE_INT64, label, nil
	case "bool":
		return descriptorpb.FieldDescriptorProto_TYPE_BOOL, label, nil
	case "double":
		return descriptorpb.FieldDescriptorProto_TYPE_DOUBLE, label, nil
	default:
		return 0, 0, fmt.Errorf("unsupported input type %q", t)
	}
}

func protoFieldCELType(fd protoreflect.FieldDescriptor) (*cel.Type, error) {
	switch fd.Kind() {
	case protoreflect.StringKind:
		return cel.StringType, nil
	case protoreflect.Int32Kind, protoreflect.Int64Kind, protoreflect.Sint32Kind, protoreflect.Sint64Kind:
		return cel.IntType, nil
	case protoreflect.Uint32Kind, protoreflect.Uint64Kind:
		return cel.UintType, nil
	case protoreflect.BoolKind:
		return cel.BoolType, nil
	case protoreflect.FloatKind, protoreflect.DoubleKind:
		return cel.DoubleType, nil
	case protoreflect.MessageKind:
		return cel.ObjectType(string(fd.Message().FullName())), nil
	default:
		return nil, fmt.Errorf("unsupported proto field kind %s", fd.Kind())
	}
}

func protoFieldGoType(fd protoreflect.FieldDescriptor) (string, error) {
	switch fd.Kind() {
	case protoreflect.StringKind:
		return "string", nil
	case protoreflect.Int32Kind, protoreflect.Sint32Kind:
		return "int32", nil
	case protoreflect.Int64Kind, protoreflect.Sint64Kind:
		return "int64", nil
	case protoreflect.Uint32Kind:
		return "uint32", nil
	case protoreflect.Uint64Kind:
		return "uint64", nil
	case protoreflect.BoolKind:
		return "bool", nil
	case protoreflect.FloatKind:
		return "float32", nil
	case protoreflect.DoubleKind:
		return "float64", nil
	default:
		return "", fmt.Errorf("unsupported view leaf proto field kind %s", fd.Kind())
	}
}

func celOutputGoType(t *cel.Type) (goType, jsonType string, err error) {
	switch {
	case t.IsExactType(cel.StringType):
		return "string", "string", nil
	case t.IsExactType(cel.IntType):
		return "int64", "integer", nil
	case t.IsExactType(cel.UintType):
		return "uint64", "integer", nil
	case t.IsExactType(cel.BoolType):
		return "bool", "boolean", nil
	case t.IsExactType(cel.DoubleType):
		return "float64", "number", nil
	default:
		return "", "", fmt.Errorf("unsupported scalar output CEL type %s (use a named view for messages)", t.String())
	}
}

func mapEntryName(field string) string {
	var b strings.Builder
	upper := true
	for _, r := range field {
		if r == '_' {
			upper = true
			continue
		}
		if upper && r >= 'a' && r <= 'z' {
			b.WriteRune(r - 'a' + 'A')
			upper = false
		} else {
			b.WriteRune(r)
			upper = false
		}
	}
	b.WriteString("Entry")
	return b.String()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
