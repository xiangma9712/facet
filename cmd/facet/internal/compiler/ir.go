package compiler

import (
	"time"

	"cel.dev/cel-go/cel"
	"github.com/xiangma9712/facet/cmd/facet/internal/spec"
	authzv1 "github.com/xiangma9712/facet/gen/proto/facet/authz/v1"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// CompiledSurface is the fully type-checked Intermediate Representation (IR)
// consumed by code generators (Go BFF, MCP JSON Schema, OpenAPI, etc.).
type CompiledSurface struct {
	Spec       *spec.SurfaceSpec
	Views      map[string]*CompiledView
	Operations []*CompiledOperation
	Services   []*CompiledServiceRef
	HasCustom  bool
}

// CompiledServiceRef tracks each distinct Core protobuf service called by this surface
// so codegen can emit typed Connect client dependencies.
type CompiledServiceRef struct {
	FullName       string // e.g. "examples.commerce.v1.OrderService"
	PackageName    string // e.g. "examples.commerce.v1"
	ServiceName    string // e.g. "OrderService"
	GoImportPath   string // e.g. "github.com/xiangma9712/facet/gen/proto/examples/commerce/v1"
	GoPackageAlias string // e.g. "commercev1"
	ConnectPkgPath string // e.g. "github.com/xiangma9712/facet/gen/proto/examples/commerce/v1/commercev1connect"
	ConnectAlias   string // e.g. "commercev1connect"
}

// CompiledView is a validated whitelist projection over a Core protobuf message.
type CompiledView struct {
	Name          string
	SourceMessage protoreflect.MessageDescriptor
	GoImportPath  string
	GoPkgAlias    string
	Fields        []*CompiledViewField
}

type CompiledViewField struct {
	OutputName string
	Path       []protoreflect.FieldDescriptor
	GoType     string
}

type CompiledOperation struct {
	Spec           spec.OperationSpec
	AuthMode       string // "required", "optional", or "public"
	IsCustom       bool
	RequiredScopes []string // sorted unique scopes required by this operation's RPC steps
	Inputs         []*CompiledInputField
	Steps          map[string]*CompiledStep
	// Waves groups steps into parallel execution waves computed via topological sort.
	// Every step in Waves[i] depends only on inputs or steps in Waves[0..i-1].
	Waves  [][]*CompiledStep
	Output []*CompiledOutputField
}

type CompiledInputField struct {
	Name          string
	SpecType      string // "string", "int64", "bool", "double", "string[]", "int64[]", etc.
	GoType        string
	JSONType      string
	JSONItemsType string // populated when JSONType == "array"

	// Optional validation constraints from InputFieldSpec.
	Required  bool
	Min       *float64
	Max       *float64
	MinLength *int
	MaxLength *int
	Pattern   string
	Enum      []string
}

type StepKind string

const (
	StepKindRPC          StepKind = "rpc"
	StepKindCapabilities StepKind = "capabilities"
)

type CompiledStep struct {
	ID       string
	Kind     StepKind
	Optional bool
	Timeout  time.Duration
	Deps     []string

	// RPC fields
	ServiceRef *CompiledServiceRef
	Method     protoreflect.MethodDescriptor
	AuthzRule  *authzv1.AuthzRule
	With       map[string]*CompiledExpr                // proto request field name -> type-checked CEL AST
	WithFields map[string]protoreflect.FieldDescriptor // proto request field descriptors for exact Go casts

	// Capabilities fields
	CapResource *CompiledExpr
	CapActions  []string
}

type CompiledOutputField struct {
	Name          string
	GoType        string
	JSONType      string
	JSONItemsType string
	IsView        bool
	IsViewList    bool
	ViewName      string
	MaxItems      int
	FromExpr      *CompiledExpr // populated when IsView == true and !IsCustom
	ValueExpr     *CompiledExpr // populated when IsView == false and !IsCustom
	WhenExpr      *CompiledExpr // optional boolean guard expression (e.g. auth.has_scope('pii:read'))
	IsNullable    bool          // true when guarded by WhenExpr (omitempty pointer)
}

type CompiledExpr struct {
	Raw        string
	AST        *cel.Ast
	OutputType *cel.Type
}
