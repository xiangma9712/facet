package spec

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// SurfaceSpec is the declarative projection & composition specification for one BFF surface.
type SurfaceSpec struct {
	Version    string              `yaml:"version"`
	Surface    string              `yaml:"surface"`
	Package    string              `yaml:"package"`
	Transport  TransportSpec       `yaml:"transport"`
	Auth       AuthSpec            `yaml:"auth"`
	Views      map[string]ViewSpec `yaml:"views"`
	Operations []OperationSpec     `yaml:"operations"`
}

type TransportSpec struct {
	Type string `yaml:"type"` // "http" or "mcp"
}

type AuthSpec struct {
	Adapter      string   `yaml:"adapter"`
	Exchange     string   `yaml:"exchange"`
	ScopeCeiling []string `yaml:"scope_ceiling"`
}

// ViewSpec defines a reusable whitelist projection over a Core Protobuf message.
type ViewSpec struct {
	Source string            `yaml:"source"`
	Pick   map[string]string `yaml:"pick"`
}

// InputFieldSpec supports both concise scalar shorthand (`order_id: string`)
// and validated mapping form (`{ type: int64, min: 1, max: 100 }`).
type InputFieldSpec struct {
	Type      string   `yaml:"type"`
	Required  bool     `yaml:"required,omitempty"`
	Min       *float64 `yaml:"min,omitempty"`
	Max       *float64 `yaml:"max,omitempty"`
	MinLength *int     `yaml:"min_length,omitempty"`
	MaxLength *int     `yaml:"max_length,omitempty"`
	Pattern   string   `yaml:"pattern,omitempty"`
	Enum      []string `yaml:"enum,omitempty"`
}

func (f *InputFieldSpec) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		f.Type = value.Value
		return nil
	}
	if value.Kind == yaml.MappingNode {
		type rawInputField InputFieldSpec
		var raw rawInputField
		if err := value.Decode(&raw); err != nil {
			return err
		}
		*f = InputFieldSpec(raw)
		return nil
	}
	return fmt.Errorf("invalid input field spec at line %d: expected scalar type or mapping", value.Line)
}

type OperationSpec struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	// Auth controls edge authentication for this operation: "required" (default), "optional", or "public".
	Auth string `yaml:"auth,omitempty"`
	// Handler may be set to "custom" (Escape Hatch) to implement the operation body in Go
	// while keeping generated routing, schemas, Token Exchange, and error handling.
	Handler string                     `yaml:"handler,omitempty"`
	HTTP    *HTTPSpec                  `yaml:"http,omitempty"`
	MCP     *MCPSpec                   `yaml:"mcp,omitempty"`
	Input   map[string]InputFieldSpec  `yaml:"input"`
	Steps   []StepSpec                 `yaml:"steps,omitempty"`
	Output  map[string]OutputFieldSpec `yaml:"output"`
}

type HTTPSpec struct {
	Method       string            `yaml:"method"`
	Path         string            `yaml:"path"`
	Query        []string          `yaml:"query,omitempty"`
	Headers      map[string]string `yaml:"headers,omitempty"`
	Status       int               `yaml:"status,omitempty"`
	CacheControl string            `yaml:"cache_control,omitempty"`
	Deprecated   bool              `yaml:"deprecated,omitempty"`
	Sunset       string            `yaml:"sunset,omitempty"`
}

type MCPSpec struct {
	ReadOnly            bool `yaml:"read_only"`
	Destructive         bool `yaml:"destructive"`
	Idempotent          bool `yaml:"idempotent"`
	RequireConfirmation bool `yaml:"require_confirmation"`
}

type StepSpec struct {
	ID           string                `yaml:"id"`
	Call         string                `yaml:"call,omitempty"`
	With         map[string]string     `yaml:"with,omitempty"`
	Capabilities *CapabilitiesStepSpec `yaml:"capabilities,omitempty"`
	Timeout      string                `yaml:"timeout,omitempty"`
	OnError      string                `yaml:"on_error,omitempty"` // "fail" (default) or "optional"
}

type CapabilitiesStepSpec struct {
	Resource string   `yaml:"resource"`
	Actions  []string `yaml:"actions"`
}

// OutputFieldSpec supports ergonomic YAML forms:
//  1. Scalar shorthand:         customer_name: "steps.customer.customer.display_name" (or type name for handler: custom, e.g. "int64", "string[]")
//  2. Conditional expression:   customer_email: { expr: "steps.customer.customer.email", when: "auth.has_scope('pii:read')" }
//  3. Named View projection:    order: { view: OrderSummary, from: "steps.order.order" }
//  4. Repeated View projection: orders: { view: OrderSummary, from: "steps.list.orders", max_items: 20 }
type OutputFieldSpec struct {
	Expr     string `yaml:"expr,omitempty"`
	Type     string `yaml:"type,omitempty"`
	When     string `yaml:"when,omitempty"`
	View     string `yaml:"view,omitempty"`
	From     string `yaml:"from,omitempty"`
	List     bool   `yaml:"list,omitempty"`
	MaxItems int    `yaml:"max_items,omitempty"`
}

func (o *OutputFieldSpec) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		o.Expr = value.Value
		return nil
	}
	if value.Kind == yaml.MappingNode {
		type rawOutputField OutputFieldSpec
		var raw rawOutputField
		if err := value.Decode(&raw); err != nil {
			return err
		}
		*o = OutputFieldSpec(raw)
		return nil
	}
	return fmt.Errorf("invalid output field spec at line %d: expected scalar or mapping", value.Line)
}
