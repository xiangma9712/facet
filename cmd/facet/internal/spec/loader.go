package spec

import (
	"fmt"
	"os"
	"regexp"

	"gopkg.in/yaml.v3"
)

// LoadFile reads and performs structural validation on a Surface Spec YAML file.
func LoadFile(path string) (*SurfaceSpec, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: path is an explicit surface spec YAML CLI input
	if err != nil {
		return nil, fmt.Errorf("read surface spec %s: %w", path, err)
	}
	return Parse(data)
}

// Parse unmarshals and validates structural invariants of a Surface Spec.
func Parse(data []byte) (*SurfaceSpec, error) {
	var s SurfaceSpec
	if err := yaml.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse surface spec yaml: %w", err)
	}
	if s.Version != "v1" {
		return nil, fmt.Errorf("unsupported surface spec version %q (expected v1)", s.Version)
	}
	if s.Surface == "" {
		return nil, fmt.Errorf("surface name is required")
	}
	if s.Package == "" {
		s.Package = s.Surface + "bff"
	}
	if s.Transport.Type != "http" && s.Transport.Type != "mcp" {
		return nil, fmt.Errorf("unsupported transport type %q (expected http or mcp)", s.Transport.Type)
	}
	if len(s.Operations) == 0 {
		return nil, fmt.Errorf("at least one operation must be defined")
	}
	for name, v := range s.Views {
		if v.Source == "" {
			return nil, fmt.Errorf("view %q missing source message", name)
		}
		if len(v.Pick) == 0 {
			return nil, fmt.Errorf("view %q must pick at least one field (whitelist required)", name)
		}
	}
	for i := range s.Operations {
		op := &s.Operations[i]
		if op.Name == "" {
			return nil, fmt.Errorf("operation missing name")
		}
		if op.Auth == "" {
			op.Auth = "required"
		}
		if op.Auth != "required" && op.Auth != "optional" && op.Auth != "public" {
			return nil, fmt.Errorf("operation %q invalid auth mode %q (expected required, optional, or public)", op.Name, op.Auth)
		}
		if op.Handler != "" && op.Handler != "custom" {
			return nil, fmt.Errorf("operation %q invalid handler %q (expected empty or \"custom\")", op.Name, op.Handler)
		}
		if s.Transport.Type == "http" && op.HTTP == nil {
			return nil, fmt.Errorf("operation %q on http surface must define http.method and http.path", op.Name)
		}
		if op.HTTP != nil && op.HTTP.Status != 0 && (op.HTTP.Status < 200 || op.HTTP.Status >= 600) {
			return nil, fmt.Errorf("operation %q invalid http.status %d", op.Name, op.HTTP.Status)
		}

		for inName, inf := range op.Input {
			if inf.Type == "" {
				return nil, fmt.Errorf("operation %q input %q missing type", op.Name, inName)
			}
			if inf.Min != nil && inf.Max != nil && *inf.Min > *inf.Max {
				return nil, fmt.Errorf("operation %q input %q has min (%v) > max (%v)", op.Name, inName, *inf.Min, *inf.Max)
			}
			if inf.MinLength != nil && inf.MaxLength != nil && *inf.MinLength > *inf.MaxLength {
				return nil, fmt.Errorf("operation %q input %q has min_length (%d) > max_length (%d)", op.Name, inName, *inf.MinLength, *inf.MaxLength)
			}
			if inf.Pattern != "" {
				if _, err := regexp.Compile(inf.Pattern); err != nil {
					return nil, fmt.Errorf("operation %q input %q invalid regex pattern %q: %w", op.Name, inName, inf.Pattern, err)
				}
			}
		}

		if op.Handler == "custom" {
			if len(op.Steps) > 0 {
				return nil, fmt.Errorf("operation %q with handler: custom must not define steps", op.Name)
			}
			continue
		}

		if len(op.Steps) == 0 {
			return nil, fmt.Errorf("operation %q must define at least one step (or set handler: custom)", op.Name)
		}
		seenSteps := map[string]struct{}{}
		for _, st := range op.Steps {
			if st.ID == "" {
				return nil, fmt.Errorf("operation %q has step without id", op.Name)
			}
			if _, dup := seenSteps[st.ID]; dup {
				return nil, fmt.Errorf("operation %q has duplicate step id %q", op.Name, st.ID)
			}
			seenSteps[st.ID] = struct{}{}
			if (st.Call == "" && st.Capabilities == nil) || (st.Call != "" && st.Capabilities != nil) {
				return nil, fmt.Errorf("operation %q step %q must set exactly one of call or capabilities", op.Name, st.ID)
			}
			if st.OnError != "" && st.OnError != "fail" && st.OnError != "optional" {
				return nil, fmt.Errorf("operation %q step %q invalid on_error %q", op.Name, st.ID, st.OnError)
			}
		}
	}
	return &s, nil
}
