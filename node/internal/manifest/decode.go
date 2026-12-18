package manifest

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

const MaxBytes = 128 << 10

var decimal = regexp.MustCompile("^(0|[1-9][0-9]{0,19})$")

func forbidden(r rune) bool {
	return r == utf8.RuneError || unicode.IsOneOf([]*unicode.RangeTable{unicode.Cc, unicode.Cf, unicode.Cs, unicode.Zl, unicode.Zp}, r)
}

func ParseYAML(input []byte) (Plan, error) {
	// Reject raw formatting controls before YAML folds line separators.
	if len(input) == 0 || len(input) > MaxBytes || bytes.IndexFunc(input, func(r rune) bool { return r != '\r' && r != '\n' && r != '\t' && forbidden(r) }) != -1 {
		return Plan{}, errors.New("invalid manifest size or encoding")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(input))
	var root yaml.Node
	if err := decoder.Decode(&root); err != nil || len(root.Content) != 1 {
		return Plan{}, errors.New("invalid manifest document")
	}
	if err := decoder.Decode(&yaml.Node{}); !errors.Is(err, io.EOF) {
		return Plan{}, errors.New("expected exactly one document")
	}
	return convert(root.Content[0], false)
}

func convert(root *yaml.Node, form bool) (Plan, error) {
	var plan Plan
	if err := assign(root, reflect.ValueOf(&plan).Elem(), "plan", form); err != nil {
		return Plan{}, err
	}
	if err := plan.Validate(); err != nil {
		return Plan{}, err
	}
	return plan, nil
}

// Match the input tree to the declared Go shape before converting scalars.
// YAML's implicit coercions would otherwise turn e.g. 0.9 into a zero quota.
func assign(n *yaml.Node, dst reflect.Value, path string, form bool) error {
	if n.Anchor != "" || n.Kind == yaml.AliasNode || n.Style&yaml.TaggedStyle != 0 {
		return fmt.Errorf("%s: aliases, anchors and explicit tags forbidden", path)
	}
	switch dst.Kind() {
	case reflect.Struct:
		if n.Kind != yaml.MappingNode || n.Tag != "!!map" {
			return fmt.Errorf("%s: expected object", path)
		}
		fields := make(map[string]int, dst.NumField())
		for i := 0; i < dst.NumField(); i++ {
			key, _, _ := strings.Cut(dst.Type().Field(i).Tag.Get("json"), ",")
			fields[key] = i
		}
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			index, ok := fields[key.Value]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Anchor != "" || key.Style&yaml.TaggedStyle != 0 || !ok {
				return fmt.Errorf("%s: unknown or duplicate field on line %d", path, key.Line)
			}
			delete(fields, key.Value)
			if err := assign(n.Content[i+1], dst.Field(index), path+"."+key.Value, form); err != nil {
				return err
			}
		}
		// An absent spending ceiling cannot grant any spending power.
		if path == "plan.placement" {
			delete(fields, "max_spend_microunits")
		}
		if len(fields) != 0 {
			return fmt.Errorf("%s: missing required fields", path)
		}
	case reflect.Slice:
		if n.Kind != yaml.SequenceNode || n.Tag != "!!seq" || len(n.Content) > 64 {
			return fmt.Errorf("%s: expected bounded list", path)
		}
		dst.Set(reflect.MakeSlice(dst.Type(), len(n.Content), len(n.Content)))
		seen := map[string]bool{}
		for i, v := range n.Content {
			if err := assign(v, dst.Index(i), path, form); err != nil {
				return err
			}
			if seen[v.Value] {
				return fmt.Errorf("%s: duplicate item", path)
			}
			seen[v.Value] = true
		}
	case reflect.String:
		if n.Kind != yaml.ScalarNode || n.Tag != "!!str" || n.Value == "" || len(n.Value) > 256 || strings.IndexFunc(n.Value, forbidden) != -1 {
			return fmt.Errorf("%s: expected bounded text", path)
		}
		dst.SetString(n.Value)
	case reflect.Uint32, reflect.Uint64:
		tag := "!!int"
		if form {
			tag = "!!str"
		}
		if n.Kind != yaml.ScalarNode || n.Tag != tag || !decimal.MatchString(n.Value) {
			return fmt.Errorf("%s: expected unsigned decimal", path)
		}
		value, err := strconv.ParseUint(n.Value, 10, dst.Type().Bits())
		if err != nil {
			return fmt.Errorf("%s: integer overflow", path)
		}
		dst.SetUint(value)
	default:
		return fmt.Errorf("%s: unsupported schema type", path)
	}
	return nil
}
