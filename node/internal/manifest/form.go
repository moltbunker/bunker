package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// ParseForm reads JSON tokens directly. A map decoder would discard duplicate
// keys, and a YAML parser could fold Unicode line breaks or reject escaped pairs.
// Only strings, objects and lists occur in the lossless form projection.
func ParseForm(input []byte) (Plan, error) {
	if len(input) > MaxBytes || !utf8.Valid(input) || !json.Valid(input) {
		return Plan{}, errForm
	}
	d := json.NewDecoder(bytes.NewReader(input))
	root, err := formNode(d, 0)
	if err != nil {
		return Plan{}, errForm
	}
	return convert(root, true)
}

var errForm = errors.New("invalid plan JSON")

func formNode(d *json.Decoder, depth int) (*yaml.Node, error) {
	if depth > 8 {
		return nil, errForm
	}
	tok, err := d.Token()
	if err != nil {
		return nil, errForm
	}
	if s, ok := tok.(string); ok {
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s}, nil
	}
	var result yaml.Node
	switch tok {
	case json.Delim('{'):
		result.Kind, result.Tag = yaml.MappingNode, "!!map"
	case json.Delim('['):
		result.Kind, result.Tag = yaml.SequenceNode, "!!seq"
	default:
		return nil, errForm
	}
	for d.More() {
		if len(result.Content) >= 64 {
			return nil, errForm
		}
		if result.Kind == yaml.MappingNode {
			key, err := d.Token()
			s, ok := key.(string)
			if err != nil || !ok {
				return nil, errForm
			}
			result.Content = append(result.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s})
		}
		child, err := formNode(d, depth+1)
		if err != nil {
			return nil, err
		}
		result.Content = append(result.Content, child)
	}
	if _, err := d.Token(); err != nil {
		return nil, errForm
	}
	return &result, nil
}
