package clisupport

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/crowdsecurity/crowdsec/pkg/acquisition/configuration"
	_ "github.com/crowdsecurity/crowdsec/pkg/acquisition/modules" // register the datasources
	"github.com/crowdsecurity/crowdsec/pkg/acquisition/registry"
	"github.com/crowdsecurity/crowdsec/pkg/csconfig"
)

const (
	redactedValue = "****REDACTED****"
	// sensitiveTag marks the configuration fields to redact: `sensitive:"true"`
	sensitiveTag = "sensitive"
)

var reURLUserinfo = regexp.MustCompile(`://[^/\s]+@`)

func redactURLs(content []byte) []byte {
	return reURLUserinfo.ReplaceAllLiteral(content, []byte("://"+redactedValue+"@"))
}

// logRedactor removes the credentials from URLs, line by line because logs can be large.
type logRedactor struct {
	src     *bufio.Reader
	pending []byte
	err     error
}

func newLogRedactor(r io.Reader) *logRedactor {
	return &logRedactor{src: bufio.NewReader(r)}
}

func (r *logRedactor) Read(p []byte) (int, error) {
	for len(r.pending) == 0 {
		if r.err != nil {
			return 0, r.err
		}

		var line []byte

		line, r.err = r.src.ReadBytes('\n')
		r.pending = redactURLs(line)
	}

	n := copy(p, r.pending)
	r.pending = r.pending[n:]

	return n, nil
}

// redactMainConfig redacts the content of config.yaml.
func redactMainConfig(content []byte) ([]byte, error) {
	return redactYAML(content, func(*yaml.Node) reflect.Type {
		return reflect.TypeFor[csconfig.Config]()
	})
}

// redactAcquisition redacts the content of an acquisition file.
func redactAcquisition(content []byte) ([]byte, error) {
	return redactYAML(content, acquisitionType)
}

// redactYAML returns a copy of a (multi-document) YAML file without the values of
// sensitive or unknown fields, according to the type that describes each document.
// Comments are dropped, because they can contain commented-out credentials.
func redactYAML(content []byte, typeOf func(root *yaml.Node) reflect.Type) ([]byte, error) {
	out := new(bytes.Buffer)

	dec := yaml.NewDecoder(bytes.NewReader(content))
	enc := yaml.NewEncoder(out)
	enc.SetIndent(2)

	invalid := false

	for {
		var doc yaml.Node

		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			invalid = true
			break
		}

		clearComments(&doc)

		for _, root := range doc.Content {
			redactNode(root, typeOf(root))
		}

		if err := enc.Encode(&doc); err != nil {
			return nil, fmt.Errorf("serialize redacted YAML: %w", err)
		}
	}

	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("serialize redacted YAML: %w", err)
	}

	if invalid {
		// The parser error is not reported, as it can quote the content.
		out.WriteString("# invalid YAML: the rest of the file can't be redacted and was omitted\n")
	}

	return out.Bytes(), nil
}

// acquisitionType returns the configuration type of the datasource described by an
// acquisition document. If unknown, only the common fields will be left readable.
func acquisitionType(root *yaml.Node) reflect.Type {
	common := reflect.TypeFor[configuration.DataSourceCommonCfg]()

	if root.Kind != yaml.MappingNode {
		return common
	}

	source, detected := "", ""

	for i := 0; i+1 < len(root.Content); i += 2 {
		switch root.Content[i].Value {
		case "source":
			source = root.Content[i+1].Value
		case "filename", "filenames":
			detected = "file"
		case "journalctl_filter":
			detected = "journalctl"
		}
	}

	if source == "" {
		source = detected // legacy documents, without a source
	}

	factory, err := registry.LookupFactory(source)
	if err != nil {
		return common
	}

	if t := datasourceConfigType(reflect.TypeOf(factory())); t != nil {
		return t
	}

	return common
}

// datasourceConfigType returns the type of the "Config" or "config" field that
// datasources unmarshal their YAML to, or nil.
func datasourceConfigType(source reflect.Type) reflect.Type {
	field, ok := deref(source).FieldByNameFunc(func(name string) bool {
		return strings.EqualFold(name, "config")
	})
	if !ok {
		return nil
	}

	return field.Type
}

// redactNode redacts what is sensitive in a node, given the type it's unmarshaled to.
// A nil type means the whole node is sensitive.
func redactNode(node *yaml.Node, t reflect.Type) {
	if t != nil {
		t = deref(t)
	}

	switch node.Kind {
	case yaml.SequenceNode:
		var elem reflect.Type
		if t != nil && (t.Kind() == reflect.Slice || t.Kind() == reflect.Array) {
			elem = t.Elem()
		}

		for _, child := range node.Content {
			redactNode(child, elem)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			redactNode(node.Content[i+1], valueType(t, node.Content[i]))
		}
	case yaml.AliasNode:
		target := node.Alias

		if t == nil {
			// Replace the alias before following it, or a self-referencing
			// anchor would never end.
			*node = yaml.Node{Kind: yaml.ScalarNode, Value: redactedValue}
		}

		redactNode(target, t)
	case yaml.ScalarNode:
		switch {
		case t != nil:
			node.Value = string(redactURLs([]byte(node.Value)))
		case node.Value != "" && node.ShortTag() != "!!null": // an unset value is useful to know
			*node = yaml.Node{Kind: yaml.ScalarNode, Value: redactedValue, Anchor: node.Anchor}
		}
	}
}

// valueType returns the type of the value for a key of a mapping, or nil if the value
// is sensitive or the key is unknown (it could be a misspelled password).
func valueType(t reflect.Type, key *yaml.Node) reflect.Type {
	switch {
	case t == nil:
		return nil
	case key.ShortTag() == "!!merge":
		return t
	case t.Kind() == reflect.Map:
		return t.Elem()
	case t.Kind() == reflect.Struct:
		return fieldType(t, key.Value)
	default:
		return nil
	}
}

func fieldType(t reflect.Type, key string) reflect.Type {
	for field := range t.Fields() {
		tag := field.Tag.Get("yaml")
		if tag == "-" || !field.IsExported() {
			continue
		}

		name, options, _ := strings.Cut(tag, ",")

		if strings.Contains(options, "inline") {
			if inlined := fieldType(deref(field.Type), key); inlined != nil {
				return inlined
			}

			continue
		}

		if name == "" {
			name = strings.ToLower(field.Name)
		}

		if name != key {
			continue
		}

		if field.Tag.Get(sensitiveTag) == "true" {
			return nil
		}

		return field.Type
	}

	return nil
}

func deref(t reflect.Type) reflect.Type {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	return t
}

func clearComments(node *yaml.Node) {
	node.HeadComment, node.LineComment, node.FootComment = "", "", ""

	for _, child := range node.Content {
		clearComments(child)
	}
}
