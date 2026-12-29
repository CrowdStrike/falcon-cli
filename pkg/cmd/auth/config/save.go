// Copyright (c) 2026 CrowdStrike, Inc.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/config"
	"gopkg.in/yaml.v3"
)

// formats are the config file formats auth config can write.
var formats = []string{"yaml", "json", "toml", "ini"}

// setting is one key and value to save. An empty value removes the key.
type setting struct {
	key, value string
}

// configPath returns the config file to save to: the one in use (found,
// or named by --config or FALCON_CONFIG), else $HOME/.falcon/config.<format>.
func configPath(format string) (string, error) {
	if config.ConfigFile != "" {
		return config.ConfigFile, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("finding home directory: %w", err)
	}
	return filepath.Join(home, ".falcon", "config."+format), nil
}

// formatOf returns the config format of path from its extension. A file
// with no extension is YAML.
func formatOf(path string) string {
	switch ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(path), ".")); ext {
	case "", "yml":
		return "yaml"
	default:
		return ext
	}
}

// sectionValue returns key in section of the config file at path, or ""
// when the file, the section or the key is missing or the file doesn't
// parse. Names match in any case, as viper reads them.
func sectionValue(path, section, key string) string {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		return ""
	}
	codecs, err := config.Codecs()
	if err != nil {
		return ""
	}
	dec, err := codecs.Decoder(formatOf(path))
	if err != nil {
		return ""
	}
	m := map[string]any{}
	if err := dec.Decode(data, m); err != nil {
		return ""
	}
	for name, val := range m {
		block, ok := val.(map[string]any)
		if !ok || !strings.EqualFold(name, section) {
			continue
		}
		for k, v := range block {
			if strings.EqualFold(k, key) {
				return fmt.Sprint(v)
			}
		}
	}
	return ""
}

// saveSettings writes settings into the named section of the config file at
// path, in the format its extension names. YAML keeps the other sections,
// keys and comments; JSON, TOML and INI keep the sections and keys but not
// comments or key order. A file that doesn't parse is left as it is.
func saveSettings(path, section string, settings []setting) error {
	path = filepath.Clean(path)
	// Write through a symlink rather than replace it.
	if p, err := filepath.EvalSymlinks(path); err == nil {
		path = p
	}

	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("reading %s: %w", path, err)
	}

	var out []byte
	switch format := formatOf(path); format {
	case "yaml":
		out, err = saveYAML(data, section, settings)
	case "json", "toml", "ini":
		out, err = saveMap(data, format, section, settings)
	default:
		return fmt.Errorf("%s: unsupported config format %q: use one of %s", path, format, strings.Join(formats, ", "))
	}
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return writeFile(path, out)
}

// saveYAML sets settings in section of the YAML data, and keeps the other
// sections, keys and comments.
func saveYAML(data []byte, section string, settings []setting) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parsing: %w", err)
	}

	top, err := topMapping(&doc)
	if err != nil {
		return nil, err
	}
	block, err := sectionMapping(top, section)
	if err != nil {
		return nil, err
	}
	for _, s := range settings {
		setKey(block, s.key, s.value)
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, fmt.Errorf("encoding config: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("encoding config: %w", err)
	}
	return buf.Bytes(), nil
}

// saveMap sets settings in section of data with viper's codec for format.
// The codec writes the whole file, so comments and key order are not kept.
func saveMap(data []byte, format, section string, settings []setting) ([]byte, error) {
	codecs, err := config.Codecs()
	if err != nil {
		return nil, err
	}
	dec, err := codecs.Decoder(format)
	if err != nil {
		return nil, err
	}
	enc, err := codecs.Encoder(format)
	if err != nil {
		return nil, err
	}

	m := map[string]any{}
	if len(bytes.TrimSpace(data)) > 0 {
		if err := dec.Decode(data, m); err != nil {
			return nil, fmt.Errorf("parsing: %w", err)
		}
	}
	block, err := sectionMap(m, section)
	if err != nil {
		return nil, err
	}
	for _, s := range settings {
		setMapKey(block, s.key, s.value)
	}

	out, err := enc.Encode(m)
	if err != nil {
		return nil, fmt.Errorf("encoding config: %w", err)
	}
	return out, nil
}

// sectionMap returns the map for section in m, and adds it when it is
// missing or empty. Viper lowercases keys, so names match in any case.
func sectionMap(m map[string]any, section string) (map[string]any, error) {
	for name, val := range m {
		if !strings.EqualFold(name, section) {
			continue
		}
		switch block := val.(type) {
		case map[string]any:
			return block, nil
		case nil:
			empty := map[string]any{}
			m[name] = empty
			return empty, nil
		default:
			return nil, fmt.Errorf("%q is not a section", name)
		}
	}
	block := map[string]any{}
	m[section] = block
	return block, nil
}

// setMapKey sets key to value in block, or removes it when value is empty.
func setMapKey(block map[string]any, key, value string) {
	for name := range block {
		if strings.EqualFold(name, key) {
			delete(block, name)
		}
	}
	if value != "" {
		block[key] = value
	}
}

// topMapping returns the top-level map of doc, and makes one when the file
// is new or empty.
func topMapping(doc *yaml.Node) (*yaml.Node, error) {
	if doc.Kind == 0 {
		doc.Kind = yaml.DocumentNode
	}
	if len(doc.Content) == 0 || doc.Content[0].Tag == "!!null" {
		doc.Content = []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}
	}
	if doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the top level is not a map of sections")
	}
	return doc.Content[0], nil
}

// sectionMapping returns the map for section in top, and adds it when it is
// missing or empty. Viper lowercases keys, so names match in any case.
func sectionMapping(top *yaml.Node, section string) (*yaml.Node, error) {
	for i := 0; i+1 < len(top.Content); i += 2 {
		if !strings.EqualFold(top.Content[i].Value, section) {
			continue
		}
		val := top.Content[i+1]
		switch {
		case val.Kind == yaml.MappingNode:
			return val, nil
		case val.Tag == "!!null":
			*val = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			return val, nil
		default:
			return nil, fmt.Errorf("%q is not a section", top.Content[i].Value)
		}
	}
	key, block := &yaml.Node{}, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	key.SetString(section)
	top.Content = append(top.Content, key, block)
	return block, nil
}

// setKey sets key to value in block, or removes it when value is empty.
func setKey(block *yaml.Node, key, value string) {
	for i := 0; i+1 < len(block.Content); i += 2 {
		if !strings.EqualFold(block.Content[i].Value, key) {
			continue
		}
		if value == "" {
			block.Content = append(block.Content[:i], block.Content[i+2:]...)
		} else {
			block.Content[i+1].SetString(value)
		}
		return
	}
	if value != "" {
		k, v := &yaml.Node{}, &yaml.Node{}
		k.SetString(key)
		v.SetString(value)
		block.Content = append(block.Content, k, v)
	}
}

// writeFile replaces path with data in one rename, so a failed write can't
// leave a half-written config. The file gets mode 0600, a new directory 0700.
func writeFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".config-*.tmp") // created with mode 0600
	if err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	defer os.Remove(tmp.Name()) // does nothing after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}
