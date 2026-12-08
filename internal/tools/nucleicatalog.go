package tools

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// TemplateInfo is what the catalogue records about one Nuclei template.
type TemplateInfo struct {
	Path        string
	ID          string
	Name        string
	Severity    string
	Protocol    string
	Category    string
	Tags        []string
	Authors     []string
	Description string
	References  []string
	Verified    bool
}

// protocolKeys maps a template's top-level request key to the protocol name Nuclei uses for -pt.
var protocolKeys = map[string]string{"http": "http", "requests": "http", "dns": "dns", "tcp": "network", "network": "network", "ssl": "ssl",
	"file": "file", "headless": "headless", "code": "code", "javascript": "javascript", "websocket": "websocket", "whois": "whois", "workflows": "workflow"}

// stringList accepts the forms Nuclei templates use for lists: a YAML sequence or one
// comma-separated string.
func stringList(v any, n, each int) []string {
	var in []string
	switch t := v.(type) {
	case string:
		in = strings.Split(t, ",")
	case []any:
		for _, x := range t {
			if s, ok := x.(string); ok {
				in = append(in, s)
			}
		}
	}
	return capList(in, n, each)
}

// ParseTemplate reads the catalogue fields of one template file. Templates are untrusted input:
// sizes are bounded and nothing in them is executed.
func ParseTemplate(rel string, raw []byte) (TemplateInfo, bool) {
	if len(raw) > 2<<20 {
		return TemplateInfo{}, false
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return TemplateInfo{}, false
	}
	id, _ := doc["id"].(string)
	info, _ := doc["info"].(map[string]any)
	if id == "" || len(id) > 200 || info == nil {
		return TemplateInfo{}, false
	}
	// Template text is untrusted: PostgreSQL rejects NUL bytes and invalid UTF-8, and at least one
	// community template contains a NUL (found in the lab with templates v10.5.4).
	clean := func(s string) string {
		return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "?")
	}
	cleanAll := func(in []string) []string {
		for i := range in {
			in[i] = clean(in[i])
		}
		return in
	}
	id = clean(id)
	t := TemplateInfo{Path: clean(rel), ID: id}
	t.Name, _ = info["name"].(string)
	t.Name = strings.TrimSpace(clean(t.Name))
	if len(t.Name) > 300 {
		t.Name = t.Name[:300]
	}
	sev, _ := info["severity"].(string)
	switch sev = strings.ToLower(strings.TrimSpace(sev)); sev {
	case "info", "low", "medium", "high", "critical":
		t.Severity = sev
	default:
		t.Severity = "unknown"
	}
	t.Description, _ = info["description"].(string)
	t.Description = strings.TrimSpace(clean(t.Description))
	if len(t.Description) > 2000 {
		t.Description = t.Description[:2000]
	}
	t.Tags = cleanAll(stringList(info["tags"], 40, 50))
	for i := range t.Tags {
		t.Tags[i] = strings.ToLower(t.Tags[i])
	}
	t.Authors = cleanAll(stringList(info["author"], 10, 60))
	t.References = cleanAll(stringList(info["reference"], 10, 300))
	if md, ok := info["metadata"].(map[string]any); ok {
		t.Verified, _ = md["verified"].(bool)
	}
	keys := make([]string, 0, len(doc))
	for k := range doc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if p, ok := protocolKeys[k]; ok {
			t.Protocol = p
			break
		}
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if t.Protocol == "" && len(parts) > 1 {
		t.Protocol = parts[0]
	}
	if len(parts) > 2 {
		t.Category = parts[1]
	}
	return t, true
}

// ScanTemplates walks an installed template directory and returns its catalogue.
func ScanTemplates(dir string) ([]TemplateInfo, error) {
	var out []TemplateInfo
	seen := map[string]bool{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // an unreadable entry is skipped, not fatal
		}
		name := d.Name()
		if d.IsDir() {
			if strings.HasPrefix(name, ".") && path != dir {
				return filepath.SkipDir
			}
			return nil
		}
		if !(strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")) || !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil || !strings.Contains(rel, string(filepath.Separator)) {
			return nil // top-level files are repository metadata, not templates
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		if t, ok := ParseTemplate(filepath.ToSlash(rel), raw); ok && !seen[t.Path] && len(out) < 200000 {
			seen[t.Path] = true
			out = append(out, t)
		}
		return nil
	})
	return out, err
}
