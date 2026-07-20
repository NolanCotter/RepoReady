package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

type Config struct {
	ExpectedBranch string
	TagPrefix      string
	LargeFileBytes int64
	Suppressions   map[string]string
}

func Load(root string) (Config, error) {
	c := Config{ExpectedBranch: "main", TagPrefix: "v", LargeFileBytes: 10 << 20, Suppressions: map[string]string{}}
	b, err := os.ReadFile(filepath.Join(root, "repoready.toml"))
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	section := ""
	for n, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(strings.Split(raw, "#")[0])
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.Trim(line, "[]")
			continue
		}
		p := strings.SplitN(line, "=", 2)
		if len(p) != 2 {
			return c, fmt.Errorf("repoready.toml:%d: expected key = value", n+1)
		}
		key, val := strings.Trim(strings.TrimSpace(p[0]), "\""), strings.Trim(strings.TrimSpace(p[1]), "\"")
		if section == "suppressions" {
			if val == "" {
				return c, fmt.Errorf("repoready.toml:%d: suppression %s needs a written reason", n+1, key)
			}
			c.Suppressions[key] = val
			continue
		}
		switch key {
		case "expected_branch":
			c.ExpectedBranch = val
		case "tag_prefix":
			c.TagPrefix = val
		case "large_file_bytes":
			var v int64
			if _, e := fmt.Sscan(val, &v); e != nil || v < 1 {
				return c, fmt.Errorf("repoready.toml:%d: invalid large_file_bytes", n+1)
			}
			c.LargeFileBytes = v
		default:
			return c, fmt.Errorf("repoready.toml:%d: unknown key %q", n+1, key)
		}
	}
	return c, nil
}
