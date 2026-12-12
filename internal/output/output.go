package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/NolanCotter/RepoReady/internal/audit"
)

func Write(w io.Writer, format string, r audit.Result) error {
	switch format {
	case "json":
		return json.NewEncoder(w).Encode(r)
	case "markdown":
		markdown(w, r)
	case "sarif":
		sarif(w, r)
	default:
		terminal(w, r)
	}
	return nil
}
func terminal(w io.Writer, r audit.Result) {
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "RepoReady: ready — no findings.")
		return
	}
	for _, f := range r.Findings {
		s := ""
		if f.Suppressed {
			s = " [suppressed: " + f.Reason + "]"
		}
		fmt.Fprintf(w, "%s %s %s: %s%s\n  Evidence: %s\n  Fix: %s\n", strings.ToUpper(string(f.Severity)), f.CheckID, f.Path, f.Explanation, s, f.Evidence, f.Remediation)
	}
}
func markdown(w io.Writer, r audit.Result) {
	fmt.Fprintln(w, "# RepoReady report\n\n| Severity | Check | Path | Evidence | Remediation |\n|---|---|---|---|---|")
	for _, f := range r.Findings {
		supp := ""
		if f.Suppressed {
			supp = " (suppressed: " + f.Reason + ")"
		}
		fmt.Fprintf(w, "| %s | `%s` | `%s` | %s%s | %s |\n", f.Severity, f.CheckID, f.Path, f.Evidence, supp, f.Remediation)
	}
}
func sarif(w io.Writer, r audit.Result) {
	rules := []map[string]string{}
	results := []map[string]any{}
	seen := map[string]bool{}
	for _, f := range r.Findings {
		if !seen[f.CheckID] {
			rules = append(rules, map[string]string{"id": f.CheckID, "shortDescription": f.Explanation})
			seen[f.CheckID] = true
		}
		results = append(results, map[string]any{"ruleId": f.CheckID, "level": f.Severity, "message": map[string]string{"text": f.Explanation}, "locations": []map[string]any{{"physicalLocation": map[string]any{"artifactLocation": map[string]string{"uri": f.Path}}}}, "properties": map[string]any{"evidence": f.Evidence, "remediation": f.Remediation, "detection": f.Detection, "suppressed": f.Suppressed, "suppression_reason": f.Reason}})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": []map[string]any{{"tool": map[string]any{"driver": map[string]any{"name": "RepoReady", "rules": rules}}, "results": results}}})
}
