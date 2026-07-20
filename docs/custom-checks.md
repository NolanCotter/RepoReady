# Custom-check development

Add a stable ID and summary to `internal/audit/types.go`, then add a deterministic inspector that produces complete `Finding` values. Do not execute project scripts, read network state, mutate the repository, or emit sensitive file contents. Add a fixture test and document the exact remediation.
