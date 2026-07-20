# Configuration reference

`repoready.toml` is optional and is parsed without network access.

```toml
expected_branch = "main"
tag_prefix = "v"
large_file_bytes = 10485760

[suppressions]
"repo.large-files" = "The checked-in fixture is intentionally large."
```

Suppression values are mandatory written reasons. They remain attached to every terminal, JSON, Markdown, and SARIF report entry.
