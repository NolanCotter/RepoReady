package audit

import "sort"

type Severity string

const (
	Info    Severity = "info"
	Warning Severity = "warning"
	Error   Severity = "error"
)

type Finding struct {
	CheckID     string   `json:"check_id"`
	Severity    Severity `json:"severity"`
	Evidence    string   `json:"evidence"`
	Path        string   `json:"path"`
	Explanation string   `json:"explanation"`
	Remediation string   `json:"remediation"`
	Detection   string   `json:"detection"`
	Suppressed  bool     `json:"suppressed,omitempty"`
	Reason      string   `json:"suppression_reason,omitempty"`
}

type Check struct{ ID, Summary, Category string }

var Catalogue = []Check{
	{"repo.clean-tree", "Working tree is clean", "repository"}, {"repo.default-branch", "Expected default branch", "repository"}, {"repo.version-consistency", "Project versions agree", "repository"}, {"repo.tag-consistency", "Release tag agrees", "repository"}, {"repo.changelog", "Changelog has release entry", "repository"}, {"repo.license", "License is present", "repository"}, {"repo.readme", "README is present", "repository"}, {"repo.security", "SECURITY.md is present", "repository"}, {"repo.contributing", "CONTRIBUTING.md is present", "repository"}, {"repo.ignored-artifacts", "Build artifacts are ignored", "repository"}, {"repo.large-files", "No accidental large files", "repository"}, {"repo.secret-like", "No secret-like committed files", "repository"},
	{"actions.yaml", "Workflow YAML parses", "github-actions"}, {"actions.reference", "Action references look pinned and valid", "github-actions"}, {"actions.write-permissions", "Write permissions are justified", "github-actions"}, {"actions.release-permissions", "Release workflow has required permissions", "github-actions"}, {"actions.release-trigger", "Release trigger matches tag convention", "github-actions"}, {"actions.artifact-path", "Artifact paths are usable", "github-actions"}, {"actions.local-path", "Local action paths exist", "github-actions"}, {"actions.input-docs", "Action inputs match documentation", "github-actions"},
	{"package.binary", "Expected binary exists", "packaging"}, {"package.archive-docs", "Archive includes documented files", "packaging"}, {"package.checksum", "Checksum verifies", "packaging"}, {"package.checksum-name", "Checksum names archive", "packaging"}, {"package.executable", "Executables retain mode", "packaging"}, {"package.installer-url", "Installer URLs match repository", "packaging"}, {"package.local-installer", "Installer supports local archive", "packaging"}, {"package.archive-safe", "Archive paths are safe", "packaging"}, {"package.archive-version", "Archive version matches release", "packaging"},
	{"docs.install-assets", "Install commands refer to assets", "documentation"}, {"docs.cli-examples", "CLI examples exist", "documentation"}, {"docs.platforms", "Supported platforms stated", "documentation"}, {"docs.limitations", "Limitations stated", "documentation"}, {"docs.placeholders", "No placeholders remain", "documentation"}, {"docs.release-development", "Release is not called development", "documentation"},
	{"rust.manifest", "Cargo.toml is present and versioned", "rust"}, {"rust.lock", "Applications include Cargo.lock", "rust"}, {"rust.commands", "Rust validation commands", "rust"}, {"go.mod", "go.mod is present", "go"}, {"go.commands", "Go validation commands", "go"}, {"node.metadata", "package metadata is complete", "node"}, {"node.lock", "Node lockfile is present", "node"}, {"node.scripts", "Node test and build scripts exist", "node"},
	{"replayforge.pilot-config", "Pilot configuration required before pilot check", "replayforge"}, {"replayforge.nonposix-archive", "Archive behavior on non-POSIX filesystems", "replayforge"},
}

func Sorted(fs []Finding) {
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].Path == fs[j].Path {
			return fs[i].CheckID < fs[j].CheckID
		}
		return fs[i].Path < fs[j].Path
	})
}
