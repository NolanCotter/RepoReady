package audit

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/NolanCotter/RepoReady/internal/config"
)

type Options struct {
	Root, Profile, Version string
	AllowExec              bool
}
type Result struct {
	Root     string    `json:"root"`
	Findings []Finding `json:"findings"`
}
type Auditor struct {
	options  Options
	cfg      config.Config
	findings []Finding
}

func Run(o Options) (Result, error) {
	root, err := filepath.Abs(o.Root)
	if err != nil {
		return Result{}, err
	}
	cfg, err := config.Load(root)
	if err != nil {
		return Result{}, err
	}
	a := Auditor{options: o, cfg: cfg}
	a.repository()
	a.actions()
	a.documentation()
	a.packaging()
	a.profile()
	for i := range a.findings {
		if r, ok := cfg.Suppressions[a.findings[i].CheckID]; ok {
			a.findings[i].Suppressed = true
			a.findings[i].Reason = r
		}
	}
	Sorted(a.findings)
	return Result{Root: root, Findings: a.findings}, nil
}

func (a *Auditor) add(id string, sev Severity, path, evidence, explanation, fix, detection string) {
	a.findings = append(a.findings, Finding{CheckID: id, Severity: sev, Evidence: evidence, Path: path, Explanation: explanation, Remediation: fix, Detection: detection})
}
func (a *Auditor) missing(id, path, why, fix string) {
	a.add(id, Error, path, "file not found", why, fix, "automatic")
}
func (a *Auditor) exists(path string) bool {
	_, e := os.Stat(filepath.Join(a.options.Root, path))
	return e == nil
}
func (a *Auditor) read(path string) string {
	b, _ := os.ReadFile(filepath.Join(a.options.Root, path))
	return string(b)
}
func (a *Auditor) git(args ...string) string {
	c := exec.Command("git", args...)
	c.Dir = a.options.Root
	b, e := c.Output()
	if e != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (a *Auditor) repository() {
	if a.git("rev-parse", "--is-inside-work-tree") == "true" {
		if s := a.git("status", "--porcelain"); s != "" {
			a.add("repo.clean-tree", Warning, ".", "git status --porcelain reports changes", "Uncommitted changes make a release irreproducible.", "Commit, stash, or intentionally suppress this check.", "automatic")
		}
		if branch := a.git("branch", "--show-current"); branch != "" && branch != a.cfg.ExpectedBranch {
			a.add("repo.default-branch", Warning, ".", "current branch is "+branch, "Release work is expected on the configured default branch.", "Set expected_branch in repoready.toml or switch branches.", "automatic")
		}
	}
	for _, p := range []struct{ id, path, why, fix string }{{"repo.license", "LICENSE", "A license tells users how they may use the project.", "Add an SPDX-compatible LICENSE file."}, {"repo.readme", "README.md", "A release needs entry-point documentation.", "Add README.md."}, {"repo.security", "SECURITY.md", "Security reporting guidance is missing.", "Add SECURITY.md with a private reporting channel."}, {"repo.contributing", "CONTRIBUTING.md", "Contributor guidance is missing.", "Add CONTRIBUTING.md."}} {
		if !a.exists(p.path) {
			a.missing(p.id, p.path, p.why, p.fix)
		}
	}
	if !a.exists("CHANGELOG.md") && !a.exists("CHANGELOG") {
		a.missing("repo.changelog", "CHANGELOG.md", "Users cannot discover release changes.", "Add CHANGELOG.md with release headings.")
	}
	ignore := a.read(".gitignore")
	for _, artifact := range []string{"dist/", "build/", "coverage/"} {
		if !strings.Contains(ignore, artifact) {
			a.add("repo.ignored-artifacts", Warning, ".gitignore", "missing ignore pattern "+artifact, "Build output can be accidentally committed.", "Ignore generated output, or suppress with a reason if not applicable.", "heuristic")
		}
	}
	_ = filepath.WalkDir(a.options.Root, func(path string, d os.DirEntry, e error) error {
		if e != nil || d.IsDir() || strings.Contains(path, string(filepath.Separator)+".git"+string(filepath.Separator)) {
			return nil
		}
		if info, e := d.Info(); e == nil && info.Size() > a.cfg.LargeFileBytes {
			rel, _ := filepath.Rel(a.options.Root, path)
			a.add("repo.large-files", Warning, rel, fmt.Sprintf("%d bytes", info.Size()), "Large files can bloat releases and repository history.", "Use a package registry, Git LFS, or explicitly suppress this finding.", "heuristic")
		}
		return nil
	})
	for _, p := range []string{".env", "credentials", "id_rsa", "secret"} {
		if matches, _ := filepath.Glob(filepath.Join(a.options.Root, "*"+p+"*")); len(matches) > 0 {
			for _, m := range matches {
				rel, _ := filepath.Rel(a.options.Root, m)
				a.add("repo.secret-like", Warning, rel, "secret-like filename (value redacted)", "A committed secret-like file can expose credentials.", "Remove credentials from history and use a documented example file.", "heuristic")
			}
		}
	}
	a.versionConsistency()
}

func (a *Auditor) versionConsistency() {
	if a.options.Version == "" {
		return
	}
	version := a.options.Version
	if a.exists("VERSION") && strings.TrimSpace(a.read("VERSION")) != version {
		a.add("repo.version-consistency", Error, "VERSION", "VERSION differs from requested "+version, "Release metadata is inconsistent.", "Set VERSION to the requested release version.", "automatic")
	}
	if c := a.read("CHANGELOG.md"); c != "" && !strings.Contains(c, version) {
		a.add("repo.changelog", Error, "CHANGELOG.md", "no entry for "+version, "The requested release has no changelog entry.", "Add a dated heading for the release version.", "automatic")
	}
	tag := a.git("describe", "--tags", "--exact-match")
	if tag != "" && tag != a.cfg.TagPrefix+version {
		a.add("repo.tag-consistency", Error, ".", "HEAD tag is "+tag, "The checked-out tag does not match the requested version.", "Check out or create the configured tag after review.", "automatic")
	}
}

func workflowFiles(root string) []string {
	paths := []string{}
	_ = filepath.WalkDir(filepath.Join(root, ".github", "workflows"), func(p string, d os.DirEntry, e error) error {
		if e == nil && !d.IsDir() && (strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml")) {
			paths = append(paths, p)
		}
		return nil
	})
	return paths
}
func (a *Auditor) actions() {
	for _, p := range workflowFiles(a.options.Root) {
		rel, _ := filepath.Rel(a.options.Root, p)
		b, _ := os.ReadFile(p)
		text := string(b)
		if !basicYAML(text) {
			a.add("actions.yaml", Error, rel, "malformed YAML structure", "GitHub Actions cannot load malformed workflow YAML.", "Fix indentation, quoting, or delimiters in the workflow.", "automatic")
		}
		for _, line := range strings.Split(text, "\n") {
			t := strings.TrimSpace(line)
			if strings.Contains(t, "uses:") {
				v := strings.Trim(strings.TrimSpace(strings.TrimPrefix(t[strings.Index(t, "uses:"):], "uses:")), "\"")
				a.actionRef(rel, v)
			}
			if strings.Contains(t, "permissions:") && strings.Contains(strings.ToLower(t), "write") {
				a.add("actions.write-permissions", Warning, rel, "write permission declared", "Write-capable tokens need a documented justification.", "Add an adjacent comment explaining why the write permission is necessary.", "heuristic")
			}
			if strings.Contains(t, "path:") && (strings.HasSuffix(t, "path:") || strings.Contains(t, "path: .")) {
				a.add("actions.artifact-path", Error, rel, "empty or current-directory artifact path", "Artifact upload paths should name generated output.", "Use a specific generated file or directory path.", "heuristic")
			}
		}
		if strings.Contains(text, "release") && strings.Contains(text, "tags:") && !strings.Contains(text, "v*") && !strings.Contains(text, "${{") {
			a.add("actions.release-trigger", Warning, rel, "release workflow tag trigger is not v*", "A release trigger may not match the configured tag convention.", "Use tags: ['v*'] or align tag_prefix configuration.", "heuristic")
		}
	}
}
func basicYAML(s string) bool {
	depth := 0
	for _, l := range strings.Split(s, "\n") {
		// Do not naively strip '#' here: shell snippets such as ${TAG#v}
		// are valid YAML scalars and contain it inside quoted text.
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		depth += strings.Count(l, "[") + strings.Count(l, "{") - strings.Count(l, "]") - strings.Count(l, "}")
		if depth < 0 || (strings.Contains(l, ":") && strings.HasPrefix(l, ":")) {
			return false
		}
	}
	return depth == 0
}
func (a *Auditor) actionRef(path, v string) {
	if strings.HasPrefix(v, "./") {
		if !a.exists(v) {
			a.add("actions.local-path", Error, path, "local action "+v+" does not exist", "A workflow refers to a missing local action.", "Create the action directory or correct the uses path.", "automatic")
		}
		return
	}
	if !strings.Contains(v, "@") || strings.HasSuffix(v, "@") {
		a.add("actions.reference", Error, path, "invalid action reference "+v, "Actions must include a ref.", "Use owner/repository@tag or a 40-character commit hash.", "automatic")
		return
	}
	ref := strings.SplitN(v, "@", 2)[1]
	ok, _ := regexp.MatchString(`^(v?\d+(\.\d+){0,2}|[0-9a-f]{40}|[A-Za-z][A-Za-z0-9._/-]*)$`, ref)
	if !ok {
		a.add("actions.reference", Error, path, "invalid action ref (value shown only because it is non-secret)", "Action references must use a valid-looking tag or full commit hash.", "Use a release tag such as v4 or pin a 40-character SHA.", "automatic")
	}
}

func (a *Auditor) documentation() {
	readme := a.read("README.md")
	if readme == "" {
		return
	}
	for _, item := range []struct{ id, needle, why, fix string }{{"docs.platforms", "Supported platforms", "Users need to know where the release runs.", "Document supported operating systems and architectures."}, {"docs.limitations", "Limitations", "Known boundaries set reliable expectations.", "Add a Limitations section."}} {
		if !strings.Contains(strings.ToLower(readme), strings.ToLower(item.needle)) {
			a.add(item.id, Warning, "README.md", "section not found", item.why, item.fix, "heuristic")
		}
	}
	for _, marker := range []string{"TODO", "YOUR_", "<OWNER>", "example.invalid"} {
		if strings.Contains(readme, marker) {
			a.add("docs.placeholders", Warning, "README.md", "placeholder "+marker, "Placeholders undermine release documentation.", "Replace the placeholder with release-ready content.", "automatic")
		}
	}
	if regexp.MustCompile(`(?m)repoready\s+--version\b`).MatchString(readme) && !strings.Contains(a.read("cmd/repoready/main.go"), "--version") {
		a.add("docs.cli-examples", Error, "README.md", "documented --version flag is not implemented", "Documentation describes a CLI flag unavailable in the binary.", "Document `repoready version` or implement the flag deliberately.", "automatic")
	}
	if a.options.Version != "" && strings.Contains(strings.ToLower(readme), "development") {
		a.add("docs.release-development", Warning, "README.md", "release documentation still says development", "Release documentation should not describe the shipped version as development.", "Update development wording for the release, or scope it to unreleased changes.", "heuristic")
	}
}

func (a *Auditor) packaging() {
	// Compare installer GitHub URLs with origin when an origin is locally available.
	origin := a.git("config", "--get", "remote.origin.url")
	if origin != "" {
		ownerRepo := strings.TrimSuffix(strings.TrimSuffix(origin, ".git"), "/")
		if n := strings.LastIndex(ownerRepo, "github.com/"); n >= 0 {
			ownerRepo = ownerRepo[n+len("github.com/"):]
			for _, p := range []string{"install.sh", "scripts/install.sh"} {
				text := a.read(p)
				if text != "" && strings.Contains(text, "github.com/") && !strings.Contains(text, "github.com/"+ownerRepo+"/") {
					a.add("package.installer-url", Error, p, "installer URL does not match "+ownerRepo, "Installer downloads from a different repository.", "Use release URLs under the repository owner and name.", "automatic")
				}
				if text != "" && !strings.Contains(text, "LOCAL_ARCHIVE") {
					a.add("package.local-installer", Warning, p, "no LOCAL_ARCHIVE support", "Installers should support a supplied local archive for offline validation.", "Accept a LOCAL_ARCHIVE environment variable or an archive argument.", "heuristic")
				}
			}
		}
	}
	if a.options.Version == "" {
		return
	}
	assetDir := filepath.Join(a.options.Root, "dist")
	r, err := VerifyAssets(assetDir, a.options.Version)
	if err == nil {
		a.findings = append(a.findings, r...)
	}
}

func (a *Auditor) profile() {
	switch a.options.Profile {
	case "go":
		if !a.exists("go.mod") {
			a.missing("go.mod", "go.mod", "Go projects need a module definition.", "Run `go mod init`.")
		}
		a.commandRecommendation("go.commands", []string{"gofmt -w .", "go vet ./...", "go test ./...", "go build ./..."})
	case "rust":
		if !a.exists("Cargo.toml") {
			a.missing("rust.manifest", "Cargo.toml", "Rust projects need a Cargo manifest.", "Add Cargo.toml.")
		}
		if a.exists("Cargo.toml") && !a.exists("Cargo.lock") {
			a.missing("rust.lock", "Cargo.lock", "Applications should lock dependency resolution.", "Run cargo generate-lockfile and commit Cargo.lock.")
		}
		a.commandRecommendation("rust.commands", []string{"cargo fmt --check", "cargo clippy -- -D warnings", "cargo test", "cargo build --release"})
	case "node":
		p := a.read("package.json")
		if p == "" || !strings.Contains(p, "\"name\"") || !strings.Contains(p, "\"version\"") {
			a.add("node.metadata", Error, "package.json", "missing package name or version", "Package metadata is incomplete.", "Provide name and version in package.json.", "automatic")
		}
		if !a.exists("package-lock.json") && !a.exists("pnpm-lock.yaml") && !a.exists("yarn.lock") {
			a.missing("node.lock", "package-lock.json", "Dependency resolution is not locked.", "Commit the appropriate package-manager lockfile.")
		}
		if !strings.Contains(p, "\"test\"") || !strings.Contains(p, "\"build\"") {
			a.add("node.scripts", Warning, "package.json", "test or build script missing", "Release validation commands are not documented by package scripts.", "Add test and build scripts.", "automatic")
		}
	case "replayforge":
		if !a.exists("pilot.toml") {
			a.missing("replayforge.pilot-config", "pilot.toml", "Pilot checks require explicit pilot configuration.", "Create pilot.toml before running a pilot check.")
		}
		a.add("replayforge.nonposix-archive", Info, ".", "portable archive policy enabled", "Archive extraction rejects traversal and symlink entries so behavior is safe on non-POSIX filesystems.", "Use `verify-assets` before publishing archives.", "automatic")
	}
}
func (a *Auditor) commandRecommendation(id string, commands []string) {
	if a.options.AllowExec {
		return
	}
	a.add(id, Info, ".", "not executed: "+strings.Join(commands, ", "), "Profile commands are recommendations because normal audits never execute repository scripts.", "Review and run these commands yourself, or rerun with --allow-exec in an isolated environment.", "automatic")
}

// VerifyAssets inspects release assets without extracting them. This avoids traversal,
// symlink, and special-file attacks and is portable across POSIX and non-POSIX hosts.
func VerifyAssets(dir, version string) ([]Finding, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Finding
	archives := map[string]string{}
	sums := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		p := filepath.Join(dir, name)
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(name, ".zip") || strings.HasSuffix(name, ".tar") || strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".tgz") {
			archives[name] = p
			if version != "" && !strings.Contains(name, version) {
				out = append(out, Finding{"package.archive-version", Error, "archive " + name + "", ".", "Archive filename does not match requested release version.", "Rename or rebuild the archive with the requested version.", "automatic", false, ""})
			}
			out = append(out, archiveSafety(p, name)...)
		}
		if strings.HasSuffix(name, ".sha256") || strings.HasSuffix(name, "SHA256SUMS") {
			f, _ := os.Open(p)
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				x := strings.Fields(sc.Text())
				if len(x) >= 2 {
					sums[strings.TrimPrefix(x[1], "*")] = x[0]
				}
			}
			f.Close()
		}
	}
	for name, p := range archives {
		want, ok := sums[name]
		if !ok {
			out = append(out, Finding{"package.checksum-name", Warning, "no checksum entry for " + name, ".", "Checksum file does not name this archive.", "Add a checksum line containing the exact archive filename.", "automatic", false, ""})
			continue
		}
		f, _ := os.Open(p)
		h := sha256.New()
		_, _ = io.Copy(h, f)
		f.Close()
		if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), want) {
			out = append(out, Finding{"package.checksum", Error, "checksum mismatch for " + name, ".", "Published checksum does not verify the archive.", "Regenerate SHA-256 checksums from final assets.", "automatic", false, ""})
		}
	}
	return out, nil
}
func archiveSafety(p, name string) []Finding {
	bad := func(ev string) []Finding {
		return []Finding{{"package.archive-safe", Error, ev, ".", "Archive contains an unsafe extraction entry.", "Rebuild it without absolute paths, traversal, links, or special files.", "automatic", false, ""}}
	}
	safe := func(n string) bool {
		n = strings.ReplaceAll(n, "\\", "/")
		return n != "" && !strings.HasPrefix(n, "/") && !strings.Contains(n, "../") && !strings.Contains(n, ":")
	}
	if strings.HasSuffix(name, ".zip") {
		z, e := zip.OpenReader(p)
		if e != nil {
			return bad("cannot read zip " + name)
		}
		defer z.Close()
		for _, f := range z.File {
			if !safe(f.Name) || (f.Mode()&os.ModeSymlink != 0) {
				return bad("unsafe zip entry in " + name)
			}
		}
		return nil
	}
	f, e := os.Open(p)
	if e != nil {
		return bad("cannot read archive " + name)
	}
	defer f.Close()
	var r io.Reader = f
	var gz *gzip.Reader
	if strings.HasSuffix(name, ".gz") || strings.HasSuffix(name, ".tgz") {
		gz, e = gzip.NewReader(f)
		if e != nil {
			return bad("cannot read gzip " + name)
		}
		defer gz.Close()
		r = gz
	}
	tr := tar.NewReader(r)
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return bad("cannot read tar " + name)
		}
		if !safe(h.Name) || h.Typeflag == tar.TypeSymlink || h.Typeflag == tar.TypeLink || h.Typeflag == tar.TypeChar || h.Typeflag == tar.TypeBlock {
			return bad("unsafe tar entry in " + name)
		}
	}
	return nil
}
