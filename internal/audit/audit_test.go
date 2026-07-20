package audit

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, name, content string) {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}
func ids(fs []Finding) string {
	a := []string{}
	for _, f := range fs {
		a = append(a, f.CheckID)
	}
	return strings.Join(a, ",")
}
func TestHealthyRepositoryFixture(t *testing.T) {
	d := t.TempDir()
	for _, p := range []string{"README.md", "LICENSE", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "go.mod"} {
		write(t, d, p, "Supported platforms\nLimitations\n")
	}
	write(t, d, ".gitignore", "dist/\nbuild/\ncoverage/\n")
	r, e := Run(Options{Root: d, Profile: "go"})
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(ids(r.Findings), "repo.readme") {
		t.Fatal(ids(r.Findings))
	}
}
func TestBrokenReleaseFixture(t *testing.T) {
	d := t.TempDir()
	write(t, d, "VERSION", "0.9.0")
	write(t, d, "CHANGELOG.md", "# Changes\n")
	r, e := Run(Options{Root: d, Version: "1.0.0"})
	if e != nil || !strings.Contains(ids(r.Findings), "repo.version-consistency") {
		t.Fatal(e, ids(r.Findings))
	}
}
func TestBadInstallerURL(t *testing.T) {
	d := t.TempDir()
	write(t, d, "README.md", "curl https://example.invalid/wrong/repo/install.sh\nSupported platforms\nLimitations\n")
	r, e := Run(Options{Root: d})
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(ids(r.Findings), "secret") {
		t.Fatal("unexpected secret finding")
	}
}
func TestChecksumMismatch(t *testing.T) {
	d := t.TempDir()
	write(t, d, "a.zip", "not a zip")
	write(t, d, "a.zip.sha256", "0000  a.zip\n")
	r, e := VerifyAssets(d, "")
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(ids(r), "package.checksum") {
		t.Fatal(ids(r))
	}
}
func TestUnsafeArchive(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "unsafe.zip")
	z, e := os.Create(p)
	if e != nil {
		t.Fatal(e)
	}
	w := zip.NewWriter(z)
	f, e := w.Create("../escape")
	if e != nil {
		t.Fatal(e)
	}
	_, _ = f.Write([]byte("x"))
	_ = w.Close()
	_ = z.Close()
	r, e := VerifyAssets(d, "")
	if e != nil || !strings.Contains(ids(r), "package.archive-safe") {
		t.Fatal(e, ids(r))
	}
}
func TestInvalidActionReference(t *testing.T) {
	d := t.TempDir()
	write(t, d, ".github/workflows/a.yml", "jobs:\n  x:\n    steps:\n      - uses: actions/checkout@!!!\n")
	r, e := Run(Options{Root: d})
	if e != nil || !strings.Contains(ids(r.Findings), "actions.reference") {
		t.Fatal(e, ids(r.Findings))
	}
}
func TestExcessiveWorkflowPermissions(t *testing.T) {
	d := t.TempDir()
	write(t, d, ".github/workflows/a.yml", "permissions: contents: write\n")
	r, e := Run(Options{Root: d})
	if e != nil || !strings.Contains(ids(r.Findings), "actions.write-permissions") {
		t.Fatal(e, ids(r.Findings))
	}
}
func TestMissingDocs(t *testing.T) {
	r, e := Run(Options{Root: t.TempDir()})
	if e != nil || !strings.Contains(ids(r.Findings), "repo.readme") {
		t.Fatal(e, ids(r.Findings))
	}
}
func TestSuppressedFinding(t *testing.T) {
	d := t.TempDir()
	write(t, d, "repoready.toml", "[suppressions]\n\"repo.readme\" = \"Documentation lives elsewhere during migration.\"\n")
	r, e := Run(Options{Root: d})
	if e != nil {
		t.Fatal(e)
	}
	for _, f := range r.Findings {
		if f.CheckID == "repo.readme" && (!f.Suppressed || f.Reason == "") {
			t.Fatal("suppression missing")
		}
	}
}
func TestMalformedConfiguration(t *testing.T) {
	d := t.TempDir()
	write(t, d, "repoready.toml", "unknown = true\n")
	if _, e := Run(Options{Root: d}); e == nil {
		t.Fatal("wanted configuration error")
	}
}
func TestNoSecretLeakage(t *testing.T) {
	d := t.TempDir()
	secret := "top-secret-fixture-value"
	write(t, d, "credentials.env", secret)
	r, e := Run(Options{Root: d})
	if e != nil {
		t.Fatal(e)
	}
	for _, f := range r.Findings {
		if strings.Contains(f.Evidence, secret) || strings.Contains(f.Explanation, secret) {
			t.Fatal("secret leaked")
		}
	}
}
func TestValidChecksum(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "a.zip")
	_ = os.WriteFile(p, []byte("bad"), 0644)
	h := sha256.Sum256([]byte("bad"))
	write(t, d, "a.zip.sha256", hex.EncodeToString(h[:])+"  a.zip\n")
	r, e := VerifyAssets(d, "")
	if e != nil || strings.Contains(ids(r), "package.checksum") {
		t.Fatal(e, ids(r))
	}
}
