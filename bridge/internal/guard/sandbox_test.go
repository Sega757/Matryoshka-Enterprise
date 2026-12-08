package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testPolicy(t *testing.T) (*Policy, string) {
	t.Helper()
	dir := t.TempDir()
	p, err := NewPolicy([]string{dir}, []string{"echo", "ls"})
	if err != nil {
		t.Fatalf("NewPolicy failed: %v", err)
	}
	return p, dir
}

func TestPrefixBypassAndSymlinkEscapeBlocked(t *testing.T) {
	p, dir := testPolicy(t)
	evil := dir + "_evil"
	if err := os.MkdirAll(evil, 0o755); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(evil)

	if _, err := p.CheckPath(filepath.Join(evil, "secret.txt")); RejectCode(err) != "path_outside_whitelist" {
		t.Fatalf("prefix bypass not blocked: %v", err)
	}
	if _, err := p.CheckPath(filepath.Join(dir, "..", "etc", "passwd")); RejectCode(err) != "path_traversal" {
		t.Fatalf("traversal not blocked: %v", err)
	}

	link := filepath.Join(dir, "escape")
	if err := os.Symlink("/etc", link); err == nil {
		if _, err := p.CheckPath(filepath.Join(link, "passwd")); RejectCode(err) != "path_outside_whitelist" {
			t.Fatalf("symlink escape not blocked: %v", err)
		}
	}
}

func TestBenignDoubleDotFilenameAllowed(t *testing.T) {
	p, dir := testPolicy(t)
	if _, err := p.CheckPath(filepath.Join(dir, "v1..v2.patch")); err != nil {
		t.Fatalf("benign filename with '..' inside segment should be allowed: %v", err)
	}
}

func TestWorkspaceBinaryShadowingBlocked(t *testing.T) {
	p, dir := testPolicy(t)
	ex := &ShellExec{Command: filepath.Join(dir, "echo"), Args: []string{"hi"}, Cwd: dir}
	if _, _, err := p.ResolveExec(ex); RejectCode(err) != "command_denied" {
		t.Fatalf("expected slash-path shadowing to be denied, got %v", err)
	}
}

func TestSafeEnvExcludesHostSecrets(t *testing.T) {
	t.Setenv("LD_PRELOAD", "/workspace/evil.so")
	t.Setenv("MATRYOSHKA_ED25519_SEED_HEX", "deadbeef")
	for _, kv := range SafeEnv("/tmp/scratch") {
		if strings.HasPrefix(kv, "LD_") || strings.Contains(kv, "SEED") {
			t.Fatalf("secret or loader env leaked: %s", kv)
		}
	}
}
