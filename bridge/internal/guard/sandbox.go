package guard

import (
	"os"
	"path/filepath"
	"strings"
)

const trustedSystemPATH = "/usr/local/bin:/usr/bin:/bin"

var shellDeny = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true,
	"csh": true, "fish": true, "cmd": true, "powershell": true, "pwsh": true,
}

// Policy provides defense-in-depth binary pinning and workspace boundary checks.
// IMPORTANT: Hard interpreter isolation (for python3/pytest/git) is enforced by
// the Layer 0 OS/Container boundary (--network=none, --read-only, --cap-drop=ALL,
// UID 65534, noexec /tmp, pids/memory limits) — NOT by userspace regexes.
type Policy struct {
	AllowedDirs []string
	TrustedBins map[string]string // baseName -> pinned absolute system binary path
}

// NewPolicy resolves AllowedDirs symlinks and pins every allowed binary to a
// trusted system directory at startup (blocking /workspace/<cmd> shadowing).
func NewPolicy(dirs []string, commands []string) (*Policy, error) {
	resolvedDirs := make([]string, 0, len(dirs))
	for _, d := range dirs {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		real, err := filepath.EvalSymlinks(filepath.Clean(d))
		if err != nil {
			return nil, reject("config_bad_dir", d)
		}
		resolvedDirs = append(resolvedDirs, real)
	}
	if len(resolvedDirs) == 0 {
		return nil, reject("config_no_dirs", "ALLOWED_DIRS is empty")
	}

	trusted := make(map[string]string, len(commands))
	for _, name := range commands {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if shellDeny[name] {
			return nil, reject("config_shell_denied", name)
		}
		if strings.ContainsRune(name, filepath.Separator) {
			return nil, reject("config_bad_command", name)
		}
		absPath, err := resolveSystemBinary(name)
		if err != nil {
			return nil, err
		}
		trusted[name] = absPath
	}
	if len(trusted) == 0 {
		return nil, reject("config_no_commands", "ALLOWED_COMMANDS is empty")
	}
	return &Policy{AllowedDirs: resolvedDirs, TrustedBins: trusted}, nil
}

func resolveSystemBinary(name string) (string, error) {
	for _, dir := range strings.Split(trustedSystemPATH, ":") {
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		real, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			return "", reject("config_unresolvable", candidate)
		}
		return real, nil
	}
	return "", reject("config_command_not_found", name)
}

// CheckPath validates that a path resolves strictly inside AllowedDirs.
// Returns the resolved real path to use directly (avoiding raw path reuse).
func (p *Policy) CheckPath(rawPath string) (string, error) {
	if strings.ContainsRune(rawPath, 0) {
		return "", reject("bad_args", "NUL byte in path")
	}
	clean := filepath.Clean(rawPath)
	// Reject actual '..' path segments without blocking benign filenames like 'v1..v2.patch'.
	for _, seg := range strings.Split(clean, string(filepath.Separator)) {
		if seg == ".." {
			return "", reject("path_traversal", rawPath)
		}
	}
	real, err := filepath.EvalSymlinks(clean)
	if err != nil {
		parentDir := filepath.Dir(clean)
		realParent, err2 := filepath.EvalSymlinks(parentDir)
		if err2 != nil {
			return "", reject("path_unresolvable", rawPath)
		}
		real = filepath.Join(realParent, filepath.Base(clean))
	}
	for _, allowed := range p.AllowedDirs {
		if real == allowed || strings.HasPrefix(real, allowed+string(filepath.Separator)) {
			return real, nil
		}
	}
	return "", reject("path_outside_whitelist", real)
}

// ResolveExec validates Cwd, pins Command to TrustedBins (forbidding '/' paths),
// and rejects NUL bytes in args. Returns (pinnedBinaryPath, resolvedCwd).
func (p *Policy) ResolveExec(ex *ShellExec) (string, string, error) {
	if strings.ContainsRune(ex.Command, 0) || strings.ContainsRune(ex.Command, filepath.Separator) {
		return "", "", reject("command_denied", ex.Command)
	}
	if shellDeny[ex.Command] {
		return "", "", reject("shell_denied", ex.Command)
	}
	pinnedBin, ok := p.TrustedBins[ex.Command]
	if !ok {
		return "", "", reject("command_denied", ex.Command)
	}
	for _, a := range ex.Args {
		if strings.ContainsRune(a, 0) {
			return "", "", reject("bad_args", "NUL byte in arg")
		}
	}
	resolvedCwd, err := p.CheckPath(ex.Cwd)
	if err != nil {
		return "", "", err
	}
	return pinnedBin, resolvedCwd, nil
}

// SafeEnv constructs an explicit allowlist environment; host env is never inherited.
func SafeEnv(scratchDir string) []string {
	return []string{
		"PATH=" + trustedSystemPATH,
		"HOME=" + scratchDir,
		"TMPDIR=" + scratchDir,
		"LANG=C.UTF-8",
		"PYTHONUTF8=1",
		"PYTHONDONTWRITEBYTECODE=1",
	}
}
