//go:build linux

package guard

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestTimeoutKillsWholeGroupAndCapturesMarker(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	script := "import subprocess,time; print('MARKER',flush=True); " +
		"subprocess.Popen(['sleep','300']); time.sleep(300)"
	timeout := 2 * time.Second
	waitDelay := 2 * time.Second
	r, err := Run(context.Background(), py, []string{"-c", script}, t.TempDir(), timeout, waitDelay, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !r.TimedOut || r.ExitCode != 124 {
		t.Fatalf("expected timeout 124, got timedOut=%v code=%d", r.TimedOut, r.ExitCode)
	}
	if !strings.Contains(string(r.Stdout), "MARKER") {
		t.Fatalf("expected MARKER in stdout, got %q", string(r.Stdout))
	}
	if len(r.Survivors) != 0 || len(PidsInGroup(r.Pgid)) != 0 {
		t.Fatalf("orphans survived in pgid %d: %v", r.Pgid, r.Survivors)
	}
	if r.Elapsed >= timeout+waitDelay+2*time.Second {
		t.Fatalf("Run exceeded bound: %v", r.Elapsed)
	}
}

func TestWaitDelayClosesEscapedGrandchildPipe(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "grandchild.pid")
	// Parent exits 0 immediately after spawning a setsid() grandchild holding stdout FD.
	// In Go os/exec, exec.ErrWaitDelay is returned specifically when parent exits 0
	// while an escaped child keeps stdout/stderr pipes open past WaitDelay.
	script := "import subprocess,sys; print('MARKER',flush=True); " +
		"p=subprocess.Popen(['sleep','300'],start_new_session=True); " +
		"open(sys.argv[1],'w').write(str(p.pid))"
	t.Cleanup(func() {
		b, err := os.ReadFile(pidFile)
		if err != nil {
			return
		}
		if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})

	waitDelay := 1500 * time.Millisecond
	r, err := Run(context.Background(), py, []string{"-c", script, pidFile}, dir, 10*time.Second, waitDelay, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(r.Stdout), "MARKER") {
		t.Fatalf("expected MARKER before escape, got %q", string(r.Stdout))
	}
	if !errors.Is(r.WaitErr, exec.ErrWaitDelay) {
		t.Fatalf("expected exec.ErrWaitDelay, got %v", r.WaitErr)
	}
	if r.Elapsed >= waitDelay+3*time.Second {
		t.Fatalf("WaitDelay did not bound pipe closure: elapsed=%v", r.Elapsed)
	}
}
