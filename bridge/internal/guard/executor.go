//go:build unix

package guard

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Result captures bounded process execution output and lifecycle metadata.
type Result struct {
	Pgid      int
	ExitCode  int
	Stdout    []byte
	Stderr    []byte
	TimedOut  bool
	Truncated bool
	Elapsed   time.Duration
	WaitErr   error
	Survivors []int
}

type cappedBuffer struct {
	mu        sync.Mutex
	buf       []byte
	limit     int
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	room := b.limit - len(b.buf)
	if room <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > room {
		b.buf = append(b.buf, p[:room]...)
		b.truncated = true
	} else {
		b.buf = append(b.buf, p...)
	}
	return len(p), nil
}

// Snapshot returns a race-free copy of accumulated bytes and truncation flag.
func (b *cappedBuffer) Snapshot() ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := make([]byte, len(b.buf))
	copy(cp, b.buf)
	return cp, b.truncated
}

// Run executes bin inside its own process group (Setpgid: true) with sanitized
// SafeEnv, bounded io.Writer capture (required for os/exec WaitDelay), and
// process-group SIGKILL via Cancel before Wait reaps the leader.
func Run(
	ctx context.Context,
	bin string,
	args []string,
	cwd string,
	timeout time.Duration,
	waitDelay time.Duration,
	maxOutput int,
) (*Result, error) {
	start := time.Now()
	scratch, err := os.MkdirTemp("", "bridge_run_")
	if err != nil {
		return nil, reject("spawn_failed", err.Error())
	}
	defer os.RemoveAll(scratch)

	if maxOutput <= 0 {
		maxOutput = 1 << 20
	}
	if waitDelay <= 0 {
		waitDelay = 2 * time.Second
	}

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Dir = cwd
	cmd.Env = SafeEnv(scratch)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = waitDelay

	outBuf := &cappedBuffer{limit: maxOutput}
	errBuf := &cappedBuffer{limit: maxOutput}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf

	if err := cmd.Start(); err != nil {
		return nil, reject("spawn_failed", err.Error())
	}
	pgid := cmd.Process.Pid
	waitErr := cmd.Wait()

	survivors := reapGroup(pgid, 2*time.Second)
	stdoutBytes, outTrunc := outBuf.Snapshot()
	stderrBytes, errTrunc := errBuf.Snapshot()

	res := &Result{
		Pgid:      pgid,
		Stdout:    stdoutBytes,
		Stderr:    stderrBytes,
		Truncated: outTrunc || errTrunc,
		Elapsed:   time.Since(start),
		WaitErr:   waitErr,
		Survivors: survivors,
	}

	if cctx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.ExitCode = 124
		return res, nil
	}
	if ctx.Err() != nil {
		res.ExitCode = 130
		return res, nil
	}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
		return res, nil
	}
	if waitErr != nil {
		res.ExitCode = 1
		return res, nil
	}
	res.ExitCode = 0
	return res, nil
}

// PidsInGroup scans /proc for live (non-zombie) processes belonging to pgid.
func PidsInGroup(pgid int) []int {
	if pgid <= 0 {
		return nil
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var found []int
	target := strconv.Itoa(pgid)
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		data, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		s := string(data)
		i := strings.LastIndex(s, ")")
		if i < 0 || i+2 >= len(s) {
			continue
		}
		fields := strings.Fields(s[i+2:])
		if len(fields) < 3 || fields[0] == "Z" {
			continue
		}
		if fields[2] == target {
			found = append(found, pid)
		}
	}
	return found
}

func reapGroup(pgid int, maxWait time.Duration) []int {
	deadline := time.Now().Add(maxWait)
	for {
		pids := PidsInGroup(pgid)
		if len(pids) == 0 {
			return nil
		}
		for _, pid := range pids {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		if time.Now().After(deadline) {
			return pids
		}
		time.Sleep(20 * time.Millisecond)
	}
}
