package tools

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

// Invocation fully specifies one tool run. There is no shell anywhere: Path is executed directly
// with Args as its argument vector, and the environment is built from scratch.
type Invocation struct {
	Path  string
	Args  []string
	Dir   string // private working directory; also HOME unless Home is set
	Stdin io.Reader
	// Home, when set, is a persistent directory used as HOME (for tools that keep data between
	// runs, such as Nuclei's templates). The working and temporary directory stays Dir.
	Home string
	// Env adds fixed NAME=value pairs chosen by the adapter (never user input).
	Env []string
	// OnStderr, when set, receives each complete line of the error stream (progress reports).
	OnStderr func(line []byte)
}

// Result reports how a run ended.
type Result struct {
	ExitCode  int
	Err       error
	TimedOut  bool
	Cancelled bool
	Stderr    string
	Lines     int
	Oversized int // output lines dropped because they exceeded MaxLineBytes
}

const (
	// MaxLineBytes bounds a single output line; longer lines are dropped and counted.
	MaxLineBytes = 256 * 1024
	// MaxLines bounds the total output of one run.
	MaxLines    = 2_000_000
	stderrLimit = 4096
	killGrace   = 5 * time.Second
)

// ErrOutputLimit is returned when a tool emits more than MaxLines lines.
var ErrOutputLimit = errors.New("tool output exceeded the line limit")

type tailBuffer struct {
	mu     sync.Mutex
	buf    []byte
	line   []byte
	onLine func([]byte)
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.onLine != nil {
		// Progress lines (JSON) go to the callback only, so that they do not push real messages
		// out of the tail that is kept.
		for _, c := range p {
			if c != '\n' {
				if len(t.line) < 4096 {
					t.line = append(t.line, c)
				}
				continue
			}
			if len(t.line) > 0 {
				t.onLine(t.line)
				if t.line[0] != '{' {
					t.buf = append(append(t.buf, t.line...), '\n')
				}
			}
			t.line = t.line[:0]
		}
	} else {
		t.buf = append(t.buf, p...)
	}
	if len(t.buf) > stderrLimit {
		t.buf = t.buf[len(t.buf)-stderrLimit:]
	}
	return len(p), nil
}

// Run executes inv, streaming stdout line by line to onLine (which may be nil). It enforces the
// timeout, kills the whole process group on cancellation, and returns a bounded, redacted stderr tail.
func Run(ctx context.Context, inv Invocation, timeout time.Duration, onLine func([]byte) error, redact func(string) string) Result {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command(inv.Path, inv.Args...)
	home := inv.Dir
	if home == "" {
		home = os.TempDir()
	}
	cmd.Dir = home
	userHome := home
	if inv.Home != "" {
		userHome = inv.Home
	}
	cmd.Env = append([]string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=" + userHome, "TMPDIR=" + home, "NO_COLOR=1", "LANG=C"}, inv.Env...)
	cmd.Stdin = inv.Stdin
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stderr := &tailBuffer{onLine: inv.OnStderr}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return Result{ExitCode: -1, Err: err}
	}
	if err := cmd.Start(); err != nil {
		return Result{ExitCode: -1, Err: err}
	}

	// Terminate the whole process group when the context ends: SIGTERM, then SIGKILL.
	done := make(chan struct{})
	go func() {
		select {
		case <-runCtx.Done():
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(killGrace):
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
		case <-done:
		}
	}()

	res := Result{}
	var cbErr error
	reader := bufio.NewReaderSize(stdout, 64*1024)
	var long []byte
	for {
		chunk, isPrefix, err := reader.ReadLine()
		if err != nil {
			break
		}
		if isPrefix || long != nil {
			if long == nil || len(long) <= MaxLineBytes {
				long = append(long, chunk...)
			}
			if isPrefix {
				continue
			}
			chunk, long = long, nil
			if len(chunk) > MaxLineBytes {
				res.Oversized++
				continue
			}
		}
		line := bytes.TrimSpace(chunk)
		if len(line) == 0 {
			continue
		}
		res.Lines++
		if res.Lines > MaxLines {
			cbErr = ErrOutputLimit
			cancel()
			break
		}
		if onLine != nil && cbErr == nil {
			if err := onLine(line); err != nil {
				cbErr = err
				cancel()
				break
			}
		}
	}
	_, _ = io.Copy(io.Discard, stdout)
	waitErr := cmd.Wait()
	close(done)

	res.Stderr = string(bytes.ToValidUTF8(stderr.buf, []byte("?")))
	if redact != nil {
		res.Stderr = redact(res.Stderr)
	}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	} else {
		res.ExitCode = -1
	}
	switch {
	case cbErr != nil:
		res.Err = cbErr
	case ctx.Err() != nil:
		res.Cancelled = true
		res.Err = context.Cause(ctx)
	case runCtx.Err() != nil:
		res.TimedOut = true
		res.Err = errors.New("timed out after " + timeout.String())
	case waitErr != nil:
		res.Err = waitErr
	}
	return res
}
