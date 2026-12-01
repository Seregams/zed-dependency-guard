package dependencyguardlsp_test

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/tests/internal/lspclient"
)

func TestBinaryOverStdio(t *testing.T) {
	binary := buildBinary(t)

	tests := []struct {
		name     string
		run      func(t *testing.T, c *lspclient.Client, closeStdin func())
		wantCode int
	}{
		{
			name: "clean shutdown",
			run: func(t *testing.T, c *lspclient.Client, _ func()) {
				mustSucceed(t, c, "initialize", lspclient.InitializeParams())
				mustSucceed(t, c, "shutdown", nil)
				if err := c.Notify("exit", nil); err != nil {
					t.Fatalf("notify exit: %v", err)
				}
			},
			wantCode: 0,
		},
		{
			name: "exit without shutdown",
			run: func(t *testing.T, c *lspclient.Client, _ func()) {
				mustSucceed(t, c, "initialize", lspclient.InitializeParams())
				if err := c.Notify("exit", nil); err != nil {
					t.Fatalf("notify exit: %v", err)
				}
			},
			wantCode: 1,
		},
		{
			name: "editor closes stdin",
			run: func(t *testing.T, c *lspclient.Client, closeStdin func()) {
				mustSucceed(t, c, "initialize", lspclient.InitializeParams())
				closeStdin()
			},
			wantCode: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
			defer cancel()

			cmd := exec.CommandContext(ctx, binary)
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatalf("stdin pipe: %v", err)
			}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatalf("stdout pipe: %v", err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatalf("start server: %v", err)
			}

			tt.run(t, lspclient.New(stdout, stdin), func() { stdin.Close() })

			if code := exitCode(t, cmd.Wait()); code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			if ctx.Err() != nil {
				t.Errorf("server did not exit within %s", testTimeout)
			}
		})
	}
}

func buildBinary(t *testing.T, buildFlags ...string) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "dependency-guard-lsp")
	args := append([]string{"build", "-buildvcs=false", "-o", binary}, buildFlags...)
	out, err := exec.CommandContext(t.Context(), "go", append(args, binaryPackage)...).CombinedOutput()
	if err != nil {
		t.Fatalf("build server: %v\n%s", err, out)
	}
	return binary
}

func mustSucceed(t *testing.T, c *lspclient.Client, method string, params any) {
	t.Helper()
	resp, err := c.Call(method, params)
	if err != nil {
		t.Fatalf("call %s: %v", method, err)
	}
	if resp.Error != nil {
		t.Fatalf("call %s: error %d %q", method, resp.Error.Code, resp.Error.Message)
	}
}

func exitCode(t *testing.T, waitErr error) int {
	t.Helper()
	if waitErr == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		t.Fatalf("wait for server: %v", waitErr)
	}
	return exitErr.ExitCode()
}
