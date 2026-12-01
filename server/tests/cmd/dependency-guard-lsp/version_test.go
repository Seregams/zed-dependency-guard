package dependencyguardlsp_test

import (
	"os/exec"
	"strings"
	"testing"
)

func TestVersionFlag(t *testing.T) {
	tests := []struct {
		name       string
		buildFlags []string
		want       string
	}{
		{
			name: "local build",
			want: devVersion,
		},
		{
			name:       "release build sets the version through ldflags",
			buildFlags: []string{"-ldflags=-X " + versionVariable + "=" + releaseVersion},
			want:       releaseVersion,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			binary := buildBinary(t, tt.buildFlags...)
			if got := printedVersion(t, binary); got != tt.want {
				t.Errorf("--version = %q, want %q", got, tt.want)
			}
		})
	}
}

func printedVersion(t *testing.T, binary string) string {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), binary, "--version").Output()
	if err != nil {
		t.Fatalf("run %s --version: %v", binary, err)
	}
	return strings.TrimSpace(string(out))
}
