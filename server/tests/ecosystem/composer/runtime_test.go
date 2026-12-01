package composer_test

import (
	"cmp"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/ecosystem/composer"
)

func TestRuntimesFindPHPVersion(t *testing.T) {
	tests := []struct {
		name      string
		manifest  domain.Manifest
		php       *fakePHP
		want      []domain.RuntimeVersion
		wantErr   error
		wantCalls int
	}{
		{
			name:     "no PHP requirement",
			manifest: manifestRequiring(map[string]string{}, platformDependency("ext-json", domain.Package{})),
			php:      &fakePHP{version: "8.5.11"},
			want:     []domain.RuntimeVersion{},
		},
		{
			name:     "config.platform.php wins",
			manifest: manifestRequiring(map[string]string{"php": "8.2.35"}, platformDependency("php", composer.PHP)),
			php:      &fakePHP{version: "8.5.11"},
			want:     []domain.RuntimeVersion{runtimeVersion("8.2.35", "config.platform.php")},
		},
		{
			name:      "php on PATH",
			manifest:  manifestRequiring(map[string]string{}, platformDependency("php", composer.PHP)),
			php:       &fakePHP{version: "8.5.11"},
			want:      []domain.RuntimeVersion{runtimeVersion("8.5.11", "php on PATH")},
			wantCalls: 1,
		},
		{
			name:      "platform version of another package",
			manifest:  manifestRequiring(map[string]string{"ext-intl": "2.0.0"}, platformDependency("php", composer.PHP)),
			php:       &fakePHP{version: "8.5.11"},
			want:      []domain.RuntimeVersion{runtimeVersion("8.5.11", "php on PATH")},
			wantCalls: 1,
		},
		{
			name:      "distribution build",
			manifest:  manifestRequiring(map[string]string{}, platformDependency("php", composer.PHP)),
			php:       &fakePHP{version: "8.1.2-1ubuntu2.14"},
			want:      []domain.RuntimeVersion{runtimeVersion("8.1.2", "php on PATH, 8.1.2-1ubuntu2.14")},
			wantCalls: 1,
		},
		{
			name:      "release candidate",
			manifest:  manifestRequiring(map[string]string{}, platformDependency("php", composer.PHP)),
			php:       &fakePHP{version: "8.6.0RC1"},
			want:      []domain.RuntimeVersion{runtimeVersion("8.6.0RC1", "php on PATH")},
			wantCalls: 1,
		},
		{
			name:      "no php on PATH",
			manifest:  manifestRequiring(map[string]string{}, platformDependency("php", composer.PHP)),
			php:       &fakePHP{err: domain.ErrNotFound},
			wantErr:   domain.ErrNotFound,
			wantCalls: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := composer.NewRuntimeResolver(tt.php).Runtimes(t.Context(), tt.manifest)

			if tt.wantErr != nil {
				if len(got) != 1 || got[0].Package != composer.PHP || got[0].Version != "" || !errors.Is(got[0].Err, tt.wantErr) {
					t.Errorf("Runtimes = %+v, want PHP without a version and an error wrapping %v", got, tt.wantErr)
				}
			} else if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Runtimes = %+v, want %+v", got, tt.want)
			}
			if calls := tt.php.count(); calls != tt.wantCalls {
				t.Errorf("php ran %d times, want %d", calls, tt.wantCalls)
			}
		})
	}
}

func TestRuntimesRunPHPOnceForEdits(t *testing.T) {
	php := &fakePHP{version: "8.5.11"}
	resolver := composer.NewRuntimeResolver(php)
	manifest := manifestRequiring(map[string]string{}, platformDependency("php", composer.PHP))

	resolver.Runtimes(t.Context(), manifest)
	resolver.Runtimes(t.Context(), manifest)

	if calls := php.count(); calls != 1 {
		t.Errorf("php ran %d times for two analyses, want 1", calls)
	}
}

func TestLocalPHPVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake php is a shell script")
	}
	tests := []struct {
		name      string
		script    string
		timeout   time.Duration
		want      string
		wantClass error
	}{
		{name: "PHP_VERSION without php.ini", script: phpScript(`echo "8.5.11"`), want: "8.5.11"},
		{name: "distribution build", script: phpScript(`echo "8.1.2-1ubuntu2.14"`), want: "8.1.2-1ubuntu2.14"},
		{name: "not a version", script: phpScript(`echo "PHP Warning: module already loaded"`), wantClass: domain.ErrParse},
		{name: "php fails", script: "#!/bin/sh\nexit 3\n"},
		{name: "php hangs", script: "#!/bin/sh\nexec sleep 5\n", timeout: 100 * time.Millisecond, wantClass: domain.ErrTimeout},
		{name: "no php on PATH", wantClass: domain.ErrNotFound},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.script != "" {
				if err := os.WriteFile(filepath.Join(dir, "php"), []byte(tt.script), 0o755); err != nil {
					t.Fatalf("write fake php: %v", err)
				}
			}
			t.Setenv("PATH", dir)

			got, err := composer.LocalPHP{Timeout: cmp.Or(tt.timeout, 10*time.Second)}.Version(context.Background())

			switch {
			case tt.want != "":
				if err != nil || got != tt.want {
					t.Errorf("Version = %q, %v; want %q", got, err, tt.want)
				}
			case tt.wantClass != nil:
				if !errors.Is(err, tt.wantClass) {
					t.Errorf("Version error = %v, want %v", err, tt.wantClass)
				}
			case err == nil:
				t.Errorf("Version = %q, want an error", got)
			}
		})
	}
}
