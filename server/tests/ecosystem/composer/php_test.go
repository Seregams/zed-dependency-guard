package composer_test

import (
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/Seregams/zed-dependency-guard/server/internal/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/ecosystem/composer"
	"github.com/Seregams/zed-dependency-guard/server/tests/internal/registryserver"
)

func TestRegistryReadsPHPReleasesFromPHPNet(t *testing.T) {
	server := registryserver.Start(t, http.StatusOK, registryFixture(t, phpReleasesFixture))
	registry := newPHPRegistry(server.URL + phpReleasesPath)

	metadata, metadataErr := registry.FetchMetadata(t.Context(), composer.PHP)
	details, detailsErr := registry.FetchDetails(t.Context(), composer.PHP)

	if err := errors.Join(metadataErr, detailsErr); err != nil {
		t.Fatalf("fetch PHP releases: %v", err)
	}
	if got := server.OnlyRequest(t).URI; got != phpReleasesPath {
		t.Errorf("request = %q, want %q", got, phpReleasesPath)
	}
	if want := []string{"8.4.28", "8.5.12", "8.5.13", "8.5.2"}; !reflect.DeepEqual(metadata.Versions, want) {
		t.Errorf("versions = %v, want %v", metadata.Versions, want)
	}
	assertDetails(t, details, domain.PackageDetails{
		Homepage: composer.PHPHomepage,
		Published: map[string]time.Time{
			"8.5.13": time.Date(2026, time.November, 19, 0, 0, 0, 0, time.UTC),
			"8.4.28": time.Date(2026, time.November, 19, 0, 0, 0, 0, time.UTC),
			"8.5.2":  time.Date(2026, time.January, 9, 0, 0, 0, 0, time.UTC),
		},
	})
}

func TestRegistryReportsPHPNetFailures(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		body      string
		wantClass error
	}{
		{name: "server error", status: http.StatusInternalServerError, wantClass: domain.ErrNetwork},
		{name: "not JSON", status: http.StatusOK, body: "<html>", wantClass: domain.ErrParse},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := registryserver.Start(t, tt.status, tt.body)

			_, err := newPHPRegistry(server.URL+phpReleasesPath).FetchMetadata(t.Context(), composer.PHP)

			if !errors.Is(err, tt.wantClass) {
				t.Errorf("FetchMetadata error = %v, want %v", err, tt.wantClass)
			}
		})
	}
}
