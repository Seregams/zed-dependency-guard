package domain_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
)

var errorClasses = []struct {
	name  string
	class error
}{
	{name: "parse", class: domain.ErrParse},
	{name: "network", class: domain.ErrNetwork},
	{name: "unauthorized", class: domain.ErrUnauthorized},
	{name: "not found", class: domain.ErrNotFound},
	{name: "rate limited", class: domain.ErrRateLimited},
	{name: "timeout", class: domain.ErrTimeout},
}

func TestErrorClassKeepsCause(t *testing.T) {
	cause := errors.New("library failure")

	for _, tt := range errorClasses {
		t.Run(tt.name, func(t *testing.T) {
			err := fmt.Errorf("fetch left-pad: %w: %w", tt.class, cause)

			if !errors.Is(err, tt.class) {
				t.Errorf("errors.Is(%v, class) = false, want true", err)
			}
			if !errors.Is(err, cause) {
				t.Errorf("errors.Is(%v, cause) = false, want true", err)
			}
		})
	}
}

func TestErrorClassesAreDistinct(t *testing.T) {
	for _, tt := range errorClasses {
		t.Run(tt.name, func(t *testing.T) {
			err := fmt.Errorf("fetch left-pad: %w", tt.class)

			for _, other := range errorClasses {
				if other.name != tt.name && errors.Is(err, other.class) {
					t.Errorf("%v is also classified as %s", err, other.name)
				}
			}
		})
	}
}
