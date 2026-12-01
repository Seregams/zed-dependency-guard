package lsp_test

import (
	"encoding/json"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/tests/internal/lspclient"
)

func TestPositionEncodingNegotiation(t *testing.T) {
	tests := []struct {
		name    string
		offered []string
		want    string
	}{
		{name: "client offers nothing", want: "utf-16"},
		{name: "client prefers utf-8", offered: []string{"utf-8", "utf-16"}, want: "utf-8"},
		{name: "client offers utf-8 last", offered: []string{"utf-16", "utf-8"}, want: "utf-8"},
		{name: "client offers only utf-32 and utf-16", offered: []string{"utf-32", "utf-16"}, want: "utf-16"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params := lspclient.InitializeParams()
			if tt.offered != nil {
				params["capabilities"] = map[string]any{"general": map[string]any{"positionEncodings": tt.offered}}
			}
			s := startSession(t)

			resp := s.mustCall(t, "initialize", params)

			var result struct {
				Capabilities struct {
					PositionEncoding string `json:"positionEncoding"`
				} `json:"capabilities"`
			}
			if err := json.Unmarshal(resp.Result, &result); err != nil {
				t.Fatalf("decode initialize result: %v", err)
			}
			if result.Capabilities.PositionEncoding != tt.want {
				t.Errorf("positionEncoding = %q, want %q", result.Capabilities.PositionEncoding, tt.want)
			}
		})
	}
}
