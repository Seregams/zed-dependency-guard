package httpclient_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/Seregams/zed-dependency-guard/server/internal/core/domain"
	"github.com/Seregams/zed-dependency-guard/server/internal/shared/httpclient"
)

func TestGetPageFindsNextPage(t *testing.T) {
	tests := []struct {
		name      string
		link      string
		wantNext  string
		wantClass error
	}{
		{name: "no Link header", wantNext: ""},
		{name: "absolute next link", link: `<{server}/items?after=abc>; rel="next"`, wantNext: "{server}/items?after=abc"},
		{name: "relative next link", link: `</items?after=abc>; rel="next"`, wantNext: "{server}/items?after=abc"},
		{name: "next among other relations", link: `<{server}/items?before=x>; rel="prev", <{server}/items?after=y>; rel="next"`, wantNext: "{server}/items?after=y"},
		{name: "next as one of several relations", link: `<{server}/items?after=z>; rel="next last"`, wantNext: "{server}/items?after=z"},
		{name: "unquoted relation in another case", link: `<{server}/items?after=w>; REL=Next`, wantNext: "{server}/items?after=w"},
		{name: "only a previous page", link: `<{server}/items?before=x>; rel="prev"`, wantNext: ""},
		{name: "next page on another host", link: `<https://other.example/items?after=abc>; rel="next"`, wantClass: domain.ErrParse},
		{name: "next page on another scheme", link: `<ftp://{host}/items?after=abc>; rel="next"`, wantClass: domain.ErrParse},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := startServer(t, reply{status: http.StatusOK, body: "[]"})
			if tt.link != "" {
				server.replies[0].header = map[string]string{"Link": expand(tt.link, server)}
			}
			client := httpclient.New(testConfig(&fakeClock{}))

			page, err := client.GetPage(t.Context(), httpclient.Request{URL: server.URL + "/items"})

			if tt.wantClass != nil {
				if !errors.Is(err, tt.wantClass) {
					t.Fatalf("GetPage error = %v, want %v", err, tt.wantClass)
				}
				return
			}
			if err != nil {
				t.Fatalf("GetPage error = %v", err)
			}
			if want := expand(tt.wantNext, server); page.Next != want || string(page.Body) != "[]" {
				t.Errorf("GetPage = next %q, body %q; want next %q, body []", page.Next, page.Body, want)
			}
		})
	}
}
