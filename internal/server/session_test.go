package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestRequireSession(t *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	mcp.AddTool(s, &mcp.Tool{Name: "echo"}, func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
		return &mcp.CallToolResult{}, nil, nil
	})
	sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
	ts := httptest.NewServer(requireSession(sdk))
	defer ts.Close()
	raw := httptest.NewServer(sdk)
	defer raw.Close()

	post := func(url, body string, hdr ...string) int {
		req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, c := range []struct {
		name, body string
		hdr        []string
		want       int
	}{
		{"legacy call without session", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil, 400},
		{"legacy call naming 2025-11-25", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, []string{"Mcp-Protocol-Version", "2025-11-25"}, 400},
		{"initialize", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"0"}}}`, nil, 200},
		{"ping", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, nil, 200},
		{"notification", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil, 202},
		{"2026-07-28 call", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`, []string{"Mcp-Protocol-Version", "2026-07-28"}, 0},
	} {
		want := c.want
		if want == 0 { // must reach the SDK untouched, whatever it answers
			want = post(raw.URL, c.body, c.hdr...)
		}
		if got := post(ts.URL, c.body, c.hdr...); got != want {
			t.Errorf("%s: status %d, want %d", c.name, got, want)
		}
	}

	// A normal client handshake still lists tools through the wrapper.
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c"}, nil).Connect(context.Background(),
		&mcp.StreamableClientTransport{Endpoint: ts.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	if res, err := cs.ListTools(context.Background(), nil); err != nil || len(res.Tools) != 1 {
		t.Fatalf("ListTools through wrapper: %v %v", res, err)
	}
}
