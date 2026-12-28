package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
)

// legacyVersions are the MCP revisions that need an initialize handshake
// before other calls; "" is a request that names no version.
var legacyVersions = map[string]bool{"": true, "2024-11-05": true, "2025-03-26": true, "2025-06-18": true, "2025-11-25": true}

// requireSession answers 400 to a legacy-protocol call that arrives without
// Mcp-Session-Id and is not initialize or ping, as the streamable HTTP spec
// says. The SDK (go-sdk v1.9.1) instead opens a fresh session and returns 200
// with a JSON-RPC error, which clients that run the handshake only after a 400
// (Paperclip's tool discovery) read as a dead server. 2026-07-28 requests,
// which need no session, pass through untouched.
func requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Body == nil || r.Header.Get("Mcp-Session-Id") != "" ||
			!legacyVersions[r.Header.Get("Mcp-Protocol-Version")] {
			next.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil {
			http.Error(w, "Bad Request: unreadable body", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Meta map[string]any `json:"_meta"`
			} `json:"params"`
		}
		// Batches, notifications and anything unparsable are left to the SDK.
		if json.Unmarshal(body, &msg) != nil || msg.ID == nil || msg.Method == "initialize" || msg.Method == "ping" {
			next.ServeHTTP(w, r)
			return
		}
		if v, _ := msg.Params.Meta["io.modelcontextprotocol/protocolVersion"].(string); !legacyVersions[v] {
			next.ServeHTTP(w, r)
			return
		}
		http.Error(w, "Bad Request: Mcp-Session-Id header required; send initialize first", http.StatusBadRequest)
	})
}
