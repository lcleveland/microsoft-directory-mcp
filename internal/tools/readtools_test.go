package tools

import (
	"encoding/json"
	"flag"
	"os"
	"slices"
	"testing"
)

var update = flag.Bool("update", false, "rewrite claude_read_tools.json")

// checkReadTools keeps claude_read_tools.json, the list the NixOS module
// allows in Claude Code without a prompt, equal to the read tools served.
func checkReadTools(t *testing.T, reads []string) {
	t.Helper()
	slices.Sort(reads)
	const file = "claude_read_tools.json"
	if *update {
		b, _ := json.MarshalIndent(reads, "", "  ")
		if err := os.WriteFile(file, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var want []string
	b, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(b, &want)
	}
	if err != nil || !slices.Equal(reads, want) {
		t.Errorf("%s is stale (go test ./internal/tools -run . -update): %v\nserved: %v", file, err, reads)
	}
}
