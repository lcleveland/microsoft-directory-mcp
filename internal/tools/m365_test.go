package tools

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(w, body)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestExtractText(t *testing.T) {
	docx := zipOf(t, map[string]string{"word/document.xml": `<w:document xmlns:w="w"><w:body>` +
		`<w:p><w:r><w:t>Hello</w:t><w:tab/><w:t>world</w:t></w:r></w:p><w:p><w:r><w:t>Line 2</w:t></w:r></w:p></w:body></w:document>`})
	slide := func(s string) string {
		return `<p:sld xmlns:a="a" xmlns:p="p"><a:p><a:r><a:t>` + s + `</a:t></a:r></a:p></p:sld>`
	}
	pptx := zipOf(t, map[string]string{"ppt/slides/slide10.xml": slide("ten"), "ppt/slides/slide2.xml": slide("two"), "ppt/slideLayouts/slideLayout1.xml": slide("layout")})
	for _, c := range []struct {
		name string
		b    []byte
		want string
	}{
		{"notes.txt", []byte("plain é"), "plain é"},
		{"report.docx", docx, "Hello\tworld\nLine 2\n"},
		{"deck.pptx", pptx, "--- slide 1\ntwo\n--- slide 2\nten\n"},
	} {
		got, err := extractText(c.name, c.b)
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v; want %q", c.name, got, err, c.want)
		}
	}
	for _, c := range []struct {
		name string
		b    []byte
	}{{"scan.pdf", []byte("%PDF\x00\x01")}, {"bad.docx", []byte("not a zip")}} {
		if _, err := extractText(c.name, c.b); err == nil {
			t.Errorf("%s: no error", c.name)
		}
	}
}

func TestCapText(t *testing.T) {
	s := strings.Repeat("é", maxText) // 2 bytes each
	got, cut := capText(s)
	if !cut || len(got) > maxText || !strings.HasSuffix(got, "é") {
		t.Errorf("cut %v, %d bytes", cut, len(got))
	}
}

func TestMailSearchAndGet(t *testing.T) {
	cs, seen := entraSession(t, nil, func(r *http.Request) string {
		if strings.Contains(r.URL.Path, "/messages/m1") {
			return `{"id":"m1","body":{"contentType":"text","content":"hi"}}`
		}
		return `{"value":[{"id":"m1","subject":"s"}]}`
	})
	out, isErr := call(t, cs, "entra_mail", map[string]any{"action": "search", "mailbox": "a@example.com", "query": `invoice "q3"`, "folder": "inbox"})
	if isErr {
		t.Fatalf("search: %v", out)
	}
	if _, isErr := call(t, cs, "entra_mail", map[string]any{"action": "search", "mailbox": "a@example.com", "query": "x", "filter": "isRead eq false"}); !isErr {
		t.Error("query with filter accepted")
	}
	out, isErr = call(t, cs, "entra_mail", map[string]any{"action": "get", "mailbox": "a@example.com", "id": "m1"})
	if isErr || out["body"].(map[string]any)["content"] != "hi" {
		t.Errorf("get: %v", out)
	}
	for _, args := range []map[string]any{
		{"action": "get", "mailbox": "a@example.com", "id": ".."},
		{"action": "get", "mailbox": "../me", "id": "m1"},
		{"action": "attachment", "mailbox": "a@example.com", "id": "m1", "attachment": "."},
	} {
		if _, isErr := call(t, cs, "entra_mail", args); !isErr {
			t.Errorf("%v accepted", args)
		}
	}
	reqs := seen()
	if len(reqs) != 2 {
		t.Fatalf("%d calls to Graph, want 2", len(reqs))
	}
	q := reqs[0].URL.Query()
	if reqs[0].URL.Path != "/v1.0/users/a@example.com/mailFolders/inbox/messages" || q.Get("$search") != `"invoice \"q3\""` || q.Get("$orderby") != "" {
		t.Errorf("search sent %s", reqs[0].URL)
	}
	if p := reqs[1].Header.Get("Prefer"); p != `outlook.body-content-type="text"` {
		t.Errorf("get Prefer %q", p)
	}
}

func TestFilesSearchFindsRegion(t *testing.T) {
	var body string
	cs, seen := entraSession(t, nil, func(r *http.Request) string {
		if r.URL.Path == "/v1.0/sites/root" {
			return `{"siteCollection":{"dataLocationCode":"NAM"}}`
		}
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		return `{"value":[{"hitsContainers":[{"total":30,"moreResultsAvailable":true,"hits":[{"summary":"…budget…",` +
			`"resource":{"id":"i1","name":"b.docx","parentReference":{"driveId":"d1","siteId":"s1","path":"/x"},"createdBy":{}}}]}]}]}`
	})
	out, isErr := call(t, cs, "entra_files", map[string]any{"action": "search", "query": "budget"})
	if isErr {
		t.Fatalf("search: %v", out)
	}
	r := out["results"].([]any)[0].(map[string]any)
	if out["next_from"] != float64(25) || r["summary"] != "…budget…" || r["createdBy"] != nil ||
		r["parentReference"].(map[string]any)["path"] != nil {
		t.Errorf("search: %v", out)
	}
	if !strings.Contains(body, `"region":"NAM"`) || seen()[1].Method != http.MethodPost {
		t.Errorf("search body %s", body)
	}
}

func TestFilesReadRefusesFolders(t *testing.T) {
	cs, seen := entraSession(t, nil, func(r *http.Request) string {
		if strings.HasSuffix(r.URL.Path, "/content") {
			return "file text"
		}
		if strings.HasSuffix(r.URL.Path, "/i2") {
			return `{"name":"dir","folder":{"childCount":1}}`
		}
		return `{"name":"a.txt","size":9}`
	})
	out, isErr := call(t, cs, "entra_files", map[string]any{"action": "read", "drive": "d1", "id": "i1"})
	if isErr || out["text"] != "file text" {
		t.Errorf("read: %v", out)
	}
	if _, isErr := call(t, cs, "entra_files", map[string]any{"action": "read", "drive": "d1", "id": "i2"}); !isErr {
		t.Error("folder read")
	}
	if _, isErr := call(t, cs, "entra_files", map[string]any{"action": "drives", "site": "s", "user": "a@example.com"}); !isErr {
		t.Error("drives with site and user")
	}
	if n := len(seen()); n != 3 {
		t.Errorf("%d calls to Graph, want 3", n)
	}
}

func TestMailFilterSendsNoDefaultSort(t *testing.T) {
	cs, seen := entraSession(t, nil, func(*http.Request) string { return `{"value":[]}` })
	for _, args := range []map[string]any{
		{"action": "search", "mailbox": "a@example.com", "filter": "hasAttachments eq true"},
		{"action": "search", "mailbox": "a@example.com"},
	} {
		if out, isErr := call(t, cs, "entra_mail", args); isErr {
			t.Fatalf("%v: %v", args, out)
		}
	}
	reqs := seen()
	if got := reqs[0].URL.Query().Get("$orderby"); got != "" {
		t.Errorf("filter sent $orderby %q", got)
	}
	if got := reqs[1].URL.Query().Get("$orderby"); got != "receivedDateTime desc" {
		t.Errorf("no filter sent $orderby %q", got)
	}
}

func TestFilesSearchRegionDefaultsToNAM(t *testing.T) {
	var body string
	cs, _ := entraSession(t, nil, func(r *http.Request) string {
		if r.URL.Path == "/v1.0/sites/root" {
			return `{"siteCollection":{"hostname":"x"}}`
		}
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		return `{"value":[]}`
	})
	if out, isErr := call(t, cs, "entra_files", map[string]any{"action": "search", "query": "x"}); isErr {
		t.Fatalf("search: %v", out)
	}
	if !strings.Contains(body, `"region":"NAM"`) {
		t.Errorf("search body %s", body)
	}
}
