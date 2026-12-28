package tools

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"os/exec"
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

// minimalPDF is a one-page PDF saying "Policy period 2026"; pdftotext
// rebuilds the missing xref table.
const minimalPDF = "%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n" +
	"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n" +
	"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 100]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>endobj\n" +
	"4 0 obj<</Length 48>>stream\nBT /F1 12 Tf 10 50 Td (Policy period 2026) Tj ET\nendstream endobj\n" +
	"5 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>endobj\n" +
	"trailer<</Root 1 0 R>>\n%%EOF\n"

func TestExtractPDF(t *testing.T) {
	if _, err := exec.LookPath(pdftotext); err != nil {
		t.Skip("no pdftotext")
	}
	got, err := extractText("Policy.PDF", []byte(minimalPDF))
	if err != nil || !strings.Contains(got, "Policy period 2026") {
		t.Errorf("%q, %v", got, err)
	}
	blank := strings.Replace(minimalPDF, "(Policy period 2026) Tj", "(                 ) Tj", 1)
	if _, err := extractText("scan.pdf", []byte(blank)); err == nil || !strings.Contains(err.Error(), "no text layer") {
		t.Errorf("blank page: %v", err)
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

func TestExtractXLSX(t *testing.T) {
	xlsx := zipOf(t, map[string]string{
		"xl/workbook.xml": `<workbook xmlns:r="rel"><sheets><sheet name="Recon" r:id="rId2"/><sheet name="Notes" r:id="rId1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<Relationships><Relationship Id="rId1" Target="worksheets/sheet1.xml"/>` +
			`<Relationship Id="rId2" Target="/xl/worksheets/sheet2.xml"/></Relationships>`,
		"xl/sharedStrings.xml":     `<sst><si><t>Account</t></si><si><r><t>Pre</t></r><r><t>paid</t></r></si></sst>`,
		"xl/worksheets/sheet1.xml": `<worksheet><sheetData><row><c r="A1" t="inlineStr"><is><t>hi	there</t></is></c></row></sheetData></worksheet>`,
		"xl/worksheets/sheet2.xml": `<worksheet><sheetData>` +
			`<row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="s"><v>1</v></c></row>` +
			`<row r="2"><c r="B2"><f>SUM(1,2)</f><v>3</v></c><c r="C2" t="b"><v>1</v></c></row>` +
			`<row r="3"/></sheetData></worksheet>`,
	})
	got, err := extractText("15002 - Prepaid.xlsx", xlsx)
	want := "--- sheet Recon\nAccount\t\tPrepaid\n\t3\tTRUE\n--- sheet Notes\nhi there\n"
	if err != nil || got != want {
		t.Errorf("%q, %v; want %q", got, err, want)
	}
	if _, err := extractText("bad.xlsx", zipOf(t, map[string]string{"x": "y"})); err == nil {
		t.Error("xlsx without a workbook accepted")
	}
}

func TestTextResultPages(t *testing.T) {
	text := strings.Repeat("é", maxText*5/4) // 2 bytes each: two and a half pages
	var got strings.Builder
	offset, calls := 0, 0
	for {
		out, err := textResult("a.txt", []byte(text), offset)
		if err != nil {
			t.Fatal(err)
		}
		got.WriteString(out["text"].(string))
		if calls++; out["total_bytes"] != len(text) || calls > 3 {
			t.Fatalf("call %d: %v", calls, out["total_bytes"])
		}
		next, ok := out["next_offset"].(int)
		if !ok {
			break
		}
		offset = next
	}
	if got.String() != text || calls != 3 {
		t.Errorf("%d calls, %d of %d bytes", calls, got.Len(), len(text))
	}
	// An offset inside a rune moves to the next one; past the end is refused.
	if out, err := textResult("a.txt", []byte("éa"), 1); err != nil || out["text"] != "a" {
		t.Errorf("mid-rune offset: %v, %v", out, err)
	}
	if _, err := textResult("a.txt", []byte("ab"), 3); err == nil {
		t.Error("offset past the end accepted")
	}
}
