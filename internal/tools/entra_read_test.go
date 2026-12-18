package tools

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lcleveland/microsoft-directory-mcp/internal/config"
	"github.com/lcleveland/microsoft-directory-mcp/internal/graph"
)

// graphStub is a Graph client against a stub answering every call with
// reply, and the requests the stub saw.
func graphStub(t *testing.T, reply func(r *http.Request) string) (*graph.Client, func() []*http.Request) {
	t.Helper()
	var mu sync.Mutex
	var seen []*http.Request
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/token") {
			io.WriteString(w, `{"access_token":"tok","expires_in":3599}`)
			return
		}
		mu.Lock()
		seen = append(seen, r)
		mu.Unlock()
		body := reply(r)
		// "403" answers Authorization_RequestDenied, "403 Code" that code,
		// "403 Code message" that message too; another status alone answers
		// that status.
		if st, rest, _ := strings.Cut(body, " "); len(st) == 3 && st[0] >= '4' && st[0] <= '5' {
			code, msg, _ := strings.Cut(rest, " ")
			if code == "" {
				code = map[string]string{"403": "Authorization_RequestDenied"}[st]
			}
			n, _ := strconv.Atoi(st)
			w.WriteHeader(n)
			body = `{"error":{"code":"` + code + `","message":"` + cmp.Or(msg, "no") + `"}}`
		}
		io.WriteString(w, body)
	}))
	t.Cleanup(stub.Close)
	pemBytes, err := os.ReadFile("../graph/testdata/cert.pem")
	if err != nil {
		t.Fatal(err)
	}
	g, err := graph.New("tenant", "client", pemBytes, stub.URL, stub.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	return g, func() []*http.Request { mu.Lock(); defer mu.Unlock(); return slices.Clone(seen) }
}

// entraSession registers the real Entra roster under probe, with caps
// enabled, against a Graph stub answering every call with reply, and
// returns the requests it saw.
func entraSession(t *testing.T, probe *graph.Probe, reply func(r *http.Request) string, caps ...string) (*mcp.ClientSession, func() []*http.Request) {
	t.Helper()
	g, seen := graphStub(t, reply)
	cfg := &config.Config{ToolGroups: map[string]bool{}, Entra: &config.Entra{Cloud: "global"}, Capabilities: map[string]bool{}}
	for _, c := range caps {
		cfg.Capabilities[c] = true
	}
	for _, grp := range config.Groups {
		cfg.ToolGroups[grp] = true
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "t"}, nil)
	Register(s, Deps{Config: cfg, Graph: g, EntraProbe: probe})
	st, ct := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := s.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs, seen
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (map[string]any, bool) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	// Round-trip so numbers are float64 (go-sdk >= 1.9 hands back json.Number).
	var sc map[string]any
	if res.StructuredContent != nil {
		b, _ := json.Marshal(res.StructuredContent)
		json.Unmarshal(b, &sc)
	}
	return sc, res.IsError
}

func TestEntraReadRosterRegisters(t *testing.T) {
	cs, _ := entraSession(t, nil, func(*http.Request) string { return `{}` })
	got := listed(t, cs)
	for name, want := range map[string][]string{
		"entra_user":     {"search", "get", "member_of", "direct_reports", "app_assignments", "devices", "licenses", "auth_methods", "registration", "sponsor_of"},
		"entra_group":    {"search", "get", "members", "owners"},
		"entra_device":   {"search", "get", "owners", "managed_search", "managed_get", "laps"},
		"entra_api":      {"get"},
		"entra_app":      {"search_sps", "get_sp", "search_apps", "get_app", "expiring_credentials"},
		"entra_role":     {"definitions", "assignments", "eligibility", "active", "deleted_definitions"},
		"entra_license":  {"skus"},
		"entra_org":      {"info"},
		"entra_health":   {"services", "issues", "messages"},
		"entra_intune":   {"compliance", "config_profiles", "detected_apps", "autopilot"},
		"entra_defender": {"incidents", "alerts"},
		"entra_audit":    {"search"},
		"entra_signin":   {"search"},
		"entra_risk":     {"risky_users", "risk_detections", "risky_service_principals"},
		"entra_policy":   {"conditional_access", "named_locations", "auth_methods_policy", "security_defaults"},
	} {
		if !slices.Equal(got[name], want) {
			t.Errorf("%s: actions %v, want %v", name, got[name], want)
		}
	}
}

// Without an Intune licence the managed device actions are hidden.
func TestIntuneActionsHiddenWithoutIntune(t *testing.T) {
	cs, _ := entraSession(t, &graph.Probe{Licences: map[string]string{"P1": graph.Present, "Intune": graph.Absent}}, func(*http.Request) string { return `{}` })
	got := listed(t, cs)
	if !slices.Equal(got["entra_device"], []string{"search", "get", "owners", "laps"}) {
		t.Errorf("entra_device actions %v", got["entra_device"])
	}
	if _, ok := got["entra_intune"]; ok {
		t.Error("entra_intune listed without Intune")
	}
}

// A user get selects the brief plus the curated set and expands the
// manager; without P1, signInActivity is left out and said so.
func TestUserGetSelectsFieldSets(t *testing.T) {
	for _, tc := range []struct {
		lic    string
		signIn bool
	}{{graph.Present, true}, {graph.Absent, false}} {
		cs, seen := entraSession(t, &graph.Probe{Licences: map[string]string{"P1": tc.lic}}, func(r *http.Request) string {
			if strings.HasSuffix(r.URL.Path, "/subscribedSkus") {
				return `{"value":[{"skuId":"sku-1","skuPartNumber":"EXAMPLE_SKU"}]}`
			}
			return `{"id":"00000000-0000-0000-0000-000000000001","assignedLicenses":[{"skuId":"sku-1"}]}`
		})
		out, isErr := call(t, cs, "entra_user", map[string]any{"action": "get", "id": "ada@example.com"})
		if isErr {
			t.Fatalf("get: %v", out)
		}
		// With signInActivity, the UPN is first resolved to the object id:
		// Graph refuses that property on a get by UPN.
		r, path := seen()[0], "/v1.0/users/ada@example.com"
		if tc.signIn {
			if r.URL.Path != path || r.URL.Query().Get("$select") != "id" {
				t.Errorf("P1 %s: resolve %s", tc.lic, r.URL)
			}
			r, path = seen()[1], "/v1.0/users/00000000-0000-0000-0000-000000000001"
		}
		if r.URL.Path != path || r.URL.Query().Get("$expand") != "manager($select=id,displayName)" {
			t.Errorf("request %s", r.URL)
		}
		sel := strings.Split(r.URL.Query().Get("$select"), ",")
		want := append(slices.Clone(entraUsers.brief), "onPremisesSamAccountName", "onPremisesSecurityIdentifier", "onPremisesLastSyncDateTime", "jobTitle",
			"department", "assignedLicenses", "lastPasswordChangeDateTime")
		if tc.signIn {
			want = append(want, "signInActivity")
		}
		slices.Sort(sel)
		slices.Sort(want)
		if !slices.Equal(sel, want) {
			t.Errorf("P1 %s: $select %v, want %v", tc.lic, sel, want)
		}
		if _, omitted := out["_omitted"]; omitted == tc.signIn {
			t.Errorf("P1 %s: _omitted %v", tc.lic, out["_omitted"])
		}
		lic, _ := out["assignedLicenses"].([]any)
		if len(lic) != 1 || lic[0].(map[string]any)["skuPartNumber"] != "EXAMPLE_SKU" {
			t.Errorf("licences not named: %v", out["assignedLicenses"])
		}
	}
}

// Group and device gets select the brief plus their curated sets; a
// device get expands its registered owners.
func TestGroupAndDeviceGetSelectFieldSets(t *testing.T) {
	const id = "00000000-0000-0000-0000-000000000001"
	for _, tc := range []struct {
		tool, path, expand string
		want               []string
	}{
		{"entra_group", "/v1.0/groups/" + id, "", append(slices.Clone(entraGroups.brief), "description", "membershipRule", "isAssignableToRole", "onPremisesSecurityIdentifier", "onPremisesExtensionAttributes")},
		{"entra_device", "/v1.0/devices/" + id, "registeredOwners($select=" + strings.Join(entraUsers.brief, ",") + ")",
			append(slices.Clone(entraDevices.brief), "operatingSystemVersion", "isCompliant", "isManaged", "onPremisesSyncEnabled", "onPremisesSecurityIdentifier")},
	} {
		cs, seen := entraSession(t, nil, func(*http.Request) string { return `{"id":"` + id + `"}` })
		if out, isErr := call(t, cs, tc.tool, map[string]any{"action": "get", "id": id}); isErr {
			t.Fatalf("%s get: %v", tc.tool, out)
		}
		r := seen()[0]
		if r.URL.Path != tc.path || r.URL.Query().Get("$expand") != tc.expand {
			t.Errorf("%s: request %s", tc.tool, r.URL)
		}
		sel := strings.Split(r.URL.Query().Get("$select"), ",")
		slices.Sort(sel)
		slices.Sort(tc.want)
		if !slices.Equal(sel, tc.want) {
			t.Errorf("%s: $select %v, want %v", tc.tool, sel, tc.want)
		}
	}
}

func TestUserIDChecked(t *testing.T) {
	cs, seen := entraSession(t, nil, func(*http.Request) string { return `{}` })
	for _, id := range []string{"", "..", "ada", "00000000-0000-0000-0000-00000000000g"} {
		if out, isErr := call(t, cs, "entra_user", map[string]any{"action": "get", "id": id}); !isErr {
			t.Errorf("id %q accepted: %v", id, out)
		}
	}
	if _, isErr := call(t, cs, "entra_group", map[string]any{"action": "get", "id": "ada@example.com"}); !isErr {
		t.Error("group by UPN accepted")
	}
	if n := len(seen()); n != 0 {
		t.Errorf("%d calls to Graph", n)
	}
}

// Group members come back as briefs of their own kind.
func TestGroupMembersShapedByKind(t *testing.T) {
	cs, seen := entraSession(t, nil, func(*http.Request) string {
		return `{"value":[{"@odata.type":"#microsoft.graph.user","id":"u","userPrincipalName":"a@example.com","deviceId":null},` +
			`{"@odata.type":"#microsoft.graph.device","id":"d","deviceId":"x","userPrincipalName":null}]}`
	})
	out, isErr := call(t, cs, "entra_group", map[string]any{"action": "members", "id": "00000000-0000-0000-0000-000000000001", "transitive": true})
	if isErr {
		t.Fatal(out)
	}
	if p := seen()[0].URL.Path; p != "/v1.0/groups/00000000-0000-0000-0000-000000000001/transitiveMembers" {
		t.Errorf("path %s", p)
	}
	rs := out["results"].([]any)
	u, d := rs[0].(map[string]any), rs[1].(map[string]any)
	if _, ok := u["deviceId"]; ok || u["userPrincipalName"] != "a@example.com" {
		t.Errorf("user %v", u)
	}
	if _, ok := d["userPrincipalName"]; ok || d["deviceId"] != "x" || d["@odata.type"] != "#microsoft.graph.device" {
		t.Errorf("device %v", d)
	}
}

func TestAPIGetBetaUnstable(t *testing.T) {
	cs, seen := entraSession(t, nil, func(*http.Request) string { return `{"id":"x"}` })
	out, isErr := call(t, cs, "entra_api", map[string]any{"action": "get", "path": "/beta/organization/x"})
	if isErr || out["id"] != "x" || out["_unstable"] == nil {
		t.Errorf("beta: %v", out)
	}
	out, _ = call(t, cs, "entra_api", map[string]any{"action": "get", "path": "/v1.0/organization/x"})
	if out["_unstable"] != nil {
		t.Errorf("v1.0 marked unstable: %v", out)
	}
	for _, p := range []string{"/v2.0/x", "v1.0/x", "@evil.example.com/v1.0/x", "/beta"} {
		if _, isErr := call(t, cs, "entra_api", map[string]any{"action": "get", "path": p}); !isErr {
			t.Errorf("path %q accepted", p)
		}
	}
	if n := len(seen()); n != 2 {
		t.Errorf("%d calls to Graph, want 2", n)
	}
}

func TestAPIGetRefusesSecrets(t *testing.T) {
	cs, seen := entraSession(t, nil, func(*http.Request) string { return `{"id":"x"}` })
	for _, p := range []string{"/v1.0/informationProtection/bitlocker/recoveryKeys/k?$select=key",
		"/beta/InformationProtection//BitLocker/RecoveryKeys", "/v1.0/directory/deviceLocalCredentials/d",
		"/v1.0/directory/deviceLocal%43redentials", "/beta/deviceManagement/managedDevices/m/getFileVaultKey"} {
		if _, isErr := call(t, cs, "entra_api", map[string]any{"action": "get", "path": p}); !isErr {
			t.Errorf("path %q accepted", p)
		}
	}
	if n := len(seen()); n != 0 {
		t.Errorf("%d calls to Graph, want 0", n)
	}
}

// With P1 undecided, a get Graph refuses for signInActivity is retried without it.
func TestUserGetDropsSignInOn403(t *testing.T) {
	cs, seen := entraSession(t, &graph.Probe{Licences: map[string]string{"P1": graph.Unknown}}, func(r *http.Request) string {
		if strings.Contains(r.URL.Query().Get("$select"), "signInActivity") {
			return "403"
		}
		return `{"id":"u1"}`
	})
	out, isErr := call(t, cs, "entra_user", map[string]any{"action": "get", "id": "00000000-0000-0000-0000-000000000001"})
	if isErr || out["id"] != "u1" || out["_omitted"] == nil || len(seen()) != 2 {
		t.Errorf("%v %d calls", out, len(seen()))
	}
}

// A device both owned and registered comes once with both relations.
func TestUserDevicesMerged(t *testing.T) {
	cs, _ := entraSession(t, nil, func(r *http.Request) string {
		if strings.HasSuffix(r.URL.Path, "/ownedDevices") {
			return `{"value":[{"id":"a"}]}`
		}
		return `{"value":[{"id":"a"},{"id":"b"}],"@odata.nextLink":"http://` + r.Host + `/next"}`
	})
	out, isErr := call(t, cs, "entra_user", map[string]any{"action": "devices", "id": "ada@example.com"})
	rs, _ := out["results"].([]any)
	if isErr || len(rs) != 2 || fmt.Sprint(rs[0].(map[string]any)["relation"]) != "[owned registered]" || out["_truncation"] == nil {
		t.Errorf("%v", out)
	}
	if _, isErr := call(t, cs, "entra_device", map[string]any{"action": "search", "query": "x"}); !isErr {
		t.Error("query on devices accepted")
	}
}

// Group get counts members and owners; a count Graph refuses is said so.
func TestGroupGetCounts(t *testing.T) {
	cs, _ := entraSession(t, nil, func(r *http.Request) string {
		switch {
		case strings.HasSuffix(r.URL.Path, "/members"):
			return `{"@odata.count":12,"value":[]}`
		case strings.HasSuffix(r.URL.Path, "/owners"):
			return "403"
		}
		return `{"id":"g"}`
	})
	out, isErr := call(t, cs, "entra_group", map[string]any{"action": "get", "id": "00000000-0000-0000-0000-000000000001"})
	if oc, _ := out["ownerCount"].(string); isErr || out["memberCount"] != float64(12) || !strings.HasPrefix(oc, "unavailable") {
		t.Errorf("%v", out)
	}
}

// Intune lists select their brief; with id they list the devices under
// the policy or app, the app's id not being a GUID.
func TestIntuneListOrDevices(t *testing.T) {
	cs, seen := entraSession(t, nil, func(*http.Request) string { return `{"value":[]}` })
	const pol = "00000000-0000-0000-0000-0000000000a1"
	for _, args := range []map[string]any{
		{"action": "compliance"},
		{"action": "compliance", "id": pol, "filter": "status eq 'nonCompliant'"},
		{"action": "detected_apps", "id": "0000c1a6b6e1e5bf2b8f5b6c2f7f3e9b0000000000000000"},
	} {
		if out, isErr := call(t, cs, "entra_intune", args); isErr {
			t.Fatal(out)
		}
	}
	rs := seen()
	want := []string{
		"/v1.0/deviceManagement/deviceCompliancePolicies id,displayName,description,version,lastModifiedDateTime",
		"/v1.0/deviceManagement/deviceCompliancePolicies/" + pol + "/deviceStatuses id,deviceDisplayName,userPrincipalName,status,lastReportedDateTime",
		"/v1.0/deviceManagement/detectedApps/0000c1a6b6e1e5bf2b8f5b6c2f7f3e9b0000000000000000/managedDevices " + strings.Join(entraManaged.brief, ","),
	}
	for i, r := range rs {
		if got := r.URL.Path + " " + r.URL.Query().Get("$select"); got != want[i] {
			t.Errorf("request %d: %s", i, got)
		}
	}
}

// member_of with transitive reads transitiveMemberOf; direct_reports and
// app_assignments read their relations with their own field sets.
func TestUserRelations(t *testing.T) {
	cs, seen := entraSession(t, nil, func(*http.Request) string { return `{"value":[]}` })
	const id = "00000000-0000-0000-0000-0000000000b1"
	for _, args := range []map[string]any{
		{"action": "member_of", "id": id, "transitive": true},
		{"action": "direct_reports", "id": id},
		{"action": "app_assignments", "id": id},
	} {
		if out, isErr := call(t, cs, "entra_user", args); isErr {
			t.Fatal(out)
		}
	}
	want := []string{
		"/v1.0/users/" + id + "/transitiveMemberOf " + strings.Join(directoryObjects, ","),
		"/v1.0/users/" + id + "/directReports " + strings.Join(directoryObjects, ","),
		"/v1.0/users/" + id + "/appRoleAssignments id,appRoleId,resourceId,resourceDisplayName,principalType,createdDateTime",
	}
	for i, r := range seen() {
		if got := r.URL.Path + " " + r.URL.Query().Get("$select"); got != want[i] {
			t.Errorf("request %d: %s", i, got)
		}
	}
}

// laps selects metadata only, never credentials, and refuses fields, the
// one way to ask Graph for the passwords.
func TestLAPSNeverSelectsPasswords(t *testing.T) {
	cs, seen := entraSession(t, nil, func(*http.Request) string { return `{"value":[]}` })
	for _, args := range []map[string]any{{"action": "laps"}, {"action": "laps", "id": "00000000-0000-0000-0000-00000000000d"}} {
		if out, isErr := call(t, cs, "entra_device", args); isErr {
			t.Fatalf("%v: %v", args, out)
		}
	}
	for _, r := range seen() {
		if sel := r.URL.Query().Get("$select"); sel != "id,deviceName,lastBackupDateTime,refreshDateTime" || !strings.HasPrefix(r.URL.Path, "/v1.0/directory/deviceLocalCredentials") {
			t.Errorf("request %s", r.URL)
		}
	}
	n := len(seen())
	if _, isErr := call(t, cs, "entra_device", map[string]any{"action": "laps", "fields": []string{"credentials"}}); !isErr {
		t.Error("laps with fields was not refused")
	}
	if len(seen()) != n {
		t.Error("laps with fields reached Graph")
	}
}
