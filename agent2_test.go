package shuffle

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

func makeLargeHTTPResponse(itemCount int, stringifyBody bool) (string, map[string]interface{}) {
	items := make([]interface{}, itemCount)
	for i := 0; i < itemCount; i++ {
		item := map[string]interface{}{
			"id":       fmt.Sprintf("inc_%04d", i),
			"severity": "low",
			"host":     fmt.Sprintf("WIN-SRV-%02d", i%10),
			"tags":     []interface{}{"edr", "windows", "prod"},
			"raw_log":  fmt.Sprintf("2026-11-26T10:%02d:00Z powershell.exe -enc %s", i%60, strings.Repeat("A", 120)),
			"error":    nil,
		}
		if i%7 == 0 {
			item["severity"] = "critical"
		}
		if i == 3 {
			item["error"] = "connection timeout"
			item["extra_diag"] = "retry_exhausted"
		}
		items[i] = item
	}

	bodyObj := map[string]interface{}{
		"totalCount": itemCount,
		"items":      items,
	}

	headers := map[string]interface{}{
		"Content-Type":          "application/json; charset=utf-8",
		"Link":                  `<https://api.example.com/v1/incidents?page=2>; rel="next"`,
		"X-RateLimit-Remaining": "42",
		"X-Request-Id":          "req-99887766",
		"Set-Cookie":            strings.Repeat("session=abc123; ", 150),
	}
	cookies := map[string]interface{}{
		"session_id": "sess_xyz_987",
		"csrf_token": "tok_123456",
	}

	var bodyField interface{} = bodyObj
	if stringifyBody {
		b, _ := json.Marshal(bodyObj)
		bodyField = string(b)
	}

	envelope := map[string]interface{}{
		"status":  200,
		"headers": headers,
		"cookies": cookies,
		"body":    bodyField,
	}
	rawBytes, _ := json.Marshal(envelope)
	return string(rawBytes), headers
}

func TestBuildAgentResponsePreview(t *testing.T) {
	t.Run("small and medium raw JSON (<=6KB) passes through verbatim", func(t *testing.T) {
		raw := `{"status":200,"headers":{"Content-Type":"application/json"},"body":{"ok":true,"padding":"` + strings.Repeat("a", 3500) + `"}}`
		got := buildAgentResponsePreview("dec_small", raw)
		if got != raw {
			t.Fatalf("expected verbatim passthrough for <=6KB JSON, got len=%d (raw=%d)", len(got), len(raw))
		}
	})

	t.Run("small plain text passes through verbatim", func(t *testing.T) {
		raw := "plain text response under 6KB"
		got := buildAgentResponsePreview("dec_txt_small", raw)
		if got != raw {
			t.Fatalf("expected verbatim passthrough, got %q", got)
		}
	})

	t.Run("large HTTP headers with tiny body keeps body raw and lists header keys", func(t *testing.T) {
		envelope := map[string]interface{}{
			"status": 200,
			"headers": map[string]interface{}{
				"Content-Type": "application/json",
				"Link":         "<https://api.example.com?page=2>",
				"X-Huge-Blob":  strings.Repeat("H", 7000),
			},
			"cookies": map[string]interface{}{
				"sid": "secret_cookie_val",
			},
			"body": map[string]interface{}{
				"ok":      true,
				"message": "exact raw body preserved",
			},
		}
		rawBytes, _ := json.Marshal(envelope)
		raw := string(rawBytes)

		got := buildAgentResponsePreview("dec_hdr_only", raw)
		if len(got) >= len(raw) {
			t.Fatalf("preview did not shrink: raw=%d got=%d", len(raw), len(got))
		}

		var out map[string]interface{}
		if err := json.Unmarshal([]byte(got), &out); err != nil {
			t.Fatalf("preview is not valid JSON: %v\n%s", err, got)
		}
		if out["_decision_id"] != "dec_hdr_only" {
			t.Fatalf("expected _decision_id='dec_hdr_only', got %v", out["_decision_id"])
		}

		body, ok := out["body"].(map[string]interface{})
		if !ok || body["message"] != "exact raw body preserved" {
			t.Fatalf("expected tiny body to stay raw, got %#v", out["body"])
		}

		hdrs, ok := out["headers"].([]interface{})
		if !ok || len(hdrs) != 3 {
			t.Fatalf("expected sorted header key list of len 3, got %#v", out["headers"])
		}
		if hdrs[0] != "Content-Type" || hdrs[1] != "Link" || hdrs[2] != "X-Huge-Blob" {
			t.Fatalf("unexpected header keys: %#v", hdrs)
		}
		if strings.Contains(got, "secret_cookie_val") {
			t.Fatalf("cookie value should not leak in preview")
		}
	})

	for _, stringifyBody := range []bool{false, true} {
		name := "large HTTP envelope with >20-item JSON body collapses big array to pure key schema"
		if stringifyBody {
			name = "large HTTP envelope with >20-item stringified JSON body collapses big array to pure key schema"
		}
		t.Run(name, func(t *testing.T) {
			raw, _ := makeLargeHTTPResponse(60, stringifyBody)
			got := buildAgentResponsePreview("dec_http_big", raw)

			if len(got) >= len(raw) {
				t.Fatalf("preview did not shrink: raw=%d got=%d", len(raw), len(got))
			}

			var out map[string]interface{}
			if err := json.Unmarshal([]byte(got), &out); err != nil {
				t.Fatalf("preview not valid JSON: %v", err)
			}
			if out["_decision_id"] != "dec_http_big" {
				t.Fatalf("missing _decision_id: %#v", out["_decision_id"])
			}

			body, ok := out["body"].(map[string]interface{})
			if !ok {
				t.Fatalf("expected parsed body object in preview, got %T: %#v", out["body"], out["body"])
			}
			if body["totalCount"] != float64(60) {
				t.Fatalf("expected scalar totalCount=60 preserved, got %#v", body["totalCount"])
			}
			itemsSchema, ok := body["items"].(map[string]interface{})
			if !ok {
				t.Fatalf("expected pure schema object for 60-item array, got %T: %#v", body["items"], body["items"])
			}
			if itemsSchema["_count"] != float64(60) {
				t.Fatalf("expected _count=60, got %#v", itemsSchema["_count"])
			}
			itemKeys, ok := itemsSchema["_item"].(map[string]interface{})
			if !ok {
				t.Fatalf("expected _item key schema map, got %T", itemsSchema["_item"])
			}
			// Must discover optional keys from items[3] AND contain NO sample values
			for _, key := range []string{"id", "severity", "host", "raw_log", "error", "extra_diag"} {
				val, exists := itemKeys[key]
				if !exists {
					t.Fatalf("missing expected key %q in _item schema: %#v", key, itemKeys)
				}
				if val != "" {
					t.Fatalf("expected empty placeholder for key %q in pure schema, got %#v", key, val)
				}
			}
			if itemKeys["tags"] != "[3 items]" {
				t.Fatalf("expected nested scalar array tags='[3 items]', got %#v", itemKeys["tags"])
			}
		})
	}

	t.Run("20KB workflow with <=20-item arrays keeps ALL actions, branches, deep conditions, and short errors intact", func(t *testing.T) {
		actions := make([]interface{}, 11)
		for i := 0; i < 11; i++ {
			actions[i] = map[string]interface{}{
				"id":          fmt.Sprintf("act_%02d", i),
				"label":       fmt.Sprintf("Node_%02d", i),
				"app_name":    "Shuffle Tools",
				"action_name": "run_step",
				"parameters": []interface{}{
					map[string]interface{}{"name": "prompt", "value": strings.Repeat("P", 1500)},
					map[string]interface{}{"name": "mode", "value": "fast"},
				},
			}
		}
		branches := make([]interface{}, 6)
		for i := 0; i < 6; i++ {
			branches[i] = map[string]interface{}{
				"source_id":      fmt.Sprintf("act_%02d", i),
				"destination_id": fmt.Sprintf("act_%02d", i+1),
				"conditions": []interface{}{
					map[string]interface{}{
						"condition": map[string]interface{}{
							"value": "equals",
							"deep":  map[string]interface{}{"leaf_key": "visible_at_depth_7"},
						},
					},
				},
			}
		}
		errMsg := "Get_User_Tasks: Action post_get_ticket in app Shuffle_Datastore missing auth" // 76 chars -> must NOT be truncated
		envBytes, _ := json.Marshal(map[string]interface{}{
			"status":  200,
			"headers": map[string]interface{}{"Content-Type": "application/json", "X-Robots-Tag": "noindex, nofollow"},
			"cookies": map[string]interface{}{},
			"body": map[string]interface{}{
				"actions":  actions,
				"branches": branches,
				"errors":   []interface{}{errMsg},
			},
		})
		raw := string(envBytes)
		if len(raw) < 15000 {
			t.Fatalf("setup expected >15KB workflow, got %d bytes", len(raw))
		}

		got := buildAgentResponsePreview("dec_wf_full", raw)
		if len(got) >= len(raw) {
			t.Fatalf("expected workflow preview to shrink: raw=%d got=%d", len(raw), len(got))
		}
		var out map[string]interface{}
		if err := json.Unmarshal([]byte(got), &out); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		body := out["body"].(map[string]interface{})
		gotActions := body["actions"].([]interface{})
		if len(gotActions) != 11 {
			t.Fatalf("expected ALL 11 actions visible, got %d", len(gotActions))
		}
		gotBranches := body["branches"].([]interface{})
		if len(gotBranches) != 6 {
			t.Fatalf("expected ALL 6 branches visible, got %d", len(gotBranches))
		}
		if !strings.Contains(got, "visible_at_depth_7") {
			t.Fatalf("deep nested condition at depth 7 must NOT be chopped off: %s", got)
		}
		gotErrors := body["errors"].([]interface{})
		if gotErrors[0] != errMsg {
			t.Fatalf("76-char error message should NOT be truncated, got %q", gotErrors[0])
		}
		firstParam := gotActions[0].(map[string]interface{})["parameters"].([]interface{})[0].(map[string]interface{})["value"].(string)
		if !strings.Contains(firstParam, "... (1500 chars)") {
			t.Fatalf("expected 1500-char param value to be stripped to glimpse, got %q", firstParam)
		}
	})

	t.Run("large non-HTTP JSON wraps in preview envelope", func(t *testing.T) {
		arr := make([]interface{}, 60)
		for i := 0; i < 60; i++ {
			arr[i] = map[string]interface{}{
				"id":   i,
				"desc": strings.Repeat("Z", 150),
			}
		}
		rawBytes, _ := json.Marshal(map[string]interface{}{"results": arr})
		raw := string(rawBytes)

		got := buildAgentResponsePreview("dec_non_http", raw)
		if len(got) >= len(raw) {
			t.Fatalf("preview did not shrink: raw=%d got=%d", len(raw), len(got))
		}
		var out map[string]interface{}
		if err := json.Unmarshal([]byte(got), &out); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if out["_decision_id"] != "dec_non_http" || out["preview"] == nil {
			t.Fatalf("missing envelope fields: %#v", out)
		}
	})

	t.Run("array starting with null does not panic and discovers object schema", func(t *testing.T) {
		arr := make([]interface{}, 100)
		arr[0] = nil
		for i := 1; i < 100; i++ {
			arr[i] = map[string]interface{}{"id": i, "payload": strings.Repeat("x", 80)}
		}
		rawBytes, _ := json.Marshal(map[string]interface{}{"items": arr})
		got := buildAgentResponsePreview("dec_null_arr", string(rawBytes))
		var out map[string]interface{}
		if err := json.Unmarshal([]byte(got), &out); err != nil {
			t.Fatalf("invalid JSON for null-prefixed array: %v", err)
		}
		itemsSchema := out["preview"].(map[string]interface{})["items"].(map[string]interface{})
		if itemsSchema["_count"] != float64(100) {
			t.Fatalf("expected _count=100, got %#v", itemsSchema["_count"])
		}
	})

	t.Run("deep nesting up to 12 preserves full tree and >50 hits stack guard safely", func(t *testing.T) {
		deep12 := interface{}("leaf12")
		for i := 0; i < 12; i++ {
			deep12 = map[string]interface{}{"n": deep12}
		}
		deep60 := interface{}("leaf60")
		for i := 0; i < 60; i++ {
			deep60 = map[string]interface{}{"d": deep60}
		}
		payload := map[string]interface{}{
			"deep12": deep12,
			"deep60": deep60,
			"pad":    strings.Repeat("P", 7000),
		}
		rawBytes, _ := json.Marshal(payload)
		got := buildAgentResponsePreview("dec_depth", string(rawBytes))

		var out map[string]interface{}
		if err := json.Unmarshal([]byte(got), &out); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if !strings.Contains(got, "leaf12") {
			t.Fatalf("12-level nested value must be preserved, got:\n%s", got)
		}
		if strings.Contains(got, "leaf60") {
			t.Fatalf("60-level nested value should hit depth=50 stack guard")
		}
	})

	t.Run("large UTF-8 plain text preserves valid UTF-8", func(t *testing.T) {
		raw := strings.Repeat("日本語🚀log-entry ", 400)
		got := buildAgentResponsePreview("dec_utf8", raw)
		if !utf8.ValidString(got) {
			t.Fatalf("preview produced invalid UTF-8")
		}
		if len(got) >= len(raw) {
			t.Fatalf("preview did not shrink UTF-8 plain text")
		}
		if !strings.Contains(got, "dec_utf8") {
			t.Fatalf("expected decision id in plain-text preview: %s", got)
		}
	})

	t.Run("massive wide map preview respects 40KB safety ceiling", func(t *testing.T) {
		wide := make(map[string]interface{}, 1200)
		for i := 0; i < 1200; i++ {
			wide[fmt.Sprintf("engine_%04d", i)] = map[string]interface{}{
				"category": "undetected",
				"result":   "clean",
				"method":   "blacklist",
			}
		}
		rawBytes, _ := json.Marshal(wide)
		got := buildAgentResponsePreview("dec_wide_map", string(rawBytes))
		if len(got) > agentPreviewMaxOutputBytes+300 {
			t.Fatalf("wide map preview exceeded 40KB ceiling: len=%d (raw=%d)", len(got), len(rawBytes))
		}
		if !strings.Contains(got, "dec_wide_map") {
			t.Fatalf("expected decision id in capped preview")
		}
	})
}

func TestResolveJSONPath(t *testing.T) {
	rootJSON := `{
		"status": 200,
		"headers": {
			"Content-Type": "application/json",
			"X.Custom.Header": "dotted-hdr"
		},
		"matrix": [[10, 20], [30, 40]],
		"nullable": null,
		"body": "{\"hits\":{\"hits\":[{\"_source\":{\"host.name\":\"WIN-DC-01\",\"user\":\"admin\"}}]}}",
		"stringified_list": "[{\"id\":\"s0\"},{\"id\":\"s1\"}]",
		"items": [
			{"id": "a", "nested": "{\"deep\":{\"secret\":99}}"},
			{"id": "b"}
		]
	}`
	root, err := parseAgentJSON([]byte(rootJSON))
	if err != nil {
		t.Fatalf("setup parseAgentJSON failed: %v", err)
	}

	validCases := []struct {
		name string
		path string
		want interface{}
	}{
		{"empty path returns root", "", nil},
		{"case-insensitive header", "headers.content-type", "application/json"},
		{"literal dotted header key", "headers.x.custom.header", "dotted-hdr"},
		{"bracket-quoted dotted header key", `headers["X.Custom.Header"]`, "dotted-hdr"},
		{"multi-dim array index", "matrix[1][0]", json.Number("30")},
		{"dollar prefix stripped", "$.items[1].id", "b"},
		{"preview prefix stripped", "preview.items[0].id", "a"},
		{"leading dot stripped", ".status", json.Number("200")},
		{"lazy unwrap stringified body + SIEM dotted key", "body.hits.hits[0]._source.host.name", "WIN-DC-01"},
		{"lazy unwrap nested stringified field", "items[0].nested.deep.secret", json.Number("99")},
		{"lazy unwrap stringified JSON array indexed directly", "stringified_list[1].id", "s1"},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			got, pathErr := resolveJSONPath(root, tc.path)
			if pathErr != nil {
				t.Fatalf("resolveJSONPath(%q) unexpected error: %v", tc.path, pathErr)
			}
			if tc.path == "" {
				if got == nil {
					t.Fatalf("expected root back")
				}
				return
			}
			if got != tc.want {
				t.Fatalf("resolveJSONPath(%q) = %#v, want %#v", tc.path, got, tc.want)
			}
		})
	}

	t.Run("root array indexing", func(t *testing.T) {
		arrRoot, _ := parseDeepJSON([]byte(`[{"name":"first"},{"name":"second"}]`))
		got, err := resolveJSONPath(arrRoot, "[1].name")
		if err != nil || got != "second" {
			t.Fatalf("got (%#v, %v), want ('second', nil)", got, err)
		}
	})

	t.Run("real preview/$ keys and non-leaf dotted SIEM keys resolve cleanly", func(t *testing.T) {
		specialRoot, _ := parseDeepJSON([]byte(`{
			"preview": {"title": "real-preview"},
			"$oid": "507f1f77",
			"host.ip": ["10.0.0.1", "10.0.0.2"],
			"user.info": {"email": "soc@example.com"}
		}`))
		if got, err := resolveJSONPath(specialRoot, "preview.title"); err != nil || got != "real-preview" {
			t.Fatalf("preview.title failed: (%#v, %v)", got, err)
		}
		if got, err := resolveJSONPath(specialRoot, "$oid"); err != nil || got != "507f1f77" {
			t.Fatalf("$oid failed: (%#v, %v)", got, err)
		}
		if got, err := resolveJSONPath(specialRoot, "host.ip[1]"); err != nil || got != "10.0.0.2" {
			t.Fatalf("host.ip[1] failed: (%#v, %v)", got, err)
		}
		if got, err := resolveJSONPath(specialRoot, "user.info.email"); err != nil || got != "soc@example.com" {
			t.Fatalf("user.info.email failed: (%#v, %v)", got, err)
		}
	})

	errorCases := []struct {
		name        string
		path        string
		wantContain string
	}{
		{"missing key lists available keys", "headers.nope", "available keys"},
		{"index out of range", "items[5]", "out of range"},
		{"negative index", "items[-1]", "invalid array index"},
		{"non-numeric index", "items[abc]", "invalid array index"},
		{"unclosed bracket", "items[0", "unclosed"},
		{"trailing junk after bracket", "items[0]junk", "invalid path segment"},
		{"index on non-array", "headers[0]", "non-array"},
		{"key on non-object string", "items[0].id.sub", "non-object"},
		{"key on nil value", "nullable.sub", "non-object"},
	}

	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			_, pathErr := resolveJSONPath(root, tc.path)
			if pathErr == nil {
				t.Fatalf("resolveJSONPath(%q) expected error, got nil", tc.path)
			}
			if !strings.Contains(pathErr.Error(), tc.wantContain) {
				t.Fatalf("error %q does not contain %q", pathErr.Error(), tc.wantContain)
			}
		})
	}
}

func makeDecision(id string, action string, raw string) AgentDecision {
	return AgentDecision{
		Action: action,
		RunDetails: AgentDecisionRunDetails{
			Id:          id,
			Status:      "FINISHED",
			RawResponse: raw,
		},
	}
}

func TestExecuteInspectResult(t *testing.T) {
	rawHTTP, origHeaders := makeLargeHTTPResponse(60, false)
	rawHTTPStringBody, _ := makeLargeHTTPResponse(60, true)
	rawPlainText := func() string {
		lines := make([]string, 300)
		for i := 0; i < 300; i++ {
			level := "INFO"
			if i%50 == 0 {
				level = "CRITICAL"
			}
			lines[i] = fmt.Sprintf("line-%03d [%s] event payload %s", i, level, strings.Repeat("x", 30))
		}
		return strings.Join(lines, "\n")
	}()

	decisions := []AgentDecision{
		makeDecision("dec_http", "list_incidents", rawHTTP),
		makeDecision("dec_strbody", "list_incidents_str", rawHTTPStringBody),
		makeDecision("dec_text", "get_logs", rawPlainText),
		makeDecision("dec_empty", "empty_call", ""),
		makeDecision("dec_prev_inspect", "inspect_result", "previous inspect output"),
	}

	t.Run("discoverability round-trip: every header key in preview resolves to exact original value", func(t *testing.T) {
		preview := buildAgentResponsePreview("dec_http", rawHTTP)
		var previewObj map[string]interface{}
		if err := json.Unmarshal([]byte(preview), &previewObj); err != nil {
			t.Fatalf("preview unmarshal failed: %v", err)
		}
		headerKeys := previewObj["headers"].([]interface{})
		if len(headerKeys) != len(origHeaders) {
			t.Fatalf("header key count mismatch: preview=%d orig=%d", len(headerKeys), len(origHeaders))
		}
		for _, hk := range headerKeys {
			keyName := hk.(string)
			got, err := executeInspectResult(decisions, []Valuereplace{
				{Key: "id", Value: "dec_http"},
				{Key: "path", Value: "headers." + keyName},
			})
			if err != nil {
				t.Fatalf("inspect header %q failed: %v", keyName, err)
			}
			expected := origHeaders[keyName].(string)
			if got != expected {
				t.Fatalf("header %q round-trip mismatch:\ngot:  %q\nwant: %q", keyName, got, expected)
			}
		}
	})

	t.Run("path zooms into single item and raw_log string cleanly", func(t *testing.T) {
		gotItem, err := executeInspectResult(decisions, []Valuereplace{
			{Key: "id", Value: "dec_http"},
			{Key: "path", Value: "body.items[42]"},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var item map[string]interface{}
		if err := json.Unmarshal([]byte(gotItem), &item); err != nil {
			t.Fatalf("invalid item JSON: %v", err)
		}
		if item["id"] != "inc_0042" {
			t.Fatalf("expected inc_0042, got %v", item["id"])
		}
		if len(item["raw_log"].(string)) < 120 {
			t.Fatalf("expected full untruncated raw_log in inspected item")
		}

		gotStr, err := executeInspectResult(decisions, []Valuereplace{
			{Key: "id", Value: "dec_http"},
			{Key: "path", Value: "body.items[42].raw_log"},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.HasPrefix(gotStr, "2026-11-26T10:") || strings.HasPrefix(gotStr, `"`) {
			t.Fatalf("expected raw string without JSON quotes, got %q", gotStr)
		}
	})

	t.Run("search + fields works on both parsed and stringified body and allows searching non-projected field", func(t *testing.T) {
		for _, decId := range []string{"dec_http", "dec_strbody"} {
			got, err := executeInspectResult(decisions, []Valuereplace{
				{Key: "id", Value: decId},
				{Key: "search", Value: "CRITICAL"},
				{Key: "fields", Value: `["id", "host"]`},
			})
			if err != nil {
				t.Fatalf("[%s] unexpected error: %v", decId, err)
			}
			var out map[string]interface{}
			if err := json.Unmarshal([]byte(got), &out); err != nil {
				t.Fatalf("[%s] invalid JSON: %v\n%s", decId, err, got)
			}
			body := out["body"].(map[string]interface{})
			items := body["items"].([]interface{})
			// 0, 7, 14, 21, 28, 35, 42, 49, 56 => 9 critical items
			if len(items) != 9 {
				t.Fatalf("[%s] expected 9 critical items, got %d: %s", decId, len(items), got)
			}
			first := items[0].(map[string]interface{})
			if first["id"] != "inc_0000" || first["host"] != "WIN-SRV-00" {
				t.Fatalf("[%s] unexpected first item: %#v", decId, first)
			}
			if _, hasRawLog := first["raw_log"]; hasRawLog {
				t.Fatalf("[%s] raw_log should have been stripped by fields", decId)
			}
		}
	})

	t.Run("pagination advances cleanly, preserves nested arrays, and does not suggest next page on last page", func(t *testing.T) {
		// Page 2 of 60 items (offset=25, limit=10)
		gotPage2, err := executeInspectResult(decisions, []Valuereplace{
			{Key: "id", Value: "dec_http"},
			{Key: "path", Value: "body.items"},
			{Key: "offset", Value: "25"},
			{Key: "limit", Value: "10"},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var page2 []interface{}
		if err := json.Unmarshal([]byte(gotPage2), &page2); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if len(page2) != 11 { // 10 items + 1 footer
			t.Fatalf("expected 10 items + footer, got %d", len(page2))
		}
		first := page2[0].(map[string]interface{})
		if first["id"] != "inc_0025" {
			t.Fatalf("expected inc_0025, got %v", first["id"])
		}
		tags, ok := first["tags"].([]interface{})
		if !ok || len(tags) != 3 {
			t.Fatalf("nested tags array should NOT be sliced by outer offset=25, got %#v", first["tags"])
		}
		footer := page2[10].(string)
		if !strings.Contains(footer, "offset=35") {
			t.Fatalf("expected next offset=35 in footer, got %q", footer)
		}

		// Last page (offset=50, limit=25 on 60 items)
		gotLast, err := executeInspectResult(decisions, []Valuereplace{
			{Key: "id", Value: "dec_http"},
			{Key: "path", Value: "body.items"},
			{Key: "offset", Value: "50"},
			{Key: "limit", Value: "25"},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.Contains(gotLast, "pass offset=60 for next page") {
			t.Fatalf("last page should NOT tell agent to fetch offset=60 past end of array: %s", gotLast)
		}

		// Offset past end
		gotPast, err := executeInspectResult(decisions, []Valuereplace{
			{Key: "id", Value: "dec_http"},
			{Key: "path", Value: "body.items"},
			{Key: "offset", Value: "500"},
			{Key: "limit", Value: "10"},
		})
		if err != nil {
			t.Fatalf("offset past end should not error: %v", err)
		}
		if !strings.Contains(gotPast, "60") {
			t.Fatalf("expected total count in past-end response: %s", gotPast)
		}

		// Paginating a stringified JSON body via path="body" without search/fields must paginate items, not slice characters
		gotStrBodyPage, err := executeInspectResult(decisions, []Valuereplace{
			{Key: "id", Value: "dec_strbody"},
			{Key: "path", Value: "body"},
			{Key: "offset", Value: "5"},
			{Key: "limit", Value: "3"},
		})
		if err != nil {
			t.Fatalf("stringified body pagination error: %v", err)
		}
		var strBodyOut map[string]interface{}
		if err := json.Unmarshal([]byte(gotStrBodyPage), &strBodyOut); err != nil {
			t.Fatalf("expected valid JSON object from stringified body pagination, got error %v: %q", err, gotStrBodyPage)
		}
		strBodyItems, ok := strBodyOut["items"].([]interface{})
		if !ok || len(strBodyItems) != 4 { // 3 items + 1 pagination footer
			t.Fatalf("expected 3 items + footer from stringified body pagination, got %#v", strBodyOut["items"])
		}
		if strBodyItems[0].(map[string]interface{})["id"] != "inc_0005" {
			t.Fatalf("expected inc_0005 at offset=5, got %#v", strBodyItems[0])
		}

		// Small outer limit (limit=2) must NOT truncate nested 3-item tags array inside each returned item
		gotSmallLimit, err := executeInspectResult(decisions, []Valuereplace{
			{Key: "id", Value: "dec_http"},
			{Key: "path", Value: "body.items"},
			{Key: "offset", Value: "0"},
			{Key: "limit", Value: "2"},
		})
		if err != nil {
			t.Fatalf("small limit pagination error: %v", err)
		}
		var smallPage []interface{}
		if err := json.Unmarshal([]byte(gotSmallLimit), &smallPage); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		nestedTags := smallPage[0].(map[string]interface{})["tags"].([]interface{})
		if len(nestedTags) != 3 {
			t.Fatalf("outer limit=2 should NOT chop 3-item nested tags array, got %#v", nestedTags)
		}
	})

	t.Run("plain text grep and pagination work cleanly", func(t *testing.T) {
		gotSearch, err := executeInspectResult(decisions, []Valuereplace{
			{Key: "ref", Value: "dec_text"},
			{Key: "grep", Value: "critical"},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		lines := strings.Split(gotSearch, "\n")
		if len(lines) != 6 { // 0, 50, 100, 150, 200, 250
			t.Fatalf("expected 6 CRITICAL lines, got %d:\n%s", len(lines), gotSearch)
		}

		gotMiss, err := executeInspectResult(decisions, []Valuereplace{
			{Key: "id", Value: "dec_text"},
			{Key: "search", Value: "DOES_NOT_EXIST_999"},
		})
		if err != nil || !strings.Contains(gotMiss, "No lines matched") {
			t.Fatalf("expected clean no-match message, got (%q, %v)", gotMiss, err)
		}

		gotChunk, err := executeInspectResult(decisions, []Valuereplace{
			{Key: "id", Value: "dec_text"},
			{Key: "offset", Value: "100"},
			{Key: "limit", Value: "200"},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(gotChunk, "chars 100..300") || !strings.Contains(gotChunk, "offset=300") {
			t.Fatalf("unexpected pagination banner: %s", gotChunk)
		}

		// Last text chunk should NOT suggest fetching past EOF
		totalRunes := len([]rune(rawPlainText))
		gotTextEnd, err := executeInspectResult(decisions, []Valuereplace{
			{Key: "id", Value: "dec_text"},
			{Key: "offset", Value: fmt.Sprintf("%d", totalRunes-50)},
			{Key: "limit", Value: "200"},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.Contains(gotTextEnd, "for more") || !strings.Contains(gotTextEnd, "end of text") {
			t.Fatalf("last text chunk should say end of text, not suggest more: %s", gotTextEnd)
		}

		// Huge text limit (>24KB) should clamp to 24KB, not reset down to 4000
		hugeText := strings.Repeat("A", 30000)
		hugeTextDecs := []AgentDecision{makeDecision("dec_huge_txt", "get_logs", hugeText)}
		gotClamped, err := executeInspectResult(hugeTextDecs, []Valuereplace{
			{Key: "id", Value: "dec_huge_txt"},
			{Key: "limit", Value: "50000"},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(gotClamped, "chars 0..24000 of 30000") {
			t.Fatalf("expected limit=50000 to clamp to 24000 chars, got suffix: %q", gotClamped[len(gotClamped)-100:])
		}
	})

	t.Run("JSON array search matches HTML/URL characters (<, >, &) without HTML-escape mismatch", func(t *testing.T) {
		rawWithSpecials := `{"events":[{"id":"e1","msg":"<script>alert(1)</script> & foo=1&bar=2"},{"id":"e2","msg":"clean"}]}`
		specialDecs := []AgentDecision{makeDecision("dec_spec", "search_events", rawWithSpecials)}
		got, err := executeInspectResult(specialDecs, []Valuereplace{
			{Key: "id", Value: "dec_spec"},
			{Key: "path", Value: "events"},
			{Key: "search", Value: "<script>"},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(got, `"e1"`) || strings.Contains(got, `"e2"`) {
			t.Fatalf("expected search for '<script>' to match only e1, got: %s", got)
		}
	})

	t.Run("HTTP 500 with huge HTML string body previews safely and inspects via path+search", func(t *testing.T) {
		htmlBody := "<html><body>" + strings.Repeat("<p>noise line</p>\n", 400) + "<div class='err'>FATAL: upstream gateway timeout</div></body></html>"
		envBytes, _ := json.Marshal(map[string]interface{}{
			"status":  500,
			"headers": map[string]interface{}{"Content-Type": "text/html", "X-Trace-Id": "tr-500"},
			"body":    htmlBody,
		})
		htmlDecs := []AgentDecision{makeDecision("dec_html", "call_api", string(envBytes))}

		preview := buildAgentResponsePreview("dec_html", string(envBytes))
		if len(preview) >= len(envBytes) {
			t.Fatalf("HTML HTTP response preview did not shrink")
		}
		if !strings.Contains(preview, "X-Trace-Id") {
			t.Fatalf("expected X-Trace-Id header name in preview: %s", preview)
		}

		gotErrLine, err := executeInspectResult(htmlDecs, []Valuereplace{
			{Key: "id", Value: "dec_html"},
			{Key: "path", Value: "body"},
			{Key: "search", Value: "FATAL"},
		})
		if err != nil || !strings.Contains(gotErrLine, "upstream gateway timeout") {
			t.Fatalf("failed searching HTML body via inspect_result: (%q, %v)", gotErrLine, err)
		}

		gotStatus, err := executeInspectResult(htmlDecs, []Valuereplace{
			{Key: "id", Value: "dec_html"},
			{Key: "path", Value: "status"},
		})
		if err != nil || gotStatus != "500" {
			t.Fatalf("expected scalar status '500', got (%q, %v)", gotStatus, err)
		}
	})

	t.Run("hard 24KB output cap enforced on massive object", func(t *testing.T) {
		hugeObj := map[string]interface{}{
			"blob": strings.Repeat("Q", 50000),
		}
		hugeBytes, _ := json.Marshal(hugeObj)
		hugeDecs := []AgentDecision{makeDecision("dec_huge", "fetch", string(hugeBytes))}

		got, err := executeInspectResult(hugeDecs, []Valuereplace{
			{Key: "id", Value: "dec_huge"},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) > agentInspectMaxOutputBytes+200 {
			t.Fatalf("output exceeded hard 24KB cap: len=%d", len(got))
		}
		if !strings.Contains(got, "truncated at 24000") {
			t.Fatalf("expected truncation hint, got len=%d", len(got))
		}
	})

	t.Run("error cases and immutability", func(t *testing.T) {
		origCopy := decisions[1].RunDetails.RawResponse
		_, _ = executeInspectResult(decisions, []Valuereplace{
			{Key: "id", Value: "dec_strbody"},
			{Key: "fields", Value: "id"},
		})
		if decisions[1].RunDetails.RawResponse != origCopy {
			t.Fatalf("executeInspectResult mutated stored RawResponse!")
		}

		_, err := executeInspectResult(decisions, []Valuereplace{{Key: "id", Value: "nonexistent"}})
		if err == nil || !strings.Contains(err.Error(), "dec_http") || strings.Contains(err.Error(), "dec_prev_inspect") {
			t.Fatalf("expected available non-inspect IDs in error, got: %v", err)
		}

		emptyRes, err := executeInspectResult(decisions, []Valuereplace{{Key: "id", Value: "dec_empty"}})
		if err != nil || !strings.Contains(emptyRes, "empty") {
			t.Fatalf("expected empty response notice, got (%q, %v)", emptyRes, err)
		}

		_, err = executeInspectResult(decisions, []Valuereplace{
			{Key: "id", Value: "dec_http"},
			{Key: "fields", Value: "nonexistent_field_xyz"},
		})
		if err == nil || !strings.Contains(err.Error(), "none of requested fields") {
			t.Fatalf("expected error on nonexistent fields, got: %v", err)
		}
	})
}

func TestPrepareHistoryContextPreviewWiring(t *testing.T) {
	rawHTTP, _ := makeLargeHTTPResponse(60, false)
	inspectOutput := `{"items":[` + strings.Repeat(`{"id":"inc_0001","note":"inspected_full_payload"},`, 160) + `{"id":"inc_last"}]}`
	if len(inspectOutput) <= agentResponseStubThreshold {
		t.Fatalf("test setup error: inspectOutput must exceed %d bytes", agentResponseStubThreshold)
	}

	legacyDecision := makeDecision("dec_legacy", "list_incidents", rawHTTP)
	legacyDecision.DataFilter = "list"
	legacyDecision.FieldsNeeded = []string{"wrong_guessed_field"}

	decisions := []AgentDecision{
		makeDecision("dec_big", "list_incidents", rawHTTP),
		legacyDecision,
		makeDecision("dec_inspect", "inspect_result", inspectOutput),
	}

	exec := WorkflowExecution{ExecutionId: "exec_test_wiring"}
	historyCtx, err := prepareHistoryContext(exec, decisions)
	if err != nil {
		t.Fatalf("prepareHistoryContext failed: %v", err)
	}

	// DB decisions must remain completely untouched
	if decisions[0].RunDetails.RawResponse != rawHTTP || decisions[1].RunDetails.RawResponse != rawHTTP {
		t.Fatalf("prepareHistoryContext mutated original decisions slice")
	}

	var promptDecisions []AgentDecision
	if err := json.Unmarshal(historyCtx.MarshalledDecisions, &promptDecisions); err != nil {
		t.Fatalf("failed unmarshaling MarshalledDecisions: %v", err)
	}
	if len(promptDecisions) != 3 {
		t.Fatalf("expected 3 prompt decisions, got %d", len(promptDecisions))
	}

	// 1. Normal large tool response is abbreviated into schema+glimpse preview
	if len(promptDecisions[0].RunDetails.RawResponse) >= len(rawHTTP) {
		t.Fatalf("expected dec_big to be abbreviated in history prompt")
	}
	if !strings.Contains(promptDecisions[0].RunDetails.RawResponse, `"_decision_id":"dec_big"`) {
		t.Fatalf("expected _decision_id in dec_big prompt preview: %s", promptDecisions[0].RunDetails.RawResponse)
	}

	// 2. inspect_result output (>2KB) must NOT be re-abbreviated into a preview
	if promptDecisions[2].RunDetails.RawResponse != inspectOutput {
		t.Fatalf("inspect_result output should NOT be re-abbreviated in history prompt")
	}

	// 3. Even when legacy data_filter was set on an old decision, smart preview still shows real headers and stored RawResponse is inspectable
	if !strings.Contains(promptDecisions[1].RunDetails.RawResponse, `"_decision_id":"dec_legacy"`) || !strings.Contains(promptDecisions[1].RunDetails.RawResponse, `"Link"`) {
		t.Fatalf("expected dec_legacy to use smart preview with real headers intact, got: %s", promptDecisions[1].RunDetails.RawResponse)
	}
	recovered, err := executeInspectResult(decisions, []Valuereplace{
		{Key: "id", Value: "dec_legacy"},
		{Key: "path", Value: "headers.link"},
	})
	if err != nil || !strings.Contains(recovered, "page=2") {
		t.Fatalf("failed recovering from untouched stored decision: (%q, %v)", recovered, err)
	}

	t.Run("parallel failures in the same step count as one failed step, not 4 consecutive retries", func(t *testing.T) {
		parallelFails := []AgentDecision{
			{I: 1, Tool: "core", Action: "inspect_result", RunDetails: AgentDecisionRunDetails{Id: "i1", Status: "FAILURE", RawResponse: "key not found"}},
			{I: 1, Tool: "core", Action: "inspect_result", RunDetails: AgentDecisionRunDetails{Id: "i2", Status: "FAILURE", RawResponse: "key not found"}},
			{I: 1, Tool: "core", Action: "inspect_result", RunDetails: AgentDecisionRunDetails{Id: "i3", Status: "FAILURE", RawResponse: "key not found"}},
			{I: 1, Tool: "core", Action: "inspect_result", RunDetails: AgentDecisionRunDetails{Id: "i4", Status: "FAILURE", RawResponse: "key not found"}},
		}
		hCtx, hErr := prepareHistoryContext(exec, parallelFails)
		if hErr != nil {
			t.Fatalf("prepareHistoryContext failed: %v", hErr)
		}
		if hCtx.MaxFailuresForOneTool != 1 {
			t.Fatalf("expected MaxFailuresForOneTool=1 for 4 parallel failures in step 1, got %d", hCtx.MaxFailuresForOneTool)
		}
		if hCtx.ShouldHardAbort || len(hCtx.FailureInjection) > 0 {
			t.Fatalf("single step of parallel failures should not abort or inject finalize warning (abort=%v, injection=%q)", hCtx.ShouldHardAbort, hCtx.FailureInjection)
		}

		// 4 consecutive separate failing steps must still trigger ShouldHardAbort
		consecutiveFails := []AgentDecision{
			{I: 1, Tool: "core", Action: "inspect_result", RunDetails: AgentDecisionRunDetails{Id: "s1", Status: "FAILURE", RawResponse: "err"}},
			{I: 2, Tool: "core", Action: "inspect_result", RunDetails: AgentDecisionRunDetails{Id: "s2", Status: "FAILURE", RawResponse: "err"}},
			{I: 3, Tool: "core", Action: "inspect_result", RunDetails: AgentDecisionRunDetails{Id: "s3", Status: "FAILURE", RawResponse: "err"}},
			{I: 4, Tool: "core", Action: "inspect_result", RunDetails: AgentDecisionRunDetails{Id: "s4", Status: "FAILURE", RawResponse: "err"}},
		}
		hCtxAbort, hErr := prepareHistoryContext(exec, consecutiveFails)
		if hErr != nil {
			t.Fatalf("prepareHistoryContext failed: %v", hErr)
		}
		if hCtxAbort.MaxFailuresForOneTool != 4 || !hCtxAbort.ShouldHardAbort {
			t.Fatalf("expected ShouldHardAbort=true after 4 consecutive failing steps, got max=%d abort=%v", hCtxAbort.MaxFailuresForOneTool, hCtxAbort.ShouldHardAbort)
		}

		// Mixed success + failure in the same step resets streak regardless of order
		mixedStep := []AgentDecision{
			{I: 1, Tool: "core", Action: "inspect_result", RunDetails: AgentDecisionRunDetails{Id: "m1", Status: "FINISHED", RawResponse: "ok"}},
			{I: 1, Tool: "core", Action: "inspect_result", RunDetails: AgentDecisionRunDetails{Id: "m2", Status: "FAILURE", RawResponse: "err"}},
		}
		hCtxMixed, hErr := prepareHistoryContext(exec, mixedStep)
		if hErr != nil {
			t.Fatalf("prepareHistoryContext failed: %v", hErr)
		}
		if hCtxMixed.MaxFailuresForOneTool != 0 {
			t.Fatalf("expected MaxFailuresForOneTool=0 when a sibling succeeded in same step, got %d", hCtxMixed.MaxFailuresForOneTool)
		}
	})
}

func TestRunToolInspectResultWiring(t *testing.T) {
	if gotCat := expectedCategory("inspect_result"); gotCat != "standalone" {
		t.Fatalf("expectedCategory(\"inspect_result\") = %q, want \"standalone\"", gotCat)
	}

	rawHTTP, origHeaders := makeLargeHTTPResponse(60, false)
	agentOutput := AgentOutput{
		AllowedActions: []string{"some_other_tool_only:list_incidents"}, // intentionally excludes "core"
		Decisions:      []AgentDecision{makeDecision("dec_http", "list_incidents", rawHTTP)},
	}
	exec := WorkflowExecution{ExecutionId: "exec_runtool_test"}

	t.Run("executes inspect_result in RAM and bypasses external tool allowlist", func(t *testing.T) {
		decision := AgentDecision{
			Action:   "inspect_result",
			Category: "standalone",
			Tool:     "core",
			Fields: []Valuereplace{
				{Key: "id", Value: "dec_http"},
				{Key: "path", Value: "headers.link"},
			},
			RunDetails: AgentDecisionRunDetails{Id: "dec_insp_ok"},
		}
		completed := runTool(exec, agentOutput, decision)
		if completed.RunDetails.Status != "FINISHED" {
			t.Fatalf("expected FINISHED, got %q (raw=%q)", completed.RunDetails.Status, completed.RunDetails.RawResponse)
		}
		if completed.RunDetails.CompletedAt == 0 {
			t.Fatalf("expected CompletedAt to be set")
		}
		if completed.RunDetails.RawResponse != origHeaders["Link"].(string) {
			t.Fatalf("unexpected inspect_result output: got %q, want %q", completed.RunDetails.RawResponse, origHeaders["Link"])
		}
	})

	t.Run("marks FAILURE cleanly on invalid inspect_result id", func(t *testing.T) {
		decision := AgentDecision{
			Action:   "inspect_result",
			Category: "standalone",
			Tool:     "core",
			Fields: []Valuereplace{
				{Key: "id", Value: "missing_id"},
			},
			RunDetails: AgentDecisionRunDetails{Id: "dec_insp_fail"},
		}
		completed := runTool(exec, agentOutput, decision)
		if completed.RunDetails.Status != "FAILURE" {
			t.Fatalf("expected FAILURE, got %q", completed.RunDetails.Status)
		}
		if completed.RunDetails.CompletedAt == 0 {
			t.Fatalf("expected CompletedAt to be set on failure")
		}
		if !strings.Contains(completed.RunDetails.RawResponse, "dec_http") {
			t.Fatalf("expected available decision IDs in failure output, got %q", completed.RunDetails.RawResponse)
		}
	})
}

func TestPassByReference(t *testing.T) {
	pythonScript := "import json\nmsg = \"$santise_user_text.message\"\nprint(\"hello\\nworld\")\n# literal @ref{dec_other.body.id} must NOT re-expand"
	wfBytes, _ := json.Marshal(map[string]interface{}{
		"status": 200,
		"headers": map[string]interface{}{
			"X-Robots-Tag": "noindex, nofollow",
		},
		"body": map[string]interface{}{
			"id": "wf-123",
			"actions": []interface{}{
				map[string]interface{}{
					"label": "clean_ai_input",
					"parameters": []interface{}{
						map[string]interface{}{"name": "code", "value": pythonScript},
						map[string]interface{}{"name": "tpl", "value": "{{ $clean_ai_input.message.tasks | size }}"},
					},
				},
			},
		},
	})

	decisions := []AgentDecision{
		makeDecision("dec_wf", "get_minimal_workflow", string(wfBytes)),
		makeDecision("dec_txt", "get_text", "raw plain text payload"),
		makeDecision("dec_empty_done", "empty_tool", ""),
		{
			Action: "in_flight_tool",
			RunDetails: AgentDecisionRunDetails{
				Id:     "dec_running",
				Status: "RUNNING",
			},
		},
	}

	t.Run("whole field ref resolves exact string without mutating Shuffle $vars or nested @ref", func(t *testing.T) {
		fields := []Valuereplace{
			{Key: "code", Value: "@ref{dec_wf.body.actions[0].parameters[0].value}"},
			{Key: "shuffle_var", Value: "$santise_user_text.message"},
			{Key: "liquid", Value: "{{ $clean_ai_input.message.tasks | size }}"},
		}
		resolved, err := resolveDecisionFieldReferences(decisions, fields)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if resolved[0].Value != pythonScript {
			t.Fatalf("resolved script mismatch:\ngot:  %q\nwant: %q", resolved[0].Value, pythonScript)
		}
		// Original fields slice must stay lightweight (@ref{...}) for DB/HISTORY
		if fields[0].Value != "@ref{dec_wf.body.actions[0].parameters[0].value}" {
			t.Fatalf("original fields slice was mutated!")
		}
		// Shuffle $vars and Liquid untouched
		if resolved[1].Value != "$santise_user_text.message" || resolved[2].Value != "{{ $clean_ai_input.message.tasks | size }}" {
			t.Fatalf("Shuffle workflow variables were altered: %#v", resolved)
		}
	})

	t.Run("embedded refs in URL, markdown, quoted JSON string, and unquoted JSON array all stay valid", func(t *testing.T) {
		// URL template
		urlGot, err := resolveAgentRefString(decisions, "https://api.example.com/wf/@ref{dec_wf.body.id}/header/@ref{dec_wf.headers.X-Robots-Tag}")
		if err != nil || urlGot != "https://api.example.com/wf/wf-123/header/noindex, nofollow" {
			t.Fatalf("URL embed failed: (%q, %v)", urlGot, err)
		}

		// Quoted JSON string containing script with quotes & newlines -> must produce valid JSON
		jsonBodyGot, err := resolveAgentRefString(decisions, `{"label":"copy","code":"@ref{dec_wf.body.actions[0].parameters[0].value}"}`)
		if err != nil {
			t.Fatalf("JSON string embed failed: %v", err)
		}
		var parsedBody map[string]interface{}
		if err := json.Unmarshal([]byte(jsonBodyGot), &parsedBody); err != nil {
			t.Fatalf("JSON string embed produced invalid JSON: %v\n%s", err, jsonBodyGot)
		}
		if parsedBody["code"] != pythonScript {
			t.Fatalf("unmarshaled code mismatch:\ngot:  %q\nwant: %q", parsedBody["code"], pythonScript)
		}

		// Unquoted JSON array embed -> must produce valid JSON array
		jsonArrGot, err := resolveAgentRefString(decisions, `{"actions": @ref{dec_wf.body.actions}}`)
		if err != nil {
			t.Fatalf("JSON array embed failed: %v", err)
		}
		var parsedArr map[string]interface{}
		if err := json.Unmarshal([]byte(jsonArrGot), &parsedArr); err != nil {
			t.Fatalf("JSON array embed produced invalid JSON: %v\n%s", err, jsonArrGot)
		}
		if len(parsedArr["actions"].([]interface{})) != 1 {
			t.Fatalf("expected 1 action in unquoted array embed")
		}

		// Whole raw response ref (no path)
		rawGot, err := resolveAgentRefString(decisions, "@ref{dec_txt}")
		if err != nil || rawGot != "raw plain text payload" {
			t.Fatalf("whole raw ref failed: (%q, %v)", rawGot, err)
		}
	})

	t.Run("error cases fail fast cleanly", func(t *testing.T) {
		// Unknown decision ID
		_, err := resolveAgentRefString(decisions, "@ref{does_not_exist.body}")
		if err == nil || !strings.Contains(err.Error(), "dec_wf") {
			t.Fatalf("expected error listing available IDs, got: %v", err)
		}

		// Same-step RUNNING decision
		_, err = resolveAgentRefString(decisions, "@ref{dec_running.body.id}")
		if err == nil || !strings.Contains(err.Error(), "not completed yet") {
			t.Fatalf("expected not-completed error for RUNNING decision, got: %v", err)
		}

		// Path on plain-text decision
		_, err = resolveAgentRefString(decisions, "@ref{dec_txt.body.id}")
		if err == nil || !strings.Contains(err.Error(), "not JSON") {
			t.Fatalf("expected not-JSON error, got: %v", err)
		}

		// Missing key lists available keys
		_, err = resolveAgentRefString(decisions, "@ref{dec_wf.body.no_such_key}")
		if err == nil || !strings.Contains(err.Error(), "available keys") {
			t.Fatalf("expected available keys hint, got: %v", err)
		}

		// Path on completed decision with empty RawResponse must fail fast instead of returning ""
		_, err = resolveAgentRefString(decisions, "@ref{dec_empty_done.body.id}")
		if err == nil || !strings.Contains(err.Error(), "empty response") {
			t.Fatalf("expected empty response error for path on empty finished decision, got: %v", err)
		}

		// Whole-response ref without path on completed empty decision still returns ""
		emptyWhole, err := resolveAgentRefString(decisions, "@ref{dec_empty_done}")
		if err != nil || emptyWhole != "" {
			t.Fatalf("expected empty string without error for whole-response @ref on empty decision, got (%q, %v)", emptyWhole, err)
		}
	})

	t.Run("runTool fails fast before calling external tool on bad @ref and preserves @ref on decision.Fields", func(t *testing.T) {
		agentOutput := AgentOutput{Decisions: decisions}
		exec := WorkflowExecution{ExecutionId: "exec_ref_failfast"}
		badDec := AgentDecision{
			Action:   "update_workflow",
			Category: "singul",
			Tool:     "Shuffle_Workflows_Builder",
			Fields: []Valuereplace{
				{Key: "code", Value: "@ref{dec_wf.body.nonexistent}"},
			},
			RunDetails: AgentDecisionRunDetails{Id: "dec_bad_ref"},
		}
		completed := runTool(exec, agentOutput, badDec)
		if completed.RunDetails.Status != "FAILURE" {
			t.Fatalf("expected FAILURE on bad @ref, got %q", completed.RunDetails.Status)
		}
		if !strings.Contains(completed.RunDetails.RawResponse, "available keys") {
			t.Fatalf("expected helpful error on bad @ref, got %q", completed.RunDetails.RawResponse)
		}
		if completed.Fields[0].Value != "@ref{dec_wf.body.nonexistent}" {
			t.Fatalf("expected original @ref preserved on completedDecision.Fields")
		}
	})

	t.Run("inspect_result resolves @ref in its own search field via runTool", func(t *testing.T) {
		rawHTTP, _ := makeLargeHTTPResponse(60, false)
		mixedDecs := []AgentDecision{
			makeDecision("dec_http", "list_incidents", rawHTTP),
			makeDecision("dec_target", "get_target", `{"host":"WIN-SRV-07"}`),
		}
		agentOutput := AgentOutput{Decisions: mixedDecs}
		exec := WorkflowExecution{ExecutionId: "exec_inspect_ref"}
		dec := AgentDecision{
			Action:   "inspect_result",
			Category: "standalone",
			Tool:     "core",
			Fields: []Valuereplace{
				{Key: "id", Value: "dec_http"},
				{Key: "path", Value: "body.items"},
				{Key: "search", Value: "@ref{dec_target.host}"},
				{Key: "fields", Value: "id,host"},
			},
			RunDetails: AgentDecisionRunDetails{Id: "dec_insp_ref"},
		}
		completed := runTool(exec, agentOutput, dec)
		if completed.RunDetails.Status != "FINISHED" {
			t.Fatalf("expected FINISHED, got %q (%s)", completed.RunDetails.Status, completed.RunDetails.RawResponse)
		}
		if !strings.Contains(completed.RunDetails.RawResponse, "WIN-SRV-07") || strings.Contains(completed.RunDetails.RawResponse, "WIN-SRV-01") {
			t.Fatalf("expected only WIN-SRV-07 items, got %s", completed.RunDetails.RawResponse)
		}
		if completed.Fields[2].Value != "@ref{dec_target.host}" {
			t.Fatalf("expected original @ref preserved on inspect_result Fields")
		}
	})

	t.Run("strict mode collects all ref errors across fields, best-effort resolves valid refs, and approval cap keeps huge payloads lightweight", func(t *testing.T) {
		extraDecs := append([]AgentDecision{}, decisions...)
		extraDecs = append(extraDecs, makeDecision("dec_extra", "get_extra", `{"nullable":null,"code":"if a < b && c > d:\n    print(\"ok\")","big":"`+strings.Repeat("X", 1500)+`"}`))

		// 1. Strict mode across multiple broken fields reports ALL errors in one shot
		_, multiErr := resolveDecisionFieldReferences(extraDecs, []Valuereplace{
			{Key: "first", Value: "@ref{dec_wf.body.bad_one}"},
			{Key: "second", Value: "@ref{dec_wf.body.bad_two}"},
		})
		if multiErr == nil || !strings.Contains(multiErr.Error(), "field 'first'") || !strings.Contains(multiErr.Error(), "field 'second'") {
			t.Fatalf("expected combined error mentioning both broken fields, got: %v", multiErr)
		}

		// 2. Best-effort resolves valid refs even when another ref has a typo
		partialOut, partialErr := resolveAgentRefStringBestEffort(extraDecs, "id=@ref{dec_wf.body.id}, typo=@ref{dec_wf.body.missing}")
		if partialErr == nil {
			t.Fatalf("expected warning error for typo ref")
		}
		if partialOut != "id=wf-123, typo=@ref{dec_wf.body.missing}" {
			t.Fatalf("expected valid ref resolved and typo preserved, got: %q", partialOut)
		}

		// 3. Approval inline cap (1000 chars): resolves small ID for human approver, keeps huge field as @ref
		approvalFields, approvalErr := resolveDecisionFieldReferencesBestEffort(extraDecs, []Valuereplace{
			{Key: "workflow_id", Value: "@ref{dec_wf.body.id}"},
			{Key: "blob", Value: "@ref{dec_extra.big}"},
		}, 1000)
		if approvalErr != nil {
			t.Fatalf("unexpected error: %v", approvalErr)
		}
		if approvalFields[0].Value != "wf-123" {
			t.Fatalf("expected small approval ref resolved inline, got %q", approvalFields[0].Value)
		}
		if approvalFields[1].Value != "@ref{dec_extra.big}" {
			t.Fatalf("expected huge approval ref kept as @ref, got len=%d", len(approvalFields[1].Value))
		}

		// 4. Liquid template starting with {{ does NOT trigger JSON escaping; JSON-embedded code preserves <, >, &
		liquidGot, err := resolveAgentRefString(extraDecs, `{{ $node.x }} msg="hi @ref{dec_extra.code}"`)
		if err != nil {
			t.Fatalf("liquid ref failed: %v", err)
		}
		if strings.Contains(liquidGot, `\n`) || !strings.Contains(liquidGot, "if a < b && c > d:\n") {
			t.Fatalf("Liquid template should NOT be JSON-escaped: %q", liquidGot)
		}

		jsonCodeGot, err := resolveAgentRefString(extraDecs, `{"code":"@ref{dec_extra.code}"}`)
		if err != nil {
			t.Fatalf("json code ref failed: %v", err)
		}
		if strings.Contains(jsonCodeGot, `\u003c`) || strings.Contains(jsonCodeGot, `\u0026`) {
			t.Fatalf("JSON embed should not HTML-escape <, >, &: %s", jsonCodeGot)
		}
		var parsedCode map[string]interface{}
		if err := json.Unmarshal([]byte(jsonCodeGot), &parsedCode); err != nil {
			t.Fatalf("JSON code embed produced invalid JSON: %v\n%s", err, jsonCodeGot)
		}

		// 5. JSON null: empty string for whole field & quoted string, literal null when unquoted in JSON
		nullWhole, err := resolveAgentRefString(extraDecs, "@ref{dec_extra.nullable}")
		if err != nil || nullWhole != "" {
			t.Fatalf("expected whole-field null to resolve to empty string, got (%q, %v)", nullWhole, err)
		}
		nullQuoted, err := resolveAgentRefString(extraDecs, `{"x":"@ref{dec_extra.nullable}"}`)
		if err != nil || nullQuoted != `{"x":""}` {
			t.Fatalf("expected quoted JSON null to resolve to empty string, got (%q, %v)", nullQuoted, err)
		}
		nullUnquoted, err := resolveAgentRefString(extraDecs, `{"x":@ref{dec_extra.nullable}}`)
		if err != nil || nullUnquoted != `{"x":null}` {
			t.Fatalf("expected unquoted JSON null to stay valid JSON null, got (%q, %v)", nullUnquoted, err)
		}
	})
}

func TestBlackBoxSmartPreview(t *testing.T) {
	t.Run("exact size, array-length, and string-length boundaries", func(t *testing.T) {
		// Exact 6000 bytes -> verbatim passthrough; 6001 bytes -> abbreviated
		exact6k := strings.Repeat("a", 6000)
		if got := buildAgentResponsePreview("dec_6k", exact6k); got != exact6k {
			t.Fatalf("expected exact 6000-byte response to pass through verbatim, got len=%d", len(got))
		}
		over6k := strings.Repeat("a", 6001)
		if got := buildAgentResponsePreview("dec_6k1", over6k); got == over6k || !strings.Contains(got, "dec_6k1") {
			t.Fatalf("expected 6001-byte response to be abbreviated with decision id, got len=%d", len(got))
		}

		// 20-item array stays array; 21-item array collapses to key schema
		makeArrPayload := func(n int) string {
			items := make([]interface{}, n)
			for i := 0; i < n; i++ {
				items[i] = map[string]interface{}{
					"id":   fmt.Sprintf("item_%02d", i),
					"desc": strings.Repeat("D", 350),
				}
			}
			b, _ := json.Marshal(map[string]interface{}{"items": items})
			return string(b)
		}

		got20 := buildAgentResponsePreview("dec_20", makeArrPayload(20))
		var out20 map[string]interface{}
		if err := json.Unmarshal([]byte(got20), &out20); err != nil {
			t.Fatalf("20-item preview invalid JSON: %v", err)
		}
		arr20, ok := out20["preview"].(map[string]interface{})["items"].([]interface{})
		if !ok || len(arr20) != 20 {
			t.Fatalf("expected 20-item array to remain a 20-element slice, got %T (len=%d)", out20["preview"].(map[string]interface{})["items"], len(arr20))
		}

		got21 := buildAgentResponsePreview("dec_21", makeArrPayload(21))
		var out21 map[string]interface{}
		if err := json.Unmarshal([]byte(got21), &out21); err != nil {
			t.Fatalf("21-item preview invalid JSON: %v", err)
		}
		schema21, ok := out21["preview"].(map[string]interface{})["items"].(map[string]interface{})
		if !ok || schema21["_count"] != float64(21) {
			t.Fatalf("expected 21-item array to collapse to schema with _count=21, got %#v", out21["preview"].(map[string]interface{})["items"])
		}

		// 120-rune string stays intact; 121-rune string is trimmed (multi-byte UTF-8 safe)
		str120 := strings.Repeat("日", 120)
		str121 := strings.Repeat("日", 121)
		strBytes, _ := json.Marshal(map[string]interface{}{
			"s120": str120,
			"s121": str121,
			"pad":  strings.Repeat("P", 7000),
		})
		gotStr := buildAgentResponsePreview("dec_str_bound", string(strBytes))
		if !utf8.ValidString(gotStr) {
			t.Fatalf("UTF-8 string boundary preview produced invalid UTF-8")
		}
		var outStr map[string]interface{}
		if err := json.Unmarshal([]byte(gotStr), &outStr); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		prev := outStr["preview"].(map[string]interface{})
		if prev["s120"] != str120 {
			t.Fatalf("120-rune string should NOT be truncated, got %q", prev["s120"])
		}
		if s121Got := prev["s121"].(string); !strings.Contains(s121Got, "... (121 chars)") {
			t.Fatalf("121-rune string should be truncated with rune count, got %q", s121Got)
		}
	})

	t.Run("top-level JSON array >6KB shrinks cleanly with _decision_id", func(t *testing.T) {
		arr := make([]interface{}, 45)
		for i := 0; i < 45; i++ {
			arr[i] = map[string]interface{}{
				"id":      fmt.Sprintf("ticket-%d", i),
				"summary": strings.Repeat("S", 200),
			}
		}
		rawBytes, _ := json.Marshal(arr)
		got := buildAgentResponsePreview("dec_top_arr", string(rawBytes))
		if len(got) >= len(rawBytes) {
			t.Fatalf("top-level array preview did not shrink: raw=%d got=%d", len(rawBytes), len(got))
		}
		var out map[string]interface{}
		if err := json.Unmarshal([]byte(got), &out); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if out["_decision_id"] != "dec_top_arr" {
			t.Fatalf("missing _decision_id: %#v", out["_decision_id"])
		}
		schema, ok := out["preview"].(map[string]interface{})
		if !ok || schema["_count"] != float64(45) {
			t.Fatalf("expected collapsed top-level array schema with _count=45, got %#v", out["preview"])
		}
	})

	t.Run("primitive, null-only, and polymorphic >20-item arrays preview safely", func(t *testing.T) {
		ips := make([]interface{}, 50)
		nums := make([]interface{}, 50)
		nulls := make([]interface{}, 30)
		events := make([]interface{}, 35)
		for i := 0; i < 50; i++ {
			ips[i] = fmt.Sprintf("10.0.1.%d", i)
			nums[i] = i * 10
		}
		for i := 0; i < 35; i++ {
			if i < 15 {
				events[i] = map[string]interface{}{"type": "login", "username": "alice", "src_ip": "1.2.3.4"}
			} else {
				events[i] = map[string]interface{}{"type": "firewall", "dst_port": 443, "action": "block"}
			}
		}
		payloadBytes, _ := json.Marshal(map[string]interface{}{
			"ips":    ips,
			"nums":   nums,
			"nulls":  nulls,
			"events": events,
			"pad":    strings.Repeat("Z", 7000),
		})
		got := buildAgentResponsePreview("dec_arrays", string(payloadBytes))
		var out map[string]interface{}
		if err := json.Unmarshal([]byte(got), &out); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		prev := out["preview"].(map[string]interface{})
		if prev["ips"] != "[50 items]" || prev["nums"] != "[50 items]" || prev["nulls"] != "[30 items]" {
			t.Fatalf("unexpected non-object array summaries: ips=%v nums=%v nulls=%v", prev["ips"], prev["nums"], prev["nulls"])
		}
		eventItem := prev["events"].(map[string]interface{})["_item"].(map[string]interface{})
		for _, k := range []string{"type", "username", "src_ip", "dst_port", "action"} {
			val, exists := eventItem[k]
			if !exists || val != "" {
				t.Fatalf("expected polymorphic key %q with empty schema placeholder, got exists=%v val=%#v", k, exists, val)
			}
		}
	})

	t.Run("HTTP 204 empty/null body with huge headers and XML error body >6KB", func(t *testing.T) {
		for _, emptyBody := range []interface{}{"", nil} {
			envBytes, _ := json.Marshal(map[string]interface{}{
				"status":  204,
				"headers": map[string]interface{}{"Set-Cookie": strings.Repeat("c=1;", 2000), "X-Req": "r1"},
				"cookies": map[string]interface{}{"sid": "secret"},
				"body":    emptyBody,
			})
			got := buildAgentResponsePreview("dec_204", string(envBytes))
			var out map[string]interface{}
			if err := json.Unmarshal([]byte(got), &out); err != nil {
				t.Fatalf("invalid JSON for empty HTTP body (%v): %v", emptyBody, err)
			}
			if out["body"] != emptyBody {
				t.Fatalf("expected body=%v preserved, got %#v", emptyBody, out["body"])
			}
		}

		xmlBody := "<?xml version=\"1.0\"?><Error><Code>AccessDenied</Code><Message>Bucket policy rejected request for role soc-bot</Message>" + strings.Repeat("<Detail>noise</Detail>", 500) + "</Error>"
		xmlEnv, _ := json.Marshal(map[string]interface{}{
			"status":  403,
			"headers": map[string]interface{}{"Content-Type": "application/xml", "X-Amz-Request-Id": "req-xml-1"},
			"body":    xmlBody,
		})
		gotXML := buildAgentResponsePreview("dec_xml", string(xmlEnv))
		var xmlOut map[string]interface{}
		if err := json.Unmarshal([]byte(gotXML), &xmlOut); err != nil {
			t.Fatalf("invalid JSON for XML HTTP error: %v", err)
		}
		bodyPreview := xmlOut["body"].(string)
		if !strings.Contains(bodyPreview, "Bucket policy rejected request") {
			t.Fatalf("expected 300-char glimpse of XML error body to include actual error message, got %q", bodyPreview)
		}
	})

	t.Run("malformed/truncated JSON >6KB and double-stringified JSON do not panic", func(t *testing.T) {
		broken := `{"status":200,"items":[` + strings.Repeat(`{"id":1,"v":"abc"},`, 400) // intentionally unclosed
		gotBroken := buildAgentResponsePreview("dec_broken", broken)
		if !utf8.ValidString(gotBroken) || !strings.Contains(gotBroken, "dec_broken") || len(gotBroken) >= len(broken) {
			t.Fatalf("malformed JSON fallback failed: len=%d got=%q", len(gotBroken), gotBroken)
		}

		innerItems := make([]interface{}, 35)
		for i := 0; i < 35; i++ {
			innerItems[i] = map[string]interface{}{"alert_id": fmt.Sprintf("a-%d", i), "msg": strings.Repeat("M", 180)}
		}
		innerBytes, _ := json.Marshal(map[string]interface{}{"alerts": innerItems})
		midBytes, _ := json.Marshal(map[string]interface{}{"payload": string(innerBytes)})
		outerBytes, _ := json.Marshal(map[string]interface{}{
			"status":  200,
			"headers": map[string]interface{}{"Content-Type": "application/json"},
			"body":    string(midBytes),
		})
		gotDouble := buildAgentResponsePreview("dec_double_str", string(outerBytes))
		if len(gotDouble) >= len(outerBytes) {
			t.Fatalf("double-stringified JSON preview did not shrink: raw=%d got=%d", len(outerBytes), len(gotDouble))
		}
		if !strings.Contains(gotDouble, "alert_id") {
			t.Fatalf("expected inner schema key alert_id visible in double-stringified preview: %s", gotDouble)
		}
	})
}

func TestBlackBoxInspectResult(t *testing.T) {
	t.Run("combined path + search + fields + offset + limit paginates the matched subset", func(t *testing.T) {
		items := make([]interface{}, 60)
		for i := 0; i < 60; i++ {
			env := "staging"
			if i%2 == 0 {
				env = "prod-eu" // 30 matching items: even indices 0, 2, 4, ..., 58
			}
			items[i] = map[string]interface{}{
				"id":      fmt.Sprintf("inc_%02d", i),
				"env":     env,
				"host":    fmt.Sprintf("srv-%02d", i),
				"payload": strings.Repeat("X", 200),
			}
		}
		rawBytes, _ := json.Marshal(map[string]interface{}{"body": map[string]interface{}{"items": items}})
		decs := []AgentDecision{makeDecision("dec_combo", "list_incidents", string(rawBytes))}

		got, err := executeInspectResult(decs, []Valuereplace{
			{Key: "id", Value: "dec_combo"},
			{Key: "path", Value: "body.items"},
			{Key: "search", Value: "prod-eu"},
			{Key: "fields", Value: " id , , host , "},
			{Key: "offset", Value: "10"},
			{Key: "limit", Value: "5"},
		})
		if err != nil {
			t.Fatalf("combined inspect_result failed: %v", err)
		}
		var page []interface{}
		if err := json.Unmarshal([]byte(got), &page); err != nil {
			t.Fatalf("invalid JSON: %v\n%s", err, got)
		}
		if len(page) != 6 { // 5 items + pagination footer
			t.Fatalf("expected 5 items + footer, got %d: %s", len(page), got)
		}
		// The 10th matched item (0-indexed) among even numbers 0,2,4,... is index 20 -> inc_20
		first := page[0].(map[string]interface{})
		if first["id"] != "inc_20" || first["host"] != "srv-20" {
			t.Fatalf("expected inc_20/srv-20 at matched offset=10, got %#v", first)
		}
		if _, hasPayload := first["payload"]; hasPayload {
			t.Fatalf("payload field should have been projected out")
		}
		footer := page[5].(string)
		if !strings.Contains(footer, "offset=15") || !strings.Contains(footer, "of 30") {
			t.Fatalf("expected footer referencing 30 matched items and offset=15, got %q", footer)
		}
	})

	t.Run("search with 0 matches on JSON array returns empty array cleanly", func(t *testing.T) {
		decs := []AgentDecision{makeDecision("dec_arr", "list", `{"items":[{"id":"1"},{"id":"2"}]}`)}
		got, err := executeInspectResult(decs, []Valuereplace{
			{Key: "id", Value: "dec_arr"},
			{Key: "path", Value: "items"},
			{Key: "search", Value: "NO_SUCH_MATCH"},
		})
		if err != nil {
			t.Fatalf("unexpected error on 0-match JSON search: %v", err)
		}
		if strings.TrimSpace(got) != "[]" {
			t.Fatalf("expected empty JSON array '[]', got %q", got)
		}
	})

	t.Run("special-character keys, top-level arrays, and junk/alias params behave safely", func(t *testing.T) {
		specialJSON := `{
			"User Name": "alice",
			"x-forwarded-for": "203.0.113.5",
			"app/version": "2.1.0",
			"aws:arn": "arn:aws:iam::123:user/bob",
			"200": "status-ok"
		}`
		topArrJSON := `[{"id":"a","note":"alpha"},{"id":"b","note":"beta"},{"id":"c","note":"gamma"}]`
		decs := []AgentDecision{
			makeDecision("dec_keys", "get_meta", specialJSON),
			makeDecision("dec_top_arr", "list_raw", topArrJSON),
		}

		for path, want := range map[string]string{
			"User Name":       "alice",
			"x-forwarded-for": "203.0.113.5",
			"app/version":     "2.1.0",
			"aws:arn":         "arn:aws:iam::123:user/bob",
			"200":             "status-ok",
		} {
			got, err := executeInspectResult(decs, []Valuereplace{
				{Key: " decision_id ", Value: " dec_keys "},
				{Key: " json_path ", Value: path},
			})
			if err != nil || got != want {
				t.Fatalf("special key path %q: got (%q, %v), want (%q, nil)", path, got, err, want)
			}
		}

		// Top-level array + adversarial negative/non-numeric offset & limit -> no panic, safe defaults
		gotArr, err := executeInspectResult(decs, []Valuereplace{
			{Key: "id", Value: "dec_top_arr"},
			{Key: "filter", Value: "beta"},
			{Key: "fields_needed", Value: "id"},
			{Key: "offset", Value: "-10"},
			{Key: "limit", Value: "not-a-number"},
		})
		if err != nil || !strings.Contains(gotArr, `"b"`) || strings.Contains(gotArr, `"a"`) {
			t.Fatalf("top-level array with alias/junk params failed: (%q, %v)", gotArr, err)
		}

		// Missing id field completely -> clean error listing available ids
		_, err = executeInspectResult(decs, []Valuereplace{{Key: "path", Value: "aws:arn"}})
		if err == nil || !strings.Contains(err.Error(), "dec_keys") {
			t.Fatalf("expected error listing available IDs when id is omitted, got: %v", err)
		}
	})

	t.Run("bracket-quoted keys like headers[\"Content-Type\"] and body['items'][0]", func(t *testing.T) {
		decs := []AgentDecision{
			makeDecision("dec_br", "call_api", `{"headers":{"Content-Type":"application/json"},"body":{"items":[{"id":"first"}]}}`),
		}
		gotHdr, err := executeInspectResult(decs, []Valuereplace{
			{Key: "id", Value: "dec_br"},
			{Key: "path", Value: `headers["Content-Type"]`},
		})
		if err != nil || gotHdr != "application/json" {
			t.Fatalf(`bracket-quoted path headers["Content-Type"] failed: got (%q, %v), want ("application/json", nil)`, gotHdr, err)
		}
		gotItem, err := executeInspectResult(decs, []Valuereplace{
			{Key: "id", Value: "dec_br"},
			{Key: "path", Value: `body['items'][0].id`},
		})
		if err != nil || gotItem != "first" {
			t.Fatalf(`bracket-quoted path body['items'][0].id failed: got (%q, %v), want ("first", nil)`, gotItem, err)
		}
	})

	t.Run("64-bit integer IDs preserve exact precision without float64 rounding", func(t *testing.T) {
		decs := []AgentDecision{
			makeDecision("dec_int64", "get_alert", `{"event_id":9007199254740993,"snowflake_id":1844674407370955161}`),
		}
		gotEvent, err := executeInspectResult(decs, []Valuereplace{
			{Key: "id", Value: "dec_int64"},
			{Key: "path", Value: "event_id"},
		})
		if err != nil || gotEvent != "9007199254740993" {
			t.Fatalf("64-bit event_id lost precision: got (%q, %v), want '9007199254740993'", gotEvent, err)
		}
		gotSnowflake, err := executeInspectResult(decs, []Valuereplace{
			{Key: "id", Value: "dec_int64"},
			{Key: "path", Value: "snowflake_id"},
		})
		if err != nil || gotSnowflake != "1844674407370955161" {
			t.Fatalf("64-bit snowflake_id lost precision: got (%q, %v), want '1844674407370955161'", gotSnowflake, err)
		}
	})
}

func TestBlackBoxPassByReference(t *testing.T) {
	winPath := `C:\Users\admin\AppData\Local\Temp\evil "%s" %v` + "\r\n\t'single' \"double\""
	edrBytes, _ := json.Marshal(map[string]interface{}{
		"cmd":      winPath,
		"tags":     []interface{}{"edr", "ransomware"},
		"count":    0,
		"score":    3.14,
		"active":   true,
		"disabled": false,
		"emptyStr": "",
		"emptyArr": []interface{}{},
		"emptyObj": map[string]interface{}{},
		"nestedRef": "literal @ref{dec_secret.token} should never expand",
	})
	decs := []AgentDecision{
		makeDecision("dec_edr", "get_alert", string(edrBytes)),
		makeDecision("dec_secret", "get_creds", `{"token":"SUPER_SECRET_DO_NOT_LEAK"}`),
		makeDecision("dec_ids", "get_ids", `{"event_id":9007199254740993}`),
	}

	t.Run("Windows paths, CRLF, quotes, tabs, and printf verbs survive round-trip in raw and JSON embeds", func(t *testing.T) {
		whole, err := resolveAgentRefString(decs, "@ref{dec_edr.cmd}")
		if err != nil || whole != winPath {
			t.Fatalf("whole-field Windows path mismatch:\ngot:  %q\nwant: %q\nerr:  %v", whole, winPath, err)
		}

		// Mixed quoted + unquoted refs in the SAME JSON object, with quotes inside the first resolved string
		mixedJSON, err := resolveAgentRefString(decs, `{"cmd":"@ref{dec_edr.cmd}","tags":@ref{dec_edr.tags},"count":@ref{dec_edr.count},"score":@ref{dec_edr.score},"active":@ref{dec_edr.active},"disabled":@ref{dec_edr.disabled},"emptyStr":"@ref{dec_edr.emptyStr}","emptyArr":@ref{dec_edr.emptyArr},"emptyObj":@ref{dec_edr.emptyObj}}`)
		if err != nil {
			t.Fatalf("mixed JSON embed failed: %v", err)
		}
		var parsed map[string]interface{}
		if err := json.Unmarshal([]byte(mixedJSON), &parsed); err != nil {
			t.Fatalf("mixed JSON embed produced invalid JSON: %v\n%s", err, mixedJSON)
		}
		if parsed["cmd"] != winPath {
			t.Fatalf("JSON-embedded Windows path mismatch:\ngot:  %q\nwant: %q", parsed["cmd"], winPath)
		}
		if parsed["count"] != float64(0) || parsed["score"] != 3.14 || parsed["active"] != true || parsed["disabled"] != false || parsed["emptyStr"] != "" {
			t.Fatalf("scalar fidelity mismatch: %#v", parsed)
		}
		if len(parsed["tags"].([]interface{})) != 2 || len(parsed["emptyArr"].([]interface{})) != 0 || len(parsed["emptyObj"].(map[string]interface{})) != 0 {
			t.Fatalf("collection fidelity mismatch: %#v", parsed)
		}
	})

	t.Run("non-recursive single pass never expands an EXISTING decision ref inside resolved data", func(t *testing.T) {
		got, err := resolveAgentRefString(decs, "@ref{dec_edr.nestedRef}")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.Contains(got, "SUPER_SECRET_DO_NOT_LEAK") {
			t.Fatalf("SECURITY BUG: nested @ref{dec_secret.token} inside resolved payload was expanded! got=%q", got)
		}
		if got != "literal @ref{dec_secret.token} should never expand" {
			t.Fatalf("unexpected nested ref output: %q", got)
		}
	})

	t.Run("back-to-back, repeated, and malformed @ref syntax", func(t *testing.T) {
		got, err := resolveAgentRefString(decs, "@ref{dec_edr.active}@ref{dec_edr.count}:@ref{dec_edr.active}")
		if err != nil || got != "true0:true" {
			t.Fatalf("back-to-back/repeated refs failed: (%q, %v)", got, err)
		}

		// Bare @ref without brace and unclosed @ref{ stay literal without panicking
		bare, err := resolveAgentRefString(decs, "mention @ref and unclosed @ref{dec_edr.active")
		if err != nil || bare != "mention @ref and unclosed @ref{dec_edr.active" {
			t.Fatalf("unclosed/bare @ref should stay literal safely, got (%q, %v)", bare, err)
		}

		// Empty @ref{} and whitespace @ref{   } fail cleanly
		for _, bad := range []string{"@ref{}", "@ref{   }"} {
			if _, err := resolveAgentRefString(decs, bad); err == nil {
				t.Fatalf("expected error for %q, got nil", bad)
			}
		}
	})

	t.Run("64-bit integer ID precision preserved in @ref", func(t *testing.T) {
		got, err := resolveAgentRefString(decs, "@ref{dec_ids.event_id}")
		if err != nil || got != "9007199254740993" {
			t.Fatalf("64-bit integer ID lost precision in @ref: got (%q, %v), want '9007199254740993'", got, err)
		}
	})

	t.Run("parallel runTool stress test under -race with cloned snapshot", func(t *testing.T) {
		rawHTTP, _ := makeLargeHTTPResponse(60, false)
		agentOutput := AgentOutput{
			Decisions: []AgentDecision{
				makeDecision("dec_prev", "list_incidents", rawHTTP),
				{Action: "inspect_result", Category: "standalone", Tool: "core", RunDetails: AgentDecisionRunDetails{Id: "par_0", Status: "RUNNING"}},
				{Action: "inspect_result", Category: "standalone", Tool: "core", RunDetails: AgentDecisionRunDetails{Id: "par_1", Status: "RUNNING"}},
				{Action: "inspect_result", Category: "standalone", Tool: "core", RunDetails: AgentDecisionRunDetails{Id: "par_2", Status: "RUNNING"}},
				{Action: "inspect_result", Category: "standalone", Tool: "core", RunDetails: AgentDecisionRunDetails{Id: "par_3", Status: "RUNNING"}},
				{Action: "inspect_result", Category: "standalone", Tool: "core", RunDetails: AgentDecisionRunDetails{Id: "par_4", Status: "RUNNING"}},
				{Action: "inspect_result", Category: "standalone", Tool: "core", RunDetails: AgentDecisionRunDetails{Id: "par_5", Status: "RUNNING"}},
			},
		}
		exec := WorkflowExecution{ExecutionId: "exec_race_stress"}

		// Mirror runAgentTools parallel step snapshot + concurrent stateMutex writes
		stepOutputSnapshot := agentOutput
		stepOutputSnapshot.Decisions = append([]AgentDecision(nil), agentOutput.Decisions...)

		var wg sync.WaitGroup
		var mu sync.Mutex
		for idx := 1; idx < len(agentOutput.Decisions); idx++ {
			wg.Add(1)
			go func(targetIdx int) {
				defer wg.Done()
				var dec AgentDecision
				if targetIdx == 5 {
					// Same-step @ref to sibling par_0 must deterministically fail fast
					dec = AgentDecision{
						Action:   "inspect_result",
						Category: "standalone",
						Tool:     "core",
						Fields: []Valuereplace{
							{Key: "id", Value: "dec_prev"},
							{Key: "search", Value: "@ref{par_0.id}"},
						},
						RunDetails: AgentDecisionRunDetails{Id: fmt.Sprintf("par_%d", targetIdx-1)},
					}
				} else {
					dec = AgentDecision{
						Action:   "inspect_result",
						Category: "standalone",
						Tool:     "core",
						Fields: []Valuereplace{
							{Key: "id", Value: "dec_prev"},
							{Key: "path", Value: fmt.Sprintf("body.items[%d].id", targetIdx)},
						},
						RunDetails: AgentDecisionRunDetails{Id: fmt.Sprintf("par_%d", targetIdx-1)},
					}
				}
				finished := runTool(exec, stepOutputSnapshot, dec)
				mu.Lock()
				agentOutput.Decisions[targetIdx] = finished
				mu.Unlock()
			}(idx)
		}
		wg.Wait()

		for idx := 1; idx <= 4; idx++ {
			got := agentOutput.Decisions[idx]
			wantID := fmt.Sprintf("inc_%04d", idx)
			if got.RunDetails.Status != "FINISHED" || got.RunDetails.RawResponse != wantID {
				t.Fatalf("parallel goroutine %d failed: status=%q raw=%q want=%q", idx, got.RunDetails.Status, got.RunDetails.RawResponse, wantID)
			}
		}
		if agentOutput.Decisions[5].RunDetails.Status != "FAILURE" || !strings.Contains(agentOutput.Decisions[5].RunDetails.RawResponse, "not completed yet") {
			t.Fatalf("same-step sibling @ref should deterministically fail fast, got status=%q raw=%q",
				agentOutput.Decisions[5].RunDetails.Status, agentOutput.Decisions[5].RunDetails.RawResponse)
		}
	})
}
