package shuffle

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFormatDatastoreListResponse_ReturnsCursorAndData(t *testing.T) {
	req := httptest.NewRequest("GET", "/api/v2/incidents?top=2", nil)
	cacheReturn := CacheReturn{
		Success:     true,
		Amount:      2,
		Cursor:      "next-page-cursor-123",
		TotalAmount: 10,
		Category:    "shuffle-security_incidents",
		Keys: []CacheKeyData{
			{Key: "inc-1", Value: `{"id":"inc-1","severity":"high","status":"open"}`},
			{Key: "inc-2", Value: `{"id":"inc-2","severity":"low","status":"closed"}`},
		},
	}

	body, err := formatDatastoreListResponse(req, cacheReturn)
	if err != nil {
		t.Fatalf("formatDatastoreListResponse failed: %v", err)
	}

	var parsed datastoreRedirectListResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if !parsed.Success {
		t.Fatalf("expected success=true, got false")
	}
	if parsed.Cursor != "next-page-cursor-123" {
		t.Fatalf("expected cursor %q, got %q", "next-page-cursor-123", parsed.Cursor)
	}
	if parsed.Amount != 2 || len(parsed.Data) != 2 {
		t.Fatalf("expected 2 items, got amount=%d len=%d", parsed.Amount, len(parsed.Data))
	}
	if parsed.TotalAmount != 10 {
		t.Fatalf("expected total_amount=10, got %d", parsed.TotalAmount)
	}
	if parsed.Category != "shuffle-security_incidents" {
		t.Fatalf("expected category %q, got %q", "shuffle-security_incidents", parsed.Category)
	}
	if parsed.Data[0]["id"] != "inc-1" || parsed.Data[1]["id"] != "inc-2" {
		t.Fatalf("unexpected unwrapped data: %+v", parsed.Data)
	}
}

func TestFormatDatastoreListResponse_FiltersAndFieldsAndSkipFields(t *testing.T) {
	largeText := strings.Repeat("x", 1200)
	cacheReturn := CacheReturn{
		Success:  true,
		Amount:   2,
		Cursor:   "cursor-2",
		Category: "incidents",
		Keys: []CacheKeyData{
			{Key: "inc-1", Value: `{"id":"inc-1","status":"open","blob":"` + largeText + `"}`},
			{Key: "inc-2", Value: `{"id":"inc-2","status":"closed","blob":"small"}`},
		},
	}

	// Default skip_fields=true, filter status=open, select id,blob
	req := httptest.NewRequest("GET", "/api/v2/incidents?status=open&fields=id,blob", nil)
	body, err := formatDatastoreListResponse(req, cacheReturn)
	if err != nil {
		t.Fatalf("formatDatastoreListResponse failed: %v", err)
	}

	var parsed datastoreRedirectListResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if len(parsed.Data) != 1 || parsed.Amount != 1 {
		t.Fatalf("expected 1 filtered item, got %d", len(parsed.Data))
	}
	if parsed.Cursor != "cursor-2" {
		t.Fatalf("expected cursor-2, got %q", parsed.Cursor)
	}
	if _, hasStatus := parsed.Data[0]["status"]; hasStatus {
		t.Fatalf("expected status to be excluded by fields=id,blob")
	}
	if _, hasBlob := parsed.Data[0]["blob"]; hasBlob {
		t.Fatalf("expected large blob to be skipped when skip_fields is default true")
	}
	if _, hasSkipped := parsed.Data[0]["skipped_fields"]; !hasSkipped {
		t.Fatalf("expected skipped_fields metadata when large field is skipped")
	}

	// With skip_fields=false, large field is preserved
	reqNoSkip := httptest.NewRequest("GET", "/api/v2/incidents?status=open&skip_fields=false", nil)
	bodyNoSkip, err := formatDatastoreListResponse(reqNoSkip, cacheReturn)
	if err != nil {
		t.Fatalf("formatDatastoreListResponse failed: %v", err)
	}
	var parsedNoSkip datastoreRedirectListResponse
	if err := json.Unmarshal(bodyNoSkip, &parsedNoSkip); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}
	if parsedNoSkip.Data[0]["blob"] != largeText {
		t.Fatalf("expected large blob to be preserved with skip_fields=false")
	}
}

func TestFormatDatastoreListResponse_EmptyFilteredPagePreservesCursor(t *testing.T) {
	req := httptest.NewRequest("GET", "/api/v2/incidents?status=open", nil)
	cacheReturn := CacheReturn{
		Success:  true,
		Amount:   1,
		Cursor:   "cursor-next",
		Category: "incidents",
		Keys: []CacheKeyData{
			{Key: "inc-2", Value: `{"id":"inc-2","status":"closed"}`},
		},
	}

	body, err := formatDatastoreListResponse(req, cacheReturn)
	if err != nil {
		t.Fatalf("formatDatastoreListResponse failed: %v", err)
	}

	var parsed datastoreRedirectListResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("failed to unmarshal response: %v", err)
	}

	if parsed.Data == nil || len(parsed.Data) != 0 {
		t.Fatalf("expected non-nil empty data slice, got %+v", parsed.Data)
	}
	if parsed.Cursor != "cursor-next" {
		t.Fatalf("expected cursor-next to be preserved, got %q", parsed.Cursor)
	}
}
