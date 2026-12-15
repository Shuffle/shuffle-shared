package shuffle

import (
	"unicode/utf8"
	"bytes"
	"cloud.google.com/go/datastore"
	pb "cloud.google.com/go/datastore/apiv1/datastorepb"
	"cloud.google.com/go/storage"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"errors"
	"fmt"
	"github.com/frikky/kin-openapi/openapi3"
	cache "github.com/patrickmn/go-cache"
	uuid "github.com/satori/go.uuid"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"io"
	"io/ioutil"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- Consolidated from app_auth_test.go ----

const appAuthTestID = "00000000-0000-4000-8000-000000000111"
const appAuthPath = "/api/v1/apps/authentication"

func newAppAuthAPIFixture(t *testing.T) (*datastoreAPIFixture, AppAuthenticationStorage) {
	t.Helper()
	fixture := newDatastoreAPIFixture(t)
	project.Environment = "cloud"
	project.GceProject = "release-tests"
	t.Setenv("SHUFFLE_ENCRYPTION_MODIFIER", "release-tests-only")
	t.Setenv("SHUFFLE_ENCRYPTION_MODIFIER_ROLLOVER", "")
	app := WorkflowApp{ID: "0123456789abcdef0123456789abcdef", Name: "Release Auth App", AppVersion: "1.0.0",
		Actions: []WorkflowAppAction{{Name: "check"}}}
	for _, orgID := range []string{datastoreTestOrg, isolationOtherOrg} {
		org := Org{Id: orgID, ActiveApps: []string{app.ID}}
		if _, err := project.Dbclient.Put(context.Background(), datastore.NameKey("Organizations", orgID, nil), &org); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := project.Dbclient.Put(context.Background(), datastore.NameKey("workflowapp", app.ID, nil), &app); err != nil {
		t.Fatal(err)
	}
	cacheAppAuthUser(t, "admin")
	owner, err := json.Marshal(User{Id: "foreign-owner", Username: "owner@example.invalid", Role: "admin", ActiveOrg: OrgMini{Id: isolationOtherOrg}})
	if err != nil {
		t.Fatal(err)
	}
	if err := SetCache(context.Background(), workflowOwnerAPIKey+isolationOtherOrg, owner, 60); err != nil {
		t.Fatal(err)
	}
	return fixture, AppAuthenticationStorage{Id: appAuthTestID, Label: "release auth", App: app, Active: true, Type: "apikey",
		Fields: []AuthenticationStore{{Key: "api_key", Value: "synthetic-private-key"}, {Key: "url", Value: "https://api.example.invalid"}}}
}

func saveAppAuthAPI(t *testing.T, auth AppAuthenticationStorage) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(auth)
	if err != nil {
		t.Fatal(err)
	}
	return requestWorkflowAPI(AddAppAuthentication, http.MethodPut, appAuthPath, string(body))
}

func cacheAppAuthUser(t *testing.T, role string) {
	t.Helper()
	user := User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: role,
		ActiveOrg: OrgMini{Id: datastoreTestOrg}, Orgs: []string{datastoreTestOrg}, ApiKey: datastoreTestAPIKey}
	for key, value := range map[string]interface{}{datastoreTestAPIKey + datastoreTestOrg: user, "Users_" + datastoreTestAPIKey: []User{user}} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := SetCache(context.Background(), key, encoded, 60); err != nil {
			t.Fatal(err)
		}
	}
}

func listAppAuthAPI(t *testing.T, org string) []AppAuthenticationStorage {
	t.Helper()
	key := datastoreTestAPIKey
	if org == isolationOtherOrg {
		key = workflowOwnerAPIKey
	}
	request := httptest.NewRequest(http.MethodGet, appAuthPath, nil)
	request.Header.Set("Authorization", "Bearer "+key)
	request.Header.Set("Org-Id", org)
	response := httptest.NewRecorder()
	GetAppAuthentication(response, request)
	var body struct {
		Success bool                       `json:"success"`
		Data    []AppAuthenticationStorage `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || !body.Success {
		t.Fatalf("authentication list failed: HTTP %d", response.Code)
	}
	if strings.Contains(response.Body.String(), "synthetic-private-key") {
		t.Fatal("authentication list exposed the synthetic secret")
	}
	return body.Data
}

func appAuthActionFields(t *testing.T, id string) map[string]string {
	t.Helper()
	stored, err := GetAllWorkflowAppAuth(context.Background(), datastoreTestOrg)
	if err != nil {
		t.Fatal(err)
	}
	action, _ := GetAuthentication(context.Background(), WorkflowExecution{}, Action{AuthenticationId: id}, stored)
	fields := map[string]string{}
	for _, parameter := range action.Parameters {
		fields[parameter.Name] = parameter.Value
	}
	return fields
}

func TestAppAuthAPICreateMaskedListEditAndDelete(t *testing.T) {
	_, auth := newAppAuthAPIFixture(t)
	auth.OrgId = isolationOtherOrg
	created := saveAppAuthAPI(t, auth)
	if created.Code != http.StatusOK {
		t.Fatalf("authentication creation failed: HTTP %d, %s", created.Code, created.Body.String())
	}
	items := listAppAuthAPI(t, datastoreTestOrg)
	if len(items) != 1 || items[0].Id != auth.Id || items[0].OrgId != datastoreTestOrg || items[0].Label != auth.Label {
		t.Fatal("created authentication did not belong to the authenticated organization")
	}
	for _, field := range items[0].Fields {
		if field.Key == "url" && field.Value != "https://api.example.invalid" {
			t.Fatal("listing lost the allowed URL field")
		}
		if field.Key == "api_key" && field.Value != "Secret. Replaced during app execution!" {
			t.Fatal("listing did not mask the API key")
		}
	}
	edit := items[0]
	edit.Label = "renamed release auth"
	for i := range edit.Fields {
		if edit.Fields[i].Key == "url" {
			edit.Fields[i].Value = "https://updated.example.invalid"
		}
	}
	if response := saveAppAuthAPI(t, edit); response.Code != http.StatusOK {
		t.Fatalf("masked authentication edit failed: HTTP %d", response.Code)
	}
	items = listAppAuthAPI(t, datastoreTestOrg)
	if len(items) != 1 || items[0].Id != auth.Id || items[0].Label != edit.Label {
		t.Fatal("editing the authentication changed its identity or lost the label")
	}
	// Observe the same public auth-resolution boundary used to prepare an action.
	fields := appAuthActionFields(t, auth.Id)
	if fields["api_key"] != "synthetic-private-key" || fields["url"] != "https://updated.example.invalid" {
		t.Fatal("masked edit/rename changed the secret or lost the edited URL during action preparation")
	}
	deleted := requestWorkflowAPI(DeleteAppAuthentication, http.MethodDelete, appAuthPath+"/"+auth.Id, "")
	if deleted.Code != http.StatusOK || len(listAppAuthAPI(t, datastoreTestOrg)) != 0 {
		t.Fatalf("authentication remained listed after deletion: HTTP %d", deleted.Code)
	}
}

func TestAppAuthAPILabelOnlyEditPreservesCredentials(t *testing.T) {
	_, auth := newAppAuthAPIFixture(t)
	if response := saveAppAuthAPI(t, auth); response.Code != http.StatusOK {
		t.Fatalf("initial creation failed: HTTP %d", response.Code)
	}
	edit := listAppAuthAPI(t, datastoreTestOrg)[0]
	edit.Label = "label-only update"
	edit.Fields = nil
	if response := saveAppAuthAPI(t, edit); response.Code != http.StatusOK {
		t.Fatalf("label-only edit failed: HTTP %d", response.Code)
	}
	fields := appAuthActionFields(t, auth.Id)
	if fields["api_key"] != "synthetic-private-key" || fields["url"] != "https://api.example.invalid" {
		t.Fatal("label-only edit lost the existing credentials during action preparation")
	}
}

func TestAppAuthAPIForeignOrganizationCannotReadEditOrDelete(t *testing.T) {
	_, auth := newAppAuthAPIFixture(t)
	auth.OrgId = isolationOtherOrg
	if _, err := project.Dbclient.Put(context.Background(), datastore.NameKey("workflowappauth", auth.Id, nil), &auth); err != nil {
		t.Fatal(err)
	}
	if len(listAppAuthAPI(t, isolationOtherOrg)) != 1 || len(listAppAuthAPI(t, datastoreTestOrg)) != 0 {
		t.Fatal("authentication list was not isolated before mutation attempts")
	}
	auth.OrgId = datastoreTestOrg
	auth.Label = "forged foreign edit"
	edited := saveAppAuthAPI(t, auth)
	deleted := requestWorkflowAPI(DeleteAppAuthentication, http.MethodDelete, appAuthPath+"/"+auth.Id, "")
	for _, response := range []*httptest.ResponseRecorder{edited, deleted} {
		var body map[string]interface{}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if response.Code < 400 || response.Code >= 500 || body["success"] != false {
			t.Errorf("foreign authentication mutation was not rejected: HTTP %d", response.Code)
		}
	}
	items := listAppAuthAPI(t, isolationOtherOrg)
	if len(items) != 1 || items[0].Label != "release auth" || items[0].OrgId != isolationOtherOrg {
		t.Fatal("foreign-owner read-back changed after rejected mutation")
	}
}

func TestAppAuthAPIStorageLookupFailureCannotTransferForeignOwnership(t *testing.T) {
	fixture, auth := newAppAuthAPIFixture(t)
	auth.OrgId = isolationOtherOrg
	if _, err := project.Dbclient.Put(context.Background(), datastore.NameKey("workflowappauth", auth.Id, nil), &auth); err != nil {
		t.Fatal(err)
	}
	if len(listAppAuthAPI(t, isolationOtherOrg)) != 1 || len(listAppAuthAPI(t, datastoreTestOrg)) != 0 {
		t.Fatal("foreign authentication control failed before storage fault")
	}
	fixture.lookupErrKind = "workflowappauth"
	fixture.lookupErr = status.Error(codes.PermissionDenied, "synthetic authentication lookup rejected")
	auth.OrgId = datastoreTestOrg
	auth.Label = "attempted ownership transfer"
	response := saveAppAuthAPI(t, auth)
	if response.Code < 400 {
		t.Errorf("authentication lookup failure was treated as a new record: HTTP %d", response.Code)
	}
	fixture.lookupErr = nil
	// Refresh both lists after storage recovers, as the owner may have a cached list.
	DeleteCache(context.Background(), "workflowappauth_"+isolationOtherOrg)
	DeleteCache(context.Background(), "workflowappauth_"+datastoreTestOrg)
	ownerItems := listAppAuthAPI(t, isolationOtherOrg)
	callerItems := listAppAuthAPI(t, datastoreTestOrg)
	if len(ownerItems) != 1 || ownerItems[0].Id != auth.Id || ownerItems[0].Label != "release auth" || len(callerItems) != 0 {
		t.Fatal("storage lookup failure let the caller take the foreign authentication from its owner")
	}
}

func TestAppAuthAPIMissingAndInvalidCredentialsCannotReadOrMutate(t *testing.T) {
	_, auth := newAppAuthAPIFixture(t)
	if response := saveAppAuthAPI(t, auth); response.Code != http.StatusOK {
		t.Fatalf("initial creation failed: HTTP %d", response.Code)
	}
	auth.Label = "unauthorized edit"
	payload, err := json.Marshal(auth)
	if err != nil {
		t.Fatal(err)
	}
	for _, credential := range []string{"", "Bearer 00000000-0000-4000-8000-000000000112", "Basic invalid"} {
		for _, operation := range []struct {
			method, path string
			handler      http.HandlerFunc
		}{
			{http.MethodGet, appAuthPath, GetAppAuthentication},
			{http.MethodPut, appAuthPath, AddAppAuthentication},
			{http.MethodDelete, appAuthPath + "/" + auth.Id, DeleteAppAuthentication},
		} {
			t.Run(credential+"/"+operation.method, func(t *testing.T) {
				request := httptest.NewRequest(operation.method, operation.path, strings.NewReader(string(payload)))
				request.Header.Set("Authorization", credential)
				request.Header.Set("Org-Id", datastoreTestOrg)
				response := httptest.NewRecorder()
				operation.handler(response, request)
				var body map[string]interface{}
				if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || body["success"] != false {
					t.Errorf("unauthenticated %s was not denied: HTTP %d", operation.method, response.Code)
				}
				if strings.Contains(response.Body.String(), "synthetic-private-key") || strings.Contains(response.Body.String(), "api.example.invalid") {
					t.Error("unauthenticated response exposed credential fields")
				}
				items := listAppAuthAPI(t, datastoreTestOrg)
				if len(items) != 1 || items[0].Label != "release auth" {
					t.Fatal("unauthenticated request changed owner-visible authentication")
				}
			})
		}
	}
}

func TestAppAuthAPIReadOnlyUserCanReadButCannotCreateEditOrDelete(t *testing.T) {
	_, auth := newAppAuthAPIFixture(t)
	if response := saveAppAuthAPI(t, auth); response.Code != http.StatusOK {
		t.Fatalf("initial creation failed: HTTP %d", response.Code)
	}
	cacheAppAuthUser(t, "org-reader")
	if len(listAppAuthAPI(t, datastoreTestOrg)) != 1 {
		t.Fatal("read-only user lost authentication list access")
	}
	edit := auth
	edit.Label = "read-only edit"
	create := auth
	create.Id = "00000000-0000-4000-8000-000000000113"
	create.Label = "read-only create"
	for _, response := range []*httptest.ResponseRecorder{
		saveAppAuthAPI(t, edit), saveAppAuthAPI(t, create),
		requestWorkflowAPI(DeleteAppAuthentication, http.MethodDelete, appAuthPath+"/"+auth.Id, ""),
	} {
		var body map[string]interface{}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || body["success"] != false {
			t.Errorf("read-only mutation was not denied: HTTP %d", response.Code)
		}
	}
	cacheAppAuthUser(t, "admin")
	items := listAppAuthAPI(t, datastoreTestOrg)
	if len(items) != 1 || items[0].Label != auth.Label || items[0].Id != auth.Id {
		t.Fatal("read-only request changed owner-visible authentication")
	}
}

func TestAppAuthAPIForgedOrgHeaderCannotExposeForeignAuth(t *testing.T) {
	_, auth := newAppAuthAPIFixture(t)
	auth.OrgId = isolationOtherOrg
	if _, err := project.Dbclient.Put(context.Background(), datastore.NameKey("workflowappauth", auth.Id, nil), &auth); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, appAuthPath, nil)
	request.Header.Set("Authorization", "Bearer "+datastoreTestAPIKey)
	request.Header.Set("Org-Id", isolationOtherOrg)
	response := httptest.NewRecorder()
	GetAppAuthentication(response, request)
	var body map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || body["success"] != false {
		t.Errorf("forged organization header granted authentication access: HTTP %d", response.Code)
	}
	if strings.Contains(response.Body.String(), auth.Label) || strings.Contains(response.Body.String(), "api.example.invalid") {
		t.Fatal("forged organization header exposed foreign authentication fields")
	}
}

func TestAppAuthAPIFailedCreationCanBeRetried(t *testing.T) {
	fixture, auth := newAppAuthAPIFixture(t)
	fixture.rejectWritesToKind = "workflowappauth"
	response := saveAppAuthAPI(t, auth)
	var body map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code < 400 || body["success"] != false || len(listAppAuthAPI(t, datastoreTestOrg)) != 0 {
		t.Fatal("failed authentication creation was acknowledged or became visible")
	}
	fixture.rejectWritesToKind = ""
	if response := saveAppAuthAPI(t, auth); response.Code != http.StatusOK {
		t.Fatalf("creation retry failed after storage recovery: HTTP %d", response.Code)
	}
	if len(listAppAuthAPI(t, datastoreTestOrg)) != 1 || appAuthActionFields(t, auth.Id)["api_key"] != "synthetic-private-key" {
		t.Fatal("successful retry lost the authentication or its secret")
	}
}

func TestAppAuthAPIFailedEditPreservesCredentialsAndCanBeRetried(t *testing.T) {
	fixture, auth := newAppAuthAPIFixture(t)
	if response := saveAppAuthAPI(t, auth); response.Code != http.StatusOK {
		t.Fatalf("initial creation failed: HTTP %d", response.Code)
	}
	edit := listAppAuthAPI(t, datastoreTestOrg)[0]
	edit.Label = "retried edit"
	fixture.rejectWritesToKind = "workflowappauth"
	response := saveAppAuthAPI(t, edit)
	if response.Code < 400 {
		t.Errorf("rejected edit was acknowledged: HTTP %d", response.Code)
	}
	fixture.rejectWritesToKind = ""
	items := listAppAuthAPI(t, datastoreTestOrg)
	if len(items) != 1 || items[0].Label != auth.Label || appAuthActionFields(t, auth.Id)["api_key"] != "synthetic-private-key" {
		t.Fatal("failed edit changed the existing authentication")
	}
	if response := saveAppAuthAPI(t, edit); response.Code != http.StatusOK {
		t.Fatalf("edit retry failed after storage recovery: HTTP %d", response.Code)
	}
	items = listAppAuthAPI(t, datastoreTestOrg)
	if len(items) != 1 || items[0].Label != edit.Label || appAuthActionFields(t, auth.Id)["api_key"] != "synthetic-private-key" {
		t.Fatal("successful edit retry lost the label or existing secret")
	}
}

func TestAppAuthAPIFailedDeletionPreservesAuthAndCanBeRetried(t *testing.T) {
	for _, cacheEnabled := range []bool{false, true} {
		name := "without cache"
		if cacheEnabled {
			name = "with cache"
		}
		t.Run(name, func(t *testing.T) {
			fixture, auth := newAppAuthAPIFixture(t)
			project.CacheDb = cacheEnabled
			if response := saveAppAuthAPI(t, auth); response.Code != http.StatusOK {
				t.Fatalf("initial creation failed: HTTP %d", response.Code)
			}
			fixture.rejectDeletesToKind = "workflowappauth"
			response := requestWorkflowAPI(DeleteAppAuthentication, http.MethodDelete, appAuthPath+"/"+auth.Id, "")
			var body map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if response.Code < 400 || body["success"] != false {
				t.Errorf("rejected storage deletion was acknowledged: HTTP %d, success=%v", response.Code, body["success"])
			}
			if items := listAppAuthAPI(t, datastoreTestOrg); len(items) != 1 || items[0].Id != auth.Id {
				t.Fatal("failed deletion removed the authentication")
			}
			fixture.rejectDeletesToKind = ""
			response = requestWorkflowAPI(DeleteAppAuthentication, http.MethodDelete, appAuthPath+"/"+auth.Id, "")
			if response.Code != http.StatusOK || len(listAppAuthAPI(t, datastoreTestOrg)) != 0 {
				t.Fatal("deletion retry failed after storage recovery")
			}
		})
	}
}

func TestAppAuthAPIAuthorizedSuborgHeaderCanCreateEditReadAndDelete(t *testing.T) {
	_, auth := newAppAuthAPIFixture(t)
	user := User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: "admin", ApiKey: datastoreTestAPIKey,
		ActiveOrg: OrgMini{Id: datastoreTestOrg}, Orgs: []string{datastoreTestOrg, isolationOtherOrg}}
	encoded, err := json.Marshal([]User{user})
	if err != nil {
		t.Fatal(err)
	}
	if err := SetCache(context.Background(), "Users_"+datastoreTestAPIKey, encoded, 60); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []string{"create", "read", "edit", "read", "delete"} {
		method, path, handler := http.MethodGet, appAuthPath, GetAppAuthentication
		if operation == "create" || operation == "edit" {
			method, handler = http.MethodPut, AddAppAuthentication
			if operation == "edit" {
				auth.Label = "suborg edited auth"
			}
		} else if operation == "delete" {
			method, path, handler = http.MethodDelete, appAuthPath+"/"+auth.Id, DeleteAppAuthentication
		}
		payload, err := json.Marshal(auth)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(method, path, strings.NewReader(string(payload)))
		request.Header.Set("Authorization", "Bearer "+datastoreTestAPIKey)
		request.Header.Set("Org-Id", isolationOtherOrg)
		response := httptest.NewRecorder()
		handler(response, request)
		var body map[string]interface{}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if response.Code != http.StatusOK || body["success"] != true {
			t.Fatalf("authorized suborg %s failed: HTTP %d", operation, response.Code)
		}
		items := listAppAuthAPI(t, isolationOtherOrg)
		if operation == "delete" {
			if len(items) != 0 {
				t.Fatal("suborg deletion did not persist")
			}
			break
		}
		if len(items) != 1 || items[0].Id != auth.Id || items[0].Label != auth.Label || items[0].OrgId != isolationOtherOrg {
			t.Fatalf("suborg %s did not persist in the header-selected organization", operation)
		}
		if len(listAppAuthAPI(t, datastoreTestOrg)) != 0 {
			t.Fatal("suborg authentication leaked into the parent list")
		}
	}
}

func TestAppAuthAPIMaskedEditPreservesSecretAcrossEncryptionRotation(t *testing.T) {
	_, auth := newAppAuthAPIFixture(t)
	if response := saveAppAuthAPI(t, auth); response.Code != http.StatusOK {
		t.Fatalf("initial creation failed: HTTP %d", response.Code)
	}
	edit := listAppAuthAPI(t, datastoreTestOrg)[0]
	t.Setenv("SHUFFLE_ENCRYPTION_MODIFIER_ROLLOVER", "release-tests-new-key")
	edit.Label = "rotated and renamed auth"
	if response := saveAppAuthAPI(t, edit); response.Code != http.StatusOK {
		t.Fatalf("masked edit during rotation failed: HTTP %d", response.Code)
	}
	if appAuthActionFields(t, auth.Id)["api_key"] != "synthetic-private-key" {
		t.Fatal("encryption rotation lost the existing authentication secret")
	}
}

func TestAppAuthAPIMalformedSavesReturnJSONAndPreserveExistingAuth(t *testing.T) {
	_, auth := newAppAuthAPIFixture(t)
	if response := saveAppAuthAPI(t, auth); response.Code != http.StatusOK {
		t.Fatalf("initial creation failed: HTTP %d", response.Code)
	}
	for _, input := range []string{"", "null", "{} {}", `{"label":`, `{"fields":"invalid"}`, `{"app":[]}`} {
		t.Run(input, func(t *testing.T) {
			response := requestWorkflowAPI(AddAppAuthentication, http.MethodPut, appAuthPath, input)
			var body map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if response.Code < 400 || response.Code >= 500 || body["success"] != false {
				t.Errorf("malformed authentication save was not rejected: HTTP %d", response.Code)
			}
			items := listAppAuthAPI(t, datastoreTestOrg)
			if len(items) != 1 || items[0].Id != auth.Id || items[0].Label != auth.Label {
				t.Fatal("malformed request changed the existing authentication")
			}
		})
	}
}

// ---- Consolidated from datastore_test.go ----

const datastoreTestOrg = "00000000-0000-4000-8000-000000000001"
const datastoreTestAPIKey = "00000000-0000-4000-8000-000000000002"

// Only the external Datastore service is substituted; requests use the real API handler.
type datastoreAPIFixture struct {
	pb.UnimplementedDatastoreServer
	mu                      sync.Mutex
	entities                []*pb.Entity
	lookupErr               error
	lookupErrKind           string
	queryErr                error
	queryErrKind            string
	rejectWritesToKind      string
	rejectDeletesToKind     string
	orgCacheQueryCount      int
	orgCacheStartAfterCount int
}

func (f *datastoreAPIFixture) Lookup(_ context.Context, req *pb.LookupRequest) (*pb.LookupResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	response := &pb.LookupResponse{}
	for _, key := range req.Keys {
		if key.Path[0].Kind == f.lookupErrKind && f.lookupErr != nil {
			return nil, f.lookupErr
		}
		var found *pb.Entity
		for _, entity := range f.entities {
			if entity.Key.Path[0].Kind == key.Path[0].Kind && entity.Key.Path[0].GetName() == key.Path[0].GetName() {
				found = entity
				break
			}
		}
		if found == nil {
			response.Missing = append(response.Missing, &pb.EntityResult{Entity: &pb.Entity{Key: key}})
		} else {
			response.Found = append(response.Found, &pb.EntityResult{Entity: found})
		}
	}
	return response, nil
}

func (f *datastoreAPIFixture) RunQuery(_ context.Context, req *pb.RunQueryRequest) (*pb.RunQueryResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	query := req.GetQuery()
	if len(query.Kind) > 0 && query.Kind[0].Name == "org_cache" {
		f.orgCacheQueryCount++
		if len(query.StartCursor) > 0 {
			f.orgCacheStartAfterCount++
		}
	}
	if f.queryErr != nil && len(query.Kind) > 0 && query.Kind[0].Name == f.queryErrKind {
		return nil, f.queryErr
	}
	matched := []*pb.Entity{}
	for _, entity := range f.entities {
		if entity.Key.Path[0].Kind == query.Kind[0].Name && datastoreFilterMatches(entity, query.Filter) {
			matched = append(matched, entity)
		}
	}
	if len(query.Order) > 0 && query.Order[0].Property != nil && query.Order[0].Property.Name == "Edited" && query.Order[0].Direction == pb.PropertyOrder_DESCENDING {
		sort.SliceStable(matched, func(i, j int) bool {
			ei := matched[i].Properties["Edited"].GetIntegerValue()
			ej := matched[j].Properties["Edited"].GetIntegerValue()
			if ei != ej {
				return ei > ej
			}
			return matched[i].Key.Path[0].GetName() < matched[j].Key.Path[0].GetName()
		})
	}
	if len(query.StartCursor) > 0 {
		startKey := string(query.StartCursor)
		startIdx := 0
		for idx, entity := range matched {
			if entity.Key.Path[0].GetName() == startKey {
				startIdx = idx + 1
				break
			}
		}
		if startIdx <= len(matched) {
			matched = matched[startIdx:]
		}
	}
	if query.Limit != nil && query.Limit.Value > 0 && len(matched) > int(query.Limit.Value) {
		matched = matched[:int(query.Limit.Value)]
	}
	batch := &pb.QueryResultBatch{MoreResults: pb.QueryResultBatch_NO_MORE_RESULTS}
	var lastCursor []byte
	for _, entity := range matched {
		lastCursor = []byte(entity.Key.Path[0].GetName())
		batch.EntityResults = append(batch.EntityResults, &pb.EntityResult{
			Entity: entity,
			Cursor: lastCursor,
		})
	}
	if len(lastCursor) > 0 {
		batch.EndCursor = lastCursor
	}
	return &pb.RunQueryResponse{Batch: batch}, nil
}

func (f *datastoreAPIFixture) Commit(_ context.Context, req *pb.CommitRequest) (*pb.CommitResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	response := &pb.CommitResponse{}
	for _, mutation := range req.Mutations {
		if key := mutation.GetDelete(); key != nil {
			if key.Path[0].Kind == f.rejectDeletesToKind {
				return nil, status.Error(codes.PermissionDenied, "fixture datastore delete rejected")
			}
			for i, existing := range f.entities {
				if existing.Key.Path[0].Kind == key.Path[0].Kind && existing.Key.Path[0].GetName() == key.Path[0].GetName() {
					f.entities = append(f.entities[:i], f.entities[i+1:]...)
					break
				}
			}
			response.MutationResults = append(response.MutationResults, &pb.MutationResult{})
			continue
		}
		entity := mutation.GetUpsert()
		if entity == nil {
			return nil, status.Error(codes.Unimplemented, "fixture only supports upserts")
		}
		if f.rejectWritesToKind != "" && entity.Key.Path[0].Kind == f.rejectWritesToKind {
			return nil, status.Error(codes.PermissionDenied, "fixture datastore write rejected")
		}
		replaced := false
		for i, existing := range f.entities {
			if existing.Key.Path[0].Kind == entity.Key.Path[0].Kind && existing.Key.Path[0].GetName() == entity.Key.Path[0].GetName() {
				f.entities[i] = entity
				replaced = true
				break
			}
		}
		if !replaced {
			f.entities = append(f.entities, entity)
		}
		response.MutationResults = append(response.MutationResults, &pb.MutationResult{Key: entity.Key, Version: 1})
	}
	return response, nil
}

func datastoreFilterMatches(entity *pb.Entity, filter *pb.Filter) bool {
	if property := filter.GetPropertyFilter(); property != nil {
		return entity.Properties[property.Property.Name].GetStringValue() == property.Value.GetStringValue()
	}
	for _, child := range filter.GetCompositeFilter().GetFilters() {
		if !datastoreFilterMatches(entity, child) {
			return false
		}
	}
	return true
}

func datastoreEntity(kind, name string, fields map[string]string) *pb.Entity {
	entity := &pb.Entity{
		Key: &pb.Key{PartitionId: &pb.PartitionId{ProjectId: "release-tests"}, Path: []*pb.Key_PathElement{
			{Kind: kind, IdType: &pb.Key_PathElement_Name{Name: name}},
		}},
		Properties: map[string]*pb.Value{},
	}
	for field, value := range fields {
		entity.Properties[field] = &pb.Value{ValueType: &pb.Value_StringValue{StringValue: value}}
	}
	return entity
}

func newDatastoreAPIFixture(t *testing.T) *datastoreAPIFixture {
	t.Helper()
	t.Setenv("SHUFFLE_SWARM_CONFIG", "")
	t.Setenv("DATASTORE_EMULATOR_HOST", "")
	listener := bufconn.Listen(1024 * 1024)
	server := grpc.NewServer()
	fixture := &datastoreAPIFixture{lookupErrKind: "org_cache", entities: []*pb.Entity{
		datastoreEntity("Organizations", datastoreTestOrg, map[string]string{"id": datastoreTestOrg}),
	}}
	pb.RegisterDatastoreServer(server, fixture)
	go server.Serve(listener)
	t.Cleanup(server.Stop)
	t.Cleanup(func() { listener.Close() })
	conn, err := grpc.NewClient("passthrough:///release-tests", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
		return listener.Dial()
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	client, err := datastore.NewClient(context.Background(), "release-tests", option.WithGRPCConn(conn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	previousProject, previousCache, previousMemcached := project, requestCache, memcached
	t.Cleanup(func() { project, requestCache, memcached = previousProject, previousCache, previousMemcached })
	project = ShuffleStorage{Dbclient: *client, CacheDb: true}
	requestCache = cache.New(time.Minute, 0)
	memcached = ""
	user := User{Id: "release-test-user", Username: "scheduler@shuffler.io", ActiveOrg: OrgMini{Id: datastoreTestOrg, Role: "admin"}, Role: "admin"}
	data, err := json.Marshal(user)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetCache(context.Background(), datastoreTestAPIKey+datastoreTestOrg, data, 60); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func requestDatastoreKey(t *testing.T, key, category string) (int, map[string]interface{}) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"org_id": datastoreTestOrg, "key": key, "category": category})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+datastoreTestOrg+"/get_cache", strings.NewReader(string(body))).WithContext(ctx)
	request.Header.Set("Authorization", "Bearer "+datastoreTestAPIKey)
	request.Header.Set("Org-Id", datastoreTestOrg)
	response := httptest.NewRecorder()
	HandleGetCacheKey(response, request)
	var result map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return response.Code, result
}

func TestDistributedDatastoreKeyRefresh(t *testing.T) {
	newDatastoreAPIFixture(t)
	ctx := context.Background()
	const child = "00000000-0000-4000-8000-000000000099"
	key := CacheKeyData{OrgId: datastoreTestOrg, Key: "Customer Mapping / München", Value: "20", SuborgDistribution: []string{child}}
	if err := SetDatastoreKey(ctx, key); err != nil {
		t.Fatal(err)
	}
	readChild := func(want string) {
		t.Helper()
		got, err := GetDatastoreKey(ctx, child+"_"+key.Key, "default")
		if err != nil {
			t.Fatalf("child lookup: %v", err)
		}
		if got.Value != want {
			t.Fatalf("child lookup: got %q, want %q", got.Value, want)
		}
	}
	readChild("20")

	// The async revision writer deletes this entry as its last operation on the fixture.
	revisionKey := "datastore_category_revisions_" + datastoreTestOrg
	requestCache.SetDefault(revisionKey, true)
	body := fmt.Sprintf(`[{"key":%q,"value":"21"}]`, key.Key)
	resp := requestDatastoreAPI(HandleSetDatastoreKey, http.MethodPost, "/api/v1/orgs/"+datastoreTestOrg+"/datastore", body)
	if resp.Code != http.StatusOK {
		t.Fatalf("bulk update: HTTP %d: %s", resp.Code, resp.Body.String())
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, pending := requestCache.Get(revisionKey); !pending {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("bulk revision writer did not finish")
		}
	}
	readChild("21")

	key.Value = "22"
	if err := SetDatastoreKey(ctx, key); err != nil {
		t.Fatal(err)
	}
	readChild("22")

	body = fmt.Sprintf(`{"key":%q,"action":"suborg_distribute","selected_suborgs":[]}`, key.Key)
	resp = requestDatastoreAPI(HandleCacheConfig, http.MethodPost, "/api/v1/orgs/"+datastoreTestOrg+"/cache_config", body)
	if resp.Code != http.StatusOK {
		t.Fatalf("unshare: HTTP %d: %s", resp.Code, resp.Body.String())
	}
	if _, err := GetDatastoreKey(ctx, child+"_"+key.Key, "default"); err == nil {
		t.Fatal("child still resolves the unshared key")
	}
}

func TestDatastoreAPIMissingCategoryKey(t *testing.T) {
	newDatastoreAPIFixture(t)
	for attempt := 0; attempt < 2; attempt++ {
		status, result := requestDatastoreKey(t, "missing", "release_tests")
		if status != http.StatusBadRequest || result["success"] != false {
			t.Fatalf("missing key returned HTTP %d, body %#v", status, result)
		}
	}
}

func TestDatastoreAPIRejectsOldEmptyCacheRecord(t *testing.T) {
	newDatastoreAPIFixture(t)
	if err := SetCache(context.Background(), "org_cache_"+datastoreTestOrg+"_missing_release_tests", []byte(`{"key":"","value":""}`), 60); err != nil {
		t.Fatal(err)
	}
	status, result := requestDatastoreKey(t, "missing", "release_tests")
	if status != http.StatusBadRequest || result["success"] != false {
		t.Fatalf("empty cached record returned HTTP %d, body %#v", status, result)
	}
}

func TestDatastoreAPIMissingCategoryCannotReadDefaultCategory(t *testing.T) {
	fixture := newDatastoreAPIFixture(t)
	fixture.entities = append(fixture.entities, datastoreEntity("org_cache", datastoreTestOrg+"_shared", map[string]string{
		"OrgId": datastoreTestOrg, "Key": "shared", "category": "", "Value": "default-category-secret", "PublicAuthorization": "fixture-public",
	}))
	status, result := requestDatastoreKey(t, "shared", "release_tests")
	if status != http.StatusBadRequest || result["success"] != false || result["value"] != nil {
		t.Fatalf("missing category lookup did not fail cleanly: HTTP %d, body %#v", status, result)
	}
}

func TestDatastoreAPIDefaultCannotReadNamedCategory(t *testing.T) {
	fixture := newDatastoreAPIFixture(t)
	fixture.entities = append(fixture.entities, datastoreEntity("org_cache", datastoreTestOrg+"_shared_release_tests", map[string]string{
		"OrgId": datastoreTestOrg, "Key": "shared", "category": "release_tests", "Value": "named-category-secret", "PublicAuthorization": "fixture-public",
	}))
	status, result := requestDatastoreKey(t, "shared", "default")
	if status != http.StatusBadRequest || result["success"] != false || result["value"] != nil {
		t.Fatalf("default category returned another category's key: HTTP %d, body %#v", status, result)
	}
}

func TestDatastoreAPIRejectsOldCacheFromAnotherCategory(t *testing.T) {
	newDatastoreAPIFixture(t)
	if err := SetCache(context.Background(), "org_cache_"+datastoreTestOrg+"_shared", []byte(`{"key":"shared","category":"release_tests","value":"named-category-secret"}`), 60); err != nil {
		t.Fatal(err)
	}
	status, result := requestDatastoreKey(t, "shared", "default")
	if status != http.StatusBadRequest || result["success"] != false || result["value"] != nil {
		t.Fatalf("cached category mismatch returned HTTP %d, body %#v", status, result)
	}
}

func TestDatastoreAPICannotReturnRecordWithoutKey(t *testing.T) {
	fixture := newDatastoreAPIFixture(t)
	fixture.entities = append(fixture.entities, datastoreEntity("org_cache", datastoreTestOrg+"_broken_release_tests", map[string]string{
		"OrgId": datastoreTestOrg, "category": "release_tests", "Value": "orphan-value", "PublicAuthorization": "fixture-public",
	}))
	status, result := requestDatastoreKey(t, "broken", "release_tests")
	if status != http.StatusBadRequest || result["success"] != false || result["value"] != nil {
		t.Fatalf("record without key returned HTTP %d, body %#v", status, result)
	}
}

func TestDatastoreAPIRecoversEmptyValueFromOldEmptyCache(t *testing.T) {
	fixture := newDatastoreAPIFixture(t)
	fixture.entities = append(fixture.entities, datastoreEntity("org_cache", datastoreTestOrg+"_empty_release_tests", map[string]string{
		"OrgId": datastoreTestOrg, "Key": "empty", "category": "release_tests", "Value": "", "PublicAuthorization": "fixture-public",
	}))
	if err := SetCache(context.Background(), "org_cache_"+datastoreTestOrg+"_empty_release_tests", []byte(`{"key":"","value":"stale"}`), 60); err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		status, result := requestDatastoreKey(t, "empty", "release_tests")
		if status != http.StatusOK || result["success"] != true || result["key"] != "empty" || result["category"] != "release_tests" || result["value"] != "" {
			t.Fatalf("valid empty value returned HTTP %d, body %#v", status, result)
		}
	}
}

func TestDatastoreAPIPreservesLegacyCategoryLookups(t *testing.T) {
	for _, test := range []struct{ category, storedCategory, key, requestedKey string }{
		{"", "", "Shared Key", "shared_key"},
		{"default", "default", "shared", "shared"},
		{"Release Tests", "release_tests", "Shared Key", "shared_key"},
		{"shuffle-security_vulns", "shuffle-security_vulnerabilities", "shared", "shared"},
	} {
		t.Run(test.category, func(t *testing.T) {
			fixture := newDatastoreAPIFixture(t)
			name := "legacy-noncanonical-id"
			if test.storedCategory == "shuffle-security_vulnerabilities" {
				name = datastoreTestOrg + "_shared_shuffle-security_vulnerabilities"
			}
			fixture.entities = append(fixture.entities, datastoreEntity("org_cache", name, map[string]string{
				"OrgId": datastoreTestOrg, "Key": test.key, "category": test.storedCategory, "Value": "legacy-value", "PublicAuthorization": "fixture-public",
			}))
			status, result := requestDatastoreKey(t, test.requestedKey, test.category)
			if status != http.StatusOK || result["success"] != true || result["key"] != test.key || result["category"] != test.storedCategory || result["value"] != "legacy-value" {
				t.Fatalf("legacy key returned HTTP %d, body %#v", status, result)
			}
		})
	}
}

func TestDatastoreAPIStorageErrorDoesNotBecomeSuccess(t *testing.T) {
	fixture := newDatastoreAPIFixture(t)
	fixture.lookupErr = status.Error(codes.PermissionDenied, "fixture storage denied")
	for attempt := 0; attempt < 2; attempt++ {
		status, result := requestDatastoreKey(t, "missing", "release_tests")
		if status != http.StatusBadRequest || result["success"] != false || result["value"] != nil {
			t.Fatalf("storage error returned HTTP %d, body %#v", status, result)
		}
	}
}

// ---- Consolidated from encryption_test.go ----

func TestHandleKeyDecryptionRotationLegacyPlaintextAndTamperedCiphertext(t *testing.T) {
	const (
		passphrase = "org_created_label_field"
		primary    = "old-modifier"
		rollover   = "new-modifier"
	)

	t.Setenv("SHUFFLE_ENCRYPTION_MODIFIER", primary)
	t.Setenv("SHUFFLE_ENCRYPTION_MODIFIER_ROLLOVER", "")
	oldCiphertext, err := HandleKeyEncryption([]byte("old value"), passphrase)
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("SHUFFLE_ENCRYPTION_MODIFIER_ROLLOVER", rollover)
	newCiphertext, err := HandleKeyEncryption([]byte("new value"), passphrase)
	if err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		ciphertext []byte
		want       []byte
	}{
		{oldCiphertext, []byte("old value")},
		{newCiphertext, []byte("new value")},
	} {
		got, err := HandleKeyDecryption(test.ciphertext, passphrase)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, test.want) {
			t.Fatalf("got %q, want %q", got, test.want)
		}
	}

	// The helper intentionally preserves legacy non-encrypted values.
	for _, legacy := range []string{"plaintext", "short", "dGV4dA=="} {
		got, err := HandleKeyDecryption([]byte(legacy), passphrase)
		if err != nil || string(got) != legacy {
			t.Fatalf("legacy value compatibility changed: error=%v, got=%q", err, got)
		}
	}
	decoded, err := base64.StdEncoding.DecodeString(string(newCiphertext))
	if err != nil {
		t.Fatal(err)
	}
	decoded[len(decoded)-1] ^= 1
	if _, err := HandleKeyDecryption([]byte(base64.StdEncoding.EncodeToString(decoded)), passphrase); err == nil {
		t.Fatal("tampered authenticated ciphertext was accepted")
	}
	if _, err := HandleKeyDecryption(newCiphertext, "wrong-passphrase"); err == nil {
		t.Fatal("encrypted value was accepted with the wrong passphrase")
	}
}

// ---- Consolidated from environments_test.go ----

const environmentAPIPath = "/api/v1/environments"

func newEnvironmentAPIFixture(t *testing.T) (*datastoreAPIFixture, []Environment) {
	t.Helper()
	fixture := newDatastoreAPIFixture(t)
	project.Environment = "cloud"
	project.GceProject = "release-tests"
	for _, id := range []string{datastoreTestOrg, isolationOtherOrg} {
		org := Org{Id: id}
		org.SyncFeatures.MultiEnv.Limit = 20
		if _, err := project.Dbclient.Put(context.Background(), datastore.NameKey("Organizations", id, nil), &org); err != nil {
			t.Fatal(err)
		}
	}
	items := []Environment{
		{Id: "00000000-0000-4000-8000-000000000121", Name: "Cloud", Type: "cloud", OrgId: datastoreTestOrg, Default: true, Auth: "synthetic-cloud-auth"},
		{Id: "00000000-0000-4000-8000-000000000122", Name: "Release Relay", Type: "onprem", OrgId: datastoreTestOrg, Auth: "synthetic-relay-auth"},
		{Id: "00000000-0000-4000-8000-000000000123", Name: "Cloud", Type: "cloud", OrgId: isolationOtherOrg, Default: true, Auth: "synthetic-foreign-auth"},
	}
	for _, item := range items {
		if _, err := project.Dbclient.Put(context.Background(), datastore.NameKey("Environments", item.Id, nil), &item); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := json.Marshal(User{Id: "environment-owner", Username: "scheduler@shuffler.io", Role: "admin", ActiveOrg: OrgMini{Id: isolationOtherOrg}})
	if err != nil {
		t.Fatal(err)
	}
	if err := SetCache(context.Background(), workflowOwnerAPIKey+isolationOtherOrg, owner, 60); err != nil {
		t.Fatal(err)
	}
	return fixture, items[:2]
}

func listEnvironmentAPI(t *testing.T, org string) map[string]Environment {
	t.Helper()
	key := datastoreTestAPIKey
	if org == isolationOtherOrg {
		key = workflowOwnerAPIKey
	}
	request := httptest.NewRequest(http.MethodGet, environmentAPIPath, nil)
	request.Header.Set("Authorization", "Bearer "+key)
	request.Header.Set("Org-Id", org)
	response := httptest.NewRecorder()
	HandleGetEnvironments(response, request)
	var items []Environment
	if err := json.Unmarshal(response.Body.Bytes(), &items); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK {
		t.Fatalf("environment list failed: HTTP %d", response.Code)
	}
	result := map[string]Environment{}
	for _, item := range items {
		if item.Id == "" || item.OrgId != org {
			t.Fatal("environment list returned a missing identity or a foreign record")
		}
		if _, duplicate := result[item.Id]; duplicate {
			t.Fatal("environment list returned duplicate IDs")
		}
		result[item.Id] = item
	}
	return result
}

func saveEnvironmentAPI(t *testing.T, items []Environment) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	return requestWorkflowAPI(HandleSetEnvironments, http.MethodPut, environmentAPIPath, string(body))
}

func TestEnvironmentAPIReadRenameAndArchivePreserveIdentityAndAuth(t *testing.T) {
	_, items := newEnvironmentAPIFixture(t)
	if saved := listEnvironmentAPI(t, datastoreTestOrg); len(saved) != 2 || saved[items[1].Id].Name != "Release Relay" {
		t.Fatal("initial environment configuration was not readable")
	}
	items[1].Name = "Renamed Relay"
	items[1].Auth = "untrusted replacement token"
	response := saveEnvironmentAPI(t, items)
	if response.Code != http.StatusOK {
		t.Fatalf("environment rename failed: HTTP %d, %s", response.Code, response.Body.String())
	}
	saved := listEnvironmentAPI(t, datastoreTestOrg)
	if len(saved) != 2 || saved[items[1].Id].Name != "Renamed Relay" || saved[items[1].Id].Auth != "synthetic-relay-auth" {
		t.Fatal("rename changed the environment identity or execution authentication")
	}
	items[1].Archived = true
	response = saveEnvironmentAPI(t, items)
	saved = listEnvironmentAPI(t, datastoreTestOrg)
	if response.Code != http.StatusOK || !saved[items[1].Id].Archived || saved[items[0].Id].Archived || !saved[items[0].Id].Default {
		t.Fatal("archiving the relay changed the active default Cloud environment")
	}
}

func TestEnvironmentAPIFailedSavePreservesExistingConfiguration(t *testing.T) {
	fixture, items := newEnvironmentAPIFixture(t)
	if len(listEnvironmentAPI(t, datastoreTestOrg)) != 2 {
		t.Fatal("initial environment list control failed")
	}
	updated := append([]Environment(nil), items...)
	updated[1].Name = "relay after recovery"
	fixture.rejectWritesToKind = "Environments"
	response := saveEnvironmentAPI(t, updated)
	var body map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code < 400 || body["success"] != false {
		t.Errorf("failed storage write was acknowledged: HTTP %d", response.Code)
	}
	fixture.rejectWritesToKind = ""
	// Model a subsequent request on a replica without this process's cached list.
	DeleteCache(context.Background(), "Environments_"+datastoreTestOrg)
	saved := listEnvironmentAPI(t, datastoreTestOrg)
	if len(saved) != 2 || saved[items[0].Id].Auth != items[0].Auth || saved[items[1].Id].Name != items[1].Name || saved[items[1].Id].Auth != items[1].Auth {
		t.Error("rejected save destroyed the previously saved environments or their execution authentication")
	}
	response = saveEnvironmentAPI(t, updated)
	saved = listEnvironmentAPI(t, datastoreTestOrg)
	if response.Code != http.StatusOK || len(saved) != 2 || saved[items[1].Id].Name != updated[1].Name {
		t.Fatal("environment save could not be retried after storage recovery")
	}
	if saved[items[0].Id].Auth != items[0].Auth || saved[items[1].Id].Auth != items[1].Auth {
		t.Error("recovery changed the execution authentication of existing environments")
	}
}

func TestEnvironmentAPIForeignIDCannotTransferOwnershipOrOverwriteConfiguration(t *testing.T) {
	for _, forgedDistribution := range []bool{false, true} {
		name := "foreign ID"
		if forgedDistribution {
			name = "foreign ID with forged distribution"
		}
		t.Run(name, func(t *testing.T) {
			_, items := newEnvironmentAPIFixture(t)
			foreign := listEnvironmentAPI(t, isolationOtherOrg)
			if len(foreign) != 1 || len(listEnvironmentAPI(t, datastoreTestOrg)) != 2 {
				t.Fatal("initial organization-isolation control failed")
			}
			const foreignID = "00000000-0000-4000-8000-000000000123"
			injected := foreign[foreignID]
			injected.Name = "unauthorized environment change"
			injected.Auth = "untrusted execution authentication"
			if forgedDistribution {
				injected.SuborgDistribution = []string{datastoreTestOrg}
			}
			response := saveEnvironmentAPI(t, append(items, injected))
			var body map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if response.Code < 400 || body["success"] != false {
				t.Errorf("foreign environment ID was accepted for mutation: HTTP %d", response.Code)
			}
			DeleteCache(context.Background(), "Environments_"+isolationOtherOrg)
			DeleteCache(context.Background(), "Environments_"+datastoreTestOrg)
			ownerView := listEnvironmentAPI(t, isolationOtherOrg)
			if ownerView[foreignID].Name != "Cloud" || ownerView[foreignID].Auth != "synthetic-foreign-auth" || ownerView[foreignID].OrgId != isolationOtherOrg {
				t.Error("caller changed the foreign owner's environment identity, configuration, or execution auth")
			}
			if len(listEnvironmentAPI(t, datastoreTestOrg)) != 2 {
				t.Error("foreign environment appeared in the caller's own configuration")
			}
		})
	}
}

func TestEnvironmentAPIGetByIDOrNameStaysOrganizationScoped(t *testing.T) {
	_, items := newEnvironmentAPIFixture(t)
	for _, identity := range []string{items[1].Id, "release_relay"} {
		response := requestWorkflowAPI(HandleGetEnvironments, http.MethodGet, environmentAPIPath+"/"+identity, "")
		var env Environment
		if err := json.Unmarshal(response.Body.Bytes(), &env); err != nil {
			t.Fatal(err)
		}
		if response.Code != http.StatusOK || env.Id != items[1].Id || env.OrgId != datastoreTestOrg || env.Auth != "synthetic-relay-auth" {
			t.Fatalf("authorized environment lookup failed: HTTP %d", response.Code)
		}
	}
	for _, identity := range []string{"00000000-0000-4000-8000-000000000123", "missing-relay"} {
		response := requestWorkflowAPI(HandleGetEnvironments, http.MethodGet, environmentAPIPath+"/"+identity, "")
		var body map[string]interface{}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if response.Code < 400 || response.Code >= 500 || body["success"] != false || strings.Contains(response.Body.String(), "synthetic-foreign-auth") {
			t.Fatalf("foreign/missing environment lookup was not safely rejected: HTTP %d", response.Code)
		}
	}
}

func TestEnvironmentAPINonAdminCanReadButCannotSave(t *testing.T) {
	for _, role := range []string{"org-reader", "user"} {
		t.Run(role, func(t *testing.T) {
			_, items := newEnvironmentAPIFixture(t)
			user, err := json.Marshal(User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: role, ActiveOrg: OrgMini{Id: datastoreTestOrg}})
			if err != nil {
				t.Fatal(err)
			}
			if err := SetCache(context.Background(), datastoreTestAPIKey+datastoreTestOrg, user, 60); err != nil {
				t.Fatal(err)
			}
			if len(listEnvironmentAPI(t, datastoreTestOrg)) != 2 {
				t.Fatal("non-admin user lost environment read access")
			}
			items[1].Name = "non-admin mutation"
			response := saveEnvironmentAPI(t, items)
			var body map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || body["success"] != false {
				t.Errorf("non-admin environment save was not denied: HTTP %d", response.Code)
			}
			if listEnvironmentAPI(t, datastoreTestOrg)[items[1].Id].Name != "Release Relay" {
				t.Fatal("denied save changed the existing environment")
			}
		})
	}
}

func TestEnvironmentAPIMissingAndInvalidCredentialsCannotReadOrSave(t *testing.T) {
	_, items := newEnvironmentAPIFixture(t)
	items[1].Name = "unauthorized mutation"
	payload, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	for _, credential := range []string{"", "Bearer 00000000-0000-4000-8000-000000000129", "Basic invalid"} {
		for _, method := range []string{http.MethodGet, http.MethodPut} {
			t.Run(credential+"/"+method, func(t *testing.T) {
				request := httptest.NewRequest(method, environmentAPIPath, strings.NewReader(string(payload)))
				request.Header.Set("Authorization", credential)
				request.Header.Set("Org-Id", datastoreTestOrg)
				response := httptest.NewRecorder()
				if method == http.MethodGet {
					HandleGetEnvironments(response, request)
				} else {
					HandleSetEnvironments(response, request)
				}
				var body map[string]interface{}
				if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || body["success"] != false {
					t.Errorf("unauthenticated environment request was not denied: HTTP %d", response.Code)
				}
				if strings.Contains(response.Body.String(), "synthetic-") {
					t.Error("unauthenticated environment request exposed execution authentication")
				}
				if listEnvironmentAPI(t, datastoreTestOrg)[items[1].Id].Name != "Release Relay" {
					t.Fatal("unauthenticated save changed the environment")
				}
			})
		}
	}
}

func TestEnvironmentAPIMalformedSavePreservesConfiguration(t *testing.T) {
	_, items := newEnvironmentAPIFixture(t)
	for _, input := range []string{"", "null", "[]", "{}", "[", `[{"archived":"invalid"}]`, `[{"default":true}] {}`} {
		t.Run(input, func(t *testing.T) {
			response := requestWorkflowAPI(HandleSetEnvironments, http.MethodPut, environmentAPIPath, input)
			var body map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if response.Code < 400 || response.Code >= 500 || body["success"] != false {
				t.Errorf("malformed environment save was not rejected: HTTP %d", response.Code)
			}
			saved := listEnvironmentAPI(t, datastoreTestOrg)
			if len(saved) != 2 || saved[items[0].Id].Auth != items[0].Auth || saved[items[1].Id].Name != "Release Relay" {
				t.Fatal("malformed save changed existing configuration")
			}
		})
	}
}

func TestEnvironmentAPIUnsafeArchiveRequestsLeaveConfigurationUnchanged(t *testing.T) {
	for _, kind := range []string{"cloud", "default relay", "all archived"} {
		t.Run(kind, func(t *testing.T) {
			_, items := newEnvironmentAPIFixture(t)
			if kind == "cloud" {
				items[0].Archived = true
			} else if kind == "default relay" {
				items[0].Default = false
				items[1].Default, items[1].Archived = true, true
			} else {
				for i := range items {
					items[i].Type, items[i].Default, items[i].Archived = "onprem", false, true
				}
			}
			response := saveEnvironmentAPI(t, items)
			var body map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if response.Code < 400 || response.Code >= 500 || body["success"] != false {
				t.Errorf("unsafe archive request was not rejected: HTTP %d", response.Code)
			}
			saved := listEnvironmentAPI(t, datastoreTestOrg)
			if len(saved) != 2 || saved[items[0].Id].Archived || !saved[items[0].Id].Default || saved[items[1].Id].Archived {
				t.Fatal("rejected archive request changed active/default configuration")
			}
		})
	}
}

func TestEnvironmentAPICloudArchiveProtectionUsesStoredType(t *testing.T) {
	_, items := newEnvironmentAPIFixture(t)
	items[0].Type, items[0].Default, items[0].Archived = "onprem", false, true
	items[1].Default = true
	response := saveEnvironmentAPI(t, items)
	var body map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code < 400 || body["success"] != false {
		t.Errorf("changing submitted type bypassed cloud archive protection: HTTP %d", response.Code)
	}
	saved := listEnvironmentAPI(t, datastoreTestOrg)
	if saved[items[0].Id].Archived || !saved[items[0].Id].Default || saved[items[1].Id].Default {
		t.Fatal("forged type changed the protected Cloud environment's active/default state")
	}
}

func TestEnvironmentAPIOrgHeaderRequiresMembershipAndAllowsAuthorizedSuborgSave(t *testing.T) {
	for _, authorized := range []bool{false, true} {
		name := "forged header"
		if authorized {
			name = "authorized suborg header"
		}
		t.Run(name, func(t *testing.T) {
			_, own := newEnvironmentAPIFixture(t)
			orgs := []string{datastoreTestOrg}
			if authorized {
				orgs = append(orgs, isolationOtherOrg)
			}
			user := User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: "admin", ApiKey: datastoreTestAPIKey,
				ActiveOrg: OrgMini{Id: datastoreTestOrg}, Orgs: orgs}
			encoded, err := json.Marshal([]User{user})
			if err != nil {
				t.Fatal(err)
			}
			if err := SetCache(context.Background(), "Users_"+datastoreTestAPIKey, encoded, 60); err != nil {
				t.Fatal(err)
			}
			foreign := listEnvironmentAPI(t, isolationOtherOrg)
			items := []Environment{foreign["00000000-0000-4000-8000-000000000123"],
				{Id: "00000000-0000-4000-8000-000000000124", Name: "Suborg Relay", Type: "onprem", OrgId: datastoreTestOrg}}
			payload, err := json.Marshal(items)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPut, environmentAPIPath, strings.NewReader(string(payload)))
			request.Header.Set("Authorization", "Bearer "+datastoreTestAPIKey)
			request.Header.Set("Org-Id", isolationOtherOrg)
			response := httptest.NewRecorder()
			HandleSetEnvironments(response, request)
			var body map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			saved := listEnvironmentAPI(t, isolationOtherOrg)
			if authorized {
				if response.Code != http.StatusOK || body["success"] != true || len(saved) != 2 || saved[items[1].Id].OrgId != isolationOtherOrg || saved[items[1].Id].Name != "Suborg Relay" {
					t.Fatal("authorized suborg header did not scope the save to the selected organization")
				}
			} else if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || body["success"] != false || len(saved) != 1 {
				t.Fatal("forged suborg header changed another organization's configuration")
			}
			if savedOwn := listEnvironmentAPI(t, datastoreTestOrg); len(savedOwn) != 2 || savedOwn[own[1].Id].Name != own[1].Name {
				t.Fatal("suborg request changed the caller's original organization")
			}
		})
	}
}

// ---- Consolidated from executions_test.go ----

const executionTestID = "00000000-0000-4000-8000-000000000091"
const executionTestToken = "00000000-0000-4000-8000-000000000092"

func newExecutionAPIFixture(t *testing.T) (*datastoreAPIFixture, WorkflowExecution) {
	t.Helper()
	fixture := newDatastoreAPIFixture(t)
	fixture.entities = append(fixture.entities, datastoreEntity("Organizations", isolationOtherOrg, map[string]string{"id": isolationOtherOrg}))
	project.GceProject = "release-tests"
	project.Environment = "onprem"
	previous := standalone
	standalone = false
	t.Setenv("STANDALONE", "false")
	t.Cleanup(func() { standalone = previous })
	first := Action{ID: "00000000-0000-4000-8000-000000000093", Name: "repeat_back_to_me", AppName: "Shuffle Tools", Label: "completed"}
	second := Action{ID: "00000000-0000-4000-8000-000000000094", Name: "repeat_back_to_me", AppName: "Shuffle Tools", Label: "running"}
	execution := WorkflowExecution{
		ExecutionId: executionTestID, Authorization: executionTestToken, WorkflowId: workflowTestID,
		ExecutionOrg: datastoreTestOrg, OrgId: datastoreTestOrg, Status: "EXECUTING", Start: first.ID, StartedAt: time.Now().Unix(),
		Workflow: Workflow{ID: workflowTestID, Owner: "release-test-user", OrgId: datastoreTestOrg, Actions: []Action{first, second}},
		Results: []ActionResult{
			{Action: first, ExecutionId: executionTestID, Status: "SUCCESS", Result: "completed output", StartedAt: 1000, CompletedAt: 2000},
			{Action: second, ExecutionId: executionTestID, Status: "EXECUTING", Result: "in progress", StartedAt: 2000},
		},
	}
	return fixture, execution
}

func seedExecutionAPI(t *testing.T, execution WorkflowExecution) {
	t.Helper()
	ctx := context.Background()
	for _, item := range []struct {
		kind, id string
		value    interface{}
	}{
		{"workflow", execution.Workflow.ID, &execution.Workflow},
		{"workflowexecution", execution.ExecutionId, &execution},
	} {
		if _, err := project.Dbclient.Put(ctx, datastore.NameKey(item.kind, item.id, nil), item.value); err != nil {
			t.Fatal(err)
		}
	}
	// A completed validation snapshot keeps unrelated background validation outside this fixture.
	for key, value := range map[string]interface{}{
		"workflowexecution_" + execution.ExecutionId: execution,
		"validation_" + execution.ExecutionId:        TypeValidation{ExecutionId: execution.ExecutionId, ValidationRan: true},
	} {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := SetCache(ctx, key, data, 60); err != nil {
			t.Fatal(err)
		}
	}
}

func TestExecutionAPIAbortStopsWaitingActions(t *testing.T) {
	_, execution := newExecutionAPIFixture(t)
	execution.Results[1].Status = "WAITING"
	seedExecutionAPI(t, execution)
	response := requestWorkflowAPI(AbortExecution, http.MethodPost, "/api/v1/workflows/"+workflowTestID+"/executions/"+executionTestID+"/abort", "")
	items := executionHistory(t)
	if response.Code != http.StatusOK || len(items) != 1 || items[0].Status != "ABORTED" {
		t.Fatalf("waiting execution was not aborted: HTTP %d, %+v", response.Code, items)
	}
	for _, result := range items[0].Results {
		if result.Status == "WAITING" || result.Status == "EXECUTING" {
			t.Fatalf("terminal execution still contains active work: %+v", result)
		}
	}
}

func TestExecutionAPIAbortCanRetryAfterPersistenceFailure(t *testing.T) {
	fixture, execution := newExecutionAPIFixture(t)
	seedExecutionAPI(t, execution)
	fixture.rejectWritesToKind = "workflowexecution"
	path := "/api/v1/workflows/" + workflowTestID + "/executions/" + executionTestID + "/abort"
	rejected := requestWorkflowAPI(AbortExecution, http.MethodPost, path, "")
	var result map[string]interface{}
	if err := json.Unmarshal(rejected.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if rejected.Code == http.StatusOK || result["success"] != false {
		t.Fatalf("rejected abort write was acknowledged: HTTP %d, %s", rejected.Code, rejected.Body.String())
	}
	items := executionHistory(t)
	if len(items) != 1 || items[0].Status != "EXECUTING" {
		t.Fatalf("failed write changed persisted execution: %+v", items)
	}
	fixture.rejectWritesToKind = ""
	retried := requestWorkflowAPI(AbortExecution, http.MethodPost, path, "")
	items = executionHistory(t)
	if retried.Code != http.StatusOK {
		t.Errorf("abort retry was rejected after recovery: HTTP %d, %s", retried.Code, retried.Body.String())
	}
	if len(items) != 1 {
		t.Fatalf("abort retry lost execution history: %d records", len(items))
	}
	if items[0].Status != "ABORTED" {
		t.Fatalf("abort retry did not persist after recovery: status %q", items[0].Status)
	}
}

func TestExecutionAPIReadOnlyOwnerCannotAbort(t *testing.T) {
	_, execution := newExecutionAPIFixture(t)
	seedExecutionAPI(t, execution)
	user, err := json.Marshal(User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: "org-reader", ActiveOrg: OrgMini{Id: datastoreTestOrg}})
	if err != nil {
		t.Fatal(err)
	}
	if err := SetCache(context.Background(), datastoreTestAPIKey+datastoreTestOrg, user, 60); err != nil {
		t.Fatal(err)
	}
	response := requestWorkflowAPI(AbortExecution, http.MethodPost, "/api/v1/workflows/"+workflowTestID+"/executions/"+executionTestID+"/abort", "")
	if response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden {
		t.Errorf("read-only owner was allowed to abort: HTTP %d", response.Code)
	}
	items := executionHistory(t)
	if len(items) != 1 || items[0].Status != "EXECUTING" {
		t.Fatal("read-only abort changed persisted execution state")
	}
}

func TestExecutionAPIUntrustedAbortCannotChangeStateOrRevealResults(t *testing.T) {
	for _, credential := range []string{"", "Bearer 00000000-0000-4000-8000-000000000095", "Basic " + executionTestToken} {
		t.Run(credential, func(t *testing.T) {
			_, execution := newExecutionAPIFixture(t)
			seedExecutionAPI(t, execution)
			request := httptest.NewRequest(http.MethodPost, "/api/v1/workflows/"+workflowTestID+"/executions/"+executionTestID+"/abort", nil)
			request.Header.Set("Authorization", credential)
			request.Header.Set("Org-Id", datastoreTestOrg)
			response := httptest.NewRecorder()
			AbortExecution(response, request)
			var result map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || result["success"] != false {
				t.Fatalf("unauthorized abort was not denied: HTTP %d, %s", response.Code, response.Body.String())
			}
			if strings.Contains(response.Body.String(), "completed output") || strings.Contains(response.Body.String(), executionTestToken) {
				t.Fatal("denied abort exposed private execution data")
			}
			items := executionHistory(t)
			if len(items) != 1 || items[0].Status != "EXECUTING" || items[0].Results[0].Result != "completed output" {
				t.Fatal("unauthorized abort changed persisted work")
			}
		})
	}
}

func TestExecutionAPIExecutionTokenCanAbortWithoutAUserSession(t *testing.T) {
	_, execution := newExecutionAPIFixture(t)
	seedExecutionAPI(t, execution)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/workflows/"+workflowTestID+"/executions/"+executionTestID+"/abort", nil)
	request.Header.Set("Authorization", "Bearer "+executionTestToken)
	request.Header.Set("Org-Id", datastoreTestOrg)
	response := httptest.NewRecorder()
	AbortExecution(response, request)
	items := executionHistory(t)
	if response.Code != http.StatusOK || len(items) != 1 || items[0].Status != "ABORTED" {
		t.Fatalf("valid execution token did not abort: HTTP %d", response.Code)
	}
}

func TestExecutionAPIAbortDoesNotChangeAlreadyTerminalRuns(t *testing.T) {
	for _, status := range []string{"FINISHED", "ABORTED", "FAILURE"} {
		t.Run(status, func(t *testing.T) {
			_, execution := newExecutionAPIFixture(t)
			execution.Status = status
			execution.CompletedAt = execution.StartedAt + 1
			execution.Results[1].Status = "SUCCESS"
			execution.Results[1].Result = "final output"
			seedExecutionAPI(t, execution)
			response := requestWorkflowAPI(AbortExecution, http.MethodPost, "/api/v1/workflows/"+workflowTestID+"/executions/"+executionTestID+"/abort", "")
			var result map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if response.Code == http.StatusOK || result["success"] != false {
				t.Fatalf("terminal abort was acknowledged as a new mutation: HTTP %d", response.Code)
			}
			items := executionHistory(t)
			if len(items) != 1 || items[0].Status != status || items[0].CompletedAt != execution.CompletedAt || len(items[0].Results) != 2 || items[0].Results[1].Result != "final output" {
				t.Fatal("abort changed an already terminal run")
			}
		})
	}
}

func TestExecutionAPIAbortBeforeFirstResultRecordsTheTimeoutReason(t *testing.T) {
	_, execution := newExecutionAPIFixture(t)
	execution.Results = nil
	seedExecutionAPI(t, execution)
	reason := "release timeout: \"waiting for first action\"\nretry required"
	response := requestWorkflowAPI(AbortExecution, http.MethodPost, "/api/v1/workflows/"+workflowTestID+"/executions/"+executionTestID+"/abort?reason="+url.QueryEscape(reason), "")
	items := executionHistory(t)
	if response.Code != http.StatusOK || len(items) != 1 || items[0].Status != "ABORTED" || len(items[0].Results) != 1 {
		t.Fatalf("abort did not record initial failure: HTTP %d", response.Code)
	}
	result := items[0].Results[0]
	var failure SubflowData
	if err := json.Unmarshal([]byte(result.Result), &failure); err != nil {
		t.Fatal(err)
	}
	if result.Action.ID != execution.Start || result.Status != "FAILURE" || failure.Success || failure.Result != reason {
		t.Fatalf("timeout reason was lost or malformed: status=%q, reason=%q", result.Status, failure.Result)
	}
}

func TestExecutionAPIHistoryAndAbortRemainOrganizationScoped(t *testing.T) {
	for _, operation := range []struct {
		name, method, path string
		handler            http.HandlerFunc
	}{
		{"history", http.MethodGet, "/api/v1/workflows/" + workflowTestID + "/executions", GetWorkflowExecutions},
		{"abort", http.MethodPost, "/api/v1/workflows/" + workflowTestID + "/executions/" + executionTestID + "/abort", AbortExecution},
	} {
		t.Run(operation.name, func(t *testing.T) {
			_, execution := newExecutionAPIFixture(t)
			execution.Workflow.Owner = "another-user"
			execution.Workflow.OrgId = isolationOtherOrg
			execution.OrgId = isolationOtherOrg
			execution.ExecutionOrg = isolationOtherOrg
			seedExecutionAPI(t, execution)
			response := requestWorkflowAPI(operation.handler, operation.method, operation.path, "")
			var result map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || result["success"] != false || strings.Contains(response.Body.String(), "completed output") {
				t.Fatalf("foreign execution access was not denied: HTTP %d, %s", response.Code, response.Body.String())
			}
			user, err := json.Marshal(User{Id: "another-user", Username: "scheduler@shuffler.io", Role: "admin", ActiveOrg: OrgMini{Id: isolationOtherOrg}, Orgs: []string{isolationOtherOrg}})
			if err != nil {
				t.Fatal(err)
			}
			if err := SetCache(context.Background(), datastoreTestAPIKey+isolationOtherOrg, user, 60); err != nil {
				t.Fatal(err)
			}
			ownerView := notificationRequest(GetWorkflowExecutions, http.MethodGet, "/api/v1/workflows/"+workflowTestID+"/executions", "", isolationOtherOrg)
			var items []WorkflowExecution
			if err := json.Unmarshal(ownerView.Body.Bytes(), &items); err != nil {
				t.Fatal(err)
			}
			if ownerView.Code != http.StatusOK || len(items) != 1 || items[0].Status != "EXECUTING" || items[0].Results[0].Result != "completed output" {
				t.Fatal("foreign owner's execution was changed or inaccessible after denied access")
			}
		})
	}
}

func TestExecutionAPIAuthorizedSuborgHeaderCanAbortAndReadHistory(t *testing.T) {
	_, execution := newExecutionAPIFixture(t)
	execution.Workflow.Owner = "another-user"
	execution.Workflow.OrgId = isolationOtherOrg
	execution.OrgId = isolationOtherOrg
	execution.ExecutionOrg = isolationOtherOrg
	seedExecutionAPI(t, execution)
	user, err := json.Marshal(User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: "admin", ActiveOrg: OrgMini{Id: isolationOtherOrg}, Orgs: []string{datastoreTestOrg, isolationOtherOrg}})
	if err != nil {
		t.Fatal(err)
	}
	if err := SetCache(context.Background(), datastoreTestAPIKey+isolationOtherOrg, user, 60); err != nil {
		t.Fatal(err)
	}
	abort := notificationRequest(AbortExecution, http.MethodPost, "/api/v1/workflows/"+workflowTestID+"/executions/"+executionTestID+"/abort", "", isolationOtherOrg)
	history := notificationRequest(GetWorkflowExecutions, http.MethodGet, "/api/v1/workflows/"+workflowTestID+"/executions", "", isolationOtherOrg)
	var items []WorkflowExecution
	if err := json.Unmarshal(history.Body.Bytes(), &items); err != nil {
		t.Fatal(err)
	}
	if abort.Code != http.StatusOK || history.Code != http.StatusOK || len(items) != 1 || items[0].ExecutionOrg != isolationOtherOrg || items[0].Status != "ABORTED" {
		t.Fatalf("authorized suborg lifecycle failed: abort HTTP %d, history HTTP %d", abort.Code, history.Code)
	}
}

type executionBackendTransport func(*http.Request) (*http.Response, error)

func (transport executionBackendTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func TestExecutionAPIBulkRerunCountsOnlyBackendAcknowledgedRuns(t *testing.T) {
	for _, backend := range []struct {
		name   string
		status int
		body   string
		ok     bool
	}{
		{"accepted", http.StatusOK, `{"success":true}`, true},
		{"unavailable", http.StatusServiceUnavailable, `{"success":false}`, false},
		{"rejected", http.StatusOK, `{"success":false}`, false},
		{"malformed", http.StatusOK, `not JSON`, false},
	} {
		t.Run(backend.name, func(t *testing.T) {
			_, execution := newExecutionAPIFixture(t)
			project.Environment = "cloud"
			t.Setenv("SHUFFLE_CLOUDRUN_URL", "https://execution-backend.test")
			t.Setenv("SHUFFLE_DISABLE_RERUN_AND_ABORT", "false")
			execution.StartedAt = time.Now().Add(-10 * time.Minute).Unix()
			for i := range execution.Workflow.Actions {
				execution.Workflow.Actions[i].Environment = "cloud"
			}
			seedExecutionAPI(t, execution)
			environment := Environment{Id: "00000000-0000-4000-8000-000000000096", Name: "cloud", OrgId: datastoreTestOrg, Type: "cloud"}
			if _, err := project.Dbclient.Put(context.Background(), datastore.NameKey("Environments", environment.Id, nil), &environment); err != nil {
				t.Fatal(err)
			}
			workflows, err := json.Marshal([]Workflow{execution.Workflow})
			if err != nil {
				t.Fatal(err)
			}
			if err := SetCache(context.Background(), datastoreTestOrg+"_workflows", workflows, 60); err != nil {
				t.Fatal(err)
			}
			previous := http.DefaultTransport
			t.Cleanup(func() { http.DefaultTransport = previous })
			calls := 0
			http.DefaultTransport = executionBackendTransport(func(request *http.Request) (*http.Response, error) {
				calls++
				if request.URL.Host != "execution-backend.test" || request.Method != http.MethodPost || request.URL.Path != "/api/v1/workflows/"+workflowTestID+"/executions/"+executionTestID+"/rerun" || request.Header.Get("Authorization") != "Bearer "+executionTestToken {
					t.Errorf("unexpected rerun request: %s %s", request.Method, request.URL.Redacted())
				}
				return &http.Response{StatusCode: backend.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(backend.body)), Request: request}, nil
			})
			response := requestWorkflowAPI(HandleRerunExecutions, http.MethodPost, "/api/v1/environments/cloud/rerun", "")
			if calls != 1 {
				t.Fatalf("expected one resume request, got %d", calls)
			}
			var result map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if backend.ok {
				if response.Code != http.StatusOK || result["success"] != true || result["reason"] != "Successfully RERAN 1 executions" {
					t.Fatalf("accepted rerun was not counted: HTTP %d, %s", response.Code, response.Body.String())
				}
			} else if response.Code == http.StatusOK && result["success"] == true && result["reason"] != "Successfully RERAN 0 executions" {
				t.Fatalf("unacknowledged rerun was counted as successful: HTTP %d, %s", response.Code, response.Body.String())
			}
		})
	}
}

func executionHistory(t *testing.T) []WorkflowExecution {
	t.Helper()
	response := requestWorkflowAPI(GetWorkflowExecutions, http.MethodGet, "/api/v1/workflows/"+workflowTestID+"/executions", "")
	var executions []WorkflowExecution
	if err := json.Unmarshal(response.Body.Bytes(), &executions); err != nil {
		t.Fatalf("invalid execution history: HTTP %d, %s", response.Code, response.Body.String())
	}
	if response.Code != http.StatusOK {
		t.Fatalf("execution history failed: HTTP %d", response.Code)
	}
	return executions
}

func TestExecutionAPIAbortPersistsTerminalStateAndPreservesCompletedResults(t *testing.T) {
	_, execution := newExecutionAPIFixture(t)
	seedExecutionAPI(t, execution)
	path := "/api/v1/workflows/" + workflowTestID + "/executions/" + executionTestID + "/abort"
	response := requestWorkflowAPI(AbortExecution, http.MethodPost, path, "")
	if response.Code != http.StatusOK {
		t.Fatalf("abort failed: HTTP %d, %s", response.Code, response.Body.String())
	}
	items := executionHistory(t)
	if len(items) != 1 || items[0].ExecutionId != executionTestID || items[0].Status != "ABORTED" || items[0].CompletedAt < execution.StartedAt || len(items[0].Results) != 2 {
		t.Fatalf("abort did not persist a terminal execution: %+v", items)
	}
	for _, result := range items[0].Results {
		if result.Action.ID == execution.Results[0].Action.ID && (result.Status != "SUCCESS" || result.Result != "completed output") {
			t.Errorf("abort overwrote completed work: %+v", result)
		}
		if result.Action.ID == execution.Results[1].Action.ID && result.Status != "ABORTED" {
			t.Errorf("running action remained active after abort: %+v", result)
		}
	}
	completedAt := items[0].CompletedAt
	requestWorkflowAPI(AbortExecution, http.MethodPost, path, "")
	items = executionHistory(t)
	if len(items) != 1 || items[0].Status != "ABORTED" || items[0].CompletedAt != completedAt || len(items[0].Results) != 2 {
		t.Fatalf("repeated abort changed the terminal execution: %+v", items)
	}
}

// ---- Consolidated from files_test.go ----

func newFileAPIFixture(t *testing.T) *datastoreAPIFixture {
	t.Helper()
	fixture := newDatastoreAPIFixture(t)
	previous := basepath
	basepath = t.TempDir()
	t.Cleanup(func() { basepath = previous })
	t.Setenv("SHUFFLE_ENCRYPTION_MODIFIER", "release-file-test-key")
	t.Setenv("SHUFFLE_ENCRYPTION_MODIFIER_ROLLOVER", "")
	return fixture
}

func createFileThroughAPI(t *testing.T, filename string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{"filename": filename, "org_id": datastoreTestOrg, "workflow_id": "global", "namespace": "release_tests"})
	if err != nil {
		t.Fatal(err)
	}
	response := requestWorkflowAPI(HandleCreateFile, http.MethodPost, "/api/v1/files/create", string(body))
	var result struct {
		Success bool   `json:"success"`
		ID      string `json:"id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || !result.Success || !strings.HasPrefix(result.ID, "file_") {
		t.Fatalf("file creation failed: HTTP %d, %s", response.Code, response.Body.String())
	}
	return result.ID
}

func fileUploadRequest(t *testing.T, id, filename string, contents []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("shuffle_file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(contents); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/files/"+id+"/upload", &body)
	request.Header.Set("Authorization", "Bearer "+datastoreTestAPIKey)
	request.Header.Set("Org-Id", datastoreTestOrg)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	return request
}

func uploadFileThroughAPI(t *testing.T, id, filename string, contents []byte) *httptest.ResponseRecorder {
	t.Helper()
	request := fileUploadRequest(t, id, filename, contents)
	response := httptest.NewRecorder()
	HandleUploadFile(response, request)
	return response
}

func TestFileAPIRoundTripsBytesAndMakesDeletedFileUnavailable(t *testing.T) {
	binary := make([]byte, 256)
	for i := range binary {
		binary[i] = byte(i)
	}
	for name, contents := range map[string][]byte{"empty.bin": {}, "binary.bin": binary, "Unicode-雪.txt": []byte("  spaced\tUnicode ✓ 世界\r\nlast line\n")} {
		t.Run(name, func(t *testing.T) {
			newFileAPIFixture(t)
			id := createFileThroughAPI(t, name)
			upload := uploadFileThroughAPI(t, id, name, contents)
			if upload.Code != http.StatusOK {
				t.Fatalf("upload failed: HTTP %d, %s", upload.Code, upload.Body.String())
			}
			metaResponse := requestWorkflowAPI(HandleGetFileMeta, http.MethodGet, "/api/v1/files/"+id, "")
			var metadata File
			if err := json.Unmarshal(metaResponse.Body.Bytes(), &metadata); err != nil {
				t.Fatal(err)
			}
			if metaResponse.Code != http.StatusOK || metadata.OrgId != datastoreTestOrg || metadata.Filename != name || metadata.Status != "active" || metadata.Sha256sum != fmt.Sprintf("%x", sha256.Sum256(contents)) {
				t.Fatalf("uploaded file metadata is incorrect: HTTP %d, %+v", metaResponse.Code, metadata)
			}
			download := requestWorkflowAPI(HandleGetFileContent, http.MethodGet, "/api/v1/files/"+id+"/content", "")
			if download.Code != http.StatusOK || !bytes.Equal(download.Body.Bytes(), contents) {
				t.Fatalf("download changed bytes: HTTP %d, got %q, want %q", download.Code, download.Body.Bytes(), contents)
			}
			deleted := requestWorkflowAPI(HandleDeleteFile, http.MethodDelete, "/api/v1/files/"+id, "")
			var result map[string]interface{}
			if err := json.Unmarshal(deleted.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if deleted.Code != http.StatusOK || result["success"] != true {
				t.Fatalf("delete failed: HTTP %d, %#v", deleted.Code, result)
			}
			download = requestWorkflowAPI(HandleGetFileContent, http.MethodGet, "/api/v1/files/"+id+"/content", "")
			if download.Code == http.StatusOK {
				t.Fatal("deleted file is still downloadable")
			}
		})
	}
}

type fileStorageTransport func(*http.Request) (*http.Response, error)

func (transport fileStorageTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

type cloudFileFailures struct{ rejectDelete, rejectRead, corruptRead bool }

func newCloudFileAPIFixture(t *testing.T, rejectUpload *bool) *cloudFileFailures {
	t.Helper()
	newFileAPIFixture(t)
	objects := map[string][]byte{}
	failures := &cloudFileFailures{}
	transport := fileStorageTransport(func(request *http.Request) (*http.Response, error) {
		response := httptest.NewRecorder()
		path := strings.SplitN(request.URL.Path, "/o/", 2)
		if request.Method == http.MethodPost {
			if *rejectUpload {
				response.WriteHeader(400)
				response.WriteString(`{"error":{"code":400,"message":"fixture object write rejected"}}`)
			} else {
				_, parameters, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
				if err != nil {
					return nil, err
				}
				reader := multipart.NewReader(request.Body, parameters["boundary"])
				metadataPart, err := reader.NextPart()
				if err != nil {
					return nil, err
				}
				var metadata struct {
					Name string `json:"name"`
				}
				if err := json.NewDecoder(metadataPart).Decode(&metadata); err != nil {
					return nil, err
				}
				part, err := reader.NextPart()
				if err != nil {
					return nil, err
				}
				contents, err := io.ReadAll(part)
				if err != nil {
					return nil, err
				}
				objects[metadata.Name] = contents
				json.NewEncoder(response).Encode(map[string]string{"name": metadata.Name, "bucket": orgFileBucket, "size": fmt.Sprint(len(contents))})
			}
		} else if request.Method == http.MethodDelete && failures.rejectDelete {
			response.WriteHeader(400)
			response.WriteString(`{"error":{"code":400,"message":"fixture object delete rejected"}}`)
		} else if request.Method == http.MethodGet && failures.rejectRead {
			response.WriteHeader(403)
			response.WriteString(`{"error":{"code":403,"message":"fixture object read denied"}}`)
		} else if len(path) == 2 {
			contents, exists := objects[path[1]]
			if !exists {
				response.WriteHeader(404)
				response.WriteString(`{"error":{"code":404,"message":"fixture object missing"}}`)
			} else if request.Method == http.MethodGet {
				if failures.corruptRead && len(contents) > 0 {
					contents = append([]byte(nil), contents...)
					if contents[0] == 'A' {
						contents[0] = 'B'
					} else {
						contents[0] = 'A'
					}
				}
				response.Header().Set("Content-Length", fmt.Sprint(len(contents)))
				response.Write(contents)
			} else if request.Method == http.MethodDelete {
				delete(objects, path[1])
				response.WriteHeader(204)
			} else {
				return nil, fmt.Errorf("unexpected fixture storage method %s", request.Method)
			}
		} else {
			return nil, fmt.Errorf("unexpected fixture storage path %s", request.URL.Path)
		}
		result := response.Result()
		result.Request = request
		return result, nil
	})
	client, err := storage.NewClient(context.Background(), option.WithEndpoint("http://storage.test"),
		option.WithHTTPClient(&http.Client{Transport: transport}), option.WithoutAuthentication(), storage.WithJSONReads())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	project.StorageClient = *client
	project.Environment = "cloud"
	return failures
}

func TestFileAPICloudWriteFailureIsReported(t *testing.T) {
	rejectUpload := true
	newCloudFileAPIFixture(t, &rejectUpload)
	id := createFileThroughAPI(t, "cloud-retry.bin")
	response := uploadFileThroughAPI(t, id, "cloud-retry.bin", []byte("retry these bytes"))
	var result map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusInternalServerError || result["success"] != false {
		t.Fatalf("object write rejection was reported as success: HTTP %d, %#v", response.Code, result)
	}
}

func TestFileAPICloudWriteFailureLeavesSameFileRetryable(t *testing.T) {
	rejectUpload := true
	newCloudFileAPIFixture(t, &rejectUpload)
	id := createFileThroughAPI(t, "cloud-retry.bin")
	uploadFileThroughAPI(t, id, "cloud-retry.bin", []byte("retry these bytes"))
	rejectUpload = false
	response := uploadFileThroughAPI(t, id, "cloud-retry.bin", []byte("retry these bytes"))
	if response.Code != http.StatusOK {
		t.Fatalf("file could not be retried: HTTP %d, %s", response.Code, response.Body.String())
	}
	download := requestWorkflowAPI(HandleGetFileContent, http.MethodGet, "/api/v1/files/"+id+"/content", "")
	if download.Code != http.StatusOK || download.Body.String() != "retry these bytes" {
		t.Fatalf("retried cloud upload changed bytes: HTTP %d, %q", download.Code, download.Body.String())
	}
}

func TestFileAPICloudRoundTripsExactBytes(t *testing.T) {
	for _, encrypted := range []bool{false, true} {
		for name, contents := range map[string][]byte{
			"empty.bin": {}, "binary.bin": {0, 255, 128, '\r', '\n', 0, 1},
			"Unicode-雪.txt": []byte("  leading\t✓ 世界\r\nlast line\n"),
		} {
			t.Run(fmt.Sprintf("%s/encrypted=%t", name, encrypted), func(t *testing.T) {
				rejectUpload := false
				newCloudFileAPIFixture(t, &rejectUpload)
				if !encrypted {
					t.Setenv("SHUFFLE_ENCRYPTION_MODIFIER", "")
				}
				id := createFileThroughAPI(t, name)
				upload := uploadFileThroughAPI(t, id, name, contents)
				if upload.Code != http.StatusOK {
					t.Fatalf("cloud upload failed: HTTP %d, %s", upload.Code, upload.Body.String())
				}
				download := requestWorkflowAPI(HandleGetFileContent, http.MethodGet, "/api/v1/files/"+id+"/content", "")
				if download.Code != http.StatusOK || !bytes.Equal(download.Body.Bytes(), contents) {
					t.Fatalf("cloud download changed bytes: HTTP %d, got %q, want %q", download.Code, download.Body.Bytes(), contents)
				}
			})
		}
	}
}

func TestFileAPIOversizedUploadDoesNotPreventValidRetry(t *testing.T) {
	rejectUpload := false
	newCloudFileAPIFixture(t, &rejectUpload)
	previous := maxFileSize
	maxFileSize = 8
	t.Cleanup(func() { maxFileSize = previous })
	id := createFileThroughAPI(t, "size-limit.bin")
	rejected := uploadFileThroughAPI(t, id, "size-limit.bin", []byte("ninebytes"))
	if rejected.Code != http.StatusBadRequest {
		t.Fatalf("oversized file was not rejected: HTTP %d", rejected.Code)
	}
	retry := uploadFileThroughAPI(t, id, "size-limit.bin", []byte("valid"))
	// A fresh-ID control distinguishes rejected-ID retry policy from a broken upload service.
	fresh := createFileThroughAPI(t, "fresh-size-limit.bin")
	accepted := uploadFileThroughAPI(t, fresh, "fresh-size-limit.bin", []byte("valid"))
	download := requestWorkflowAPI(HandleGetFileContent, http.MethodGet, "/api/v1/files/"+fresh+"/content", "")
	if accepted.Code != http.StatusOK || download.Code != http.StatusOK || download.Body.String() != "valid" {
		t.Fatal("fresh file identity could not upload and read valid content after size rejection")
	}
	if retry.Code != http.StatusOK {
		t.Fatalf("same-ID retry is rejected while a fresh-ID retry works: HTTP %d, %s", retry.Code, retry.Body.String())
	}
}

func TestFileAPIDuplicateCanBeDownloadedWithItsOwnIdentity(t *testing.T) {
	newFileAPIFixture(t)
	for _, name := range []string{"first.bin", "duplicate.bin"} {
		id := createFileThroughAPI(t, name)
		upload := uploadFileThroughAPI(t, id, name, []byte("identical payload"))
		if upload.Code != http.StatusOK {
			t.Fatalf("upload failed: HTTP %d", upload.Code)
		}
		download := requestWorkflowAPI(HandleGetFileContent, http.MethodGet, "/api/v1/files/"+id+"/content", "")
		if download.Code != http.StatusOK || download.Body.String() != "identical payload" {
			t.Fatalf("duplicate identity cannot read its bytes: HTTP %d, %q", download.Code, download.Body.String())
		}
	}
}

func TestFileAPIDeletingOneDuplicatePreservesTheOther(t *testing.T) {
	for _, storage := range []string{"local", "cloud"} {
		t.Run(storage, func(t *testing.T) {
			if storage == "cloud" {
				rejectUpload := false
				newCloudFileAPIFixture(t, &rejectUpload)
			} else {
				newFileAPIFixture(t)
			}
			first := createFileThroughAPI(t, "first.bin")
			second := createFileThroughAPI(t, "second.bin")
			for _, id := range []string{first, second} {
				upload := uploadFileThroughAPI(t, id, "same.bin", []byte("identical payload"))
				if upload.Code != http.StatusOK {
					t.Fatalf("upload failed: HTTP %d", upload.Code)
				}
			}
			for _, id := range []string{first, second} {
				before := requestWorkflowAPI(HandleGetFileContent, http.MethodGet, "/api/v1/files/"+id+"/content", "")
				if before.Code != http.StatusOK || before.Body.String() != "identical payload" {
					t.Fatalf("duplicate control failed before deletion: HTTP %d", before.Code)
				}
			}
			deleted := requestWorkflowAPI(HandleDeleteFile, http.MethodDelete, "/api/v1/files/"+first, "")
			if deleted.Code != http.StatusOK {
				t.Fatalf("delete failed: HTTP %d", deleted.Code)
			}
			download := requestWorkflowAPI(HandleGetFileContent, http.MethodGet, "/api/v1/files/"+second+"/content", "")
			if download.Code != http.StatusOK || download.Body.String() != "identical payload" {
				t.Fatalf("deleting one file damaged another: HTTP %d, %q", download.Code, download.Body.String())
			}
		})
	}
}

func TestFileAPIRepeatedEditsReplaceRatherThanAppendBytes(t *testing.T) {
	newFileAPIFixture(t)
	t.Chdir(t.TempDir())
	basepath = "files"
	id := createFileThroughAPI(t, "edited.bin")
	if response := uploadFileThroughAPI(t, id, "edited.bin", []byte("original")); response.Code != http.StatusOK {
		t.Fatalf("upload failed: HTTP %d", response.Code)
	}
	for _, contents := range []string{"first edit", "second edit\x00with Unicode 雪"} {
		response := requestWorkflowAPI(HandleEditFile, http.MethodPut, "/api/v1/files/"+id+"/edit", contents)
		if response.Code != http.StatusOK {
			t.Fatalf("edit failed: HTTP %d, %s", response.Code, response.Body.String())
		}
		download := requestWorkflowAPI(HandleGetFileContent, http.MethodGet, "/api/v1/files/"+id+"/content", "")
		if download.Code != http.StatusOK || download.Body.String() != contents {
			t.Fatalf("edit did not replace the bytes: HTTP %d, got %q, want %q", download.Code, download.Body.String(), contents)
		}
	}
}

func TestFileAPIEditHonorsConfiguredStorageDirectory(t *testing.T) {
	newFileAPIFixture(t)
	t.Chdir(t.TempDir())
	id := createFileThroughAPI(t, "configured-directory.bin")
	if response := uploadFileThroughAPI(t, id, "configured-directory.bin", []byte("original")); response.Code != http.StatusOK {
		t.Fatalf("upload failed: HTTP %d", response.Code)
	}
	response := requestWorkflowAPI(HandleEditFile, http.MethodPut, "/api/v1/files/"+id+"/edit", "replacement bytes")
	if response.Code != http.StatusOK {
		t.Fatalf("edit ignored configured storage root: HTTP %d, %s", response.Code, response.Body.String())
	}
}

func TestFileAPIReaderCanReadButCannotMutate(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{"create": HandleCreateFile, "upload": HandleUploadFile, "edit": HandleEditFile, "delete": HandleDeleteFile} {
		t.Run(name, func(t *testing.T) {
			newFileAPIFixture(t)
			id := createFileThroughAPI(t, "reader.bin")
			if name != "upload" {
				if response := uploadFileThroughAPI(t, id, "reader.bin", []byte("readable bytes")); response.Code != http.StatusOK {
					t.Fatalf("upload failed: HTTP %d", response.Code)
				}
			}
			data, err := json.Marshal(User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: "org-reader", ActiveOrg: OrgMini{Id: datastoreTestOrg}})
			if err != nil {
				t.Fatal(err)
			}
			if err := SetCache(context.Background(), datastoreTestAPIKey+datastoreTestOrg, data, 60); err != nil {
				t.Fatal(err)
			}
			var response *httptest.ResponseRecorder
			switch name {
			case "create":
				response = requestWorkflowAPI(handler, http.MethodPost, "/api/v1/files/create", `{"filename":"denied.bin","workflow_id":"global"}`)
			case "upload":
				response = uploadFileThroughAPI(t, id, "reader.bin", []byte("denied upload"))
			case "edit":
				response = requestWorkflowAPI(handler, http.MethodPut, "/api/v1/files/"+id+"/edit", "denied edit")
			case "delete":
				response = requestWorkflowAPI(handler, http.MethodDelete, "/api/v1/files/"+id, "")
			}
			if response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden {
				t.Fatalf("reader was allowed %s: HTTP %d", name, response.Code)
			}
			meta := requestWorkflowAPI(HandleGetFileMeta, http.MethodGet, "/api/v1/files/"+id, "")
			if meta.Code != http.StatusOK {
				t.Fatalf("reader lost read access: HTTP %d", meta.Code)
			}
			if name != "upload" {
				download := requestWorkflowAPI(HandleGetFileContent, http.MethodGet, "/api/v1/files/"+id+"/content", "")
				if download.Code != http.StatusOK || download.Body.String() != "readable bytes" {
					t.Fatalf("denied mutation changed file: HTTP %d, %q", download.Code, download.Body.String())
				}
			}
		})
	}
}

func TestFileAPIExecutionTokenUsesSavedWorkflowOrganizationFallback(t *testing.T) {
	for _, executionOrg := range []string{datastoreTestOrg, ""} {
		t.Run("execution_org="+executionOrg, func(t *testing.T) {
			fixture := newFileAPIFixture(t)
			const id = "file_00000000-0000-4000-8000-000000000094"
			const executionID = "00000000-0000-4000-8000-000000000095"
			const token = "00000000-0000-4000-8000-000000000096"
			fixture.entities = append(fixture.entities, datastoreEntity("Files", id, map[string]string{"id": id, "org_id": datastoreTestOrg, "filename": "execution-file.bin", "status": "active"}))
			data, err := json.Marshal(WorkflowExecution{ExecutionId: executionID, ExecutionOrg: executionOrg, Authorization: token, Status: "FINISHED", Workflow: Workflow{OrgId: datastoreTestOrg, ExecutingOrg: OrgMini{Id: datastoreTestOrg}}})
			if err != nil {
				t.Fatal(err)
			}
			if err := SetCache(context.Background(), "workflowexecution_"+executionID, data, 60); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+id+"?execution_id="+executionID, nil)
			request.Header.Set("Authorization", "Bearer "+token)
			response := httptest.NewRecorder()
			HandleGetFileMeta(response, request)
			if response.Code != http.StatusOK {
				t.Fatalf("valid execution fallback org was ignored: HTTP %d, %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestFileAPIMissingAndInvalidCredentialsCannotReadOrMutate(t *testing.T) {
	for _, token := range []string{"", "00000000-0000-4000-8000-000000000090"} {
		for name, handler := range map[string]http.HandlerFunc{"metadata": HandleGetFileMeta, "content": HandleGetFileContent, "create": HandleCreateFile, "upload": HandleUploadFile, "edit": HandleEditFile, "delete": HandleDeleteFile} {
			t.Run(name+"/"+token, func(t *testing.T) {
				fixture := newFileAPIFixture(t)
				const id = "file_00000000-0000-4000-8000-000000000093"
				path := filepath.Join(t.TempDir(), "owned-file")
				if err := os.WriteFile(path, []byte("private bytes"), 0600); err != nil {
					t.Fatal(err)
				}
				status := "active"
				if name == "upload" {
					status = "created"
				}
				fixture.entities = append(fixture.entities, datastoreEntity("Files", id, map[string]string{"id": id, "org_id": datastoreTestOrg, "filename": "owned.bin", "status": status, "download_path": path, "storage_area": "local"}))
				method, endpoint, body := http.MethodGet, "/api/v1/files/"+id, ""
				switch name {
				case "content":
					endpoint += "/content"
				case "create":
					method, endpoint, body = http.MethodPost, "/api/v1/files/create", `{"filename":"denied.bin","workflow_id":"global"}`
				case "edit":
					method, endpoint, body = http.MethodPut, endpoint+"/edit", "denied edit"
				case "delete":
					method = http.MethodDelete
				}
				request := httptest.NewRequest(method, endpoint, strings.NewReader(body))
				if name == "upload" {
					request = fileUploadRequest(t, id, "owned.bin", []byte("denied upload"))
				}
				request.Header.Del("Authorization")
				if token != "" {
					request.Header.Set("Authorization", "Bearer "+token)
				}
				request.Header.Set("Org-Id", datastoreTestOrg)
				response := httptest.NewRecorder()
				handler(response, request)
				var result map[string]interface{}
				if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || result["success"] != false || strings.Contains(response.Body.String(), "private bytes") {
					t.Fatalf("invalid credentials accessed file %s: HTTP %d, %#v", name, response.Code, result)
				}
			})
		}
	}
}

func TestFileAPICloudDeleteFailureIsNotReportedAsSuccess(t *testing.T) {
	rejectUpload := false
	failures := newCloudFileAPIFixture(t, &rejectUpload)
	id := createFileThroughAPI(t, "delete-failure.bin")
	if response := uploadFileThroughAPI(t, id, "delete-failure.bin", []byte("must not silently remain stored")); response.Code != http.StatusOK {
		t.Fatalf("upload failed: HTTP %d", response.Code)
	}
	failures.rejectDelete = true
	response := requestWorkflowAPI(HandleDeleteFile, http.MethodDelete, "/api/v1/files/"+id, "")
	var result map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusInternalServerError || result["success"] != false {
		t.Fatalf("rejected object deletion was reported as success: HTTP %d, %#v", response.Code, result)
	}
}

func TestFileAPICloudReadPermissionFailureDoesNotMarkFileDeleted(t *testing.T) {
	rejectUpload := false
	failures := newCloudFileAPIFixture(t, &rejectUpload)
	id := createFileThroughAPI(t, "read-failure.bin")
	if response := uploadFileThroughAPI(t, id, "read-failure.bin", []byte("still stored")); response.Code != http.StatusOK {
		t.Fatalf("upload failed: HTTP %d", response.Code)
	}
	failures.rejectRead = true
	response := requestWorkflowAPI(HandleGetFileContent, http.MethodGet, "/api/v1/files/"+id+"/content", "")
	meta := requestWorkflowAPI(HandleGetFileMeta, http.MethodGet, "/api/v1/files/"+id, "")
	var file File
	if err := json.Unmarshal(meta.Body.Bytes(), &file); err != nil {
		t.Fatal(err)
	}
	if meta.Code != http.StatusOK || file.Status != "active" || response.Code == http.StatusOK {
		t.Fatalf("storage permission error changed file identity/state: download HTTP %d, metadata HTTP %d, status %q", response.Code, meta.Code, file.Status)
	}
}

func TestFileAPICorruptedEncryptedCloudObjectIsNotReturnedAsSuccessfulDownload(t *testing.T) {
	rejectUpload := false
	failures := newCloudFileAPIFixture(t, &rejectUpload)
	id := createFileThroughAPI(t, "corruption.bin")
	if response := uploadFileThroughAPI(t, id, "corruption.bin", []byte("authenticated file contents")); response.Code != http.StatusOK {
		t.Fatalf("upload failed: HTTP %d", response.Code)
	}
	control := requestWorkflowAPI(HandleGetFileContent, http.MethodGet, "/api/v1/files/"+id+"/content", "")
	if control.Code != http.StatusOK || control.Body.String() != "authenticated file contents" {
		t.Fatalf("healthy cloud object failed: HTTP %d, %q", control.Code, control.Body.String())
	}
	failures.corruptRead = true
	response := requestWorkflowAPI(HandleGetFileContent, http.MethodGet, "/api/v1/files/"+id+"/content", "")
	if response.Code == http.StatusOK {
		t.Fatal("corrupt encrypted object was returned as a successful file download")
	}
}

// ---- Consolidated from hooks_test.go ----

const hookTestID = "00000000-0000-4000-8000-000000000131"

func newHookAPIFixture(t *testing.T) (*datastoreAPIFixture, map[string]interface{}) {
	t.Helper()
	fixture := newDatastoreAPIFixture(t)
	project.Environment = "cloud"
	project.GceProject = "release-tests"
	t.Setenv("SHUFFLE_CLOUDRUN_URL", "https://release.example.invalid")
	t.Setenv("SHUFFLE_GCEPROJECT", "")
	t.Setenv("SHUFFLE_GCEPROJECT_LOCATION", "")
	workflow := Workflow{ID: workflowTestID, Name: "release hook workflow", OrgId: datastoreTestOrg, Owner: "release-test-user",
		Start:    "00000000-0000-4000-8000-000000000132",
		Actions:  []Action{{ID: "00000000-0000-4000-8000-000000000132", Name: "repeat_back_to_me", AppName: "Shuffle Tools"}},
		Triggers: []Trigger{{ID: hookTestID, Name: "Webhook", TriggerType: "WEBHOOK", Status: "stopped", Environment: "cloud"}}}
	if _, err := project.Dbclient.Put(context.Background(), datastore.NameKey("workflow", workflow.ID, nil), &workflow); err != nil {
		t.Fatal(err)
	}
	return fixture, map[string]interface{}{"id": hookTestID, "type": "webhook", "name": "release webhook",
		"workflow": workflow.ID, "start": workflow.Start, "environment": "cloud", "auth": "synthetic-hook-auth",
		"custom_response": "accepted \"release\"\n", "version": "v1", "version_timeout": 20}
}

func createHookAPI(t *testing.T, body map[string]interface{}) *httptest.ResponseRecorder {
	t.Helper()
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return requestWorkflowAPI(HandleNewHook, http.MethodPost, "/api/v1/hooks", string(encoded))
}

func hookRegistry(t *testing.T) []Hook {
	t.Helper()
	// The callback GET executes a webhook; metadata is read via the public library API.
	hooks, err := GetHooks(context.Background(), datastoreTestOrg)
	if err != nil {
		t.Fatal(err)
	}
	return hooks
}

func hookWorkflow(t *testing.T) Workflow {
	t.Helper()
	response := requestWorkflowAPI(GetSpecificWorkflow, http.MethodGet, "/api/v1/workflows/"+workflowTestID, "")
	var workflow Workflow
	if err := json.Unmarshal(response.Body.Bytes(), &workflow); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || workflow.ID != workflowTestID {
		t.Fatalf("workflow read-back failed: HTTP %d", response.Code)
	}
	return workflow
}

func TestHookAPICreateAndDeletePreserveConfigurationAndIsolation(t *testing.T) {
	_, body := newHookAPIFixture(t)
	if len(hookRegistry(t)) != 0 {
		t.Fatal("unexpected hook before creation")
	}
	created := createHookAPI(t, body)
	hooks := hookRegistry(t)
	if created.Code != http.StatusOK || len(hooks) != 1 {
		t.Fatalf("hook creation failed: HTTP %d", created.Code)
	}
	hook := hooks[0]
	if hook.Id != hookTestID || hook.OrgId != datastoreTestOrg || hook.Auth != "synthetic-hook-auth" ||
		hook.CustomResponse != "accepted \"release\"\n" || hook.Start != body["start"] || !hook.Running || hook.Status != "running" ||
		len(hook.Workflows) != 1 || hook.Workflows[0] != workflowTestID || hook.VersionTimeout != 20 {
		t.Fatal("created hook lost its identity, scope, execution configuration, or running state")
	}
	if hookWorkflow(t).Triggers[0].Status != "running" {
		t.Fatal("successful creation did not update the workflow trigger")
	}
	deleted := requestWorkflowAPI(HandleDeleteHook, http.MethodDelete, "/api/v1/hooks/"+hookTestID, "")
	if deleted.Code != http.StatusOK || len(hookRegistry(t)) != 0 {
		t.Fatalf("hook remained active after deletion: HTTP %d", deleted.Code)
	}
}

func TestHookAPIDeletionIsReflectedInWorkflowTriggerView(t *testing.T) {
	_, body := newHookAPIFixture(t)
	if response := createHookAPI(t, body); response.Code != http.StatusOK || hookWorkflow(t).Triggers[0].Status != "running" {
		t.Fatal("hook was not running before deletion")
	}
	response := requestWorkflowAPI(HandleDeleteHook, http.MethodDelete, "/api/v1/hooks/"+hookTestID, "")
	if response.Code != http.StatusOK || len(hookRegistry(t)) != 0 {
		t.Fatal("hook deletion failed before workflow consistency check")
	}
	DeleteCache(context.Background(), "workflow_"+workflowTestID)
	if hookWorkflow(t).Triggers[0].Status != "stopped" {
		t.Fatal("deleted webhook still appears running in the saved workflow definition")
	}
}

func seedForeignHook(t *testing.T) Hook {
	t.Helper()
	workflow := Workflow{ID: "00000000-0000-4000-8000-000000000133", OrgId: isolationOtherOrg, Owner: "foreign-hook-owner",
		Name: "foreign hook workflow", Start: "00000000-0000-4000-8000-000000000136",
		Actions:  []Action{{ID: "00000000-0000-4000-8000-000000000136", Name: "repeat_back_to_me", AppName: "Shuffle Tools"}},
		Triggers: []Trigger{{ID: "00000000-0000-4000-8000-000000000134", Name: "Webhook", TriggerType: "WEBHOOK", Status: "running", Environment: "cloud"}}}
	hook := Hook{Id: "00000000-0000-4000-8000-000000000134", OrgId: isolationOtherOrg, Owner: "foreign-hook-owner",
		Workflows: []string{workflow.ID}, Running: true, Status: "running", Auth: "synthetic-foreign-hook-auth", Environment: "cloud"}
	for _, item := range []struct {
		kind, id string
		value    interface{}
	}{{"workflow", workflow.ID, &workflow}, {"hooks", hook.Id, &hook}, {"Organizations", isolationOtherOrg, &Org{Id: isolationOtherOrg}}} {
		if _, err := project.Dbclient.Put(context.Background(), datastore.NameKey(item.kind, item.id, nil), item.value); err != nil {
			t.Fatal(err)
		}
	}
	return hook
}

func TestHookAPIFailedLookupCannotOverwriteForeignRegistration(t *testing.T) {
	fixture, body := newHookAPIFixture(t)
	foreign := seedForeignHook(t)
	control, err := GetHooks(context.Background(), isolationOtherOrg)
	if err != nil || len(control) != 1 {
		t.Fatal("foreign registration read control failed")
	}
	fixture.lookupErrKind = "hooks"
	fixture.lookupErr = status.Error(codes.PermissionDenied, "synthetic hook lookup rejected")
	body["id"] = foreign.Id
	response := createHookAPI(t, body)
	if response.Code < 400 {
		t.Errorf("failed hook lookup was treated as a free ID: HTTP %d", response.Code)
	}
	fixture.lookupErr = nil
	ownerView, err := GetHooks(context.Background(), isolationOtherOrg)
	if err != nil || len(ownerView) != 1 || ownerView[0].Auth != foreign.Auth || len(hookRegistry(t)) != 0 {
		t.Fatal("lookup failure let the caller take another organization's registered hook")
	}
}

func TestHookAPIForeignWorkflowAndHookMutationsAreDenied(t *testing.T) {
	for _, target := range []string{"workflow", "hook", "delete"} {
		t.Run(target, func(t *testing.T) {
			_, body := newHookAPIFixture(t)
			foreign := seedForeignHook(t)
			var response *httptest.ResponseRecorder
			if target == "delete" {
				response = requestWorkflowAPI(HandleDeleteHook, http.MethodDelete, "/api/v1/hooks/"+foreign.Id, "")
			} else {
				if target == "workflow" {
					body["workflow"] = foreign.Workflows[0]
				} else {
					body["id"] = foreign.Id
				}
				response = createHookAPI(t, body)
			}
			var result map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if response.Code < 400 || response.Code >= 500 || result["success"] != false || strings.Contains(response.Body.String(), foreign.Auth) {
				t.Errorf("foreign hook operation was not safely denied: HTTP %d", response.Code)
			}
			ownerView, err := GetHooks(context.Background(), isolationOtherOrg)
			if err != nil || len(ownerView) != 1 || ownerView[0].Auth != foreign.Auth || ownerView[0].Status != "running" || len(hookRegistry(t)) != 0 {
				t.Fatal("denied operation changed either organization's registration")
			}
		})
	}
}

func TestHookAPIFailedRegistrationWriteCanBeRetried(t *testing.T) {
	fixture, body := newHookAPIFixture(t)
	fixture.rejectWritesToKind = "hooks"
	response := createHookAPI(t, body)
	if response.Code < 400 || len(hookRegistry(t)) != 0 || hookWorkflow(t).Triggers[0].Status != "stopped" {
		t.Fatal("rejected hook write changed registration or workflow state")
	}
	fixture.rejectWritesToKind = ""
	response = createHookAPI(t, body)
	if response.Code != http.StatusOK || len(hookRegistry(t)) != 1 || hookWorkflow(t).Triggers[0].Status != "running" {
		t.Fatal("hook creation retry failed after storage recovery")
	}
}

func TestHookAPIFailedWorkflowWriteDoesNotLeaveRunningRegistration(t *testing.T) {
	fixture, body := newHookAPIFixture(t)
	fixture.rejectWritesToKind = "workflow"
	response := createHookAPI(t, body)
	if response.Code < 400 {
		t.Errorf("rejected workflow write was acknowledged: HTTP %d", response.Code)
	}
	fixture.rejectWritesToKind = ""
	DeleteCache(context.Background(), "workflow_"+workflowTestID)
	if hookWorkflow(t).Triggers[0].Status != "stopped" {
		t.Fatal("rejected workflow write changed the saved trigger")
	}
	for _, hook := range hookRegistry(t) {
		if hook.Running || hook.Status == "running" {
			t.Error("failed creation left a running webhook while its workflow trigger is stopped")
		}
	}
	if response := createHookAPI(t, body); response.Code != http.StatusOK || hookWorkflow(t).Triggers[0].Status != "running" {
		t.Fatal("retry did not recover a consistent running webhook")
	}
}

func TestHookAPIFailedDeletionIsReportedAndRetryable(t *testing.T) {
	fixture, body := newHookAPIFixture(t)
	if response := createHookAPI(t, body); response.Code != http.StatusOK {
		t.Fatal("initial hook creation failed")
	}
	fixture.rejectDeletesToKind = "hooks"
	response := requestWorkflowAPI(HandleDeleteHook, http.MethodDelete, "/api/v1/hooks/"+hookTestID, "")
	var result map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if response.Code < 400 || result["success"] != false {
		t.Errorf("rejected hook deletion was acknowledged: HTTP %d", response.Code)
	}
	if len(hookRegistry(t)) != 1 {
		t.Fatal("storage-rejected deletion lost the registration")
	}
	fixture.rejectDeletesToKind = ""
	response = requestWorkflowAPI(HandleDeleteHook, http.MethodDelete, "/api/v1/hooks/"+hookTestID, "")
	if response.Code != http.StatusOK || len(hookRegistry(t)) != 0 {
		t.Fatal("hook deletion retry did not recover")
	}
}

func TestHookAPIInvalidRequestsDoNotRegisterAnything(t *testing.T) {
	_, valid := newHookAPIFixture(t)
	for _, mutation := range []map[string]interface{}{{"id": "invalid"}, {"name": ""}, {"type": "schedule"}, {"workflow": "missing-workflow"}} {
		body := map[string]interface{}{}
		for key, value := range valid {
			body[key] = value
		}
		for key, value := range mutation {
			body[key] = value
		}
		response := createHookAPI(t, body)
		var result map[string]interface{}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if response.Code < 400 || response.Code >= 500 || result["success"] != false || len(hookRegistry(t)) != 0 {
			t.Fatalf("invalid hook input was not rejected without side effects: HTTP %d", response.Code)
		}
	}
	for _, body := range []string{"", "null", "{} {}", `{"id":`, `{"name":[]}`} {
		response := requestWorkflowAPI(HandleNewHook, http.MethodPost, "/api/v1/hooks", body)
		var result map[string]interface{}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if response.Code < 400 || response.Code >= 500 || result["success"] != false || len(hookRegistry(t)) != 0 {
			t.Fatalf("malformed hook input was not rejected without side effects: HTTP %d", response.Code)
		}
	}
}

func TestHookAPIMissingInvalidAndReadOnlyCredentialsCannotMutate(t *testing.T) {
	for _, mode := range []string{"missing", "invalid", "read-only"} {
		t.Run(mode, func(t *testing.T) {
			_, body := newHookAPIFixture(t)
			if response := createHookAPI(t, body); response.Code != http.StatusOK {
				t.Fatal("initial hook creation failed")
			}
			credential := ""
			if mode == "invalid" {
				credential = "Bearer 00000000-0000-4000-8000-000000000135"
			} else if mode == "read-only" {
				credential = "Bearer " + datastoreTestAPIKey
				user, err := json.Marshal(User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: "org-reader", ActiveOrg: OrgMini{Id: datastoreTestOrg}})
				if err != nil {
					t.Fatal(err)
				}
				if err := SetCache(context.Background(), datastoreTestAPIKey+datastoreTestOrg, user, 60); err != nil {
					t.Fatal(err)
				}
			}
			encoded, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			for _, method := range []string{http.MethodPost, http.MethodDelete} {
				path, handler := "/api/v1/hooks", HandleNewHook
				if method == http.MethodDelete {
					path, handler = path+"/"+hookTestID, HandleDeleteHook
				}
				request := httptest.NewRequest(method, path, strings.NewReader(string(encoded)))
				request.Header.Set("Authorization", credential)
				request.Header.Set("Org-Id", datastoreTestOrg)
				response := httptest.NewRecorder()
				handler(response, request)
				var result map[string]interface{}
				if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || result["success"] != false {
					t.Errorf("untrusted hook mutation was not denied: HTTP %d", response.Code)
				}
				hooks := hookRegistry(t)
				if len(hooks) != 1 || hooks[0].Status != "running" || hooks[0].Auth != "synthetic-hook-auth" {
					t.Fatal("untrusted request changed the registered hook")
				}
			}
		})
	}
}

func TestHookAPIAuthorizedSuborgHeaderCanUpdateAndDeleteRegistration(t *testing.T) {
	_, body := newHookAPIFixture(t)
	foreign := seedForeignHook(t)
	user := User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: "admin", ApiKey: datastoreTestAPIKey,
		ActiveOrg: OrgMini{Id: datastoreTestOrg}, Orgs: []string{datastoreTestOrg, isolationOtherOrg}}
	encoded, err := json.Marshal([]User{user})
	if err != nil {
		t.Fatal(err)
	}
	if err := SetCache(context.Background(), "Users_"+datastoreTestAPIKey, encoded, 60); err != nil {
		t.Fatal(err)
	}
	body["id"], body["workflow"], body["start"] = foreign.Id, foreign.Workflows[0], "00000000-0000-4000-8000-000000000136"
	body["auth"] = "synthetic-updated-suborg-auth"
	encoded, err = json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		path, handler := "/api/v1/hooks/new", HandleNewHook
		if method == http.MethodDelete {
			path, handler = "/api/v1/hooks/"+foreign.Id, HandleDeleteHook
		}
		request := httptest.NewRequest(method, path, strings.NewReader(string(encoded)))
		request.Header.Set("Authorization", "Bearer "+datastoreTestAPIKey)
		request.Header.Set("Org-Id", isolationOtherOrg)
		response := httptest.NewRecorder()
		handler(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("authorized suborg %s failed: HTTP %d", method, response.Code)
		}
		items, err := GetHooks(context.Background(), isolationOtherOrg)
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost && (len(items) != 1 || items[0].Auth != "synthetic-updated-suborg-auth" || items[0].OrgId != isolationOtherOrg) {
			t.Fatal("suborg update changed the wrong registration")
		}
		if method == http.MethodDelete && len(items) != 0 {
			t.Fatal("suborg registration was not deleted")
		}
		if len(hookRegistry(t)) != 0 {
			t.Fatal("suborg request changed the caller's original organization")
		}
	}
}

func TestHookAPIDeleteAcceptsWebhookPrefixAndLegacySuffix(t *testing.T) {
	for _, path := range []string{"/api/v1/hooks/webhook_" + hookTestID, "/api/v1/hooks/" + hookTestID + "/delete"} {
		t.Run(path, func(t *testing.T) {
			_, body := newHookAPIFixture(t)
			if response := createHookAPI(t, body); response.Code != http.StatusOK {
				t.Fatal("initial hook creation failed")
			}
			response := requestWorkflowAPI(HandleDeleteHook, http.MethodDelete, path, "")
			if response.Code != http.StatusOK || len(hookRegistry(t)) != 0 {
				t.Fatalf("supported hook deletion path failed: HTTP %d", response.Code)
			}
		})
	}
}

// ---- Consolidated from isolation_test.go ----

const isolationOtherOrg = "00000000-0000-4000-8000-000000000099"

func isolationDatastoreFixture(t *testing.T) *datastoreAPIFixture {
	t.Helper()
	fixture := newDatastoreAPIFixture(t)
	fixture.entities = append(fixture.entities,
		datastoreEntity("Organizations", isolationOtherOrg, map[string]string{"id": isolationOtherOrg}),
		datastoreEntity("org_cache", isolationOtherOrg+"_private_release_tests", map[string]string{
			"OrgId": isolationOtherOrg, "Key": "private", "category": "release_tests", "Value": "other-organization-private-value", "PublicAuthorization": "fixture-public",
		}),
	)
	return fixture
}

func TestDatastoreAPICannotReadAnotherOrganizationWithBodyAndPath(t *testing.T) {
	isolationDatastoreFixture(t)
	response := requestWorkflowAPI(HandleGetCacheKey, http.MethodPost, "/api/v1/orgs/"+isolationOtherOrg+"/get_cache",
		`{"org_id":"`+isolationOtherOrg+`","key":"private","category":"release_tests"}`)
	var result map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || result["success"] != false || strings.Contains(response.Body.String(), "other-organization-private-value") {
		t.Fatalf("foreign organization read was not denied: HTTP %d, %#v", response.Code, result)
	}
}

func TestDatastoreAPIForgedOrgHeaderStillRequiresMembership(t *testing.T) {
	isolationDatastoreFixture(t)
	user := User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: "admin",
		ActiveOrg: OrgMini{Id: datastoreTestOrg}, Orgs: []string{datastoreTestOrg}, ApiKey: datastoreTestAPIKey}
	data, err := json.Marshal([]User{user})
	if err != nil {
		t.Fatal(err)
	}
	if err := SetCache(context.Background(), "Users_"+datastoreTestAPIKey, data, 60); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+isolationOtherOrg+"/get_cache",
		strings.NewReader(`{"org_id":"`+isolationOtherOrg+`","key":"private","category":"release_tests"}`))
	request.Header.Set("Authorization", "Bearer "+datastoreTestAPIKey)
	request.Header.Set("Org-Id", isolationOtherOrg)
	response := httptest.NewRecorder()
	HandleGetCacheKey(response, request)
	var result map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || result["success"] != false || strings.Contains(response.Body.String(), "other-organization-private-value") {
		t.Fatalf("a forged Org-Id header granted foreign access: HTTP %d, %#v", response.Code, result)
	}
}

func TestDatastoreAPIAuthorizedSuborgHeaderCanReadAndUpdate(t *testing.T) {
	isolationDatastoreFixture(t)
	user := User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: "admin",
		ActiveOrg: OrgMini{Id: isolationOtherOrg}, Orgs: []string{datastoreTestOrg, isolationOtherOrg}}
	data, err := json.Marshal(user)
	if err != nil {
		t.Fatal(err)
	}
	// The normal auth cache contains the identity after its Org-Id access check.
	if err := SetCache(context.Background(), datastoreTestAPIKey+isolationOtherOrg, data, 60); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []struct {
		handler     http.HandlerFunc
		path, value string
	}{{HandleGetCacheKey, "get_cache", ""}, {HandleSetCacheKey, "set_cache", "authorized-suborg-update"}, {HandleGetCacheKey, "get_cache", "authorized-suborg-update"}} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+isolationOtherOrg+"/"+operation.path,
			strings.NewReader(`{"org_id":"`+isolationOtherOrg+`","key":"private","category":"release_tests","value":"`+operation.value+`"}`))
		request.Header.Set("Authorization", "Bearer "+datastoreTestAPIKey)
		request.Header.Set("Org-Id", isolationOtherOrg)
		response := httptest.NewRecorder()
		operation.handler(response, request)
		var result map[string]interface{}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if response.Code != http.StatusOK || result["success"] != true || (operation.path == "get_cache" && operation.value != "" && result["value"] != operation.value) {
			t.Fatalf("authorized suborg header failed for %s: HTTP %d, %#v", operation.path, response.Code, result)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+isolationOtherOrg+"/delete_cache",
		strings.NewReader(`{"org_id":"`+isolationOtherOrg+`","key":"private","category":"release_tests"}`))
	request.Header.Set("Authorization", "Bearer "+datastoreTestAPIKey)
	request.Header.Set("Org-Id", isolationOtherOrg)
	deleted := httptest.NewRecorder()
	HandleDeleteCacheKeyPost(deleted, request)
	var result map[string]interface{}
	if err := json.Unmarshal(deleted.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if deleted.Code != http.StatusOK || result["success"] != true {
		t.Fatalf("authorized suborg deletion failed: HTTP %d, %#v", deleted.Code, result)
	}
}

func TestDatastoreAPIPublicKeyAndExecutionAuthorizationRemainSupported(t *testing.T) {
	t.Run("public key", func(t *testing.T) {
		fixture := isolationDatastoreFixture(t)
		fixture.entities = append(fixture.entities, datastoreEntity("org_cache", isolationOtherOrg+"_public", map[string]string{
			"OrgId": isolationOtherOrg, "Key": "public", "category": "", "Value": "explicitly shared value", "PublicAuthorization": "public-test-authorization",
		}))
		for token, expected := range map[string]int{"public-test-authorization": http.StatusOK, "invalid-public-token": http.StatusUnauthorized} {
			response := requestWorkflowAPI(HandleGetCacheKey, http.MethodGet, "/api/v1/orgs/"+isolationOtherOrg+"/cache/public?authorization="+token, "")
			if response.Code != expected {
				t.Fatalf("public-key request returned HTTP %d, want %d", response.Code, expected)
			}
		}
	})
	t.Run("execution token", func(t *testing.T) {
		isolationDatastoreFixture(t)
		const executionID = "00000000-0000-4000-8000-000000000097"
		data, err := json.Marshal(WorkflowExecution{ExecutionId: executionID, ExecutionOrg: isolationOtherOrg, Authorization: "execution-test-authorization", Status: "EXECUTING"})
		if err != nil {
			t.Fatal(err)
		}
		if err := SetCache(context.Background(), "workflowexecution_"+executionID, data, 60); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+isolationOtherOrg+"/get_cache",
			strings.NewReader(`{"org_id":"`+isolationOtherOrg+`","key":"private","category":"release_tests","execution_id":"`+executionID+`","authorization":"execution-test-authorization"}`))
		response := httptest.NewRecorder()
		HandleGetCacheKey(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "other-organization-private-value") {
			t.Fatalf("valid execution authorization was rejected: HTTP %d, %s", response.Code, response.Body.String())
		}
	})
}

func TestDatastoreAPICannotMutateAnotherOrganizationThroughBodyAndPath(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{"set_cache": HandleSetCacheKey, "delete_cache": HandleDeleteCacheKeyPost} {
		t.Run(name, func(t *testing.T) {
			isolationDatastoreFixture(t)
			owner, err := json.Marshal(User{Id: "other-user", Username: "scheduler@shuffler.io", Role: "admin", ActiveOrg: OrgMini{Id: isolationOtherOrg}, Orgs: []string{isolationOtherOrg}})
			if err != nil {
				t.Fatal(err)
			}
			const ownerKey = "00000000-0000-4000-8000-000000000087"
			if err := SetCache(context.Background(), ownerKey+isolationOtherOrg, owner, 60); err != nil {
				t.Fatal(err)
			}
			response := requestWorkflowAPI(handler, http.MethodPost, "/api/v1/orgs/"+isolationOtherOrg+"/"+name,
				`{"org_id":"`+isolationOtherOrg+`","key":"private","category":"release_tests","value":"unauthorized update"}`)
			var result map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if response.Code < 400 || response.Code >= 500 || result["success"] != false {
				t.Fatalf("foreign organization mutation was acknowledged: HTTP %d, %#v", response.Code, result)
			}
			request := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+isolationOtherOrg+"/get_cache", strings.NewReader(`{"org_id":"`+isolationOtherOrg+`","key":"private","category":"release_tests"}`))
			request.Header.Set("Authorization", "Bearer "+ownerKey)
			request.Header.Set("Org-Id", isolationOtherOrg)
			read := httptest.NewRecorder()
			HandleGetCacheKey(read, request)
			if err := json.Unmarshal(read.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if read.Code != http.StatusOK || result["value"] != "other-organization-private-value" {
				t.Fatalf("foreign owner's value changed after rejected mutation: HTTP %d, %#v", read.Code, result)
			}
		})
	}
}

func TestDatastoreAPIForeignDeleteCannotDeleteSameNamedOwnKey(t *testing.T) {
	fixture := isolationDatastoreFixture(t)
	fixture.entities = append(fixture.entities, datastoreEntity("org_cache", datastoreTestOrg+"_private_release_tests", map[string]string{
		"OrgId": datastoreTestOrg, "Key": "private", "category": "release_tests", "Value": "own key must survive", "PublicAuthorization": "fixture-public",
	}))
	response := requestWorkflowAPI(HandleDeleteCacheKeyPost, http.MethodPost, "/api/v1/orgs/"+isolationOtherOrg+"/delete_cache",
		`{"org_id":"`+isolationOtherOrg+`","key":"private","category":"release_tests"}`)
	status, result := requestDatastoreKey(t, "private", "release_tests")
	if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || status != http.StatusOK || result["value"] != "own key must survive" {
		t.Fatalf("foreign delete was redirected to own key: delete HTTP %d, own read HTTP %d, %#v", response.Code, status, result)
	}
}

func TestFileAPICannotAccessOrMutateAnotherOrganization(t *testing.T) {
	const id = "file_00000000-0000-4000-8000-000000000098"
	for _, operation := range []struct {
		name, method, suffix, status string
		handler                      http.HandlerFunc
	}{{"metadata", http.MethodGet, "", "active", HandleGetFileMeta},
		{"download", http.MethodGet, "/content", "active", HandleGetFileContent},
		{"edit", http.MethodPut, "/edit", "active", HandleEditFile},
		{"delete", http.MethodDelete, "", "active", HandleDeleteFile},
		{"upload", http.MethodPost, "/upload", "created", HandleUploadFile}} {
		t.Run(operation.name, func(t *testing.T) {
			fixture := newFileAPIFixture(t)
			path := filepath.Join(t.TempDir(), "foreign-file")
			if err := os.WriteFile(path, []byte("other-org private file bytes"), 0600); err != nil {
				t.Fatal(err)
			}
			fixture.entities = append(fixture.entities, datastoreEntity("Files", id, map[string]string{
				"id": id, "org_id": isolationOtherOrg, "filename": "private.bin", "status": operation.status, "storage_area": "local", "download_path": path,
			}))
			var response *httptest.ResponseRecorder
			if operation.name == "upload" {
				response = uploadFileThroughAPI(t, id, "private.bin", []byte("unauthorized upload"))
			} else {
				response = requestWorkflowAPI(operation.handler, operation.method, "/api/v1/files/"+id+operation.suffix, "unauthorized edit")
			}
			var result map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || result["success"] != false || strings.Contains(response.Body.String(), "other-org private file bytes") {
				t.Fatalf("foreign file access was not denied: HTTP %d, %#v", response.Code, result)
			}
		})
	}
}

func TestWorkflowAPIPrivateReadsAndRevisionsRemainOrganizationScoped(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{"definition": GetSpecificWorkflow, "revisions": GetWorkflowRevisions} {
		t.Run(name, func(t *testing.T) {
			fixture := newDatastoreAPIFixture(t)
			fixture.entities = append(fixture.entities, datastoreEntity("workflow", workflowTestID, map[string]string{
				"id": workflowTestID, "name": "private foreign workflow", "org_id": isolationOtherOrg, "owner": "another-user",
			}))
			path := "/api/v1/workflows/" + workflowTestID
			if name == "revisions" {
				path += "/revisions"
			}
			response := requestWorkflowAPI(handler, http.MethodGet, path, "")
			var result map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || result["success"] != false || strings.Contains(response.Body.String(), "private foreign workflow") {
				t.Fatalf("private workflow %s was not isolated: HTTP %d, %#v", name, response.Code, result)
			}
		})
	}
}

func TestFileAPIAuthorizedSuborgHeaderCanCreateUploadReadAndDelete(t *testing.T) {
	fixture := newFileAPIFixture(t)
	fixture.entities = append(fixture.entities, datastoreEntity("Organizations", isolationOtherOrg, map[string]string{"id": isolationOtherOrg}))
	user := User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: "admin",
		ActiveOrg: OrgMini{Id: isolationOtherOrg}, Orgs: []string{datastoreTestOrg, isolationOtherOrg}}
	data, err := json.Marshal(user)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetCache(context.Background(), datastoreTestAPIKey+isolationOtherOrg, data, 60); err != nil {
		t.Fatal(err)
	}
	requestAsSuborg := func(handler http.HandlerFunc, method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+datastoreTestAPIKey)
		request.Header.Set("Org-Id", isolationOtherOrg)
		response := httptest.NewRecorder()
		handler(response, request)
		return response
	}
	created := requestAsSuborg(HandleCreateFile, http.MethodPost, "/api/v1/files/create", `{"org_id":"`+isolationOtherOrg+`","filename":"suborg.bin","workflow_id":"global","namespace":"release_tests"}`)
	var result map[string]interface{}
	if err := json.Unmarshal(created.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	id, _ := result["id"].(string)
	if created.Code != http.StatusOK || result["success"] != true || !strings.HasPrefix(id, "file_") {
		t.Fatalf("suborg create failed: HTTP %d, %#v", created.Code, result)
	}
	request := fileUploadRequest(t, id, "suborg.bin", []byte("authorized suborg bytes"))
	request.Header.Set("Org-Id", isolationOtherOrg)
	upload := httptest.NewRecorder()
	HandleUploadFile(upload, request)
	if upload.Code != http.StatusOK {
		t.Fatalf("suborg upload failed: HTTP %d, %s", upload.Code, upload.Body.String())
	}
	content := requestAsSuborg(HandleGetFileContent, http.MethodGet, "/api/v1/files/"+id+"/content", "")
	if content.Code != http.StatusOK || content.Body.String() != "authorized suborg bytes" {
		t.Fatalf("suborg download failed: HTTP %d, %q", content.Code, content.Body.String())
	}
	meta := requestAsSuborg(HandleGetFileMeta, http.MethodGet, "/api/v1/files/"+id, "")
	var metadata File
	if err := json.Unmarshal(meta.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}
	if meta.Code != http.StatusOK || metadata.OrgId != isolationOtherOrg {
		t.Fatalf("suborg file ended up in wrong organization: HTTP %d, %q", meta.Code, metadata.OrgId)
	}
	deleted := requestAsSuborg(HandleDeleteFile, http.MethodDelete, "/api/v1/files/"+id, "")
	if err := json.Unmarshal(deleted.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if deleted.Code != http.StatusOK || result["success"] != true {
		t.Fatalf("suborg delete failed: HTTP %d, %#v", deleted.Code, result)
	}
}

func TestFileAPILegacyDatastoreFieldCannotMakeDeduplicationCrossOrganizations(t *testing.T) {
	fixture := newFileAPIFixture(t)
	const foreignID = "file_00000000-0000-4000-8000-000000000088"
	const foreignAPIKey = "00000000-0000-4000-8000-000000000089"
	payload := []byte("identical payload across organizations")
	path := filepath.Join(t.TempDir(), "foreign-blob")
	if err := os.WriteFile(path, payload, 0600); err != nil {
		t.Fatal(err)
	}
	file := File{Id: foreignID, OrgId: isolationOtherOrg, Filename: "foreign.bin", Status: "active", StorageArea: "local", DownloadPath: path, Md5sum: fmt.Sprintf("%x", md5.Sum(payload)), FileSize: int64(len(payload))}
	fixture.entities = append(fixture.entities,
		datastoreEntity("Organizations", isolationOtherOrg, map[string]string{"id": isolationOtherOrg}),
		datastoreEntity("Files", foreignID, map[string]string{"id": foreignID, "org_id": isolationOtherOrg, "filename": file.Filename, "status": "active", "storage_area": "local", "download_path": path, "md5_sum": file.Md5sum, "removed_legacy_field": "old schema value"}),
	)
	// Normalized cached metadata is readable while queries encounter an older schema.
	for key, value := range map[string]interface{}{
		"Files_" + foreignID:              file,
		foreignAPIKey + isolationOtherOrg: User{Id: "other-user", Username: "scheduler@shuffler.io", Role: "admin", ActiveOrg: OrgMini{Id: isolationOtherOrg}},
	} {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := SetCache(context.Background(), key, data, 60); err != nil {
			t.Fatal(err)
		}
	}
	readForeign := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/files/"+foreignID+"/content", nil)
		request.Header.Set("Authorization", "Bearer "+foreignAPIKey)
		request.Header.Set("Org-Id", isolationOtherOrg)
		response := httptest.NewRecorder()
		HandleGetFileContent(response, request)
		return response
	}
	before := readForeign()
	if before.Code != http.StatusOK || before.Body.String() != string(payload) {
		t.Fatalf("foreign owner control failed: HTTP %d, %q", before.Code, before.Body.String())
	}
	ownID := createFileThroughAPI(t, "own.bin")
	upload := uploadFileThroughAPI(t, ownID, "own.bin", payload)
	if upload.Code != http.StatusOK {
		t.Fatalf("own upload failed: HTTP %d", upload.Code)
	}
	deleted := requestWorkflowAPI(HandleDeleteFile, http.MethodDelete, "/api/v1/files/"+ownID, "")
	if deleted.Code != http.StatusOK {
		t.Fatalf("own delete failed: HTTP %d", deleted.Code)
	}
	after := readForeign()
	if after.Code != http.StatusOK || after.Body.String() != string(payload) {
		t.Fatalf("own file lifecycle damaged another organization: foreign read HTTP %d, %q", after.Code, after.Body.String())
	}
}

// ---- Consolidated from notifications_test.go ----

func newNotificationAPIFixture(t *testing.T) *datastoreAPIFixture {
	t.Helper()
	fixture := newDatastoreAPIFixture(t)
	project.Environment = "cloud"
	previous := standalone
	standalone = false
	t.Cleanup(func() { standalone = previous })
	return fixture
}

func notificationRequest(handler http.HandlerFunc, method, path, body, org string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+datastoreTestAPIKey)
	request.Header.Set("Org-Id", org)
	response := httptest.NewRecorder()
	handler(response, request)
	return response
}

func notificationList(t *testing.T, org, query string) []Notification {
	t.Helper()
	response := notificationRequest(HandleGetNotifications, http.MethodGet, "/api/v1/notifications"+query, "", org)
	var body NotificationResponse
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || !body.Success {
		t.Fatalf("notification list failed: HTTP %d, %s", response.Code, response.Body.String())
	}
	return body.Notifications
}

func TestNotificationAPICreateReadMarkAndUnreadFilter(t *testing.T) {
	newNotificationAPIFixture(t)
	created := requestWorkflowAPI(HandleCreateNotification, http.MethodPost, "/api/v1/notifications",
		`{"title":"release test alert","description":"controlled failure","reference_url":"/release-tests/notice","severity":"high","origin":"release-tests"}`)
	if created.Code != http.StatusOK {
		t.Fatalf("create failed: HTTP %d, %s", created.Code, created.Body.String())
	}
	items := notificationList(t, datastoreTestOrg, "")
	if len(items) != 1 || items[0].Title != "release test alert" || items[0].Description != "controlled failure" || items[0].OrgId != datastoreTestOrg || items[0].ReferenceUrl != "/release-tests/notice" || items[0].Severity != "high" || items[0].Origin != "release-tests" || items[0].Read {
		t.Fatalf("created notification was not visible with exact content: %+v", items)
	}
	read := requestWorkflowAPI(HandleMarkAsRead, http.MethodGet, "/api/v1/notifications/"+items[0].Id+"/markasread", "")
	if read.Code != http.StatusOK {
		t.Fatalf("mark-as-read failed: HTTP %d", read.Code)
	}
	if unread := notificationList(t, datastoreTestOrg, "?status=unread"); len(unread) != 0 {
		t.Fatalf("read notification remained unread: %+v", unread)
	}
	items = notificationList(t, datastoreTestOrg, "")
	if len(items) != 1 || !items[0].Read {
		t.Fatalf("read state was not persisted: %+v", items)
	}
}

func TestNotificationAPIDeduplicatesOnlyWithinTheTargetOrganization(t *testing.T) {
	fixture := newNotificationAPIFixture(t)
	fixture.entities = append(fixture.entities, datastoreEntity("Organizations", isolationOtherOrg, map[string]string{"id": isolationOtherOrg}))
	user, err := json.Marshal(User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: "admin", ActiveOrg: OrgMini{Id: isolationOtherOrg}, Orgs: []string{datastoreTestOrg, isolationOtherOrg}})
	if err != nil {
		t.Fatal(err)
	}
	if err := SetCache(context.Background(), datastoreTestAPIKey+isolationOtherOrg, user, 60); err != nil {
		t.Fatal(err)
	}
	body := `{"title":"shared alert shape","description":"same failure type","reference_url":"/apps/authentication","severity":"high","origin":"oauth"}`
	for _, org := range []string{datastoreTestOrg, isolationOtherOrg} {
		for attempt := 0; attempt < 2; attempt++ {
			response := notificationRequest(HandleCreateNotification, http.MethodPost, "/api/v1/notifications", body, org)
			if response.Code != http.StatusOK {
				t.Fatalf("create failed for %s: HTTP %d", org, response.Code)
			}
		}
		items := notificationList(t, org, "")
		if len(items) != 1 || items[0].OrgId != org || items[0].ReferenceUrl != "/apps/authentication" {
			t.Fatalf("notification was lost or duplicated in org %s: %+v", org, items)
		}
	}
}

func TestNotificationAPIForeignOrganizationCannotBeTargetedByBodyOrMarkRead(t *testing.T) {
	fixture := newNotificationAPIFixture(t)
	const id = "00000000-0000-4000-8000-000000000081"
	fixture.entities = append(fixture.entities,
		datastoreEntity("Organizations", isolationOtherOrg, map[string]string{"id": isolationOtherOrg}),
		datastoreEntity("notifications", id, map[string]string{"id": id, "org_id": isolationOtherOrg, "title": "foreign private alert", "description": "foreign private detail"}),
	)
	created := requestWorkflowAPI(HandleCreateNotification, http.MethodPost, "/api/v1/notifications", `{"title":"foreign edit","org_id":"`+isolationOtherOrg+`"}`)
	marked := requestWorkflowAPI(HandleMarkAsRead, http.MethodGet, "/api/v1/notifications/"+id+"/markasread", "")
	for _, response := range []*httptest.ResponseRecorder{created, marked} {
		var result map[string]interface{}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || result["success"] != false || strings.Contains(response.Body.String(), "foreign private detail") {
			t.Fatalf("foreign notification access was not denied: HTTP %d, %#v", response.Code, result)
		}
	}
	if items := notificationList(t, datastoreTestOrg, ""); len(items) != 0 {
		t.Fatalf("foreign notification leaked into own list: %+v", items)
	}
}

func TestNotificationAPIFailedWriteCanBeRetriedWithoutLosingTheAlert(t *testing.T) {
	fixture := newNotificationAPIFixture(t)
	body := `{"title":"retry alert","description":"controlled write failure","reference_url":"/release-tests/notification-retry","severity":"high","origin":"release-tests"}`
	fixture.rejectWritesToKind = "notifications"
	rejected := requestWorkflowAPI(HandleCreateNotification, http.MethodPost, "/api/v1/notifications", body)
	if rejected.Code != http.StatusInternalServerError {
		t.Fatalf("failed write was not reported: HTTP %d", rejected.Code)
	}
	fixture.rejectWritesToKind = ""
	retried := requestWorkflowAPI(HandleCreateNotification, http.MethodPost, "/api/v1/notifications", body)
	if retried.Code != http.StatusOK {
		t.Fatalf("retry failed: HTTP %d", retried.Code)
	}
	items := notificationList(t, datastoreTestOrg, "")
	if len(items) != 1 || items[0].Title != "retry alert" {
		t.Fatalf("successful retry silently lost alert: %+v", items)
	}
}

func TestNotificationAPIExecutionFailureContextIsBoundToTheReferencedExecution(t *testing.T) {
	for _, org := range []string{datastoreTestOrg, isolationOtherOrg} {
		t.Run("execution_org="+org, func(t *testing.T) {
			newNotificationAPIFixture(t)
			const executionID = "00000000-0000-4000-8000-000000000082"
			const nodeID = "00000000-0000-4000-8000-000000000083"
			action := Action{ID: nodeID, Label: "private refresh label", Name: "refresh_token", AppName: "Private OAuth app"}
			execution := WorkflowExecution{ExecutionId: executionID, WorkflowId: workflowTestID, ExecutionOrg: org, OrgId: org, Status: "FAILURE",
				Workflow: Workflow{ID: workflowTestID, OrgId: org, Actions: []Action{action}}, Results: []ActionResult{{Action: action, Status: "FAILURE", Result: `{"success":false,"reason":"private OAuth failure detail"}`}}}
			data, err := json.Marshal(execution)
			if err != nil {
				t.Fatal(err)
			}
			if err := SetCache(context.Background(), "workflowexecution_"+executionID, data, 60); err != nil {
				t.Fatal(err)
			}
			created := requestWorkflowAPI(HandleCreateNotification, http.MethodPost, "/api/v1/notifications",
				`{"title":"execution failure","description":"safe caller text","reference_url":"/workflows/`+workflowTestID+`?execution_id=`+executionID+`&node=`+nodeID+`","severity":"high","origin":"workflow"}`)
			items := notificationList(t, datastoreTestOrg, "")
			if org != datastoreTestOrg {
				for _, item := range items {
					if item.FailureReason == "private OAuth failure detail" || item.NodeLabel == "private refresh label" || item.AppName == "Private OAuth app" {
						t.Fatalf("notification resolved another organization's private execution: %+v", item)
					}
				}
				return
			}
			if created.Code != http.StatusOK || len(items) != 1 || items[0].ExecutionId != executionID || items[0].WorkflowId != workflowTestID || items[0].NodeId != nodeID || items[0].NodeStatus != "FAILURE" || items[0].FailureReason != "private OAuth failure detail" {
				t.Fatalf("failure context was not tied to its execution: HTTP %d, %+v", created.Code, items)
			}
		})
	}
}

func TestNotificationAPISeverityFilterCanFindTheSeverityThatWasSubmitted(t *testing.T) {
	newNotificationAPIFixture(t)
	created := requestWorkflowAPI(HandleCreateNotification, http.MethodPost, "/api/v1/notifications", `{"title":"critical case","description":"case-sensitive severity","severity":"CRITICAL","origin":"release-tests"}`)
	if created.Code != http.StatusOK {
		t.Fatalf("create failed: HTTP %d", created.Code)
	}
	items := notificationList(t, datastoreTestOrg, "?severity=CRITICAL")
	if len(items) != 1 || items[0].Title != "critical case" {
		t.Fatalf("severity filter hid the submitted alert: %+v", items)
	}
}

func TestNotificationAPIMissingAndInvalidCredentialsCannotReadOrMutate(t *testing.T) {
	newNotificationAPIFixture(t)
	created := requestWorkflowAPI(HandleCreateNotification, http.MethodPost, "/api/v1/notifications", `{"title":"private alert","description":"private failure detail"}`)
	items := notificationList(t, datastoreTestOrg, "")
	if created.Code != http.StatusOK || len(items) != 1 {
		t.Fatalf("failed to prepare alert: HTTP %d, %+v", created.Code, items)
	}
	for _, credential := range []string{"", "Bearer invalid-release-test-key"} {
		for _, endpoint := range []struct {
			name, method, path, body string
			handler                  http.HandlerFunc
		}{
			{"list", http.MethodGet, "/api/v1/notifications", "", HandleGetNotifications},
			{"create", http.MethodPost, "/api/v1/notifications", `{"title":"unauthorized alert"}`, HandleCreateNotification},
			{"mark", http.MethodGet, "/api/v1/notifications/" + items[0].Id + "/markasread", "", HandleMarkAsRead},
			{"clear", http.MethodGet, "/api/v1/notifications/clear", "", HandleClearNotifications},
		} {
			t.Run(endpoint.name+"/"+credential, func(t *testing.T) {
				request := httptest.NewRequest(endpoint.method, endpoint.path, strings.NewReader(endpoint.body))
				request.Header.Set("Authorization", credential)
				request.Header.Set("Org-Id", datastoreTestOrg)
				response := httptest.NewRecorder()
				endpoint.handler(response, request)
				var result map[string]interface{}
				if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || result["success"] != false || strings.Contains(response.Body.String(), "private failure detail") {
					t.Fatalf("unauthorized request was not denied: HTTP %d, %s", response.Code, response.Body.String())
				}
			})
		}
	}
	remaining := notificationList(t, datastoreTestOrg, "?status=unread")
	if len(remaining) != 1 || remaining[0].Id != items[0].Id {
		t.Fatalf("denied mutations changed unread alerts: %+v", remaining)
	}
}

func TestNotificationAPIFailedReadStateWriteIsReportedAndRetryable(t *testing.T) {
	for _, operation := range []struct {
		name, path string
		handler    http.HandlerFunc
	}{
		{"mark", "/api/v1/notifications/%s/markasread", HandleMarkAsRead},
		{"clear", "/api/v1/notifications/clear", HandleClearNotifications},
	} {
		t.Run(operation.name, func(t *testing.T) {
			fixture := newNotificationAPIFixture(t)
			created := requestWorkflowAPI(HandleCreateNotification, http.MethodPost, "/api/v1/notifications", `{"title":"unread retry alert"}`)
			items := notificationList(t, datastoreTestOrg, "?status=unread")
			if created.Code != http.StatusOK || len(items) != 1 {
				t.Fatalf("failed to prepare unread alert: HTTP %d, %+v", created.Code, items)
			}
			path := strings.ReplaceAll(operation.path, "%s", items[0].Id)
			fixture.rejectWritesToKind = "notifications"
			rejected := requestWorkflowAPI(operation.handler, http.MethodGet, path, "")
			var result map[string]interface{}
			if err := json.Unmarshal(rejected.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if rejected.Code < 500 || result["success"] != false {
				t.Errorf("failed read-state write was acknowledged: HTTP %d, %s", rejected.Code, rejected.Body.String())
			}
			remaining := notificationList(t, datastoreTestOrg, "?status=unread")
			if len(remaining) != 1 || remaining[0].Id != items[0].Id {
				t.Fatalf("failed write changed unread state: %+v", remaining)
			}
			fixture.rejectWritesToKind = ""
			retried := requestWorkflowAPI(operation.handler, http.MethodGet, path, "")
			if retried.Code != http.StatusOK || len(notificationList(t, datastoreTestOrg, "?status=unread")) != 0 {
				t.Fatalf("read-state retry did not persist: HTTP %d", retried.Code)
			}
		})
	}
}

// ---- Consolidated from rls_test.go ----

// Helper to compare JSON semantically (ignores key order)
func jsonEqual(a, b string) bool {
	var ma, mb any
	if err := json.Unmarshal([]byte(a), &ma); err != nil {
		return false
	}
	if err := json.Unmarshal([]byte(b), &mb); err != nil {
		return false
	}
	return deepEqual(ma, mb)
}

func deepEqual(a, b any) bool {
	switch aa := a.(type) {
	case map[string]any:
		bb, ok := b.(map[string]any)
		if !ok || len(aa) != len(bb) {
			return false
		}
		for k, v := range aa {
			if !deepEqual(v, bb[k]) {
				return false
			}
		}
		return true
	case []any:
		bb, ok := b.([]any)
		if !ok || len(aa) != len(bb) {
			return false
		}
		for i := range aa {
			if !deepEqual(aa[i], bb[i]) {
				return false
			}
		}
		return true
	default:
		return a == b
	}
}

func TestEvalPolicyJSON_Comprehensive(t *testing.T) {
	tests := []struct {
		name       string
		policy     string
		oldJSON    string
		newJSON    string
		wantJSON   string
		wantOk     bool
		wantReason string
	}{
		// ---------------------- 1. Basic Merging ----------------------
		{
			name:       "merge_top-level_allowed_field",
			policy:     `merge if allowed_fields["hello","foo"]`,
			oldJSON:    `{"foo":"bar","hello":"world"}`,
			newJSON:    `{"hello":"you"}`,
			wantJSON:   `{"foo":"bar","hello":"you"}`,
			wantOk:     true,
			wantReason: "",
		},
		{
			name:       "merge_allowed_field_partial_update",
			policy:     `merge if allowed_fields["nested","missing"]`,
			oldJSON:    `{"nested":{"a":1}}`,
			newJSON:    `{"nested":{"a":2}}`,
			wantJSON:   `{"nested":{"a":2}}`,
			wantOk:     true,
			wantReason: "",
		},

		// ---------------------- 2. Overwrite / Shape Checks ----------------------
		{
			name:       "overwrite_same_shape_success",
			policy:     `overwrite if same_shape`,
			oldJSON:    `{"a":1,"b":2}`,
			newJSON:    `{"a":10,"b":20}`,
			wantJSON:   `{"a":10,"b":20}`,
			wantOk:     true,
			wantReason: "",
		},
		{
			name:       "overwrite_shape_mismatch_fails",
			policy:     `overwrite if same_shape`,
			oldJSON:    `{"a":1}`,
			newJSON:    `{"a":1,"b":2}`,
			wantJSON:   `{"a":1}`,
			wantOk:     false,
			wantReason: "no matching allow rule",
		},

		// ---------------------- 3. Deny / Deletion Logic ----------------------
		{
			name:     "deny_deleted_field_simple",
			policy:   `deny if has_deleted_field`,
			oldJSON:  `{"a":1,"b":2}`,
			newJSON:  `{"a":1}`,
			wantJSON: `{"a":1,"b":2}`,
			wantOk:   false,
			// UPDATED: Now expects specific path
			wantReason: "deny: field deletion detected at 'b'",
		},
		{
			name:     "deny_deleted_field_nested",
			policy:   `deny if has_deleted_field`,
			oldJSON:  `{"nested":{"x":1,"y":2}}`,
			newJSON:  `{"nested":{"x":1}}`,
			wantJSON: `{"nested":{"x":1,"y":2}}`,
			wantOk:   false,
			// UPDATED: Now expects nested path
			wantReason: "deny: field deletion detected at 'nested.y'",
		},
		{
			// Implicit Merge + Injection (Should be allowed if only deny rules exist)
			name:       "deny_only_allows_injection",
			policy:     `deny if has_deleted_field`,
			oldJSON:    `{"a":1}`,
			newJSON:    `{"a":1, "b":2}`,
			wantJSON:   `{"a":1, "b":2}`,
			wantOk:     true,
			wantReason: "",
		},

		// ---------------------- 4. Interaction: Merge + Deny ----------------------
		{
			name:       "merge_allowed_and_deny_deleted",
			policy:     `merge if allowed_fields["nested"]; deny if has_deleted_field`,
			oldJSON:    `{"nested":{"a":1,"b":2},"keep":42}`,
			newJSON:    `{"nested":{"b":20},"keep":42}`,
			wantJSON:   `{"nested":{"a":1,"b":20},"keep":42}`,
			wantOk:     true,
			wantReason: "",
		},
		{
			name:       "merge_safely_ignores_missing_unallowed_fields",
			policy:     `merge if allowed_fields["nested"]; deny if has_deleted_field`,
			oldJSON:    `{"nested":{"a":1,"b":2},"keep":42}`,
			newJSON:    `{"nested":{"b":20}}`,                 // 'keep' is missing here
			wantJSON:   `{"nested":{"a":1,"b":20},"keep":42}`, // 'keep' is preserved by merge logic
			wantOk:     true,
			wantReason: "",
		},

		// ---------------------- 5. Complex Nested / Edge Cases ----------------------
		{
			name:       "nested_overwrite_same_shape",
			policy:     `overwrite if same_shape`,
			oldJSON:    `{"nested":{"x":1,"y":2}}`,
			newJSON:    `{"nested":{"x":10,"y":20}}`,
			wantJSON:   `{"nested":{"x":10,"y":20}}`,
			wantOk:     true,
			wantReason: "",
		},
		{
			name:       "allow_type_change_string_to_map",
			policy:     `deny if has_deleted_field`,
			oldJSON:    `{"a": "value"}`,
			newJSON:    `{"a": {"sub": 1}}`,
			wantJSON:   `{"a": {"sub": 1}}`,
			wantOk:     true,
			wantReason: "",
		},
		{
			name:     "deny_type_change_map_to_string",
			policy:   `deny if has_deleted_field`,
			oldJSON:  `{"a": {"sub": 1}}`,
			newJSON:  `{"a": "value"}`,
			wantJSON: `{"a": {"sub": 1}}`,
			wantOk:   false,
			// UPDATED: "a" is the key where the map structure disappeared
			wantReason: "deny: field deletion detected at 'a'",
		},

		// ---------------------- 6. Array Deletion Logic ----------------------
		{
			// FAIL: Explicitly removing a field from an ID-ed item
			name:     "deny_deleted_nested_in_array",
			policy:   `deny if has_deleted_field`,
			oldJSON:  `{"list": [ {"id": 1, "secret": "keep_me"}, {"id": 2} ]}`,
			newJSON:  `{"list": [ {"id": 1}, {"id": 2} ]}`,
			wantJSON: `{"list": [ {"id": 1, "secret": "keep_me"}, {"id": 2} ]}`,
			wantOk:   false,
			// UPDATED PATH: Uses [id=1]
			wantReason: "deny: field deletion detected at 'list[id=1].secret'",
		},

		// ---------------------- 7. Smart Merge Logic (Delta Updates) ----------------------
		{
			// SUCCESS: User sends ONLY the new item.
			// Smart Merge sees ID 2 is new, so it APPENDS it. ID 1 is preserved.
			// Old Logic would have failed/overwritten. New Logic allows this.
			name:    "nested_array_smart_append",
			policy:  "merge if always; deny if has_deleted_field",
			oldJSON: `{"metadata":{"tasks":[{"id":1,"title":"Keep Me"}]}}`,
			newJSON: `{"metadata":{"tasks":[{"id":2}]}}`,
			// Result: Combined List
			wantJSON:   `{"metadata":{"tasks":[{"id":1,"title":"Keep Me"},{"id":2}]}}`,
			wantOk:     true,
			wantReason: "",
		},
		{
			// SUCCESS: User sends Full List (No Duplication).
			// Smart Merge sees ID 1 exists (merges it), ID 2 is new (appends it).
			name:    "nested_array_smart_merge_no_dupes",
			policy:  "merge if always; deny if has_deleted_field",
			oldJSON: `{"metadata":{"tasks":[{"id":1,"title":"Keep Me"}]}}`,
			newJSON: `{"metadata":{"tasks":[{"id":1,"title":"Keep Me"},{"id":2,"title":"New Task"}]}}`,
			// Result: Exact match (No "Keep Me" duplication)
			wantJSON:   `{"metadata":{"tasks":[{"id":1,"title":"Keep Me"},{"id":2,"title":"New Task"}]}}`,
			wantOk:     true,
			wantReason: "",
		},
		{
			// SUCCESS: Patch Existing Item via Merge
			// User sends partial data for ID 1. Smart Merge updates it.
			name:    "nested_array_smart_patch",
			policy:  "merge; deny if has_deleted_field",
			oldJSON: `{"tasks": [{"id":1, "title":"Old", "status":"open"}]}`,
			newJSON: `{"tasks": [{"id":1, "status":"closed"}]}`,
			// Result: Title preserved (from Old), Status updated (from New)
			wantJSON:   `{"tasks": [{"id":1, "status":"closed","title":"Old"}]}`,
			wantOk:     true,
			wantReason: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotJSON, gotOk, gotReason := EvalPolicyJSON(tt.policy, tt.oldJSON, tt.newJSON)

			if gotOk != tt.wantOk {
				t.Errorf("\nCheck: %s\nWanted OK: %v\nGot OK:    %v\nReason:    %q", tt.name, tt.wantOk, gotOk, gotReason)
			}

			// Only check reason if we expected a failure
			if !tt.wantOk && gotReason != tt.wantReason {
				t.Errorf("\nCheck: %s\nWanted Reason: %q\nGot Reason:    %q", tt.name, tt.wantReason, gotReason)
			}

			if !jsonEqual(gotJSON, tt.wantJSON) {
				t.Errorf("\nCheck: %s\nWanted JSON: %s\nGot JSON:    %s", tt.name, tt.wantJSON, gotJSON)
			}
		})
	}
}

// ---- Consolidated from schedules_test.go ----

const scheduleAPIPath = "/api/v1/workflows/schedules"

func seedScheduleAPI(t *testing.T) ScheduleOld {
	t.Helper()
	item := ScheduleOld{Id: "00000000-0000-4000-8000-000000000141", Name: "release schedule", Org: datastoreTestOrg,
		WorkflowId: workflowTestID, Seconds: 300, Frequency: "*/5 * * * *", Environment: "cloud", Status: "running",
		Argument: `{"marker":"owned schedule input"}`}
	foreign := item
	foreign.Id, foreign.Org, foreign.Argument = "00000000-0000-4000-8000-000000000142", isolationOtherOrg, "foreign-private-schedule-input"
	for _, schedule := range []ScheduleOld{item, foreign} {
		if _, err := project.Dbclient.Put(context.Background(), datastore.NameKey("schedules", schedule.Id, nil), &schedule); err != nil {
			t.Fatal(err)
		}
	}
	return item
}

func TestScheduleAPIEmptyOrganizationReturnsAJSONList(t *testing.T) {
	newDatastoreAPIFixture(t)
	project.Environment = "cloud"
	response := requestWorkflowAPI(HandleGetSchedules, http.MethodGet, scheduleAPIPath, "")
	var body interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	items, ok := body.([]interface{})
	if response.Code != http.StatusOK || !ok || len(items) != 0 {
		t.Fatalf("empty schedule list is not a JSON array: HTTP %d, %s", response.Code, response.Body.String())
	}
}

func TestScheduleAPIListPreservesOwnedConfigurationAndExcludesForeignOrg(t *testing.T) {
	newDatastoreAPIFixture(t)
	project.Environment = "cloud"
	want := seedScheduleAPI(t)
	response := requestWorkflowAPI(HandleGetSchedules, http.MethodGet, scheduleAPIPath, "")
	var items []ScheduleOld
	if err := json.Unmarshal(response.Body.Bytes(), &items); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || len(items) != 1 {
		t.Fatalf("owned schedule list failed: HTTP %d, items=%d", response.Code, len(items))
	}
	got := items[0]
	if got.Id != want.Id || got.Org != want.Org || got.WorkflowId != want.WorkflowId || got.Frequency != want.Frequency || got.Seconds != want.Seconds || got.Argument != want.Argument || got.Status != want.Status {
		t.Fatal("schedule list lost identity or execution configuration")
	}
	if strings.Contains(response.Body.String(), "foreign-private-schedule-input") {
		t.Fatal("schedule list exposed the other organization's input")
	}
}

func TestScheduleAPIMissingInvalidAndNonAdminCredentialsAreDenied(t *testing.T) {
	for _, mode := range []string{"missing", "invalid", "org-reader", "user"} {
		t.Run(mode, func(t *testing.T) {
			newDatastoreAPIFixture(t)
			project.Environment = "cloud"
			seedScheduleAPI(t)
			credential := ""
			if mode == "invalid" {
				credential = "Bearer 00000000-0000-4000-8000-000000000143"
			} else if mode != "missing" {
				credential = "Bearer " + datastoreTestAPIKey
				user, err := json.Marshal(User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: mode, ActiveOrg: OrgMini{Id: datastoreTestOrg}})
				if err != nil {
					t.Fatal(err)
				}
				if err := SetCache(context.Background(), datastoreTestAPIKey+datastoreTestOrg, user, 60); err != nil {
					t.Fatal(err)
				}
			}
			request := httptest.NewRequest(http.MethodGet, scheduleAPIPath, nil)
			request.Header.Set("Authorization", credential)
			request.Header.Set("Org-Id", datastoreTestOrg)
			response := httptest.NewRecorder()
			HandleGetSchedules(response, request)
			var body map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || body["success"] != false || strings.Contains(response.Body.String(), "schedule-input") {
				t.Fatalf("untrusted schedule read was not safely denied: HTTP %d", response.Code)
			}
		})
	}
}

func TestScheduleAPIOrgHeaderRequiresMembership(t *testing.T) {
	for _, authorized := range []bool{false, true} {
		name := "forged header"
		if authorized {
			name = "authorized suborg"
		}
		t.Run(name, func(t *testing.T) {
			fixture := newDatastoreAPIFixture(t)
			project.Environment = "cloud"
			seedScheduleAPI(t)
			fixture.entities = append(fixture.entities, datastoreEntity("Organizations", isolationOtherOrg, map[string]string{"id": isolationOtherOrg}))
			user := User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: "admin", ApiKey: datastoreTestAPIKey,
				ActiveOrg: OrgMini{Id: datastoreTestOrg}, Orgs: []string{datastoreTestOrg}}
			if authorized {
				user.Orgs = append(user.Orgs, isolationOtherOrg)
			}
			encoded, err := json.Marshal([]User{user})
			if err != nil {
				t.Fatal(err)
			}
			if err := SetCache(context.Background(), "Users_"+datastoreTestAPIKey, encoded, 60); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodGet, scheduleAPIPath, nil)
			request.Header.Set("Authorization", "Bearer "+datastoreTestAPIKey)
			request.Header.Set("Org-Id", isolationOtherOrg)
			response := httptest.NewRecorder()
			HandleGetSchedules(response, request)
			if authorized {
				var items []ScheduleOld
				if err := json.Unmarshal(response.Body.Bytes(), &items); err != nil {
					t.Fatal(err)
				}
				if response.Code != http.StatusOK || len(items) != 1 || items[0].Org != isolationOtherOrg || items[0].Id != "00000000-0000-4000-8000-000000000142" {
					t.Fatal("authorized organization switch did not select its own schedules")
				}
			} else {
				var body map[string]interface{}
				if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || body["success"] != false || strings.Contains(response.Body.String(), "foreign-private-schedule-input") {
					t.Fatal("forged org header exposed schedules")
				}
			}
		})
	}
}

func TestScheduleAPIFailedReadIsReportedAndRecovers(t *testing.T) {
	fixture := newDatastoreAPIFixture(t)
	project.Environment = "cloud"
	want := seedScheduleAPI(t)
	fixture.queryErrKind = "schedules"
	fixture.queryErr = status.Error(codes.PermissionDenied, "synthetic schedule read rejected")
	response := requestWorkflowAPI(HandleGetSchedules, http.MethodGet, scheduleAPIPath, "")
	var body map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code < 400 || body["success"] != false {
		t.Errorf("failed schedule read was reported as a successful empty list: HTTP %d", response.Code)
	}
	fixture.queryErr = nil
	response = requestWorkflowAPI(HandleGetSchedules, http.MethodGet, scheduleAPIPath, "")
	var items []ScheduleOld
	if err := json.Unmarshal(response.Body.Bytes(), &items); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || len(items) != 1 || items[0].Id != want.Id {
		t.Fatal("schedule read did not recover after the storage fault")
	}
}

// ---- Consolidated from workflow_test.go ----

const workflowTestID = "00000000-0000-4000-8000-000000000003"
const workflowOwnerAPIKey = "00000000-0000-4000-8000-000000000005"

func requestWorkflowAPI(handler http.HandlerFunc, method, path, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+datastoreTestAPIKey)
	request.Header.Set("Org-Id", datastoreTestOrg)
	response := httptest.NewRecorder()
	handler(response, request)
	return response
}

func TestWorkflowSaveMalformedJSONReturnsJSONError(t *testing.T) {
	fixture := newDatastoreAPIFixture(t)
	fixture.entities = append(fixture.entities, datastoreEntity("workflow", workflowTestID, map[string]string{
		"id": workflowTestID, "name": "existing workflow", "owner": "release-test-user", "org_id": datastoreTestOrg,
	}))
	for name, input := range map[string]string{
		"missing comma":   `{"name":"example" "description":"invalid separator"}`,
		"wrong name type": `{"name":123}`, "wrong action type": `{"actions":"invalid"}`,
		"invalid escape": `{"name":"bad\q"}`, "trailing data": `{} {}`, "empty body": "",
	} {
		t.Run(name, func(t *testing.T) {
			response := requestWorkflowAPI(SaveWorkflow, http.MethodPut, "/api/v1/workflows/"+workflowTestID, input)
			var body map[string]interface{}
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatalf("malformed request produced invalid JSON: HTTP %d, %s", response.Code, response.Body.String())
			}
			if response.Code != http.StatusBadRequest || body["success"] != false {
				t.Fatalf("malformed request returned HTTP %d, %#v", response.Code, body)
			}
		})
	}
}

func TestWorkflowCreateCannotMakeItselfPublic(t *testing.T) {
	newDatastoreAPIFixture(t)
	response := requestWorkflowAPI(SetNewWorkflow, http.MethodPost, "/api/v1/workflows", `{"name":"release workflow","public":true,"sharing":"public","actions":[{"id":"00000000-0000-4000-8000-000000000004","name":"repeat_back_to_me","environment":"Cloud"}]}`)
	var workflow Workflow
	if err := json.Unmarshal(response.Body.Bytes(), &workflow); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || len(workflow.ID) != 36 {
		t.Fatalf("workflow creation failed before privacy could be checked: HTTP %d", response.Code)
	}
	if workflow.Public || workflow.Sharing != "private" || workflow.OrgId != datastoreTestOrg || workflow.Owner != "release-test-user" {
		t.Errorf("workflow creation did not enforce private ownership: HTTP %d, public=%t, sharing=%q, org=%q, owner=%q", response.Code, workflow.Public, workflow.Sharing, workflow.OrgId, workflow.Owner)
	}
	loaded := requestWorkflowAPI(GetSpecificWorkflow, http.MethodGet, "/api/v1/workflows/"+workflow.ID, "")
	var saved Workflow
	if err := json.Unmarshal(loaded.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if loaded.Code != http.StatusOK || saved.ID != workflow.ID || saved.Name != "release workflow" || saved.Public || saved.OrgId != datastoreTestOrg {
		t.Errorf("created workflow was not privately retrievable: HTTP %d, public=%t, org=%q", loaded.Code, saved.Public, saved.OrgId)
	}
	anonymous := httptest.NewRecorder()
	GetSpecificWorkflow(anonymous, httptest.NewRequest(http.MethodGet, "/api/v1/workflows/"+workflow.ID, nil))
	if anonymous.Code != http.StatusUnauthorized && anonymous.Code != http.StatusForbidden {
		t.Fatalf("newly created private workflow was accessible anonymously: HTTP %d", anonymous.Code)
	}
}

func TestWorkflowSaveCannotForgePrivateWorkflowOwnership(t *testing.T) {
	workflow := publicWorkflowAPIFixture(t)
	workflow.Public = false
	workflow.Sharing = "private"
	if _, err := project.Dbclient.Put(context.Background(), datastore.NameKey("workflow", workflow.ID, nil), &workflow); err != nil {
		t.Fatal(err)
	}
	workflow.Owner = "release-test-user"
	workflow.OrgId = datastoreTestOrg
	workflow.Public = true
	workflow.Description = "forged private update"
	payload, err := json.Marshal(workflow)
	if err != nil {
		t.Fatal(err)
	}
	response := requestWorkflowAPI(SaveWorkflow, http.MethodPut, "/api/v1/workflows/"+workflowTestID, string(payload))
	var body map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || body["success"] != false {
		t.Errorf("forged ownership was not rejected: HTTP %d, %s", response.Code, response.Body.String())
	}
	source := readWorkflowAsOriginalOwner(t)
	if source.Owner != "another-user" || source.Public || source.Description != "" || len(source.Actions) != 1 {
		t.Fatalf("forged save changed private source: owner=%q, public=%t, description=%q", source.Owner, source.Public, source.Description)
	}
}

func publicWorkflowAPIFixture(t *testing.T) Workflow {
	t.Helper()
	newDatastoreAPIFixture(t)
	project.Environment = "cloud"
	t.Setenv("ALGOLIA_CLIENT", "")
	t.Setenv("ALGOLIA_SECRET", "")
	t.Setenv("GITHUB_USER_ALLOWLIST", "")
	workflow := Workflow{ID: workflowTestID, Name: "public source", Owner: "another-user", OrgId: isolationOtherOrg,
		Public: true, Sharing: "public", PreviouslySaved: true, IsValid: true,
		Start: "00000000-0000-4000-8000-000000000004",
		Actions: []Action{{ID: "00000000-0000-4000-8000-000000000004", Name: "repeat_back_to_me",
			Label: "echo", AppName: "Shuffle Tools", AppVersion: "1.0.0", AppID: "0123456789abcdef0123456789abcdef", Environment: "cloud", IsValid: true}}}
	for _, org := range []Org{
		{Id: datastoreTestOrg, ActiveApps: []string{workflow.Actions[0].AppID}, Users: []User{{Id: "release-test-user", Role: "admin"}}},
		{Id: isolationOtherOrg, ActiveApps: []string{workflow.Actions[0].AppID}, Users: []User{{Id: "another-user", Role: "admin"}}},
	} {
		owner := org.Users[0]
		owner.ActiveOrg = OrgMini{Id: org.Id}
		owner.Orgs = []string{org.Id}
		if _, err := project.Dbclient.Put(context.Background(), datastore.NameKey("Users", owner.Id, nil), &owner); err != nil {
			t.Fatal(err)
		}
		if _, err := project.Dbclient.Put(context.Background(), datastore.NameKey("Organizations", org.Id, nil), &org); err != nil {
			t.Fatal(err)
		}
	}
	app := WorkflowApp{ID: workflow.Actions[0].AppID, Name: "Shuffle Tools", AppVersion: "1.0.0",
		Actions: []WorkflowAppAction{{Name: "repeat_back_to_me"}}}
	for key, value := range map[string]interface{}{
		"apps_" + datastoreTestOrg: []WorkflowApp{app}, "apps_" + isolationOtherOrg: []WorkflowApp{app},
		"algolia_creator_":                      AlgoliaSearchCreator{ObjectID: "another-user"},
		workflowOwnerAPIKey + isolationOtherOrg: User{Id: "another-user", Username: "scheduler@shuffler.io", Role: "admin", ActiveOrg: OrgMini{Id: isolationOtherOrg}, Orgs: []string{isolationOtherOrg}},
	} {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := SetCache(context.Background(), key, data, 60); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := project.Dbclient.Put(context.Background(), datastore.NameKey("workflow", workflow.ID, nil), &workflow); err != nil {
		t.Fatal(err)
	}
	return workflow
}

func readWorkflowAsOriginalOwner(t *testing.T) Workflow {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/workflows/"+workflowTestID, nil)
	request.Header.Set("Authorization", "Bearer "+workflowOwnerAPIKey)
	request.Header.Set("Org-Id", isolationOtherOrg)
	response := httptest.NewRecorder()
	GetSpecificWorkflow(response, request)
	var workflow Workflow
	if err := json.Unmarshal(response.Body.Bytes(), &workflow); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK {
		t.Fatalf("public workflow owner read failed: HTTP %d", response.Code)
	}
	return workflow
}

func TestWorkflowSaveCopiesPublicWorkflowForNonOwner(t *testing.T) {
	workflow := publicWorkflowAPIFixture(t)
	payload, err := json.Marshal(workflow)
	if err != nil {
		t.Fatal(err)
	}
	response := requestWorkflowAPI(SaveWorkflow, http.MethodPut, "/api/v1/workflows/"+workflowTestID, string(payload))
	var body map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	newID, _ := body["new_id"].(string)
	if response.Code != http.StatusOK || body["success"] != true || len(newID) != 36 || newID == workflowTestID {
		t.Fatalf("public source was not copied to a new workflow: HTTP %d, %#v", response.Code, body)
	}
	loaded := requestWorkflowAPI(GetSpecificWorkflow, http.MethodGet, "/api/v1/workflows/"+newID, "")
	var copy Workflow
	if err := json.Unmarshal(loaded.Body.Bytes(), &copy); err != nil {
		t.Fatal(err)
	}
	if loaded.Code != http.StatusOK || copy.ID != newID || copy.Public || copy.Owner != "release-test-user" || copy.OrgId != datastoreTestOrg || copy.Name != "public source" {
		t.Fatalf("public source did not produce an owned private copy: HTTP %d, %+v", loaded.Code, copy)
	}
	if len(copy.Actions) != 1 || copy.Actions[0].Name != "repeat_back_to_me" {
		t.Fatal("copied workflow lost the source action")
	}
	source := readWorkflowAsOriginalOwner(t)
	if source.Owner != "another-user" || !source.Public || source.Description != "" || len(source.Actions) != 1 {
		t.Fatal("normal public copy modified the original workflow")
	}
}

func TestWorkflowSaveCannotOverwritePublicSourceByForgingOwner(t *testing.T) {
	workflow := publicWorkflowAPIFixture(t)
	workflow.Owner = "release-test-user"
	workflow.OrgId = datastoreTestOrg
	workflow.Description = "forged update"
	payload, err := json.Marshal(workflow)
	if err != nil {
		t.Fatal(err)
	}
	response := requestWorkflowAPI(SaveWorkflow, http.MethodPut, "/api/v1/workflows/"+workflowTestID, string(payload))
	var body map[string]interface{}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if response.Code == http.StatusOK && body["success"] == true {
		if id, _ := body["new_id"].(string); len(id) != 36 || id == workflowTestID {
			t.Errorf("forged owner save acknowledged without a separate copy: HTTP %d, %s", response.Code, response.Body.String())
		}
	} else if response.Code != http.StatusBadRequest && response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden {
		t.Errorf("unexpected save failure: HTTP %d, %s", response.Code, response.Body.String())
	}
	source := readWorkflowAsOriginalOwner(t)
	if source.Owner != "another-user" || !source.Public || source.Description != "" || len(source.Actions) != 1 {
		t.Fatalf("forged save changed the public source: id=%q, owner=%q, public=%t, description=%q", source.ID, source.Owner, source.Public, source.Description)
	}
}

func TestWorkflowReaderCannotCreateOrSave(t *testing.T) {
	newDatastoreAPIFixture(t)
	data, err := json.Marshal(User{Id: "release-test-user", Username: "scheduler@shuffler.io", Role: "org-reader", ActiveOrg: OrgMini{Id: datastoreTestOrg}})
	if err != nil {
		t.Fatal(err)
	}
	if err := SetCache(context.Background(), datastoreTestAPIKey+datastoreTestOrg, data, 60); err != nil {
		t.Fatal(err)
	}
	for _, request := range []struct {
		handler      http.HandlerFunc
		method, path string
	}{{SetNewWorkflow, http.MethodPost, "/api/v1/workflows"}, {SaveWorkflow, http.MethodPut, "/api/v1/workflows/" + workflowTestID}} {
		response := requestWorkflowAPI(request.handler, request.method, request.path, `{"name":"denied edit"}`)
		var body map[string]interface{}
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if (response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden) || body["success"] != false {
			t.Fatalf("read-only user was allowed to mutate a workflow: HTTP %d, %#v", response.Code, body)
		}
	}
}

func TestOrgCacheLowAmountWithAndWithoutCategory(t *testing.T) {
	categories := []struct {
		name     string
		category string
	}{
		{"without_category_empty", ""},
		{"without_category_default", "default"},
		{"with_category", "release_tests"},
		{"with_protected_category", "protected"},
	}

	for _, catCase := range categories {
		for _, count := range []int{0, 1, 3} {
			t.Run(fmt.Sprintf("%s_count_%d", catCase.name, count), func(t *testing.T) {
				fixture := newDatastoreAPIFixture(t)
				fixture.lookupErrKind = ""
				ctx := context.Background()

				normalizedCat := normalizeOrgCacheCategory(catCase.category)
				for i := 0; i < count; i++ {
					keyName := fmt.Sprintf("key_%d", i)
					cacheId := fmt.Sprintf("%s_%s", datastoreTestOrg, keyName)
					if normalizedCat != "" {
						cacheId = fmt.Sprintf("%s_%s", cacheId, normalizedCat)
					}
					item := CacheKeyData{
						OrgId:    datastoreTestOrg,
						Key:      keyName,
						Category: normalizedCat,
						Value:    fmt.Sprintf("val_%d", i),
						Edited:   int64(1000 + i),
						Created:  int64(1000 + i),
					}
					if _, err := project.Dbclient.Put(ctx, datastore.NameKey("org_cache", cacheId, nil), &item); err != nil {
						t.Fatal(err)
					}
				}

				fixture.mu.Lock()
				fixture.orgCacheQueryCount = 0
				fixture.orgCacheStartAfterCount = 0
				fixture.mu.Unlock()

				keys, cursor, err := GetAllCacheKeys(ctx, datastoreTestOrg, catCase.category, 100, "")
				if err != nil {
					t.Fatalf("GetAllCacheKeys failed: %v", err)
				}
				if len(keys) != count {
					t.Fatalf("expected %d keys, got %d", count, len(keys))
				}
				if cursor != "" {
					t.Fatalf("expected empty cursor when key count (%d) < max (100), got %q", count, cursor)
				}

				fixture.mu.Lock()
				qCount := fixture.orgCacheQueryCount
				saCount := fixture.orgCacheStartAfterCount
				fixture.mu.Unlock()
				if qCount != 1 || saCount != 0 {
					t.Fatalf("expected exactly 1 query and 0 START_AFTER queries on initial load, got queryCount=%d startAfterCount=%d", qCount, saCount)
				}

				// Second call must hit cache even for 0 or 1 keys, issuing 0 Datastore queries
				keys2, cursor2, err := GetAllCacheKeys(ctx, datastoreTestOrg, catCase.category, 100, "")
				if err != nil {
					t.Fatalf("second GetAllCacheKeys failed: %v", err)
				}
				if len(keys2) != count || cursor2 != "" {
					t.Fatalf("second GetAllCacheKeys returned len=%d cursor=%q, want len=%d cursor=\"\"", len(keys2), cursor2, count)
				}
				// Also verify a smaller max (e.g. 50) reuses the cached complete category without hitting Datastore
				keys50, cursor50, err := GetAllCacheKeys(ctx, datastoreTestOrg, catCase.category, 50, "")
				if err != nil || len(keys50) != count || cursor50 != "" {
					t.Fatalf("max=50 GetAllCacheKeys returned len=%d cursor=%q err=%v", len(keys50), cursor50, err)
				}

				fixture.mu.Lock()
				qCountAfter := fixture.orgCacheQueryCount
				fixture.mu.Unlock()
				if qCountAfter != 1 {
					t.Fatalf("expected cached reads to issue 0 additional queries, total queries=%d", qCountAfter)
				}

				// Write a new key via SetDatastoreKey and verify write-through list cache update (still 0 extra RunQuery)
				if err := SetDatastoreKey(ctx, CacheKeyData{
					OrgId:    datastoreTestOrg,
					Key:      "live_upserted_key",
					Category: catCase.category,
					Value:    "live_upserted_val",
				}); err != nil {
					t.Fatalf("SetDatastoreKey failed: %v", err)
				}

				keysAfterUpsert, _, err := GetAllCacheKeys(ctx, datastoreTestOrg, catCase.category, 100, "")
				if err != nil {
					t.Fatalf("GetAllCacheKeys after upsert failed: %v", err)
				}
				if len(keysAfterUpsert) != count+1 || keysAfterUpsert[0].Key != "live_upserted_key" || keysAfterUpsert[0].Value != "live_upserted_val" {
					t.Fatalf("expected write-through upsert at head of cached list, got %+v", keysAfterUpsert)
				}

				// Delete the key via DeleteKey and verify write-through list removal without extra RunQuery
				delId := fmt.Sprintf("%s_live_upserted_key", datastoreTestOrg)
				if normalizedCat != "" {
					delId = fmt.Sprintf("%s_%s", delId, normalizedCat)
				}
				if err := DeleteKey(ctx, "org_cache", delId); err != nil {
					t.Fatalf("DeleteKey failed: %v", err)
				}

				keysAfterDelete, _, err := GetAllCacheKeys(ctx, datastoreTestOrg, catCase.category, 100, "")
				if err != nil {
					t.Fatalf("GetAllCacheKeys after delete failed: %v", err)
				}
				if len(keysAfterDelete) != count {
					t.Fatalf("expected %d keys after delete, got %d", count, len(keysAfterDelete))
				}

				fixture.mu.Lock()
				finalQCount := fixture.orgCacheQueryCount
				fixture.mu.Unlock()
				if finalQCount != 1 {
					t.Fatalf("expected write-through upsert and delete to require 0 additional org_cache queries, got total=%d", finalQCount)
				}
			})
		}
	}
}

func TestOrgCachePaginationStartAfterWithAndWithoutCategory(t *testing.T) {
	for _, cat := range []string{"", "release_tests"} {
		name := "without_category"
		if cat != "" {
			name = "with_category_" + cat
		}
		t.Run(name, func(t *testing.T) {
			fixture := newDatastoreAPIFixture(t)
			fixture.lookupErrKind = ""
			ctx := context.Background()

			const totalKeys = 250
			const pageSize = 100
			for i := 0; i < totalKeys; i++ {
				keyName := fmt.Sprintf("paged_key_%03d", i)
				cacheId := fmt.Sprintf("%s_%s", datastoreTestOrg, keyName)
				if cat != "" {
					cacheId = fmt.Sprintf("%s_%s", cacheId, cat)
				}
				item := CacheKeyData{
					OrgId:    datastoreTestOrg,
					Key:      keyName,
					Category: cat,
					Value:    fmt.Sprintf("paged_val_%03d", i),
					Edited:   int64(2000 + i),
					Created:  int64(2000 + i),
				}
				if _, err := project.Dbclient.Put(ctx, datastore.NameKey("org_cache", cacheId, nil), &item); err != nil {
					t.Fatal(err)
				}
			}

			fixture.mu.Lock()
			fixture.orgCacheQueryCount = 0
			fixture.orgCacheStartAfterCount = 0
			fixture.mu.Unlock()

			// Page 1 (first 100 items, no input cursor)
			page1, cursor1, err := GetAllCacheKeys(ctx, datastoreTestOrg, cat, pageSize, "")
			if err != nil {
				t.Fatalf("page 1 GetAllCacheKeys failed: %v", err)
			}
			if len(page1) != 100 || cursor1 == "" {
				t.Fatalf("page 1 expected 100 keys and non-empty cursor, got len=%d cursor=%q", len(page1), cursor1)
			}

			fixture.mu.Lock()
			if fixture.orgCacheQueryCount != 1 || fixture.orgCacheStartAfterCount != 0 {
				t.Fatalf("page 1 expected 1 query and 0 START_AFTER queries, got %d and %d", fixture.orgCacheQueryCount, fixture.orgCacheStartAfterCount)
			}
			fixture.mu.Unlock()

			// Page 2 (next 100 items using cursor1 -> START_AFTER)
			page2, cursor2, err := GetAllCacheKeys(ctx, datastoreTestOrg, cat, pageSize, cursor1)
			if err != nil {
				t.Fatalf("page 2 GetAllCacheKeys failed: %v", err)
			}
			if len(page2) != 100 || cursor2 == "" || cursor2 == cursor1 {
				t.Fatalf("page 2 expected 100 keys and new cursor, got len=%d cursor=%q", len(page2), cursor2)
			}

			fixture.mu.Lock()
			if fixture.orgCacheQueryCount != 2 || fixture.orgCacheStartAfterCount != 1 {
				t.Fatalf("page 2 expected 2 total queries and 1 START_AFTER query, got %d and %d", fixture.orgCacheQueryCount, fixture.orgCacheStartAfterCount)
			}
			fixture.mu.Unlock()

			// Page 3 (remaining 50 items using cursor2 -> START_AFTER; must NOT loop for a 4th query)
			page3, cursor3, err := GetAllCacheKeys(ctx, datastoreTestOrg, cat, pageSize, cursor2)
			if err != nil {
				t.Fatalf("page 3 GetAllCacheKeys failed: %v", err)
			}
			if len(page3) != 50 || cursor3 != "" {
				t.Fatalf("page 3 expected 50 keys and empty cursor, got len=%d cursor=%q", len(page3), cursor3)
			}

			fixture.mu.Lock()
			if fixture.orgCacheQueryCount != 3 || fixture.orgCacheStartAfterCount != 2 {
				t.Fatalf("page 3 expected 3 total queries and 2 START_AFTER queries (no extra loop when < max), got %d and %d", fixture.orgCacheQueryCount, fixture.orgCacheStartAfterCount)
			}
			fixture.mu.Unlock()

			// Verify all 250 keys were returned in strict descending Edited order without duplicates
			seen := map[string]bool{}
			all := append(append([]CacheKeyData{}, page1...), page2...)
			all = append(all, page3...)
			for i, item := range all {
				if seen[item.Key] {
					t.Fatalf("duplicate key %q at index %d", item.Key, i)
				}
				seen[item.Key] = true
				if i > 0 && all[i-1].Edited < item.Edited {
					t.Fatalf("keys not sorted descending by Edited at %d: %d < %d", i, all[i-1].Edited, item.Edited)
				}
			}
			if len(seen) != totalKeys {
				t.Fatalf("expected %d unique keys across pages, got %d", totalKeys, len(seen))
			}

			// Re-fetching page 2 with cursor1 should hit cache without another Datastore query
			page2Cached, _, err := GetAllCacheKeys(ctx, datastoreTestOrg, cat, pageSize, cursor1)
			if err != nil || len(page2Cached) != 100 {
				t.Fatalf("cached page 2 failed: len=%d err=%v", len(page2Cached), err)
			}
			fixture.mu.Lock()
			if fixture.orgCacheQueryCount != 3 {
				t.Fatalf("expected cached page 2 to issue 0 new queries, got %d", fixture.orgCacheQueryCount)
			}
			fixture.mu.Unlock()
		})
	}
}

func TestOrgCacheHighThroughputBulkWithAndWithoutCategory(t *testing.T) {
	for _, cat := range []string{"", "default", "high_throughput_cat"} {
		name := "category_" + cat
		if cat == "" {
			name = "without_category"
		}
		t.Run(name, func(t *testing.T) {
			fixture := newDatastoreAPIFixture(t)
			fixture.lookupErrKind = ""
			ctx := context.Background()

			// Warm list cache when empty (0 keys)
			initial, cursor, err := GetAllCacheKeys(ctx, datastoreTestOrg, cat, 100, "")
			if err != nil || len(initial) != 0 || cursor != "" {
				t.Fatalf("initial empty GetAllCacheKeys failed: len=%d cursor=%q err=%v", len(initial), cursor, err)
			}
			fixture.mu.Lock()
			if fixture.orgCacheQueryCount != 1 {
				t.Fatalf("expected 1 initial query, got %d", fixture.orgCacheQueryCount)
			}
			fixture.mu.Unlock()

			// Bulk insert 650 keys in a single call (exercises >500 PutMulti chunking and write-through list cache)
			const bulkCount = 650
			bulkItems := make([]CacheKeyData, bulkCount)
			for i := 0; i < bulkCount; i++ {
				bulkItems[i] = CacheKeyData{
					OrgId:    datastoreTestOrg,
					Key:      fmt.Sprintf("bulk_key_%04d", i),
					Category: cat,
					Value:    fmt.Sprintf("bulk_val_%04d", i),
				}
			}
			if _, err := SetDatastoreKeyBulk(ctx, bulkItems); err != nil {
				t.Fatalf("SetDatastoreKeyBulk(650) failed: %v", err)
			}

			// Concurrent high-throughput bulk updates + concurrent GetAllCacheKeys & GetDatastoreKey reads
			var wg sync.WaitGroup
			errCh := make(chan error, 32)
			for worker := 0; worker < 8; worker++ {
				wg.Add(1)
				go func(w int) {
					defer wg.Done()
					batch := make([]CacheKeyData, 25)
					for j := 0; j < 25; j++ {
						batch[j] = CacheKeyData{
							OrgId:    datastoreTestOrg,
							Key:      fmt.Sprintf("concurrent_w%d_k%02d", w, j),
							Category: cat,
							Value:    fmt.Sprintf("concurrent_val_w%d_k%02d", w, j),
						}
					}
					if _, err := SetDatastoreKeyBulk(ctx, batch); err != nil {
						errCh <- err
						return
					}
					keys, _, err := GetAllCacheKeys(ctx, datastoreTestOrg, cat, 100, "")
					if err != nil {
						errCh <- err
						return
					}
					if len(keys) != 100 {
						errCh <- fmt.Errorf("expected 100 keys in cached list, got %d", len(keys))
						return
					}
				}(worker)
			}
			wg.Wait()
			close(errCh)
			for err := range errCh {
				t.Fatalf("concurrent bulk worker error: %v", err)
			}

			// Verify GetAllCacheKeys(100) still required 0 extra RunQuery calls because write-through kept the cache warm
			fixture.mu.Lock()
			qCount := fixture.orgCacheQueryCount
			fixture.mu.Unlock()
			if qCount != 1 {
				t.Fatalf("expected write-through bulk updates to keep list cache warm with 1 total RunQuery, got %d", qCount)
			}

			// Verify individual keys written by SetDatastoreKeyBulk are cached with PublicAuthorization populated
			sampleId := fmt.Sprintf("%s_bulk_key_0649", datastoreTestOrg)
			singleKey, err := GetDatastoreKey(ctx, sampleId, cat)
			if err != nil {
				t.Fatalf("GetDatastoreKey for bulk key failed: %v", err)
			}
			if singleKey.Value != "bulk_val_0649" || singleKey.PublicAuthorization == "" {
				t.Fatalf("expected cached bulk key with PublicAuthorization populated, got %+v", singleKey)
			}
		})
	}
}

func TestOrgCacheCleanupProtectedKeysSkipsWhenAlreadySanitized(t *testing.T) {
	fixture := newDatastoreAPIFixture(t)
	fixture.lookupErrKind = ""
	ctx := context.Background()

	// 1. Execution with no unsanitized FINISHED/SUCCESS results must not query org_cache at all
	execSanitized := WorkflowExecution{
		ExecutionId:  "exec-sanitized",
		ExecutionOrg: datastoreTestOrg,
		Results: []ActionResult{
			{Status: "EXECUTING", Result: "secret-123", Sanitized: false},
			{Status: "SUCCESS", Result: "already-clean", Sanitized: true},
		},
	}
	res := cleanupProtectedKeys(execSanitized)
	if len(res.Results) != 2 {
		t.Fatalf("unexpected results length: %d", len(res.Results))
	}
	fixture.mu.Lock()
	if fixture.orgCacheQueryCount != 0 {
		t.Fatalf("expected 0 org_cache queries when results do not need sanitization, got %d", fixture.orgCacheQueryCount)
	}
	fixture.mu.Unlock()

	// 2. Execution with unsanitized SUCCESS result queries protected keys once and caches the empty list
	execUnsanitized := WorkflowExecution{
		ExecutionId:  "exec-unsanitized",
		ExecutionOrg: datastoreTestOrg,
		Results: []ActionResult{
			{Status: "SUCCESS", Result: "some-output", Sanitized: false},
		},
	}
	res1 := cleanupProtectedKeys(execUnsanitized)
	if !res1.Results[0].Sanitized {
		t.Fatal("expected result to be marked Sanitized")
	}
	_ = cleanupProtectedKeys(execUnsanitized)

	fixture.mu.Lock()
	if fixture.orgCacheQueryCount != 1 || fixture.orgCacheStartAfterCount != 0 {
		t.Fatalf("expected 1 query and 0 START_AFTER queries across repeated cleanupProtectedKeys calls, got %d and %d", fixture.orgCacheQueryCount, fixture.orgCacheStartAfterCount)
	}
	fixture.mu.Unlock()

	// 3. Add a protected key via SetDatastoreKey and verify cleanupProtectedKeys redacts its value without any new RunQuery
	if err := SetDatastoreKey(ctx, CacheKeyData{
		OrgId:    datastoreTestOrg,
		Key:      "api_token",
		Category: "protected",
		Value:    "top-secret-protected-token",
	}); err != nil {
		t.Fatalf("SetDatastoreKey(protected) failed: %v", err)
	}
	execWithSecret := WorkflowExecution{
		ExecutionId:  "exec-with-secret",
		ExecutionOrg: datastoreTestOrg,
		Results: []ActionResult{
			{Status: "FINISHED", Result: "header: top-secret-protected-token", Sanitized: false},
		},
	}
	resSecret := cleanupProtectedKeys(execWithSecret)
	if strings.Contains(resSecret.Results[0].Result, "top-secret-protected-token") || !strings.Contains(resSecret.Results[0].Result, "***") {
		t.Fatalf("expected protected value to be redacted, got %q", resSecret.Results[0].Result)
	}
	fixture.mu.Lock()
	if fixture.orgCacheQueryCount != 1 {
		t.Fatalf("expected write-through protected key to require 0 additional RunQuery calls, got %d", fixture.orgCacheQueryCount)
	}
	fixture.mu.Unlock()
}

func requestDatastoreAPI(handler http.HandlerFunc, method, path, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+datastoreTestAPIKey)
	request.Header.Set("Org-Id", datastoreTestOrg)
	response := httptest.NewRecorder()
	handler(response, request)
	return response
}

func TestDatastoreAllDataTypesAndOutputFormats(t *testing.T) {
	fixture := newDatastoreAPIFixture(t)
	fixture.lookupErrKind = ""
	ctx := context.Background()

	// 1. Test diverse data types via HandleSetDatastoreKey (bulk array, single-object JSON fallback, raw body fallback)
	bulkPayload := `[
		{"key": "str_key", "category": "types_cat", "value": "simple string value"},
		{"key": "multiline_key", "category": "types_cat", "value": "alpha\nbeta\ngamma"},
		{"key": "csv_key", "category": "types_cat", "value": "one,two,three"},
		{"key": "json_obj_key", "category": "types_cat", "value": "{\"host\":\"db-01\",\"port\":5432,\"nested\":{\"active\":true}}"},
		{"key": "json_arr_key", "category": "types_cat", "value": "[{\"id\":\"1\",\"score\":95},{\"id\":\"2\",\"score\":40}]"}
	]`
	resp := requestDatastoreAPI(HandleSetDatastoreKey, http.MethodPost, "/api/v1/orgs/"+datastoreTestOrg+"/datastore", bulkPayload)
	if resp.Code != http.StatusOK {
		t.Fatalf("bulk HandleSetDatastoreKey failed: HTTP %d: %s", resp.Code, resp.Body.String())
	}

	// Single-object fallback with map value (non-string value in CacheKeyDataFallback)
	singleMapPayload := `{"key": "fallback_map_key", "category": "types_cat", "value": {"env": "prod", "replicas": 3, "enabled": true}}`
	resp = requestDatastoreAPI(HandleSetDatastoreKey, http.MethodPost, "/api/v1/orgs/"+datastoreTestOrg+"/datastore", singleMapPayload)
	if resp.Code != http.StatusOK {
		t.Fatalf("single-object map HandleSetDatastoreKey failed: HTTP %d: %s", resp.Code, resp.Body.String())
	}

	// Single-object fallback with array value
	singleArrPayload := `{"key": "fallback_arr_key", "category": "types_cat", "value": ["item1", "item2", 123, false]}`
	resp = requestDatastoreAPI(HandleSetDatastoreKey, http.MethodPost, "/api/v1/orgs/"+datastoreTestOrg+"/datastore", singleArrPayload)
	if resp.Code != http.StatusOK {
		t.Fatalf("single-object array HandleSetDatastoreKey failed: HTTP %d: %s", resp.Code, resp.Body.String())
	}

	// Special characters & spaces in key and category + long key (>127 chars)
	longKeyName := "long_key_" + strings.Repeat("x", 140)
	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:    datastoreTestOrg,
			Key:      "key with spaces & symbols!",
			Category: "My Special Category",
			Value:    "special_value_123",
		},
	}); err != nil {
		t.Fatalf("SetDatastoreKeyBulk(special key) failed: %v", err)
	}

	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:    datastoreTestOrg,
			Key:      longKeyName,
			Category: "types_cat",
			Value:    "long_key_value",
		},
	}); err != nil {
		t.Fatalf("SetDatastoreKeyBulk(long key) failed: %v", err)
	}

	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:    datastoreTestOrg,
			Key:      "protected_secret",
			Category: "protected",
			Value:    "{\"api_secret\":\"super-secret-value\"}",
		},
	}); err != nil {
		t.Fatalf("SetDatastoreKeyBulk(protected) failed: %v", err)
	}

	// Verify special category normalization and retrieval
	gotSpecial, err := GetDatastoreKey(ctx, datastoreTestOrg+"_key with spaces & symbols!", "My Special Category")
	if err != nil || gotSpecial.Value != "special_value_123" || gotSpecial.Category != "my_special_category" {
		t.Fatalf("unexpected special key result: err=%v, got=%+v", err, gotSpecial)
	}

	// Verify >127 char key round-trip
	gotLong, err := GetDatastoreKey(ctx, datastoreTestOrg+"_"+longKeyName, "types_cat")
	if err != nil || gotLong.Value != "long_key_value" || gotLong.Key != longKeyName {
		t.Fatalf("unexpected long key result: err=%v, got=%+v", err, gotLong)
	}

	// Verify protected key is encrypted in Datastore entity but decrypted by GetDatastoreKey and GetAllCacheKeys
	gotProtected, err := GetDatastoreKey(ctx, datastoreTestOrg+"_protected_secret", "protected")
	if err != nil || gotProtected.Value != "{\"api_secret\":\"super-secret-value\"}" || gotProtected.Encrypted {
		t.Fatalf("expected decrypted protected key from GetDatastoreKey, err=%v, got=%+v", err, gotProtected)
	}
	protectedList, _, err := GetAllCacheKeys(ctx, datastoreTestOrg, "protected", 100, "")
	if err != nil || len(protectedList) == 0 {
		t.Fatalf("GetAllCacheKeys(protected) failed: err=%v, len=%d", err, len(protectedList))
	}
	foundProtected := false
	for _, pk := range protectedList {
		if pk.Key == "protected_secret" {
			foundProtected = true
			if pk.Value != "{\"api_secret\":\"super-secret-value\"}" || pk.Encrypted {
				t.Fatalf("expected decrypted protected key in list, got %+v", pk)
			}
		}
	}
	if !foundProtected {
		t.Fatal("protected_secret not found in GetAllCacheKeys(protected)")
	}

	// 2. Test HandleGetCacheKey output modes (?type=text, ?type=raw, ?type=json for JSON object, JSON array, and newline text)
	getKey := func(key, cat, querySuffix string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(CacheKeyDataMini{
			OrgId:    datastoreTestOrg,
			Key:      key,
			Category: cat,
		})
		return requestDatastoreAPI(HandleGetCacheKey, http.MethodPost, "/api/v1/orgs/"+datastoreTestOrg+"/get_cache"+querySuffix, string(body))
	}

	rawResp := getKey("str_key", "types_cat", "?type=raw")
	if rawResp.Code != http.StatusOK || rawResp.Body.String() != "simple string value" {
		t.Fatalf("expected raw string output, got HTTP %d: %q", rawResp.Code, rawResp.Body.String())
	}

	jsonObjResp := getKey("fallback_map_key", "types_cat", "?type=json")
	if jsonObjResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for ?type=json on JSON object, got %d: %s", jsonObjResp.Code, jsonObjResp.Body.String())
	}
	var parsedMap map[string]interface{}
	if err := json.Unmarshal(jsonObjResp.Body.Bytes(), &parsedMap); err != nil || parsedMap["env"] != "prod" {
		t.Fatalf("unexpected ?type=json object output: err=%v, map=%+v", err, parsedMap)
	}

	jsonArrResp := getKey("json_arr_key", "types_cat", "?type=json")
	if jsonArrResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for ?type=json on JSON array, got %d: %s", jsonArrResp.Code, jsonArrResp.Body.String())
	}
	var parsedArr []map[string]interface{}
	if err := json.Unmarshal(jsonArrResp.Body.Bytes(), &parsedArr); err != nil || len(parsedArr) != 2 {
		t.Fatalf("unexpected ?type=json array output: err=%v, arr=%+v", err, parsedArr)
	}

	multilineJsonResp := getKey("multiline_key", "types_cat", "?type=json")
	if multilineJsonResp.Code != http.StatusOK {
		t.Fatalf("expected 200 for ?type=json on multiline text, got %d", multilineJsonResp.Code)
	}
	var parsedLines []string
	if err := json.Unmarshal(multilineJsonResp.Body.Bytes(), &parsedLines); err != nil || len(parsedLines) != 3 || parsedLines[0] != "alpha" {
		t.Fatalf("expected newline text converted to JSON string array, got err=%v, lines=%+v", err, parsedLines)
	}

	// 3. Test HandleListCacheKeys output modes (?type=ndjson, ?type=values, ?type=keys, ?type=meta, ?key=, ?search=)
	ndjsonResp := requestDatastoreAPI(HandleListCacheKeys, http.MethodGet, "/api/v1/orgs/"+datastoreTestOrg+"/list_cache?category=types_cat&type=ndjson", "")
	if ndjsonResp.Code != http.StatusOK || !strings.Contains(ndjsonResp.Body.String(), "simple string value") {
		t.Fatalf("unexpected ?type=ndjson response: HTTP %d: %s", ndjsonResp.Code, ndjsonResp.Body.String())
	}

	valuesResp := requestDatastoreAPI(HandleListCacheKeys, http.MethodGet, "/api/v1/orgs/"+datastoreTestOrg+"/list_cache?category=types_cat&type=values", "")
	if valuesResp.Code != http.StatusOK {
		t.Fatalf("unexpected ?type=values status: %d", valuesResp.Code)
	}
	var valuesArr []interface{}
	if err := json.Unmarshal(valuesResp.Body.Bytes(), &valuesArr); err != nil || len(valuesArr) < 7 {
		t.Fatalf("unexpected ?type=values array: err=%v, len=%d", err, len(valuesArr))
	}

	keysResp := requestDatastoreAPI(HandleListCacheKeys, http.MethodGet, "/api/v1/orgs/"+datastoreTestOrg+"/list_cache?category=types_cat&type=keys", "")
	if keysResp.Code != http.StatusOK {
		t.Fatalf("unexpected ?type=keys status: %d", keysResp.Code)
	}
	rawKeysStr := keysResp.Body.String()
	if !strings.Contains(rawKeysStr, "str_key") {
		t.Fatalf("unexpected ?type=keys output: %q", rawKeysStr)
	}

	metaResp := requestDatastoreAPI(HandleListCacheKeys, http.MethodGet, "/api/v1/orgs/"+datastoreTestOrg+"/list_cache?category=types_cat&type=meta", "")
	if metaResp.Code != http.StatusOK {
		t.Fatalf("unexpected ?type=meta status: %d", metaResp.Code)
	}
	var metaList []CacheKeyData
	if err := json.Unmarshal(metaResp.Body.Bytes(), &metaList); err != nil || len(metaList) < 7 {
		t.Fatalf("unexpected ?type=meta response: err=%v, len=%d", err, len(metaList))
	}

	// ?key= existing and non-existent
	singleKeyListResp := requestDatastoreAPI(HandleListCacheKeys, http.MethodGet, "/api/v1/orgs/"+datastoreTestOrg+"/list_cache?category=types_cat&key=str_key", "")
	if singleKeyListResp.Code != http.StatusOK {
		t.Fatalf("unexpected ?key=str_key status: %d", singleKeyListResp.Code)
	}
	var singleKeyReturn CacheReturn
	if err := json.Unmarshal(singleKeyListResp.Body.Bytes(), &singleKeyReturn); err != nil || !singleKeyReturn.Success || len(singleKeyReturn.Keys) != 1 || singleKeyReturn.Keys[0].Key != "str_key" {
		t.Fatalf("unexpected ?key=str_key return: err=%v, ret=%+v", err, singleKeyReturn)
	}

	missingKeyListResp := requestDatastoreAPI(HandleListCacheKeys, http.MethodGet, "/api/v1/orgs/"+datastoreTestOrg+"/list_cache?category=types_cat&key=does_not_exist", "")
	if missingKeyListResp.Code != http.StatusOK {
		t.Fatalf("unexpected ?key=does_not_exist status: %d", missingKeyListResp.Code)
	}
	var missingKeyReturn CacheReturn
	if err := json.Unmarshal(missingKeyListResp.Body.Bytes(), &missingKeyReturn); err != nil || missingKeyReturn.Success || len(missingKeyReturn.Keys) != 0 {
		t.Fatalf("expected empty keys and Success=false for missing ?key=, got err=%v, ret=%+v", err, missingKeyReturn)
	}

	// ?search= prefix search (case-insensitive)
	searchResp := requestDatastoreAPI(HandleListCacheKeys, http.MethodGet, "/api/v1/orgs/"+datastoreTestOrg+"/list_cache?category=types_cat&search=FALLBACK_", "")
	if searchResp.Code != http.StatusOK {
		t.Fatalf("unexpected ?search=FALLBACK_ status: %d", searchResp.Code)
	}
	var searchReturn CacheReturn
	if err := json.Unmarshal(searchResp.Body.Bytes(), &searchReturn); err != nil || len(searchReturn.Keys) != 2 {
		t.Fatalf("expected 2 keys matching prefix FALLBACK_, got err=%v, keys=%+v", err, searchReturn.Keys)
	}

	// 4. Delete key with mixed-case category via HandleDeleteCacheKeyPost
	delBody, _ := json.Marshal(CacheKeyData{
		OrgId:    datastoreTestOrg,
		Key:      "key with spaces & symbols!",
		Category: "My Special Category",
	})
	delResp := requestDatastoreAPI(HandleDeleteCacheKeyPost, http.MethodDelete, "/api/v1/orgs/"+datastoreTestOrg+"/delete_cache", string(delBody))
	if delResp.Code != http.StatusOK {
		t.Fatalf("HandleDeleteCacheKeyPost failed for mixed-case category: HTTP %d: %s", delResp.Code, delResp.Body.String())
	}
	afterDelList, _, err := GetAllCacheKeys(ctx, datastoreTestOrg, "My Special Category", 100, "")
	if err != nil || len(afterDelList) != 0 {
		t.Fatalf("expected 0 keys after deleting from 'My Special Category', got err=%v, keys=%+v", err, afterDelList)
	}
}

func TestDatastoreRLSSecurityRulesEndToEnd(t *testing.T) {
	fixture := newDatastoreAPIFixture(t)
	fixture.lookupErrKind = ""
	ctx := context.Background()

	// 1. Category with allowed_fields merge rule
	if err := SetDatastoreCategoryConfig(ctx, DatastoreCategoryUpdate{
		OrgId:    datastoreTestOrg,
		Category: "rls_allowed_fields",
		Automations: []DatastoreAutomation{
			{
				Name:    "Security Rules",
				Enabled: true,
				Options: []DatastoreAutomationOption{
					{
						Key:   "rule",
						Value: `merge if allowed_fields["status", "tags", "metrics"]`,
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("SetDatastoreCategoryConfig(rls_allowed_fields) failed: %v", err)
	}

	// Initial insert creates the document with all fields
	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:    datastoreTestOrg,
			Key:      "inc_1",
			Category: "rls_allowed_fields",
			Value:    `{"id":"inc_1","status":"open","owner":"alice","tags":["t1"],"metrics":{"score":10,"raw":"keep"}}`,
		},
	}); err != nil {
		t.Fatalf("initial SetDatastoreKeyBulk failed: %v", err)
	}

	// Second update tries to modify allowed fields ("status", "tags", "metrics") AND unauthorized fields ("owner", "hacked")
	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:    datastoreTestOrg,
			Key:      "inc_1",
			Category: "rls_allowed_fields",
			Value:    `{"status":"triaged","owner":"mallory","hacked":true,"tags":["t2"],"metrics":{"score":85}}`,
		},
	}); err != nil {
		t.Fatalf("second SetDatastoreKeyBulk failed: %v", err)
	}

	gotInc, err := GetDatastoreKey(ctx, datastoreTestOrg+"_inc_1", "rls_allowed_fields")
	if err != nil {
		t.Fatalf("GetDatastoreKey(inc_1) failed: %v", err)
	}
	var incDoc map[string]interface{}
	if err := json.Unmarshal([]byte(gotInc.Value), &incDoc); err != nil {
		t.Fatalf("failed unmarshalling merged JSON: %v (%s)", err, gotInc.Value)
	}
	if incDoc["status"] != "triaged" || incDoc["owner"] != "alice" || incDoc["hacked"] != nil {
		t.Fatalf("expected RLS allowed_fields to update status='triaged', preserve owner='alice', and reject hacked, got %+v", incDoc)
	}
	metricsMap, _ := incDoc["metrics"].(map[string]interface{})
	if metricsMap["score"] != float64(85) || metricsMap["raw"] != "keep" {
		t.Fatalf("expected metrics.score=85 and metrics.raw='keep', got %+v", metricsMap)
	}

	// Verify IgnoreSecurityRules: true bypasses RLS
	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:               datastoreTestOrg,
			Key:                 "inc_1",
			Category:            "rls_allowed_fields",
			IgnoreSecurityRules: true,
			Value:               `{"id":"inc_1","status":"closed","owner":"bob"}`,
		},
	}); err != nil {
		t.Fatalf("IgnoreSecurityRules SetDatastoreKeyBulk failed: %v", err)
	}
	gotBypass, err := GetDatastoreKey(ctx, datastoreTestOrg+"_inc_1", "rls_allowed_fields")
	if err != nil {
		t.Fatalf("GetDatastoreKey after bypass failed: %v", err)
	}
	var bypassDoc map[string]interface{}
	_ = json.Unmarshal([]byte(gotBypass.Value), &bypassDoc)
	if bypassDoc["owner"] != "bob" || bypassDoc["status"] != "closed" {
		t.Fatalf("expected IgnoreSecurityRules=true to allow owner='bob', got %+v", bypassDoc)
	}

	// 2. Category with `overwrite if same_shape; deny if has_deleted_field`
	if err := SetDatastoreCategoryConfig(ctx, DatastoreCategoryUpdate{
		OrgId:    datastoreTestOrg,
		Category: "rls_no_delete",
		Automations: []DatastoreAutomation{
			{
				Name:    "security_rules",
				Enabled: true,
				Options: []DatastoreAutomationOption{
					{
						Key:   "rule",
						Value: `overwrite if same_shape; deny if has_deleted_field`,
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("SetDatastoreCategoryConfig(rls_no_delete) failed: %v", err)
	}

	// Initial insert with pretty whitespace to also test canonicalized deny handling
	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:    datastoreTestOrg,
			Key:      "asset_1",
			Category: "rls_no_delete",
			Value:    "{\n  \"hostname\": \"srv-01\",\n  \"critical\": true,\n  \"vulns\": [{\"id\": \"CVE-1\", \"severity\": \"high\"}]\n}",
		},
	}); err != nil {
		t.Fatalf("initial asset_1 write failed: %v", err)
	}

	// Update with different schema -> shape doesn't match -> denied!
	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:    datastoreTestOrg,
			Key:      "asset_1",
			Category: "rls_no_delete",
			Value:    `{"hostname": "srv-01-renamed"}`,
		},
	}); err != nil {
		t.Fatalf("denied asset_1 write failed: %v", err)
	}

	gotAsset, err := GetDatastoreKey(ctx, datastoreTestOrg+"_asset_1", "rls_no_delete")
	if err != nil {
		t.Fatalf("GetDatastoreKey(asset_1) failed: %v", err)
	}
	var assetDoc map[string]interface{}
	_ = json.Unmarshal([]byte(gotAsset.Value), &assetDoc)
	if assetDoc["hostname"] != "srv-01" || assetDoc["critical"] != true {
		t.Fatalf("expected denied update to preserve hostname='srv-01' and critical=true, got %+v", assetDoc)
	}
	// Verify datastore_unchanged_* was set because the RLS policy denied the write
	unchangedKey := fmt.Sprintf("datastore_unchanged_%s_%s_%s", datastoreTestOrg, "rls_no_delete", "asset_1")
	if cachedUnchanged, err := GetCache(ctx, unchangedKey); err != nil || cachedUnchanged == nil {
		t.Fatalf("expected datastore_unchanged cache to be set when RLS denies an update, got err=%v", err)
	}

	// Update that preserves all fields and adds a keyed array item -> allowed & smart-merged!
	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:    datastoreTestOrg,
			Key:      "asset_1",
			Category: "rls_no_delete",
			Value:    `{"hostname": "srv-01", "critical": true, "vulns": [{"id": "CVE-1", "severity": "critical"}, {"id": "CVE-2", "severity": "medium"}]}`,
		},
	}); err != nil {
		t.Fatalf("allowed asset_1 write failed: %v", err)
	}
	gotAsset2, _ := GetDatastoreKey(ctx, datastoreTestOrg+"_asset_1", "rls_no_delete")
	var assetDoc2 map[string]interface{}
	_ = json.Unmarshal([]byte(gotAsset2.Value), &assetDoc2)
	vulnsArr, _ := assetDoc2["vulns"].([]interface{})
	if len(vulnsArr) != 2 {
		t.Fatalf("expected keyed array merge to produce 2 vulns, got %+v", vulnsArr)
	}
}

func TestDatastoreAutomationsEndToEnd(t *testing.T) {
	fixture := newDatastoreAPIFixture(t)
	fixture.lookupErrKind = ""
	ctx := context.Background()

	// Seed Org with an admin user that has an API key so enrich and run_ai_agent can authenticate
	adminUserId := "admin-user-1"
	adminUser := User{
		Id:        adminUserId,
		Username:  "admin@example.com",
		Role:      "admin",
		ApiKey:    datastoreTestAPIKey,
		ActiveOrg: OrgMini{Id: datastoreTestOrg, Role: "admin"},
	}
	userBytes, _ := json.Marshal(adminUser)
	_ = SetCache(ctx, fmt.Sprintf("Users_%s", adminUserId), userBytes, 60)
	_ = SetCache(ctx, fmt.Sprintf("users_%s", adminUserId), userBytes, 60)
	if _, err := project.Dbclient.Put(ctx, datastore.NameKey("Users", adminUserId, nil), &adminUser); err != nil {
		t.Fatalf("failed seeding admin User: %v", err)
	}
	orgObj := Org{
		Id:   datastoreTestOrg,
		Name: "Automation Test Org",
		Users: []User{
			adminUser,
		},
	}
	orgBytes, _ := json.Marshal(orgObj)
	_ = SetCache(ctx, fmt.Sprintf("Organizations_%s", datastoreTestOrg), orgBytes, 60)
	_ = SetCache(ctx, fmt.Sprintf("organizations_%s", datastoreTestOrg), orgBytes, 60)
	if _, err := project.Dbclient.Put(ctx, datastore.NameKey("Organizations", datastoreTestOrg, nil), &orgObj); err != nil {
		t.Fatalf("failed seeding Org: %v", err)
	}

	var mu sync.Mutex
	receivedRequests := make(map[string][]string)
	reqSignal := make(chan string, 32)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := ioutil.ReadAll(r.Body)
		mu.Lock()
		receivedRequests[r.URL.Path] = append(receivedRequests[r.URL.Path], string(bodyBytes))
		mu.Unlock()
		select {
		case reqSignal <- r.URL.Path:
		default:
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"success": true}`))
	}))
	defer srv.Close()

	t.Setenv("BASE_URL", srv.URL)
	t.Setenv("SHUFFLE_CLOUDRUN_URL", "")

	targetWorkflowId := "11111111-2222-3333-4444-555555555555"
	targetWebhookUrl := "https://webhook.example.com/hook"
	if err := SetDatastoreCategoryConfig(ctx, DatastoreCategoryUpdate{
		OrgId:    datastoreTestOrg,
		Category: "auto_cat",
		Automations: []DatastoreAutomation{
			{
				Name:    "run_workflow",
				Enabled: true,
				Options: []DatastoreAutomationOption{
					{Key: "workflow_id", Value: targetWorkflowId},
				},
			},
			{
				Name:    "send_webhook",
				Enabled: true,
				Options: []DatastoreAutomationOption{
					{Key: "webhook_url", Value: targetWebhookUrl},
				},
			},
			{
				Name:    "enrich",
				Enabled: true,
				Options: []DatastoreAutomationOption{},
			},
			{
				Name:    "run_ai_agent",
				Enabled: true,
				Options: []DatastoreAutomationOption{
					{
						Key:      "action_triage",
						Value:    "Analyze the alert and summarize severity",
						Template: "incident-handler",
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("SetDatastoreCategoryConfig(auto_cat) failed: %v", err)
	}

	// Trigger all 4 automations via SetDatastoreKeyBulk
	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:    datastoreTestOrg,
			Key:      "alert_101",
			Category: "auto_cat",
			Value:    `{"alert":"suspicious login","ip":"198.51.100.42"}`,
		},
	}); err != nil {
		t.Fatalf("SetDatastoreKeyBulk(alert_101) failed: %v", err)
	}

	// Wait for all 4 HTTP requests to arrive at the test server
	expectedPaths := 4
	timeout := time.After(3 * time.Second)
	for i := 0; i < expectedPaths; i++ {
		select {
		case <-reqSignal:
		case <-timeout:
			mu.Lock()
			t.Fatalf("timed out waiting for automation requests; received so far: %+v", receivedRequests)
			mu.Unlock()
		}
	}

	// Compute deterministic enrich workflow ID
	seedString := fmt.Sprintf("%s_Enable Threat feeds_webhook", datastoreTestOrg)
	hash := sha1.New()
	hash.Write([]byte(seedString))
	uuidBytes := make([]byte, 16)
	copy(uuidBytes, hash.Sum(nil))
	enrichWorkflowId := uuid.Must(uuid.FromBytes(uuidBytes)).String()

	mu.Lock()
	wfReqs := receivedRequests["/api/v1/workflows/"+targetWorkflowId+"/execute"]
	webhookReqs := receivedRequests["/api/v1/apps/HTTP/run"]
	enrichReqs := receivedRequests["/api/v1/workflows/"+enrichWorkflowId+"/execute"]
	agentReqs := receivedRequests["/api/v1/agent"]
	mu.Unlock()

	if len(wfReqs) != 1 || !strings.Contains(wfReqs[0], "shuffle_datastore") || !strings.Contains(wfReqs[0], "alert_101") {
		t.Fatalf("expected 1 run_workflow request with shuffle_datastore metadata, got %+v", wfReqs)
	}
	if len(webhookReqs) != 1 || !strings.Contains(webhookReqs[0], targetWebhookUrl) || !strings.Contains(webhookReqs[0], "alert_101") {
		t.Fatalf("expected 1 send_webhook request with target URL and key metadata, got %+v", webhookReqs)
	}
	if len(enrichReqs) != 1 || !strings.Contains(enrichReqs[0], "datastore|auto_cat|alert_101") {
		t.Fatalf("expected 1 enrich workflow request, got %+v", enrichReqs)
	}
	if len(agentReqs) != 1 || !strings.Contains(agentReqs[0], "incident-handler") || !strings.Contains(agentReqs[0], "Analyze the alert") {
		t.Fatalf("expected 1 run_ai_agent MCP request, got %+v", agentReqs)
	}

	// Verify run_ai_agent tagged alert_101 with "agent-action_triage" via SetDatastoreKeyMeta
	updatedKey, err := GetDatastoreKey(ctx, datastoreTestOrg+"_alert_101", "auto_cat")
	if err != nil || !ArrayContains(updatedKey.Tags, "agent-action_triage") {
		t.Fatalf("expected alert_101 to have tag 'agent-action_triage', got err=%v, tags=%+v", err, updatedKey.Tags)
	}

	// Verify writing an unchanged value sets datastore_unchanged_* and skips automations even when cooldown is cleared
	DeleteCache(ctx, fmt.Sprintf("automation_wait_run_workflow_%s_auto_cat_alert_101", datastoreTestOrg))
	DeleteCache(ctx, fmt.Sprintf("workflow_wait_%s_auto_cat_alert_101_%s", datastoreTestOrg, targetWorkflowId))
	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:    datastoreTestOrg,
			Key:      "alert_101",
			Category: "auto_cat",
			Value:    `{"alert":"suspicious login","ip":"198.51.100.42"}`,
		},
	}); err != nil {
		t.Fatalf("unchanged SetDatastoreKeyBulk failed: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	wfCountAfterUnchanged := len(receivedRequests["/api/v1/workflows/"+targetWorkflowId+"/execute"])
	mu.Unlock()
	if wfCountAfterUnchanged != 1 {
		t.Fatalf("expected unchanged value write to skip run_workflow, got %d requests", wfCountAfterUnchanged)
	}
}

func TestDatastoreEnrichmentsTagsRevisionsSuborgAndTimeout(t *testing.T) {
	fixture := newDatastoreAPIFixture(t)
	fixture.lookupErrKind = ""
	ctx := context.Background()

	// 1. Observable Enrichments merging & preservation across updates
	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:    datastoreTestOrg,
			Key:      "ioc_host_1",
			Category: "enrich_cat",
			Value:    `{"hostname":"web-prod-1"}`,
			Tags:     []string{"initial-tag"},
			Enrichments: []Observable{
				{Type: "ipv4", Value: "203.0.113.10"},
			},
		},
	}); err != nil {
		t.Fatalf("initial enrichment write failed: %v", err)
	}

	k1, err := GetDatastoreKey(ctx, datastoreTestOrg+"_ioc_host_1", "enrich_cat")
	if err != nil || len(k1.Enrichments) != 1 || k1.Enrichments[0].FirstSeen == 0 {
		t.Fatalf("expected 1 enrichment with FirstSeen populated, got err=%v, k1=%+v", err, k1)
	}

	// Enrichment-only update (empty Value) with existing observable + new observable
	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:    datastoreTestOrg,
			Key:      "ioc_host_1",
			Category: "enrich_cat",
			Value:    "",
			Enrichments: []Observable{
				{Type: "ipv4", Value: "203.0.113.10"},
				{Type: "domain", Value: "evil.example.org"},
			},
		},
	}); err != nil {
		t.Fatalf("second enrichment write failed: %v", err)
	}

	k2, err := GetDatastoreKey(ctx, datastoreTestOrg+"_ioc_host_1", "enrich_cat")
	if err != nil || k2.Value != `{"hostname":"web-prod-1"}` || len(k2.Enrichments) != 2 {
		t.Fatalf("expected Value preserved and 2 merged enrichments, got err=%v, k2=%+v", err, k2)
	}

	// Value-only update (empty Enrichments) preserves existing Enrichments & Tags
	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:    datastoreTestOrg,
			Key:      "ioc_host_1",
			Category: "enrich_cat",
			Value:    `{"hostname":"web-prod-1","patched":true}`,
		},
	}); err != nil {
		t.Fatalf("third enrichment write failed: %v", err)
	}
	k3, err := GetDatastoreKey(ctx, datastoreTestOrg+"_ioc_host_1", "enrich_cat")
	if err != nil || len(k3.Enrichments) != 2 || !ArrayContains(k3.Tags, "initial-tag") {
		t.Fatalf("expected existing enrichments and tags preserved on value-only update, got err=%v, k3=%+v", err, k3)
	}

	// 2. SetDatastoreKeyMeta filters "none" tag and updates list cache in-place
	_, _, _ = GetAllCacheKeys(ctx, datastoreTestOrg, "enrich_cat", 100, "")
	k3.Tags = []string{"none", "verified", "agent-triage"}
	if err := SetDatastoreKeyMeta(ctx, *k3); err != nil {
		t.Fatalf("SetDatastoreKeyMeta failed: %v", err)
	}
	listedAfterMeta, _, err := GetAllCacheKeys(ctx, datastoreTestOrg, "enrich_cat", 100, "")
	if err != nil || len(listedAfterMeta) != 1 || ArrayContains(listedAfterMeta[0].Tags, "none") || !ArrayContains(listedAfterMeta[0].Tags, "verified") {
		t.Fatalf("expected SetDatastoreKeyMeta to filter 'none' tag and update list cache, got err=%v, list=%+v", err, listedAfterMeta)
	}

	// 3. Revisions: SetDatastoreKeyRevision & GetDatastoreRevisions (with 10s throttle + sameValue skip)
	time.Sleep(50 * time.Millisecond)
	revisionsCacheKey := fmt.Sprintf("org_cache_revisions_%s_%s_%s", "ioc_host_1", "enrich_cat", datastoreTestOrg)
	DeleteCache(ctx, revisionsCacheKey)
	initialRevisions, err := GetDatastoreRevisions(ctx, "ioc_host_1", "enrich_cat", datastoreTestOrg)
	if err != nil {
		t.Fatalf("GetDatastoreRevisions(initial) failed: %v", err)
	}
	beforeCount := len(initialRevisions)

	throttleKey := fmt.Sprintf("org_cache_revision_throttle_%s_%s_%s", datastoreTestOrg, "enrich_cat", "ioc_host_1")
	DeleteCache(ctx, throttleKey)
	if err := SetDatastoreKeyRevision(ctx, *k1); err != nil {
		t.Fatalf("SetDatastoreKeyRevision(k1) failed: %v", err)
	}
	// Immediate second write within 10s should be throttled
	if err := SetDatastoreKeyRevision(ctx, *k3); err != nil {
		t.Fatalf("SetDatastoreKeyRevision(k3 throttled) failed: %v", err)
	}
	DeleteCache(ctx, revisionsCacheKey)
	revisions, err := GetDatastoreRevisions(ctx, "ioc_host_1", "enrich_cat", datastoreTestOrg)
	if err != nil || len(revisions) != beforeCount+1 {
		t.Fatalf("expected %d revisions while throttled within 10s, got err=%v, len=%d", beforeCount+1, err, len(revisions))
	}

	// Simulate >10s elapsed since last revision and verify next revision is stored
	_ = SetCache(ctx, throttleKey, []byte(fmt.Sprintf("%d", time.Now().Unix()-11)), 1)
	if err := SetDatastoreKeyRevision(ctx, *k3); err != nil {
		t.Fatalf("SetDatastoreKeyRevision(k3 after delay) failed: %v", err)
	}
	DeleteCache(ctx, revisionsCacheKey)
	revisions, err = GetDatastoreRevisions(ctx, "ioc_host_1", "enrich_cat", datastoreTestOrg)
	if err != nil || len(revisions) != beforeCount+2 {
		t.Fatalf("expected %d revisions for ioc_host_1, got err=%v, len=%d", beforeCount+2, err, len(revisions))
	}

	// Writing the exact same Value via SetDatastoreKeyBulk should not create a revision even after delay
	_ = SetCache(ctx, throttleKey, []byte(fmt.Sprintf("%d", time.Now().Unix()-11)), 1)
	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:    datastoreTestOrg,
			Key:      "ioc_host_1",
			Category: "enrich_cat",
			Value:    k3.Value,
		},
	}); err != nil {
		t.Fatalf("sameValue SetDatastoreKeyBulk failed: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	DeleteCache(ctx, revisionsCacheKey)
	revisionsAfterSame, err := GetDatastoreRevisions(ctx, "ioc_host_1", "enrich_cat", datastoreTestOrg)
	if err != nil || len(revisionsAfterSame) != len(revisions) {
		t.Fatalf("expected no new revision on sameValue write, got err=%v, before=%d, after=%d", err, len(revisions), len(revisionsAfterSame))
	}

	// Writing to ioc_* categories should never store revisions (both bulk writes and direct SetDatastoreKeyRevision)
	if _, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{
		{
			OrgId:    datastoreTestOrg,
			Key:      "1.2.3.4",
			Category: "ioc_ipv4",
			Value:    `{"x_raw_pattern":"1.2.3.4"}`,
		},
	}); err != nil {
		t.Fatalf("SetDatastoreKeyBulk(ioc_ipv4) failed: %v", err)
	}
	if err := SetDatastoreKeyRevision(ctx, CacheKeyData{
		OrgId:    datastoreTestOrg,
		Key:      "1.2.3.4",
		Category: "ioc_ipv4",
		Value:    `{"x_raw_pattern":"1.2.3.4","updated":true}`,
	}); err != nil {
		t.Fatalf("SetDatastoreKeyRevision(ioc_ipv4) failed: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	DeleteCache(ctx, fmt.Sprintf("org_cache_revisions_%s_%s_%s", "1.2.3.4", "ioc_ipv4", datastoreTestOrg))
	iocRevisions, err := GetDatastoreRevisions(ctx, "1.2.3.4", "ioc_ipv4", datastoreTestOrg)
	if err != nil || len(iocRevisions) != 0 {
		t.Fatalf("expected 0 revisions for ioc_ipv4 category, got err=%v, len=%d", err, len(iocRevisions))
	}

	// 4. SuborgDistribution via HandleCacheConfig and parent-to-child GetAllCacheKeys inheritance
	childOrgId := "00000000-0000-4000-8000-000000000099"
	childOrg := Org{
		Id:         childOrgId,
		Name:       "Child Org",
		CreatorOrg: datastoreTestOrg,
	}
	childOrgBytes, _ := json.Marshal(childOrg)
	_ = SetCache(ctx, fmt.Sprintf("Organizations_%s", childOrgId), childOrgBytes, 60)
	_ = SetCache(ctx, fmt.Sprintf("organizations_%s", childOrgId), childOrgBytes, 60)
	_, _ = project.Dbclient.Put(ctx, datastore.NameKey("Organizations", childOrgId, nil), &childOrg)

	distBody := fmt.Sprintf(`{"key":"ioc_host_1","category":"enrich_cat","action":"suborg_distribute","selected_suborgs":["%s"]}`, childOrgId)
	distResp := requestDatastoreAPI(HandleCacheConfig, http.MethodPost, "/api/v1/orgs/"+datastoreTestOrg+"/cache_config", distBody)
	if distResp.Code != http.StatusOK {
		t.Fatalf("HandleCacheConfig(suborg_distribute) failed: HTTP %d: %s", distResp.Code, distResp.Body.String())
	}

	childKeys, _, err := GetAllCacheKeys(ctx, childOrgId, "enrich_cat", 100, "")
	if err != nil || len(childKeys) != 1 || childKeys[0].Key != "ioc_host_1" || childKeys[0].PublicAuthorization != "" {
		t.Fatalf("expected child org to inherit distributed key with PublicAuthorization stripped, got err=%v, keys=%+v", err, childKeys)
	}

	// 5. Category Settings.Timeout >= 60 auto-expiration in GetAllCacheKeys
	if err := SetDatastoreCategoryConfig(ctx, DatastoreCategoryUpdate{
		OrgId:    datastoreTestOrg,
		Category: "ttl_cat",
		Settings: DatastoreCategorySettings{
			Timeout: 120,
		},
	}); err != nil {
		t.Fatalf("SetDatastoreCategoryConfig(ttl_cat) failed: %v", err)
	}

	now := time.Now().Unix()
	freshKey := CacheKeyData{
		OrgId:    datastoreTestOrg,
		Key:      "fresh_key",
		Category: "ttl_cat",
		Value:    "still_valid",
		Created:  now,
		Edited:   now,
	}
	expiredKey := CacheKeyData{
		OrgId:    datastoreTestOrg,
		Key:      "expired_key",
		Category: "ttl_cat",
		Value:    "stale_value",
		Created:  now - 500,
		Edited:   now - 300,
	}
	if _, err := project.Dbclient.Put(ctx, datastore.NameKey("org_cache", datastoreTestOrg+"_fresh_key_ttl_cat", nil), &freshKey); err != nil {
		t.Fatalf("failed putting fresh_key: %v", err)
	}
	if _, err := project.Dbclient.Put(ctx, datastore.NameKey("org_cache", datastoreTestOrg+"_expired_key_ttl_cat", nil), &expiredKey); err != nil {
		t.Fatalf("failed putting expired_key: %v", err)
	}
	// Pre-populate list cache with both keys to verify even cached lists evict expired keys when Timeout >= 60
	upsertOrgCacheKeysInListCache(ctx, datastoreTestOrg, "ttl_cat", []CacheKeyData{freshKey, expiredKey})

	ttlKeys, _, err := GetAllCacheKeys(ctx, datastoreTestOrg, "ttl_cat", 100, "")
	if err != nil {
		t.Fatalf("GetAllCacheKeys(ttl_cat) failed: %v", err)
	}
	if len(ttlKeys) != 1 || ttlKeys[0].Key != "fresh_key" {
		t.Fatalf("expected expired_key to be auto-removed by category Timeout=120, got %+v", ttlKeys)
	}
}

// ---- Agent approvals for every session ----

func TestAgentApprovalScopes(t *testing.T) {
	step := func(tool, action string) AgentDecision {
		return AgentDecision{Tool: tool, Action: action, RunDetails: AgentDecisionRunDetails{Id: "d1"}}
	}

	// Shuffle's own apps: writes run, deletes ask
	if kind, _, _ := builderApprovalScope(step("shuffle_incidents", "post_update_incident"), shuffleIncidentsAppId, "shuffle_incidents", "", &CatalogActionEntry{Action: "post_update_incident", Safety: "write"}, ""); kind != "builder" {
		t.Fatalf("internal write should never ask, got kind %s", kind)
	}
	if kind, _, _ := builderApprovalScope(step("shuffle_incidents", "delete_incident"), shuffleIncidentsAppId, "shuffle_incidents", "", &CatalogActionEntry{Action: "delete_incident", Safety: "destructive"}, ""); kind != "destructive" {
		t.Fatalf("internal delete should ask, got kind %s", kind)
	}

	// Matched by name when the app lookup didn't resolve it
	if kind, _, _ := builderApprovalScope(step("shuffle_vulnerabilities", "patch_vulnerability"), "shuffle vulnerabilities", "shuffle_vulnerabilities", "", nil, ""); kind != "builder" {
		t.Fatalf("internal write by name should never ask, got kind %s", kind)
	}

	// A third-party app's first read asks, and a later read of it runs once that was approved
	kind, scope, _ := builderApprovalScope(step("virustotal", "get_ip_report"), "vt", "VirusTotal", "auth1", &CatalogActionEntry{Action: "get_ip_report", Safety: "read"}, "")
	if mode, _ := decideBuilderApproval(nil, step("virustotal", "get_ip_report"), kind, scope); mode != "ask" {
		t.Fatalf("first read of a new app should ask, got %s", mode)
	}
	approved := step("virustotal", "get_ip_report")
	approved.RunDetails = AgentDecisionRunDetails{Id: "d0", ApprovalScope: scope}
	approved.Fields = []Valuereplace{{Key: "approve", Value: "Approved to continue at now"}}
	if mode, _ := decideBuilderApproval([]AgentDecision{approved}, step("virustotal", "get_ip_report"), kind, scope); mode != "run" {
		t.Fatalf("approved read scope should run, got %s", mode)
	}

	// Apps configured on the agent count as approved, by name
	if !isConfiguredAgentTool([]string{"app:0123456789abcdef0123456789abcdef:crowdstrike_falcon"}, "CrowdStrike Falcon") {
		t.Fatalf("configured tool not recognised")
	}
	if isConfiguredAgentTool([]string{"app:0123456789abcdef0123456789abcdef:crowdstrike_falcon"}, "gmail") {
		t.Fatalf("unconfigured tool treated as configured")
	}
}

func TestLowercaseNodeReferences(t *testing.T) {
	workflow := &Workflow{Actions: []Action{{Label: "Find Invite Emails"}}}
	ops := []WorkflowOperation{{Op: "add_node", Data: json.RawMessage(`{"label":"Create Page","params":{"id":"$Find_Invite_Emails.body.messages.#0.id","other":"$Unknown_Var","next":"$Create_Page.body.Items"}}`)}}
	lowercaseNodeReferences(workflow, ops)
	want := `{"label":"Create Page","params":{"id":"$find_invite_emails.body.messages.#0.id","other":"$Unknown_Var","next":"$create_page.body.Items"}}`
	if string(ops[0].Data) != want {
		t.Fatalf("got %s", ops[0].Data)
	}
}

// ---- Agent decisions without an action ----

func TestMissingActionReason(t *testing.T) {
	parsed := map[string]interface{}{}
	if err := json.Unmarshal([]byte(missingActionReason(`Shuffle "Tools"`)), &parsed); err != nil {
		t.Fatalf("reason is not valid JSON: %v", err)
	}
	if parsed["success"] != false || !strings.Contains(parsed["reason"].(string), `Shuffle "Tools"`) {
		t.Fatalf("unexpected reason: %v", parsed)
	}
}

// ---- Duplicating a workflow ----

func TestResetDuplicatedWorkflow(t *testing.T) {
	oldId := "11111111-1111-1111-1111-111111111111"
	workflow := &Workflow{
		Triggers: []Trigger{{
			ID:     oldId,
			Status: "running",
			Parameters: []WorkflowAppActionParameter{
				{Name: "url", Value: "https://shuffler.io/api/v1/hooks/webhook_" + oldId},
				{Name: "tmp", Value: "webhook_" + oldId},
			},
		}},
		Branches:           []Branch{{SourceID: oldId, DestinationID: "action-1"}},
		ChildWorkflowIds:   []string{"child"},
		SuborgDistribution: []string{"suborg"},
	}

	resetDuplicatedWorkflow(workflow)

	trigger := workflow.Triggers[0]
	if trigger.ID == oldId || len(trigger.ID) != 36 || trigger.Status != "uninitialized" {
		t.Fatalf("trigger not reset: %+v", trigger)
	}
	for _, param := range trigger.Parameters {
		if strings.Contains(param.Value, oldId) || !strings.Contains(param.Value, trigger.ID) {
			t.Fatalf("param %s still points at the old trigger: %s", param.Name, param.Value)
		}
	}
	if workflow.Branches[0].SourceID != trigger.ID || workflow.Branches[0].DestinationID != "action-1" {
		t.Fatalf("branch not moved to the new trigger: %+v", workflow.Branches[0])
	}
	if len(workflow.ChildWorkflowIds) != 0 || len(workflow.SuborgDistribution) != 0 {
		t.Fatalf("suborg links copied: %+v %+v", workflow.ChildWorkflowIds, workflow.SuborgDistribution)
	}

	// A trigger without an id gets one, and its parameters are left as they were
	noId := &Workflow{Triggers: []Trigger{{Parameters: []WorkflowAppActionParameter{{Name: "cron", Value: "*/5 * * * *"}}}}}
	resetDuplicatedWorkflow(noId)
	if value := noId.Triggers[0].Parameters[0].Value; value != "*/5 * * * *" || len(noId.Triggers[0].ID) != 36 {
		t.Fatalf("id-less trigger corrupted: id %q, cron %q", noId.Triggers[0].ID, value)
	}
}

// ---- Vertex Claude stream: an interrupted stream fails instead of ending as a short reply ----

type failingReader struct{ data *strings.Reader }

func (r failingReader) Read(p []byte) (int, error) {
	if r.data.Len() == 0 {
		return 0, errors.New("connection reset")
	}
	return r.data.Read(p)
}
func (failingReader) Close() error { return nil }

func TestAnthropicSSEToOpenAIEnd(t *testing.T) {
	start := "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":3}}}\n\n" +
		"data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Hel\"}}\n\n"
	end := "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n" +
		"data: {\"type\":\"message_stop\"}\n\n"

	run := func(src io.ReadCloser) (string, error) {
		pr, pw := io.Pipe()
		go anthropicSSEToOpenAI(src, pw, "claude")
		out, err := io.ReadAll(pr)
		return string(out), err
	}

	out, err := run(io.NopCloser(strings.NewReader(start + end)))
	if err != nil || !strings.HasSuffix(out, "data: [DONE]\n\n") || !strings.Contains(out, `"content":"Hel"`) {
		t.Fatalf("complete stream: err %v, out %q", err, out)
	}

	out, err = run(io.NopCloser(strings.NewReader(start)))
	if err == nil || strings.Contains(out, "[DONE]") {
		t.Fatalf("stream without message_stop must fail: err %v, out %q", err, out)
	}

	out, err = run(failingReader{strings.NewReader(start)})
	if err == nil || !strings.Contains(err.Error(), "connection reset") || strings.Contains(out, "[DONE]") {
		t.Fatalf("interrupted stream must fail: err %v, out %q", err, out)
	}

	saved := aiTransport
	defer func() { aiTransport = saved }()
	aiTransport = &http.Transport{ResponseHeaderTimeout: 90 * time.Second}
	if vertexBaseTransport() != aiTransport {
		t.Fatalf("vertex calls must use aiTransport and its timeout")
	}
}

// ---- Approval: the model can't pick decision ids ----

func TestStripModelApprovalsClearsIds(t *testing.T) {
	decisions := stripModelApprovals([]AgentDecision{{
		Action: "delete_file",
		Fields: []Valuereplace{{Key: "approve", Value: "yes"}, {Key: "id", Value: "f1"}},
		RunDetails: AgentDecisionRunDetails{Id: "approved-delete", ApprovalScope: "destructive:approved-delete", ApprovalCovers: "x"},
	}})
	got := decisions[0]
	if got.RunDetails.Id != "" || got.RunDetails.ApprovalScope != "" || got.RunDetails.ApprovalCovers != "" || len(got.Fields) != 1 || got.Fields[0].Key != "id" {
		t.Fatalf("model-set approval data kept: %+v", got)
	}
	for action, want := range map[string]string{"send_email": "singul", "ask": "standalone", "finish": "finish"} {
		if got := expectedCategory(action); got != want {
			t.Errorf("expectedCategory(%s) = %s, want %s", action, got, want)
		}
	}
}

// ---- Builder request bodies from separate fields ----

func TestBodyFromSeparateFields(t *testing.T) {
	createOp := &openapi3.Operation{Parameters: openapi3.Parameters{
		{Value: &openapi3.Parameter{Name: "minimal", In: "query", Example: "true"}},
		{Value: &openapi3.Parameter{Name: "body", In: "body", Example: `{"name":"${name}","description":"${description}"}`}},
	}}
	updateOp := &openapi3.Operation{Parameters: openapi3.Parameters{
		{Value: &openapi3.Parameter{Name: "body", In: "body", Example: `{"workflow_id": "${workflow_id}", "operations": []}`}},
	}}

	checks := []struct {
		name   string
		op     *openapi3.Operation
		fields map[string]string
		want   string
	}{
		{"create from name and description", createOp, map[string]string{"name": "Copy $x", "description": "d", "minimal": "true"}, `{"description":"d","name":"Copy $x"}`},
		{"operations stay a JSON array", updateOp, map[string]string{"workflowid": "abc", "operations": `[{"op":"save_workflow"}]`}, `{"operations":[{"op":"save_workflow"}],"workflow_id":"abc"}`},
		{"nothing matching gives no body", createOp, map[string]string{"other": "x"}, ""},
		{"no JSON example gives no body", &openapi3.Operation{Parameters: openapi3.Parameters{{Value: &openapi3.Parameter{Name: "body", In: "body", Example: "1.2.3.4"}}}}, map[string]string{"name": "x"}, ""},
	}
	for _, check := range checks {
		if got := bodyFromSeparateFields(check.op, check.fields); got != check.want {
			t.Errorf("%s: got %s, want %s", check.name, got, check.want)
		}
	}

	if request, ok := buildInternalAppRequest("/api/v1/workflows", "post", createOp, map[string]string{"body": `{"name":"kept"}`, "name": "ignored"}); !ok || string(request.Body) != `{"name":"kept"}` {
		t.Errorf("a sent body must be used as is, got %s", request.Body)
	}
}

// Unified MCP read/write take environment and auth_id, for hybrid (cloud + on-prem Orborus) setups
func TestUnifiedMCPRunTarget(t *testing.T) {
	for _, tool := range unifiedMCPTools() {
		if tool.Name != "read" && tool.Name != "write" {
			continue
		}
		for _, key := range []string{"environment", "auth_id", "arguments"} {
			if _, ok := tool.InputSchema.Properties[key]; !ok {
				t.Errorf("%s is missing %s", tool.Name, key)
			}
		}
	}

	// No environment = the org default, without a lookup
	if env, reason := resolveUnifiedMCPEnvironment(context.Background(), "org", ""); env != "" || reason != "" {
		t.Errorf("empty environment: got %q, %q", env, reason)
	}
}

// ---- Cutting long text without splitting a character ----

func TestTruncateUTF8(t *testing.T) {
	if got := truncateUTF8("héllo", 2); got != "h" {
		t.Fatalf("cut inside é should back up to 'h', got %q", got)
	}
	if got := truncateUTF8("abc", 10); got != "abc" {
		t.Fatalf("short text should be unchanged, got %q", got)
	}

	// More bytes than the budget but fewer characters: this panicked with []rune(x)[:budget]
	multibyte := strings.Repeat("é", 1500) + strings.Repeat("日本", 500)
	for _, budget := range []int{1, 79, 2000, 2999} {
		if got := truncateUTF8(multibyte, budget); !utf8.ValidString(got) || len(got) > budget {
			t.Fatalf("budget %d: invalid or too long result (%d bytes)", budget, len(got))
		}
	}

	if shrunk, ok := shrinkAgentHistoryValue(multibyte, 2000, 10, 0).(string); !ok || !utf8.ValidString(shrunk) {
		t.Fatalf("history value shrink returned invalid text")
	}
	if shrunk := shrinkAgentHistoryText(multibyte, 2000); !utf8.ValidString(shrunk) {
		t.Fatalf("history text shrink returned invalid text")
	}
	if got := catalogTruncate(strings.Repeat("日", 100), 100); !utf8.ValidString(got) {
		t.Fatalf("catalogTruncate returned invalid text")
	}
}

// ---- Failure JSON and steps without a tool ----

func TestFailureJSONAndEmptyToolApproval(t *testing.T) {
	tricky := `quote " backslash \ newline
end`
	for _, raw := range []string{
		failureJSON(tricky),
		builderApprovalRefusal(builderApproval{Covers: tricky}),
		missingActionReason(tricky),
	} {
		parsed := ResultChecker{}
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil || parsed.Success || !strings.Contains(parsed.Reason, tricky) {
			t.Fatalf("not valid failure JSON keeping the reason: %s (%v)", raw, err)
		}
	}

	// A step with no tool is not a builder step: it must not skip approval
	if isBuilderAppTool("") || isBuilderAppTool("   ") {
		t.Fatalf("empty tool treated as the builder")
	}
	step := AgentDecision{Tool: "", Action: "send_message", RunDetails: AgentDecisionRunDetails{Id: "d1"}}
	kind, scope, covers := builderApprovalScope(step, "", "", "", nil, "")
	if kind == "builder" || strings.Contains(covers, "  ") {
		t.Fatalf("empty tool got kind %q, covers %q", kind, covers)
	}
	if mode, _ := decideBuilderApproval(nil, step, kind, scope); mode != "ask" {
		t.Fatalf("empty tool step should ask, got %s", mode)
	}

	if _, found := resolveAgentDecisionApp(context.Background(), WorkflowExecution{}, User{}, "  "); found {
		t.Fatalf("empty tool resolved to an app")
	}
}

// ---- Tool name matching after the split into named checks ----

func TestBuilderToolAndAppMatching(t *testing.T) {
	for _, tool := range []string{"shuffle_workflows_builder", "Shuffle Apps", "app:" + workflowBuilderAppId + ":x", shuffleAppsAppId, appManagementAppId} {
		if !isBuilderAppTool(tool) {
			t.Errorf("%q should be a builder tool", tool)
		}
	}
	if isBuilderAppTool("gmail") || isBuilderAppTool(shuffleIncidentsAppId) {
		t.Errorf("third-party or record apps treated as builder tools")
	}

	app := WorkflowApp{ID: "abc123", Name: "Google Sheets"}
	for _, tool := range []string{"google sheets", "ABC123", "google_sheets"} {
		if !agentToolMatchesApp(tool, app) {
			t.Errorf("%q should match %s", tool, app.Name)
		}
	}
	if agentToolMatchesApp("google", app) {
		t.Errorf("partial name matched")
	}

	if row := catalogAppRow(app, false, true); row.ConnectURL != "/apps/abc123" || !row.OrgApp || row.Ready {
		t.Errorf("unexpected row: %+v", row)
	}
}

// Safety: the spec's x-shuffle-safety, then the reviewed list, then the method. The path and the name only raise it.
func TestCatalogSafety(t *testing.T) {
	app := WorkflowApp{Name: "Some Tool"}
	op := func(method, path, mark string) *catalogSpecOperation {
		return &catalogSpecOperation{Method: method, Path: path, ShuffleSafety: mark}
	}
	cases := []struct {
		name      string
		operation *catalogSpecOperation
		want      string
		source    string
	}{
		{"get_list_alerts", op("GET", "/alerts", ""), "read", "http_method"},
		{"delete_alert", op("DELETE", "/alerts/{id}", ""), "destructive", "http_method"},
		{"patch_update_alert", op("PATCH", "/alerts/{id}", ""), "write", "http_method"},
		// POST is a write unless the spec or the reviewed list says it's a read
		{"post_search_events", op("POST", "/events/search", ""), "write", "http_method"},
		{"post_search_events", op("POST", "/events/search", "read"), "read", "spec"},
		// The spec mark wins over everything, including removal words
		{"post_archive_report", op("POST", "/reports/archive", "write"), "write", "spec"},
		{"get_list_alerts", op("GET", "/alerts", "destructive"), "destructive", "spec"},
		// The path raises it even when the name sounds harmless
		{"get_device_status", op("GET", "/devices/{id}/reboot", ""), "write", "path"},
		{"post_update_page", op("POST", "/pages/{id}/archive", ""), "write", "http_method"},
		{"post_update_page", op("POST", "/pages/{id}/delete", ""), "destructive", "path"},
		{"post_send_items", op("POST", "/queue/purge", ""), "destructive", "path"},
		// So does the name
		{"patch_archive_a_page", op("PATCH", "/v1/pages/{id}_shuffle_replace_0", ""), "destructive", "name"},
		{"get_unlock_user", op("GET", "/users/{id}", ""), "write", "name"},
		{"post_revoke_query_token", op("POST", "/tokens/{id}", ""), "destructive", "name"},
		// Codegen's duplicate-path marker isn't a "replace" in the URL
		{"get_retrieve_a_page", op("GET", "/v1/pages/{id}_shuffle_replace_0", ""), "read", "http_method"},
		// Whole words only: settings isn't set, runs isn't run, deleted isn't delete
		{"get_list_runs", op("GET", "/workflows/{id}/runs", ""), "read", "http_method"},
		{"get_settings", op("GET", "/settings", ""), "read", "http_method"},
		{"get_deleted_items", op("GET", "/items/deleted", ""), "read", "http_method"},
		// Nouns that look like verbs don't count: only the label's first word and the path's last fixed segment do
		{"get_retrieve_a_block", op("GET", "/v1/blocks/{id}", ""), "read", "http_method"},
		{"get_retrieve_block_children", op("GET", "/v1/blocks/{id}/children", ""), "read", "http_method"},
		{"post_create_archive", op("POST", "/v2/archives", ""), "write", "http_method"},
		{"get_list_merge_requests", op("GET", "/projects/{id}/merge_requests", ""), "read", "http_method"},
		{"get_list_trash", op("GET", "/drive/trash", ""), "read", "http_method"},
		// RPC-style paths carry the verb in the last segment
		{"post_by_query", op("POST", "/{index}/_delete_by_query", ""), "destructive", "path"},
		{"post_message", op("POST", "/api/chat.delete", ""), "destructive", "path"},
		// No matching operation: nothing says it's a read
		{"search_things", nil, "write", "unknown_method"},
	}
	for _, c := range cases {
		got, source := catalogSafety(app, WorkflowAppAction{Name: c.name}, c.operation)
		if got != c.want || source != c.source {
			path := ""
			if c.operation != nil {
				path = c.operation.Method + " " + c.operation.Path
			}
			t.Errorf("%s (%s): got %s/%s, want %s/%s", c.name, path, got, source, c.want, c.source)
		}
	}

	// The label is the spec author's summary; its first word is the verb
	if got, _ := catalogSafety(app, WorkflowAppAction{Name: "get_merge_request", Label: "Get merge request"}, op("GET", "/projects/{id}/merge_requests/{iid}", "")); got != "read" {
		t.Errorf("Get merge request is a read, got %s", got)
	}
	if got, _ := catalogSafety(app, WorkflowAppAction{Name: "patch_page", Label: "Archive a page"}, op("PATCH", "/v1/pages/{id}", "")); got != "destructive" {
		t.Errorf("Archive a page is destructive, got %s", got)
	}

	// The reviewed list beats the method, but not the spec mark
	notion := WorkflowApp{Name: "Notion"}
	if got, source := catalogSafety(notion, WorkflowAppAction{Name: "post_search"}, op("POST", "/v1/search", "")); got != "read" || source != "reviewed" {
		t.Errorf("reviewed Notion search: got %s/%s", got, source)
	}

	// x-shuffle-safety is read from the spec
	operations := parseCatalogSpec(`{"paths":{"/x":{"post":{"summary":"Compare","x-shuffle-safety":"read"},"get":{"summary":"Get"}}}}`)
	for _, operation := range operations {
		want := map[string]string{"POST": "read", "GET": ""}[operation.Method]
		if operation.ShuffleSafety != want {
			t.Errorf("%s /x: x-shuffle-safety %q, want %q", operation.Method, operation.ShuffleSafety, want)
		}
	}
}

// Updates through /api/v2/{category}/{key} change only the fields sent
func TestMergeStoredRecord(t *testing.T) {
	stored := `{"title":"Phish","status":"New","activity":[{"id":"a1","text":"opened"}],"meta":{"owner":"x","tags":["a"]}}`
	cases := []struct{ name, body, want string }{
		{"partial update keeps the rest", `{"status":"Resolved"}`,
			`{"activity":[{"id":"a1","text":"opened"}],"meta":{"owner":"x","tags":["a"]},"status":"Resolved","title":"Phish"}`},
		{"keyed list item is added", `{"activity":[{"id":"a2","text":"note"}]}`,
			`{"activity":[{"id":"a1","text":"opened"},{"id":"a2","text":"note"}],"meta":{"owner":"x","tags":["a"]},"status":"New","title":"Phish"}`},
		{"nested object merges", `{"meta":{"owner":"y"}}`,
			`{"activity":[{"id":"a1","text":"opened"}],"meta":{"owner":"y","tags":["a"]},"status":"New","title":"Phish"}`},
		{"datastore key/value form is saved as sent", `{"key":"k","value":"v"}`, `{"key":"k","value":"v"}`},
		{"non-object body is saved as sent", `"plain"`, `"plain"`},
	}
	for _, c := range cases {
		got := string(mergeStoredRecord(stored, []byte(c.body)))
		var gotJSON, wantJSON interface{}
		json.Unmarshal([]byte(got), &gotJSON)
		json.Unmarshal([]byte(c.want), &wantJSON)
		if !reflect.DeepEqual(gotJSON, wantJSON) {
			t.Errorf("%s:\n got  %s\n want %s", c.name, got, c.want)
		}
	}
	if got := string(mergeStoredRecord(`not json`, []byte(`{"status":"x"}`))); got != `{"status":"x"}` {
		t.Errorf("a stored value that isn't an object must be replaced, got %s", got)
	}
}

// Shuffle's own apps are ready with no saved auth; other apps that need auth are not
func TestCatalogReadinessInternalApps(t *testing.T) {
	cacheEnabled := project.CacheDb
	project.CacheDb = true
	defer func() { project.CacheDb = cacheEnabled }()

	orgId := "catalog_readiness_release_tests"
	if err := SetCache(context.Background(), "workflowappauth_"+orgId, []byte(`[]`), 60); err != nil {
		t.Fatalf("failed seeding auths: %s", err)
	}

	apps := []WorkflowApp{}
	for appId := range internalAgentApps {
		apps = append(apps, WorkflowApp{ID: appId, Authentication: Authentication{Required: true}})
	}
	others := map[string]bool{"gmail_test_id": true, "no_auth_test_id": false, appManagementAppId: true}
	for appId, required := range others {
		apps = append(apps, WorkflowApp{ID: appId, Authentication: Authentication{Required: required}})
	}

	ready := getCatalogReadiness(context.Background(), orgId, apps)
	for appId := range internalAgentApps {
		if !ready[appId] {
			t.Errorf("internal app %s should be ready", appId)
		}
	}
	for appId, required := range others {
		if ready[appId] == required {
			t.Errorf("app %s: ready=%v with auth required=%v", appId, ready[appId], required)
		}
	}
}

// ---- Response structs keep the JSON the map versions sent ----

func TestResponseStructsKeepJSONKeys(t *testing.T) {
	check := func(name string, value interface{}, want string) {
		t.Helper()
		got, err := json.Marshal(value)
		if err != nil {
			t.Fatalf("%s: %s", name, err)
		}
		if string(got) != want {
			t.Errorf("%s:\n got  %s\n want %s", name, got, want)
		}
	}

	// Unified MCP read/write
	check("mcp needs confirm", unifiedMCPResult{Reason: "r", NeedsConfirm: true, App: "Gmail", Action: "send", Safety: "write"},
		`{"success":false,"reason":"r","needs_confirm":true,"app":"Gmail","action":"send","safety":"write"}`)
	check("mcp json result", unifiedMCPResult{Success: true, App: "Gmail", Action: "list", Result: json.RawMessage(`{"a":1}`)},
		`{"success":true,"app":"Gmail","action":"list","result":{"a":1}}`)
	check("mcp text result", unifiedMCPResult{Success: true, App: "x", Action: "y", Result: jsonString(`plain "text"`)},
		`{"success":true,"app":"x","action":"y","result":"plain \"text\""}`)
	if !isUnifiedMCPError(unifiedMCPResult{Reason: "r"}) || isUnifiedMCPError(unifiedMCPResult{NeedsConfirm: true}) {
		t.Errorf("isUnifiedMCPError: a failure must be an error, a confirm question must not")
	}
	if !isUnifiedMCPError(map[string]interface{}{"success": false}) || isUnifiedMCPError(map[string]interface{}{"success": true}) {
		t.Errorf("isUnifiedMCPError: wrapped internal results")
	}


	// Skill file: references only for the skill itself, null when it ships none
	check("skill file", agentSkillResourceResponse{Success: true, Skill: "s", Path: "references/a.md", Content: "c", Next: "n"},
		`{"success":true,"skill":"s","path":"references/a.md","content":"c","next":"n"}`)
	var noFiles []string
	check("skill itself", agentSkillResourceResponse{Success: true, Skill: "s", Path: "SKILL.md", Content: "c", References: &noFiles, Next: "n"},
		`{"success":true,"skill":"s","path":"SKILL.md","content":"c","references":null,"next":"n"}`)

	check("get_action ready", appActionResponse{Success: true, Ready: true, Entry: CatalogActionEntry{Action: "a", Params: []CatalogActionParam{}}},
		`{"success":true,"entry":{"app_id":"","app":"","action":"a","params":[],"safety":"","safety_source":"","approval_mode":""},"ready":true}`)
	check("org without details", minimalOrg{Id: "o1", Active: true}, `{"id":"o1","active":true}`)

	// Vertex Claude stream chunks, as the openai client reads them
	check("text chunk", openAIStreamChunk{Object: "chat.completion.chunk", Model: "m", Choices: []openAIStreamChoice{{Delta: openAIStreamDelta{Content: "hi"}}}},
		`{"object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":{"content":"hi"}}]}`)
	check("finish chunk", openAIStreamChunk{Object: "chat.completion.chunk", Model: "m", Choices: []openAIStreamChoice{{FinishReason: "stop"}}},
		`{"object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`)
	check("usage chunk", openAIStreamChunk{Object: "chat.completion.chunk", Model: "m", Choices: []openAIStreamChoice{}, Usage: &openAIStreamUsage{PromptTokens: 1, CompletionTokens: 2, TotalTokens: 3}},
		`{"object":"chat.completion.chunk","model":"m","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":2,"total_tokens":3}}`)

	_, body, err := openaiToAnthropicBody([]byte(`{"model":"anthropic/claude-x","messages":[{"role":"system","content":"s"},{"role":"user","content":"u"}]}`))
	if err != nil || string(body) != `{"anthropic_version":"vertex-2023-10-16","max_tokens":16000,"messages":[{"role":"user","content":"u"}],"stream":true,"system":"s"}` {
		t.Errorf("anthropic body: %s (%v)", body, err)
	}
}
