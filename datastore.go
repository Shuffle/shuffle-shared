package shuffle

import ( 
	"net/http"
	"net/http/httptest"
	"net/url"

	"context"
	"errors"
	"bytes"
	"strings"
	"log"
	"encoding/json"
	"fmt"
	"io"
	"io/ioutil"
	"os"
	"strconv"
	"sort"
	"time"
	"crypto/sha1"

	uuid "github.com/satori/go.uuid"

)

// Fallback with redirect
// POST r.HandleFunc("/api/v2/{datastore_category}/{datastore_key}", shuffle.HandleDatastoreGetRedirect).Methods("POST", "OPTIONS")
func HandleDatastorePostRedirect(resp http.ResponseWriter, request *http.Request) {
	cors := HandleCors(resp, request)
	if cors {
		return
	}

	user, err := HandleApiAuthentication(resp, request)
	if err != nil {
		log.Printf("[AUDIT] Authentication failed in GetCorrelations: %s", err)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false, "reason": "Authentication failed"}`))
		return
	}

	location := strings.Split(request.URL.Path, "/")
	var category string
	var key string
	if location[1] == "api" {
		if len(location) <= 4 {
			resp.WriteHeader(400)
			resp.Write([]byte(`{"success": false}`))
			return
		}

		category = location[3]
		if len(location) >= 4 { 
			key = location[4]
		}
	}

	if len(category) == 0 || len(key) == 0 { 
		log.Printf("[WARNING] Missing category or key datastore redirect wrapper")
		resp.WriteHeader(400)
		resp.Write([]byte(`{"success": false, "reason": "No category found in datastore redirect wrapper"}`))
		return
	}

	// Handles query pathing
	if strings.Contains(category, "?") {
		category = strings.Split(category, "?")[0]
	} else if strings.Contains(key, "?") {
		key = strings.Split(key, "?")[0]
	}

	if category == "vulns" || category == "vulnerabilities" || category == "shuffle-security_vulnerabilities" {
		category = "shuffle-security_vulns"
	}

	// Try to get the key first to check if it exists (?)
	ctx := GetContext(request)
	key, err = url.QueryUnescape(strings.Trim(key, " "))
	if err != nil {
		log.Printf("[WARNING] Failed to unescape cache key (dynamic datastore) %s: %s", key, err)
		key = strings.Trim(key, " ")
	}

	// Validates which key to use
	parsedKey := fmt.Sprintf("%s_%s", user.ActiveOrg.Id, key)
	keyRet, err := GetDatastoreKey(ctx, parsedKey, category) 
	if err != nil || len(keyRet.Value) == 0 {
		if !strings.HasPrefix(category, "shuffle-security_") {
			originalCategory := category
			category = fmt.Sprintf("shuffle-security_%s", category)
			keyRet2, err := GetDatastoreKey(ctx, parsedKey, category)
			if err != nil || len(keyRet2.Value) == 0 {
				category = originalCategory
			}
		} else if category == "shuffle-security_vulns" {
			// Check legacy category
			keyRet2, err := GetDatastoreKey(ctx, parsedKey, "shuffle-security_vulnerabilities")
			if err == nil && len(keyRet2.Value) > 0 {
				log.Printf("[INFO] Migrating key %s from shuffle-security_vulnerabilities to shuffle-security_vulns", key)
			}
		}
	}

	body, err := ioutil.ReadAll(request.Body)
	if err != nil {
		log.Printf("[WARNING] Failed to read request body in datastore redirect wrapper: %s", err)
		resp.WriteHeader(400)
		resp.Write([]byte(`{"success": false, "reason": "Failed to read request body"}`))
		return
	}

	newRequest := request.Clone(context.Background())
	newRequest.Method = "POST"
	newRequest.URL.Path = fmt.Sprintf("/api/v2/datastore/%s/%s", category, key)
	newRequest.Body = ioutil.NopCloser(bytes.NewBuffer(body))
	// r.HandleFunc("/api/v2/datastore/{category_key}/{key}", shuffle.HandleSetDatastoreKey).Methods("POST", "PUT", "OPTIONS")

	q := newRequest.URL.Query()
	q.Set("category", category)
	newRequest.URL.RawQuery = q.Encode()

	// Check direct first, then fall back to shuffle-security_* if no values
	recorder := httptest.NewRecorder()
	HandleSetDatastoreKey(recorder, newRequest)

	cacheReturn := CacheReturn{}
	result := recorder.Result()
	defer result.Body.Close()
	respbody, err := io.ReadAll(result.Body)
	if err == nil && len(respbody) > 0 {
		respError := json.Unmarshal(respbody, &cacheReturn)
		if respError == nil && (cacheReturn.Amount > 0 || (cacheReturn.Key == key && len(cacheReturn.Value) > 0)) {
			resp.WriteHeader(result.StatusCode)
			resp.Write(respbody)
			return
		}
	}

	resp.WriteHeader(result.StatusCode)
	resp.Write(respbody)
}

// Fallback with redirect
// GET r.HandleFunc("/api/v2/{datastore_category}", shuffle.HandleDatastoreRedirect).Methods("GET")
// GET r.HandleFunc("/api/v2/{datastore_category}/{datastore_key}", shuffle.HandleDatastoreGetRedirect).Methods("GET", "OPTIONS")

// Does NOT need authentication, as this is handled in the "sub-function" 
func HandleDatastoreGetRedirect(resp http.ResponseWriter, request *http.Request) {
	cors := HandleCors(resp, request)
	if cors {
		return
	}

	location := strings.Split(request.URL.Path, "/")
	var category string
	var key string
	if location[1] == "api" {
		if len(location) <= 3 {
			resp.WriteHeader(400)
			resp.Write([]byte(`{"success": false}`))
			return
		}

		category = location[3]
		if len(location) > 4 { 
			key = location[4]
		}
	}

	if len(category) == 0 { 
		log.Printf("[WARNING] No category found in datastore redirect wrapper")
		resp.WriteHeader(400)
		resp.Write([]byte(`{"success": false, "reason": "No category found in datastore redirect wrapper"}`))
		return
	}

	// Handles query pathing
	if strings.Contains(category, "?") {
		category = strings.Split(category, "?")[0]
	} else if strings.Contains(key, "?") {
		key = strings.Split(key, "?")[0]
	}

	if category == "vulns" || category == "vulnerabilities" || category == "shuffle-security_vulnerabilities" {
		category = "shuffle-security_vulns"
	}

	newRequest := request.Clone(context.Background())
	newRequest.URL.Path = "/api/v2/datastore"
	if len(key) > 0 {
		newRequest.URL.Path = fmt.Sprintf("/api/v2/datastore/category/%s/%s", category, key)
	}

	q := newRequest.URL.Query()
	q.Set("category", category)
	newRequest.URL.RawQuery = q.Encode()

	// Check direct first, then fall back to shuffle-security_* if no values
	recorder := httptest.NewRecorder()
	if len(key) > 0 { 
		HandleGetCacheKey(recorder, newRequest)
	} else {
		HandleListCacheKeys(recorder, newRequest)
	}

	cacheReturn := CacheReturn{}
	result := recorder.Result()
	defer result.Body.Close()
	body, err := io.ReadAll(result.Body)
	if err == nil && len(body) > 0 {
		respError := json.Unmarshal(body, &cacheReturn)
		if respError == nil && (cacheReturn.Amount > 0 || (cacheReturn.Key == key && len(cacheReturn.Value) > 0)) {
			// Makes the return better
			if len(key) == 0 && len(cacheReturn.Keys) > 0 { 
				newKeys := make([]map[string]interface{}, 0)
				for _, cacheKey := range cacheReturn.Keys {
					if len(cacheKey.Value) == 0 { 
						continue
					}

					if !strings.HasPrefix(cacheKey.Value, "{") || !strings.HasSuffix(cacheKey.Value, "}") {
						continue
					}

					mappedValue := map[string]interface{}{}
					err := json.Unmarshal([]byte(cacheKey.Value), &mappedValue)
					if err != nil {
						log.Printf("[ERROR] Failed to unmarshal cacheKey.Value in datastore redirect wrapper: %s", err)
					}

					newKeys = append(newKeys, mappedValue)
				}

				if len(newKeys) > 0 { 
					marshalled, err := json.Marshal(newKeys)
					if err == nil {
						body = marshalled
					} else {
						log.Printf("[ERROR] Failed to marshal cacheReturn in datastore redirect wrapper: %s", err)
					}
				}
			}

			resp.WriteHeader(result.StatusCode)
			resp.Write(body)
			return
		}
	}

	// Same again with shuffle-security prefix or legacy fallback for vulns
	if !strings.HasPrefix(category, "shuffle-security_") || category == "shuffle-security_vulns" {
		if category == "shuffle-security_vulns" {
			category = "shuffle-security_vulnerabilities"
		} else {
			category = "shuffle-security_" + category
		}
		newRequest = request.Clone(context.Background())
		newRequest.URL.Path = "/api/v2/datastore"
		if len(key) > 0 {
			newRequest.URL.Path = fmt.Sprintf("/api/v2/datastore/category/%s/%s", category, key)
		}

		q := newRequest.URL.Query()
		q.Set("category", category)
		newRequest.URL.RawQuery = q.Encode()

		// Check direct first, then fall back to shuffle-security_* if no values
		recorder := httptest.NewRecorder()
		if len(key) > 0 { 
			HandleGetCacheKey(recorder, newRequest)
		} else {
			HandleListCacheKeys(recorder, newRequest)
		}

		cacheReturn := CacheReturn{}
		result := recorder.Result()
		defer result.Body.Close()
		body, err = io.ReadAll(result.Body)
		if err == nil && len(body) > 0 {
			respError := json.Unmarshal(body, &cacheReturn)
			if respError == nil && (cacheReturn.Amount > 0 || (cacheReturn.Key == key && len(cacheReturn.Value) > 0)) {

				// Makes the return better
				if len(key) == 0 && len(cacheReturn.Keys) > 0 { 
					reservedQueries := []string{
						// Executions
						"category",
						"org_id",
						"execution_id",
						"authorization",

						// Collection 
						"top",
						"cursor",

						// Special
						"key",
						"search",
						"type",
						"fields",
						"skip_fields",
					}

					includeFields := []string{}
					queries := request.URL.Query()
					skipFields := true

					if skipField, ok := queries["skip_fields"]; ok {
						if len(skipField) > 0 && skipField[0] == "false" {
							skipFields = false
						}
					}

					validators := make(map[string]string)
					if len(queries) > 0 {
						// Add a validator. E.g. "active=true" or "name=<asd>"
						for key, values := range queries {
							if key == "fields" && len(values) > 0 {
								lowercased := strings.ToLower(values[0])
								if lowercased == "all" || lowercased == "*" || lowercased == "true" {
									continue
								}

								includeFields = strings.Split(lowercased, ",")
								continue
							}

							if ArrayContains(reservedQueries, key) {
								continue
							}

							if len(values) > 0 {
								validators[key] = values[0]
							}
						}
					}

					newKeys := make([]map[string]interface{}, 0)
					for _, cacheKey := range cacheReturn.Keys {
						if len(cacheKey.Value) == 0 { 
							continue
						}

						if !strings.HasPrefix(cacheKey.Value, "{") || !strings.HasSuffix(cacheKey.Value, "}") {
							continue
						}

						mappedValue := map[string]interface{}{}
						err := json.Unmarshal([]byte(cacheKey.Value), &mappedValue)
						if err != nil {
							log.Printf("[ERROR] Failed to unmarshal cacheKey.Value in datastore redirect wrapper: %s", err)
						}

						// Validate if we should add the key at all
						if len(validators) > 0 {
							skipKey := false
							for key, value := range validators {
								if mappedValueValue, ok := mappedValue[key]; ok {
									if fmt.Sprintf("%v", mappedValueValue) != value {
										skipKey = true
										continue
									}
								} else {
									skipKey = true
								}
							}

							if skipKey { 
								continue
							}
						}

						if len(includeFields) > 0 { 
							for key, _ := range mappedValue {

								if !ArrayContains(includeFields, strings.ToLower(key)) {
									delete(mappedValue, key)
								}
							}
						}

						if len(mappedValue) == 0 {
							continue
						}

						if skipFields != false {
							// Look for large values. 
							skippedFields := []string{}
							for key, value := range mappedValue {
								if interfaceLargerThan(value, 1000) { 
									delete(mappedValue, key)
									skippedFields = append(skippedFields, key)
									continue
								}
							}

							if len(skippedFields) > 0 {
								mappedValue["skipped_fields"] = skippedFields 
							}
						}

						newKeys = append(newKeys, mappedValue)
					}

					if len(newKeys) > 0 { 
						marshalled, err := json.Marshal(newKeys)
						if err == nil {
							body = marshalled
						} else {
							log.Printf("[ERROR] Failed to marshal cacheReturn in datastore redirect wrapper: %s", err)
						}
					}
				}

				resp.WriteHeader(result.StatusCode)
				resp.Write(body)
				return
			}
		}
	}

	resp.WriteHeader(404)
	resp.Write([]byte(`{"success": false, "reason": "No values found for this key and category"}`))
}

type limitWriter struct {
	n   int
	max int
}

func (w *limitWriter) Write(p []byte) (int, error) {
	remaining := w.max - w.n
	if remaining <= 0 {
		return 0, io.ErrShortWrite
	}

	if len(p) > remaining {
		w.n += remaining
		return remaining, io.ErrShortWrite
	}

	w.n += len(p)
	return len(p), nil
}

func interfaceLargerThan(v interface{}, maxLen int) bool {
	w := &limitWriter{max: maxLen}
	err := json.NewEncoder(w).Encode(v)

	return w.n > maxLen || err == io.ErrShortWrite
}

func HandleGetCacheKey(resp http.ResponseWriter, request *http.Request) {
	cors := HandleCors(resp, request)
	if cors {
		return
	}

	//for key, value := range data.Apps {
	var fileId string
	location := strings.Split(request.URL.String(), "/")

	///api/v2/datastore/category/{category_key}/{key}
	///api/v1/orgs/{orgId}/get_cache
	///api/v1/get_cache
	///api/v1/orgs/{orgId}/datastore/{cache_key}
	///api/v1/orgs/{orgId}/cache/{cache_key}
	if location[1] == "api" {
		if len(location) <= 4 {
			log.Printf("[ERROR] Path too short: %d", len(location))
			fileId = ""
			//resp.WriteHeader(401)
			//resp.Write([]byte(`{"success": false}`))
			//return
		} else {
			fileId = location[4]
		}
	}

	if strings.Contains(fileId, "?") {
		fileId = strings.Split(fileId, "?")[0]
	}

	// Check if request method is POST
	// 3 different auth mechanisms due to public exposing of this endpoint, and for use in workflows
	query := request.URL.Query()
	requireCacheAuth := false
	skipExecutionAuth := false

	var user User
	var tmpData CacheKeyData
	if request.Method == "POST" {
		body, err := ioutil.ReadAll(request.Body)
		if err != nil {
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false, "reason": "Failed reading body"}`))
			return
		}

		err = json.Unmarshal(body, &tmpData)
		if err != nil {
			log.Printf("[WARNING] Failed unmarshalling in POST get value for datastore: %s", err)
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false}`))
			return
		}

		if tmpData.OrgId != fileId {
			if fileId == "" {
				fileId = tmpData.OrgId
			} else {
				log.Printf("[INFO] OrgId %s and %s don't match", tmpData.OrgId, fileId)
				resp.WriteHeader(401)
				resp.Write([]byte(`{"success": false, "reason": "Organization ID's don't match"}`))
				return
			}
		}

		var authErr error
		user, authErr = HandleApiAuthentication(resp, request)
		if authErr == nil {
			if len(fileId) == 0 {
				fileId = user.ActiveOrg.Id
				tmpData.OrgId = user.ActiveOrg.Id
			}

			skipExecutionAuth = true

			if user.ActiveOrg.Id != fileId {
				log.Printf("[INFO] OrgId %s and %s don't match in get cache key list. Checking cache auth", user.ActiveOrg.Id, fileId)

				requireCacheAuth = true
				skipExecutionAuth = false
				user.ActiveOrg.Id = fileId
			}
		}
	} else {
		if len(location) <= 6 {
			log.Printf("[ERROR] Cache Path too short: %d", len(location))
			resp.WriteHeader(400)
			resp.Write([]byte(`{"success": false}`))
			return
		}

		if strings.Contains(location[6], "?") {
			location[6] = strings.Split(location[6], "?")[0]
		}

		// urlescape
		parsedCacheKey, err := url.QueryUnescape(location[6])
		if err != nil {
			log.Printf("[ERROR] Failed to unescape cache key: %s", err)
			resp.WriteHeader(400)
			resp.Write([]byte(`{"success": false}`))
			return
		}

		tmpData = CacheKeyData{
			OrgId: fileId,
			Key:   parsedCacheKey,
		}

		// Use normal user auth
		var usererr error
		user, usererr = HandleApiAuthentication(resp, request)
		if usererr != nil {
			// Check if authorization query exists
			if len(query.Get("authorization")) == 0 {
				log.Printf("[INFO] Failed to authenticate user in GET datastore key: %s", err)
				resp.WriteHeader(401)
				resp.Write([]byte(`{"success": false, "reason": "No authorization provided"}`))
				return
			}

			requireCacheAuth = true
			user.ActiveOrg.Id = fileId
		}

		if user.ActiveOrg.Id != fileId && len(fileId) == 36 {
			log.Printf("[INFO] OrgId %s and %s don't match in get cache key list. Checking cache auth", user.ActiveOrg.Id, fileId)

			requireCacheAuth = true
			user.ActiveOrg.Id = fileId

			/*
				resp.WriteHeader(401)
				resp.Write([]byte(`{"success": false, "reason": "Organization ID's don't match"}`))
				return
			*/
		}

		// /api/v2/datastore/category/{category_key}/{key}
		if tmpData.OrgId == "category" && len(location) == 7 {
			tmpData.OrgId = user.ActiveOrg.Id
			tmpData.Category = location[5]
			tmpData.Key = location[6]

			if strings.Contains(tmpData.Key, "?") {
				tmpData.Key = strings.Split(tmpData.Key, "?")[0]
			}
		}

		skipExecutionAuth = true
	}

	ctx := GetContext(request)
	org, err := GetOrg(ctx, tmpData.OrgId)
	if err != nil {
		log.Printf("[INFO] Organization '%s' doesn't exist in get cache: %s", tmpData.OrgId, err)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false}`))
		return
	}

	executionId := ""
	if !skipExecutionAuth {
		workflowExecution, err := GetWorkflowExecution(ctx, tmpData.ExecutionId)
		if err != nil {
			log.Printf("[INFO] Failed getting the execution: %s", err)
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false, "reason": "No permission to get execution"}`))
			return
		}

		// Allows for execution auth AND user auth
		if workflowExecution.Authorization != tmpData.Authorization {
			// Get the user?
			user, err := HandleApiAuthentication(resp, request)
			if err != nil {
				log.Printf("[INFO] Execution auth %s and %s don't match", workflowExecution.Authorization, tmpData.Authorization)
				resp.WriteHeader(401)
				resp.Write([]byte(`{"success": false, "reason": "Failed authentication"}`))
				return
			} else {
				if user.ActiveOrg.Id != org.Id {
					log.Printf("[INFO] Execution auth %s and %s don't match (2)", workflowExecution.Authorization, tmpData.Authorization)
					resp.WriteHeader(401)
					resp.Write([]byte(`{"success": false, "reason": "Failed authentication"}`))
					return
				}
			}
		}

		if workflowExecution.ExecutionOrg != org.Id {
			log.Printf("[INFO] Org %s wasn't used to execute %s", org.Id, workflowExecution.ExecutionId)
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false, "reason": "Bad organization specified"}`))
			return
		}

		/*
			if workflowExecution.Status != "EXECUTING" {
				log.Printf("[INFO] Workflow %s isn't executing and shouldn't be searching", workflowExecution.ExecutionId)
				resp.WriteHeader(401)
				resp.Write([]byte(`{"success": false, "reason": "Workflow isn't executing (3)"}`))
				return
			}
		*/

		executionId = workflowExecution.ExecutionId
	}

	//if debug {
	//	log.Printf("\n\n[DEBUG] Getting key '%s' from category '%s'\n\n", tmpData.Key, tmpData.Category)
	//}

	tmpData.Key = strings.Trim(tmpData.Key, " ")
	if tmpData.Category == "vulns" || tmpData.Category == "vulnerabilities" {
		tmpData.Category = "shuffle-security_vulns"
	}
	cacheId := fmt.Sprintf("%s_%s", tmpData.OrgId, tmpData.Key)
	cacheData, err := GetDatastoreKey(ctx, cacheId, tmpData.Category)
	if (err != nil || len(cacheData.Value) == 0) && tmpData.Category == "shuffle-security_vulns" {
		legacyData, legacyErr := GetDatastoreKey(ctx, cacheId, "shuffle-security_vulnerabilities")
		if legacyErr == nil && len(legacyData.Value) > 0 {
			cacheData = legacyData
			err = nil
		}
	}
	if err != nil {
		log.Printf("[WARNING] Failed to GET cache key '%s' for org %s (get) and cacheId %s", tmpData.Key, tmpData.OrgId, cacheId)
		if !strings.Contains(err.Error(), "no such entity") && !strings.Contains(err.Error(), "Key doesn't exist") {
			resp.WriteHeader(400)
			resp.Write([]byte(`{"success": false, "reason": "Failed authentication or key doesn't exist"}`))
			return
		}

		// Doing a last resort search, e.g. to handle spaces and the like
		limit := 50
		if os.Getenv("SHUFFLE_GCEPROJECT") == "shuffle-europe-west3" {
			limit = 2000
		}

		allkeys, _, err := GetAllCacheKeys(ctx, org.Id, tmpData.Category, limit, "")
		if err == nil {
			cacheData = &CacheKeyData{}
			searchkey := strings.ReplaceAll(strings.Trim(strings.ToLower(tmpData.Key), " "), " ", "_")
			expectedCategory := normalizeOrgCacheCategory(tmpData.Category)

			for _, key := range allkeys {
				if normalizeOrgCacheCategory(key.Category) != expectedCategory {
					continue
				}
				tmpkey := strings.ReplaceAll(strings.Trim(strings.ToLower(key.Key), " "), " ", "_")

				//log.Printf("%s vs %s", tmpkey, searchkey)
				if tmpkey == searchkey {
					if debug {
						log.Printf("\n\n[DEBUG] Found key %s for org %s\n\n", key.Key, org.Id)
					}
					foundCopy := key
					cacheData = &foundCopy
					break
				}
			}

			if cacheData.Key == "" {
				log.Printf("[WARNING] Failed to GET datastore key %s for org %s (get)", tmpData.Key, tmpData.OrgId)
				resp.WriteHeader(400)
				resp.Write([]byte(`{"success": false, "reason": "Failed authentication or key doesn't exist"}`))
				return
			}

		} else {
			log.Printf("[WARNING][%s] Failed to GET datastore key %s for org %s (get)", executionId, tmpData.Key, tmpData.OrgId)
			resp.WriteHeader(400)
			resp.Write([]byte(`{"success": false, "reason": "Failed authentication or key doesn't exist"}`))
			return
		}
	}

	if len(cacheData.PublicAuthorization) == 0 && cacheData.Category != "protected" {
		cacheId := fmt.Sprintf("%s_%s", tmpData.OrgId, tmpData.Key)
		if len(tmpData.Category) > 0 && tmpData.Category != "default" {
			cacheId = fmt.Sprintf("%s_%s", cacheId, tmpData.Category)
		}

		cacheId = url.QueryEscape(cacheId)
		parsedKey := fmt.Sprintf("org_cache_%s", cacheId)
		go DeleteCache(ctx, parsedKey)
	}

	if requireCacheAuth {
		authQuery := query.Get("authorization")
		log.Printf("[INFO] Cache auth required for '%s'. Input auth: %s. Required auth: %#v", tmpData.Key, authQuery, cacheData.PublicAuthorization)
		if cacheData.PublicAuthorization == "" || authQuery != cacheData.PublicAuthorization {
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false, "reason": "Failed authentication or key doesn't exist"}`))
			return
		}

		if cacheData.Category == "protected" {
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false, "reason": "Failed authentication or key doesn't exist"}`))
			return
		}
	}

	// Evaluate RBAC on key and parent category
	categoryConfig, _ := GetDatastoreCategoryConfig(ctx, tmpData.OrgId, tmpData.Category)
	var parentRBAC *RBAC
	if categoryConfig != nil {
		parentRBAC = categoryConfig.Settings.RBAC
	}
	if HasActiveRBAC(cacheData.RBAC) || HasActiveRBAC(parentRBAC) {
		allowed, reason := CheckUserAccess(user, cacheData.RBAC, "read", tmpData.OrgId, parentRBAC)
		if !allowed {
			log.Printf("[AUDIT] User %s (%s) denied read access to datastore key %s: %s", user.Username, user.Id, tmpData.Key, reason)
			resp.WriteHeader(404)
			resp.Write([]byte(fmt.Sprintf(`{"success": false, "reason": "%s"}`, reason)))
			return
		}
	}

	cacheData.Success = true
	cacheData.ExecutionId = ""
	cacheData.Authorization = ""
	cacheData.OrgId = ""
	cacheData.UpdatedBy = ""
	cacheData.PublicAuthorization = ""

	// Look for query param "type"
	typeQuery := query.Get("type")

	// Check for header accept
	if typeQuery == "text" || typeQuery == "raw" || request.Header.Get("Accept") == "text/plain" {
		if typeQuery == "text" {
			// Check if the value is valid JSON or not

			var newstring = ""
			var jsonCheck []interface{}
			// If it's valid JSON list, add all items to a string with newlines

			err := json.Unmarshal([]byte(cacheData.Value), &jsonCheck)
			if err == nil {
				for _, item := range jsonCheck {
					newstring += fmt.Sprintf("%v\n", item)
				}
			}

			if newstring != "" {
				cacheData.Value = newstring
			}
		}

		resp.Header().Set("Content-Type", "text/plain")
		resp.WriteHeader(200)
		resp.Write([]byte(cacheData.Value))

		return
	} else if typeQuery == "json" {
		resp.Header().Set("Content-Type", "application/json")

		//validate if it's json or not
		isValidJson := false
		cacheData.Value = strings.Trim(cacheData.Value, " ")
		if strings.HasPrefix(cacheData.Value, "{") && strings.HasSuffix(cacheData.Value, "}") || strings.HasPrefix(cacheData.Value, "[") && strings.HasSuffix(cacheData.Value, "]") {
			// Check if it's a list of JSON
			listMarshalled := []interface{}{}
			err := json.Unmarshal([]byte(cacheData.Value), &listMarshalled)
			if err == nil {
				isValidJson = true

				outputBody, err := json.MarshalIndent(listMarshalled, "", "  ")
				if err == nil {
					cacheData.Value = string(outputBody)
				}
			} else {
				objectMarshalled := map[string]interface{}{}
				err := json.Unmarshal([]byte(cacheData.Value), &objectMarshalled)
				if err == nil {
					isValidJson = true

					outputBody, err := json.MarshalIndent(objectMarshalled, "", "  ")
					if err == nil {
						cacheData.Value = string(outputBody)
					}
				} else {
					//log.Printf("[INFO] Cache key %s for org %s isn't valid JSON: '%s'", tmpData.Key, tmpData.OrgId, cacheData.Value)
					isValidJson = false
				}
			}
		}

		if !isValidJson {
			jsonlist := []string{}
			if strings.Contains(cacheData.Value, "\n") {
				if strings.Count(cacheData.Value, "\n") == 1 {
					if strings.Contains(cacheData.Value, ",") {
						jsonlist = strings.Split(cacheData.Value, ",")
					} else {
						jsonlist = strings.Split(cacheData.Value, "\n")
					}
				} else {
					jsonlist = strings.Split(cacheData.Value, "\n")
				}
			}

			parsedJsonlist, err := json.MarshalIndent(jsonlist, "", "  ")
			if err != nil {
				log.Printf("[WARNING] Failed to parse JSON list for key %s for org %s", tmpData.Key, tmpData.OrgId)
				resp.WriteHeader(500)
				resp.Write([]byte(`{"success": false, "reason": "Failed to parse JSON list"}`))
				return
			}

			cacheData.Value = string(parsedJsonlist)
		}

		resp.WriteHeader(200)
		resp.Write([]byte(cacheData.Value))
		return
	}

	b, err := json.Marshal(cacheData)
	if err != nil {
		log.Printf("[WARNING] Failed to marshal cache data %s for org %s", tmpData.Key, tmpData.OrgId)
		resp.WriteHeader(500)
		resp.Write([]byte(`{"success": false, "reason": "Failed to get key. Does it exist?"}`))
		return
	}

	resp.WriteHeader(200)
	resp.Write(b)
}

func HandleSetDatastoreKey(resp http.ResponseWriter, request *http.Request) {
	cors := HandleCors(resp, request)
	if cors {
		return
	}

	body, err := ioutil.ReadAll(request.Body)
	if err != nil {
		log.Printf("[WARNING] Failed reading body in set cache: %s", err)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false, "reason": "Failed reading set datastore key body"}`))
		return
	}

	user, usererr := HandleApiAuthentication(resp, request)

	var tmpData []CacheKeyData
	err = json.Unmarshal(body, &tmpData)
	if err != nil || len(tmpData) == 0 {

		var tmpDataOverride CacheKeyDataFallback
		err = json.Unmarshal(body, &tmpDataOverride)
		if err != nil || len(tmpDataOverride.Key) == 0 {
			if usererr != nil || len(user.Id) == 0 || len(user.ActiveOrg.Id) == 0 { 
				log.Printf("[WARNING] Failed unmarshalling in setvalue (1): %s", err)
				resp.Write([]byte(`{"success": false}`))
				resp.WriteHeader(400)
				return
			}

			// Handling failover and auto-build in case POST body is 
			// JUST a value
			location := strings.Split(request.URL.Path, "/")
			var category string
			var key string
			if location[1] == "api" {
				if len(location) <= 5 {
					resp.WriteHeader(400)
					resp.Write([]byte(`{"success": false}`))
					return
				}

				category = location[4]
				if len(location) >= 5 { 
					key = location[5]
				}
			}

			if len(category) == 0 || len(key) == 0 { 
				log.Printf("[WARNING] Missing category or key update datastore value")
				resp.WriteHeader(400)
				resp.Write([]byte(`{"success": false}`))
				return
			}

			log.Printf("[INFO] Allowing fallback for setvalue for org %s, category %s, key %s", user.ActiveOrg.Id, category, key)
			tmpDataOverride.OrgId = user.ActiveOrg.Id 
			tmpDataOverride.Key = key
			tmpDataOverride.Category = category
			tmpDataOverride.Value = string(body)
		}

		// Check if value is a map[] or []map first
		parsedValue := ""
		if _, ok := tmpDataOverride.Value.(string); ok {
			parsedValue = tmpDataOverride.Value.(string)
		} else {
			marshalledValue, err := json.Marshal(tmpDataOverride.Value)
			if err == nil {
				parsedValue = string(marshalledValue)
			} else {
				log.Printf("[WARNING] Failed to marshal value in setvalue: %s", err)
				resp.WriteHeader(400)
				resp.Write([]byte(`{"success": false, "reason": "Failed to parse value. Make sure it is in the [{"key": "key", "value": "value"}] format."}`))
				return
			}
		}

		tmpData = append(tmpData, CacheKeyData{
			OrgId:               tmpDataOverride.OrgId,
			Key:                 tmpDataOverride.Key,
			Category:            tmpDataOverride.Category,
			Tags:                tmpDataOverride.Tags,
			IgnoreSecurityRules: tmpDataOverride.IgnoreSecurityRules,
			SuborgDistribution:  tmpDataOverride.SuborgDistribution,
			Enrichments:         tmpDataOverride.Enrichments,
			RBAC:                tmpDataOverride.RBAC,

			Value: parsedValue,
		})
	}

	if len(tmpData) == 0 {
		resp.WriteHeader(400)
		resp.Write([]byte(`{"success": false, "reason": "No data provided. Value of each key should be a string."}`))
		return
	}

	ctx := GetContext(request)
	if usererr != nil || len(user.ActiveOrg.Id) == 0 {
		sourceExecution, sourceExecutionOk := request.URL.Query()["execution_id"]
		sourceAuth, sourceAuthOk := request.URL.Query()["authorization"]
		if !sourceAuthOk || !sourceExecutionOk {
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false, "reason": "Failed authentication (1)"}`))
			return
		}

		foundExec, err := GetWorkflowExecution(ctx, sourceExecution[0])
		if err != nil {
			log.Printf("[WARNING] Failed getting exec during cache set: %s", err)
			resp.WriteHeader(500)
			resp.Write([]byte(`{"success": false, "reason": "No permission to get execution (2)"}`))
			return
		}

		if sourceAuth[0] != foundExec.Authorization {
			log.Printf("[INFO] Execution auth %s and %s don't match", foundExec.Authorization, sourceAuth[0])
			resp.WriteHeader(403)
			resp.Write([]byte(`{"success": false, "reason": "Failed authentication (3)"}`))
			return
		}

		if len(foundExec.ExecutionOrg) == 0 {
			log.Printf("[WARNING] Execution %s doesn't have an org set", foundExec.ExecutionId)
			resp.WriteHeader(403)
			resp.Write([]byte(`{"success": false, "reason": "Failed authentication (4)"}`))
			return
		}

		user.ActiveOrg.Id = foundExec.ExecutionOrg
	}

	mainCategory := ""
	for itemIndex := range tmpData {
		tmpData[itemIndex].UpdatedBy = user.Username
		tmpData[itemIndex].OrgId = user.ActiveOrg.Id

		// If RBAC is explicitly configured on this key, validate users and ensure modifying user is retained as owner
		if tmpData[itemIndex].RBAC != nil && HasActiveRBAC(tmpData[itemIndex].RBAC) {
			validatedRBAC, rbacErr := ValidateAndNormalizeRBAC(ctx, tmpData[itemIndex].RBAC, user.ActiveOrg.Id, user, "key", tmpData[itemIndex].Key)
			if rbacErr != nil {
				log.Printf("[WARNING] RBAC validation failed for datastore key '%s': %s", tmpData[itemIndex].Key, rbacErr)
				resp.WriteHeader(http.StatusBadRequest)
				resp.Write([]byte(fmt.Sprintf(`{"success": false, "reason": "%s"}`, rbacErr.Error())))
				return
			}
			tmpData[itemIndex].RBAC = EnsureOwnerRBAC(validatedRBAC, user)
		}

		mainCategory = tmpData[itemIndex].Category
		if strings.ToLower(tmpData[itemIndex].Category) == "default" {
			tmpData[itemIndex].Category = ""
		}

		// Check write permission if category or key has active RBAC
		itemCatConfig, _ := GetDatastoreCategoryConfig(ctx, user.ActiveOrg.Id, tmpData[itemIndex].Category)
		var itemParentRBAC *RBAC
		if itemCatConfig != nil {
			itemParentRBAC = itemCatConfig.Settings.RBAC
		}

		datastoreId := fmt.Sprintf("%s_%s", user.ActiveOrg.Id, tmpData[itemIndex].Key)
		if len(tmpData[itemIndex].Category) > 0 && tmpData[itemIndex].Category != "default" {
			datastoreId = fmt.Sprintf("%s_%s", datastoreId, tmpData[itemIndex].Category)
		}

		existingKey, err := GetDatastoreKey(ctx, datastoreId, tmpData[itemIndex].Category)
		if err == nil && existingKey != nil && (HasActiveRBAC(existingKey.RBAC) || HasActiveRBAC(itemParentRBAC)) {
			allowed, reason := CheckUserAccess(user, existingKey.RBAC, "write", user.ActiveOrg.Id, itemParentRBAC)
			if !allowed {
				log.Printf("[AUDIT] User %s (%s) denied write access to datastore key %s: %s", user.Username, user.Id, tmpData[itemIndex].Key, reason)
				resp.WriteHeader(403)
				resp.Write([]byte(fmt.Sprintf(`{"success": false, "reason": "%s"}`, reason)))
				return
			}
		} else if (err != nil || existingKey == nil || existingKey.Created == 0) && HasActiveRBAC(itemParentRBAC) {
			allowed, reason := CheckUserAccess(user, nil, "write", user.ActiveOrg.Id, itemParentRBAC)
			if !allowed {
				log.Printf("[AUDIT] User %s (%s) denied write access to new key in category %s: %s", user.Username, user.Id, tmpData[itemIndex].Category, reason)
				resp.WriteHeader(403)
				resp.Write([]byte(fmt.Sprintf(`{"success": false, "reason": "%s"}`, reason)))
				return
			}
		}
	}

	log.Printf("[AUDIT] Running bulk upload for org '%s' to category '%s'. Keys: %d. Tags: %#v", user.ActiveOrg.Id, mainCategory, len(tmpData), tmpData[0].Tags)

	existingInfo, err := SetDatastoreKeyBulk(ctx, tmpData)
	if err != nil {
		log.Printf("[ERROR] Failed to set %d datastore key(s) for org %s", len(tmpData), user.ActiveOrg.Id)
		resp.WriteHeader(500)
		resp.Write([]byte(`{"success": false, "reason": "Failed to set data. Please try again, or contact support@shuffler.io"}`))
		return
	}

	log.Printf("[INFO] Successfully set %d datastore keys (or less) for org '%s' (%s)", len(tmpData), user.ActiveOrg.Name, user.ActiveOrg.Id)
	type returnStruct struct {
		Success     bool               `json:"success"`
		KeysExisted []DatastoreKeyMini `json:"keys_existed"`
	}

	/*
		// For testing deduplication
		if debug {
			found := []string{}
			for _, existing := range existingInfo {
				if ArrayContains(found, existing.Key) {
					log.Printf("[DEBUG] Key %s already found in existing info", existing.Key)
					continue
				}

				found = append(found, existing.Key)
			}
		}
	*/

	returnData := returnStruct{
		Success:     true,
		KeysExisted: existingInfo,
	}

	// For single-key updates
	returnStatus := 200
	if len(existingInfo) == 1 { 
		if existingInfo[0].Changed == false { 
			returnStatus = 400
			returnData.Success = false
		}
	}

	b, err := json.Marshal(returnData)
	if err != nil {
		log.Printf("[ERROR] Failed to marshal return data in set datastore key. Setting to JUST success true. This should NEVER happen. Details: %s", err)
		b = []byte(`{"success": true}`)
	}

	resp.WriteHeader(returnStatus)
	resp.Write(b)
}

func HandleListCacheKeys(resp http.ResponseWriter, request *http.Request) {
	cors := HandleCors(resp, request)
	if cors {
		return
	}

	user, usererr := HandleApiAuthentication(resp, request)
	if usererr != nil {
		log.Printf("[AUDIT] Api authentication failed in list datastore keys: %s. Allowing continue in case category is public", usererr)
		//resp.WriteHeader(401)
		//resp.Write([]byte(`{"success": false, "reason": "Failed authentication"}`))
		//return
	}

	//for key, value := range data.Apps {
	var orgId string
	category := ""
	location := strings.Split(request.URL.String(), "/")
	if location[1] == "api" {
		if len(location) <= 4 {
			//log.Printf("Path too short: %d", len(location))
		} else {
			if location[4] == "category" && len(location) > 5 {
				category = location[5]
				if strings.Contains(category, "?") {
					category = strings.Split(category, "?")[0]
				}
			} else {
				orgId = location[4]
			}
		}
	}

	// Overwriting, as we don't want it to work that way
	// Should use Org-Id header instead
	orgId = user.ActiveOrg.Id
	categoryList, categoryOk := request.URL.Query()["category"]
	if categoryOk && len(categoryList) > 0 {
		//category = categoryList[0]
		category = categoryList[0]
	}

	if category == "vulns" || category == "vulnerabilities" {
		category = "shuffle-security_vulns"
	}

	orgQuery, orgOk := request.URL.Query()["org_id"]
	if orgOk && len(orgQuery) > 0 {
		orgId = orgQuery[0]
	}

	if usererr != nil {
		if len(category) == 0 || category == "default" {
			log.Printf("[WARNING] No category provided in request. Returning 400.")
			resp.WriteHeader(400)
			resp.Write([]byte(`{"success": false, "reason": "No category provided"}`))
			return
		}

		// NEED to check the org etc
		if len(orgId) == 0 {
			log.Printf("[WARNING] No org ID provided in request. Returning 400.")
			resp.WriteHeader(400)
			resp.Write([]byte(`{"success": false, "reason": "No org ID provided"}`))
			return
		}
	}

	// Requires being admin
	if strings.ToLower(category) == "protected" {
		if user.Role != "admin" {
			resp.WriteHeader(403)
			resp.Write([]byte(`{"success": false, "reason": "Admin required to access protected category"}`))
			return
		}
	}

	ctx := GetContext(request)
	org, err := GetOrg(ctx, orgId)
	if err != nil {
		log.Printf("[INFO] Organization '%s' doesn't exist: %s", orgId, err)
		resp.WriteHeader(400)
		resp.Write([]byte(`{"success": false}`))
		return
	}

	categoryConfig := &DatastoreCategoryUpdate{}
	var parentRBAC *RBAC
	if len(category) > 0 && category != "default" {
		categoryConfig, err = GetDatastoreCategoryConfig(ctx, org.Id, category)
		if categoryConfig == nil {
			categoryConfig = &DatastoreCategoryUpdate{}
		}
		if err == nil {
			parentRBAC = categoryConfig.Settings.RBAC
		}
	}

	// RBAC permission check for listing keys in category
	if HasActiveRBAC(parentRBAC) {
		allowed, reason := CheckUserAccess(user, parentRBAC, "read", orgId, nil)
		if !allowed {
			log.Printf("[AUDIT] User %s (%s) denied listing cache keys in category %s: %s", user.Username, user.Id, category, reason)
			resp.WriteHeader(403)
			resp.Write([]byte(fmt.Sprintf(`{"success": false, "reason": "%s"}`, reason)))
			return
		}
	} else {
		// Category has no active RBAC: preserve legacy admin / public check
		if usererr == nil && user.Role != "admin" && !user.SupportAccess {
			isPublic := categoryConfig != nil && categoryConfig.Settings.Public
			if !isPublic {
				log.Printf("[AUDIT] User %s (%s) tried to list cache keys without admin role", user.Username, user.Id)
				resp.WriteHeader(401)
				resp.Write([]byte(`{"success": false, "reason": "Admin required"}`))
				return
			}
		}
	}

	maxAmount := 100
	top, topOk := request.URL.Query()["top"]
	if topOk && len(top) > 0 {
		val, err := strconv.Atoi(top[0])
		if err == nil {
			maxAmount = val
		}
	}

	cursor := ""
	cursorList, cursorOk := request.URL.Query()["cursor"]
	if cursorOk && len(cursorList) > 0 {
		cursor = cursorList[0]
	}

	keys := []CacheKeyData{}
	newCursor := ""
	isSuccess := true
	if keyList, keyOk := request.URL.Query()["key"]; keyOk && len(keyList) > 0 {
		key := keyList[0]

		cacheId := fmt.Sprintf("%s_%s", org.Id, key)
		cacheItem, err := GetDatastoreKey(ctx, cacheId, category)
		if err != nil || cacheItem == nil || len(cacheItem.Key) == 0 {
			isSuccess = false
			keys = []CacheKeyData{}
		} else {
			keys = []CacheKeyData{
				*cacheItem,
			}
		}
	} else if searchList, searchOk := request.URL.Query()["search"]; searchOk && len(searchList) > 0 && searchList[0] != "" {
		// Prefix search within a category (e.g. DataGrid "starts with").
		// Require a real category so the scan stays bounded - never an org-wide scan.
		if len(category) == 0 || category == "default" {
			log.Printf("[WARNING] Prefix search attempted without a category. Returning 400.")
			resp.WriteHeader(400)
			resp.Write([]byte(`{"success": false, "reason": "A category is required to search keys"}`))
			return
		}

		keys, newCursor, err = GetCacheKeysByPrefix(ctx, org.Id, category, searchList[0], maxAmount, cursor)
		if err != nil {
			isSuccess = false
		}
	} else {
		keys, newCursor, err = GetAllCacheKeys(ctx, org.Id, category, maxAmount, cursor)
		if err != nil {
			isSuccess = false
		}

		if category == "shuffle-security_vulns" && len(keys) == 0 {
			legacyKeys, legacyCursor, legacyErr := GetAllCacheKeys(ctx, org.Id, "shuffle-security_vulnerabilities", maxAmount, cursor)
			if legacyErr == nil && len(legacyKeys) > 0 {
				keys = legacyKeys
				newCursor = legacyCursor
			}
		}
	}

	// Filter keys by RBAC if active on category or key
	if HasActiveRBAC(parentRBAC) || len(keys) > 0 {
		var filteredKeys []CacheKeyData
		for _, item := range keys {
			if HasActiveRBAC(item.RBAC) || HasActiveRBAC(parentRBAC) {
				allowed, _ := CheckUserAccess(user, item.RBAC, "read", org.Id, parentRBAC)
				if !allowed {
					continue
				}
			}
			filteredKeys = append(filteredKeys, item)
		}
		keys = filteredKeys
	}

	// This is NOT required unless automation/other config is set.
	foundCategories := []string{}
	if len(category) > 0 && category != "default" {
		foundCategories = append(foundCategories, category)
	} else {
		allCategories, err := GetDatastoreCategories(ctx, org.Id)
		if err == nil {
			for _, cat := range allCategories {
				if len(cat.Category) <= 1 || cat.Category == "default" {
					continue
				}

				foundCategories = append(foundCategories, cat.Category)
			}
		}

		for _, key := range keys {
			if len(key.Category) <= 1 || key.Category == "default" {
				continue
			}

			if ArrayContains(foundCategories, key.Category) {
				continue
			}

			foundCategories = append(foundCategories, key.Category)
		}
	}

	if orgId != user.ActiveOrg.Id {
		if !categoryConfig.Settings.Public {
			sourceExecution, sourceExecutionOk := request.URL.Query()["execution_id"]
			sourceAuth, sourceAuthOk := request.URL.Query()["authorization"]
			if !sourceAuthOk || !sourceExecutionOk {
				log.Printf("[AUDIT] User %s (%s) tried to list cache keys for org %s without access", user.Username, user.Id, orgId)
				resp.WriteHeader(401)
				resp.Write([]byte(`{"success": false, "reason": "This category is no longer public."}`))
				return
			}

			foundExec, err := GetWorkflowExecution(ctx, sourceExecution[0])
			if err != nil {
				log.Printf("[WARNING] Failed getting exec during cache set: %s", err)
				resp.WriteHeader(500)
				resp.Write([]byte(`{"success": false, "reason": "No permission to get execution (2)"}`))
				return
			}

			if sourceAuth[0] != foundExec.Authorization {
				log.Printf("[INFO] Execution auth %s and %s don't match", foundExec.Authorization, sourceAuth[0])
				resp.WriteHeader(403)
				resp.Write([]byte(`{"success": false, "reason": "Failed authentication (3)"}`))
				return
			}

			if len(foundExec.ExecutionOrg) == 0 {
				log.Printf("[WARNING] Execution %s doesn't have an org set", foundExec.ExecutionId)
				resp.WriteHeader(403)
				resp.Write([]byte(`{"success": false, "reason": "Failed authentication (4)"}`))
				return
			}
		}

		// Cleanup just in case
		categoryConfig = &DatastoreCategoryUpdate{}
		for keyIndex, _ := range keys {
			keys[keyIndex].WorkflowId = ""
			keys[keyIndex].ExecutionId = ""
			keys[keyIndex].PublicAuthorization = ""
			keys[keyIndex].SuborgDistribution = []string{}
		}
	}

	// Sort categories
	sort.SliceStable(foundCategories, func(i, j int) bool {
		return foundCategories[i] < foundCategories[j]
	})

	newReturn := CacheReturn{
		Success:     isSuccess,
		Keys:        keys,
		Cursor:      newCursor,
		Amount:      len(keys),
		TotalAmount: -1,

		Category: category,
		Config:   *categoryConfig,

		Categories: foundCategories,
	}

	outputTypeList, outputTypeOk := request.URL.Query()["type"]
	if outputTypeOk && len(outputTypeList) > 0 {
		outputType := outputTypeList[0]

		if outputType == "ndjson" || outputType == "csv" || outputType == "raw" {
			outputString := ""
			for _, key := range newReturn.Keys {
				if len(key.Value) == 0 {
					continue
				}

				newValue := strings.ReplaceAll(strings.ReplaceAll(key.Value, "\\n", "\n"), "\\r", "\r")
				newValue = strings.ReplaceAll(strings.ReplaceAll(newValue, "\n", "\\n"), "\r", "\\r")

				outputString += newValue + "\n"
			}

			// This forces browsers to download for some reason?
			//resp.Header().Set("Content-Type", "application/x-ndjson")
			resp.WriteHeader(200)
			resp.Write([]byte(outputString))
			return

		} else if outputType == "values" || outputType == "json" {
			newOutput := []string{}
			for _, key := range newReturn.Keys {
				if len(key.Value) == 0 {
					continue
				}

				newOutput = append(newOutput, key.Value)
			}

			marshalledOutput, err := json.MarshalIndent(newOutput, "", "  ")
			if err != nil {
				log.Printf("[WARNING] Failed to marshal cache values for org %s: %s", org.Id, err)
				resp.WriteHeader(500)
				resp.Write([]byte(`{"success": false, "reason": "Something went wrong in cache value json management. Please refresh."}`))
				return
			}

			resp.Header().Set("Content-Type", "application/json")
			resp.WriteHeader(200)
			resp.Write(marshalledOutput)
			return

		} else if outputType == "keys" {
			fullString := ""
			for _, key := range newReturn.Keys {
				fullString += fmt.Sprintf("%s\n", key.Key)
			}

			resp.Write([]byte(fullString))

			// Somehow this creates superflous request?
			//resp.WriteHeader(200)
			return

		} else if outputType == "meta" {
			marshalledOutput, err := json.MarshalIndent(newReturn.Keys, "", "  ")
			if err != nil {
				log.Printf("[WARNING] Failed to marshal cache keys for org %s: %s", org.Id, err)
				resp.WriteHeader(500)
				resp.Write([]byte(`{"success": false, "reason": "Something went wrong in cache key json management. Please refresh."}`))
				return
			}

			resp.Header().Set("Content-Type", "application/json")
			resp.WriteHeader(200)
			resp.Write(marshalledOutput)
			return
		}
	}

	categoryCount, err := GetCacheKeyCount(ctx, orgId, category)
	if err != nil {
		log.Printf("[WARNING] Failed to get cache key count for org %s: %s", org.Id, err)
	} else {
		newReturn.TotalAmount = categoryCount
	}

	b, err := json.Marshal(newReturn)
	if err != nil {
		log.Printf("[WARNING] Failed to marshal cache keys for org %s: %s", org.Id, err)
		resp.WriteHeader(500)
		resp.Write([]byte(`{"success": false, "reason": "Something went wrong in cache key json management. Please refresh."}`))
		return
	}

	if err != nil {
		log.Printf("[INFO] Failed getting cache key list for org %s: %s", org.Id, err)
		resp.WriteHeader(500)
		resp.Write([]byte(`{"success": false}`))
		return
	}

	resp.WriteHeader(200)
	resp.Write(b)
}

func HandleCacheConfig(resp http.ResponseWriter, request *http.Request) {
	cors := HandleCors(resp, request)
	if cors {
		return
	}

	user, err := HandleApiAuthentication(resp, request)
	if err != nil {
		log.Printf("[DEBUG] Api authentication failed in cache config: %s", err)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false, "reason": "Failed authentication"}`))
		return
	}

	if user.ActiveOrg.Role != "admin" {
		log.Printf("[AUDIT] User %s (%s) tried to list cache keys without admin role", user.Username, user.Id)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false, "reason": "Only admins can distribute cache to sub-orgs"}`))
		return
	}

	var orgId string
	location := strings.Split(request.URL.String(), "/")
	if location[1] == "api" {
		if len(location) <= 4 {
			log.Printf("Path too short: %d", len(location))
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false}`))
			return
		}

		orgId = location[4]
	}

	if len(orgId) == 0 {
		log.Printf("[ERROR] Missing org id in cache config")
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false, "reason": "Missing org id"}`))
		return
	}

	type cacheConfig struct {
		Key            string   `json:"key"`
		Action         string   `json:"action"`
		Category       string   `json:"category"`
		SelectedSuborg []string `json:"selected_suborgs"`
	}

	var config cacheConfig
	body, err := ioutil.ReadAll(request.Body)
	if err != nil {
		log.Printf("Error with body read: %s", err)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false}`))
		return
	}

	err = json.Unmarshal(body, &config)
	if err != nil {
		log.Printf("[WARNING] Failed unmarshalling in cache config: %s", err)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false}`))
		return
	}

	ctx := GetContext(request)
	if config.Category == "default" {
		config.Category = ""
	}

	cacheId := fmt.Sprintf("%s_%s", orgId, config.Key)
	cache, err := GetDatastoreKey(ctx, cacheId, config.Category)
	if err != nil || cache == nil || len(cache.Key) == 0 {
		log.Printf("[WARNING] Failed getting cache key '%s' for org %s (config)", config.Key, orgId)
		resp.WriteHeader(400)
		resp.Write([]byte(fmt.Sprintf(`{"success": false, "reason": "Failed to get key. Does it exist?", "extra": "%s"}`, config.Key)))
		return
	}

	if config.Action == "suborg_distribute" {

		if len(config.SelectedSuborg) == 0 {
			cache.SuborgDistribution = []string{}
		} else {
			cache.SuborgDistribution = config.SelectedSuborg
		}

		err = SetDatastoreKey(ctx, *cache)
		if err != nil {
			log.Printf("[WARNING] Failed setting cache key '%s' for org %s (config)", config.Key, orgId)
			resp.WriteHeader(400)
			resp.Write([]byte(fmt.Sprintf(`{"success": false, "reason": "Failed to set key. Does it exist?", "extra": "%s"}`, cache.Key)))
			return
		}
	}

	log.Printf("[INFO] Successfully updated cache key '%s' for org %s", config.Key, orgId)

	resp.WriteHeader(200)
	resp.Write([]byte(`{"success": true, "reason" : "Cache updated successfully!"}`))
}

func HandleDeleteCacheKey(resp http.ResponseWriter, request *http.Request) {
	cors := HandleCors(resp, request)
	if cors {
		return
	}

	user, err := HandleApiAuthentication(resp, request)
	if err != nil {
		log.Printf("[DEBUG] Api authentication failed in delete cache key: %s", err)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false, "reason": "Failed authentication"}`))
		return
	}

	//for key, value := range data.Apps {
	var orgId string
	var cacheKey string
	location := strings.Split(request.URL.String(), "/")
	if location[1] == "api" {
		if len(location) <= 4 {
			log.Printf("Path too short: %d", len(location))
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false}`))
			return
		}

		orgId = location[4]
		cacheKey = location[6]
	}

	if len(cacheKey) == 0 || len(orgId) == 0 {
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false, "reason": "Missing org id or cache key"}`))
		return
	}

	ctx := GetContext(request)
	if orgId != user.ActiveOrg.Id {
		log.Printf("[INFO] OrgId '%s' and %s don't match (delete cache key)", orgId, user.ActiveOrg.Id)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false, "reason": "Organization ID's don't match"}`))
		return
	}

	cacheKey, err = url.QueryUnescape(strings.Trim(cacheKey, " "))
	if err != nil {
		log.Printf("[WARNING] Failed to unescape cache key %s: %s", cacheKey, err)
		cacheKey = strings.Trim(cacheKey, " ")
	}

	//cacheKey = strings.Replace(cacheKey, "%20", " ", -1)
	cacheKey = strings.Trim(cacheKey, " ")
	cacheId := fmt.Sprintf("%s_%s", orgId, cacheKey)

	cacheData, err := GetDatastoreKey(ctx, cacheId, "")
	if err != nil || cacheData == nil || cacheData.Key == "" {
		log.Printf("[WARNING] Failed to GET datastore key '%s' for org %s (delete)", cacheId, orgId)
		resp.WriteHeader(400)
		resp.Write([]byte(fmt.Sprintf(`{"success": false, "reason": "Failed to get key. Does it exist?", "extra": "%s"}`, cacheKey)))
		return
	}

	if cacheData.OrgId != user.ActiveOrg.Id {
		log.Printf("[INFO] OrgId '%s' and '%s' don't match", cacheData.OrgId, user.ActiveOrg.Id)
		resp.WriteHeader(403)
		resp.Write([]byte(`{"success": false, "reason": "Organization ID's don't match"}`))
		return
	}

	entity := "org_cache"

	DeleteKey(ctx, entity, cacheId, orgId)
	if len(cacheData.WorkflowId) > 0 {
		escapedKey := url.QueryEscape(cacheKey)

		DeleteKey(ctx, entity, fmt.Sprintf("%s_%s_%s", orgId, cacheData.WorkflowId, cacheData.Key), orgId)
		DeleteKey(ctx, entity, fmt.Sprintf("%s_%s_%s", orgId, cacheData.WorkflowId, escapedKey), orgId)

		DeleteKey(ctx, entity, fmt.Sprintf("%s_%s", cacheData.WorkflowId, cacheData.Key), orgId)

		DeleteKey(ctx, entity, fmt.Sprintf("%s_%s", cacheData.WorkflowId, escapedKey), orgId)
	}

	DeleteCache(ctx, cacheKey)
	DeleteCache(ctx, fmt.Sprintf("datastore_category_%s", user.ActiveOrg.Id))
	DeleteCache(ctx, fmt.Sprintf("%s_%s", entity, cacheKey))
	DeleteCache(ctx, fmt.Sprintf("%s_%s", entity, orgId))

	DeleteCache(ctx, fmt.Sprintf("%s_%s", orgId, cacheData.Key))
	DeleteCache(ctx, fmt.Sprintf("%s_%s_%s", orgId, cacheData.Key, cacheData.Category))

	removeOrgCacheKeysFromListCache(ctx, orgId, cacheData.Category, []string{cacheData.Key})

	if debug { 
		log.Printf("[DEBUG] Successfully Deleted key '%s' for org %s", cacheKey, orgId)
	}

	resp.WriteHeader(200)
	resp.Write([]byte(`{"success": true}`))
}

func HandleDeleteCacheKeyPost(resp http.ResponseWriter, request *http.Request) {
	cors := HandleCors(resp, request)
	if cors {
		return
	}

	body, err := ioutil.ReadAll(request.Body)
	if err != nil {
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false, "reason": "Failed reading body"}`))
		return
	}

	//for key, value := range data.Apps {
	var fileId string
	location := strings.Split(request.URL.String(), "/")
	if location[1] == "api" {
		if len(location) <= 4 {
			log.Printf("Path too short: %d", len(location))
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false}`))
			return
		}

		fileId = location[4]
	}

	var tmpData CacheKeyData
	err = json.Unmarshal(body, &tmpData)
	if err != nil {
		log.Printf("[WARNING] Failed unmarshalling in DELETE cache value: %s", err)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false}`))
		return
	}

	if tmpData.OrgId != fileId {
		log.Printf("[INFO] OrgId %s and %s don't match", tmpData.OrgId, fileId)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false, "reason": "Organization ID's don't match"}`))
		return
	}

	ctx := GetContext(request)
	org, err := GetOrg(ctx, tmpData.OrgId)
	if err != nil {
		log.Printf("[INFO] Organization doesn't exist: %s", err)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false}`))
		return
	}

	selectedOrg := tmpData.OrgId
	var user User
	if len(tmpData.ExecutionId) > 0 {
		workflowExecution, err := GetWorkflowExecution(ctx, tmpData.ExecutionId)
		if err != nil {
			log.Printf("[INFO] Failed getting the execution: %s", err)
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false, "reason": "No permission to get execution"}`))
			return
		}

		// Allows for execution auth AND user auth
		if workflowExecution.Authorization != tmpData.Authorization {
			// Get the user?
			user, err = HandleApiAuthentication(resp, request)
			if err != nil {
				log.Printf("[INFO] Execution auth %s and %s don't match", workflowExecution.Authorization, tmpData.Authorization)
				resp.WriteHeader(401)
				resp.Write([]byte(`{"success": false, "reason": "Failed authentication"}`))
				return
			} else {
				if user.ActiveOrg.Id != org.Id {
					log.Printf("[INFO] Execution auth %s and %s don't match (2)", workflowExecution.Authorization, tmpData.Authorization)
					resp.WriteHeader(401)
					resp.Write([]byte(`{"success": false, "reason": "Failed authentication"}`))
					return
				}
			}
		}

		if workflowExecution.Status != "EXECUTING" {
			log.Printf("[INFO] Workflow %s isn't executing (delete cache key)", workflowExecution.ExecutionId)
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false, "reason": "Workflow isn't executing (2)"}`))
			return
		}

		if workflowExecution.ExecutionOrg != org.Id {
			log.Printf("[INFO] Org %s wasn't used to execute %s", org.Id, workflowExecution.ExecutionId)
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false, "reason": "Bad organization specified"}`))
			return
		}
	} else {
		// Fail over to user if exec isn't there

		user, err = HandleApiAuthentication(resp, request)
		if err != nil {
			log.Printf("[INFO] Missing auth when deleting key %s for org %s", tmpData.Key, tmpData.OrgId)
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false, "reason": "Failed authentication"}`))
			return
		}

		if user.ActiveOrg.Id != org.Id {
			log.Printf("[INFO] User org %s does not match target org %s in cache delete", user.ActiveOrg.Id, org.Id)
			resp.WriteHeader(403)
			resp.Write([]byte(`{"success": false, "reason": "No permission to delete key in this organization"}`))
			return
		}

		selectedOrg = user.ActiveOrg.Id
	}

	tmpData.Key = strings.Trim(tmpData.Key, " ")
	cacheId := fmt.Sprintf("%s_%s", selectedOrg, tmpData.Key)
	cacheData, err := GetDatastoreKey(ctx, cacheId, tmpData.Category)
	if err != nil || cacheData == nil || len(cacheData.Key) == 0 {
		//log.Printf("[WARNING] Failed to DELETE cache key '%s' for org %s (delete) in category '%s'. Does it exist?", tmpData.Key, tmpData.OrgId, tmpData.Category)

		resp.WriteHeader(400)
		result := ResultChecker{
			Success: false,
			Reason:  "Failed to get key. Does it exist? Correct category?",
			Extra:   fmt.Sprintf("Attempted to delete key '%s'", tmpData.Key),
		}

		if len(tmpData.Category) > 0 {
			result.Extra = fmt.Sprintf("Attempted to delete key '%s' in category '%s'", tmpData.Key, tmpData.Category)
		}

		marshalled, err := json.Marshal(result)
		if err != nil {
			resp.Write([]byte(`{"success": false, "reason": "Failed to get key. Does it exist?"}`))
			return
		}

		resp.Write(marshalled)
		return
	}

	categoryConfig, _ := GetDatastoreCategoryConfig(ctx, selectedOrg, tmpData.Category)
	var parentRBAC *RBAC
	if categoryConfig != nil {
		parentRBAC = categoryConfig.Settings.RBAC
	}
	if HasActiveRBAC(cacheData.RBAC) || HasActiveRBAC(parentRBAC) {
		allowed, reason := CheckUserAccess(user, cacheData.RBAC, "write", selectedOrg, parentRBAC)
		if !allowed {
			log.Printf("[AUDIT] User %s (%s) denied delete access to datastore key %s: %s", user.Username, user.Id, tmpData.Key, reason)
			resp.WriteHeader(403)
			resp.Write([]byte(fmt.Sprintf(`{"success": false, "reason": "%s"}`, reason)))
			return
		}
	}

	normalizedCategory := normalizeOrgCacheCategory(tmpData.Category)
	if len(normalizedCategory) > 0 {
		cacheId = fmt.Sprintf("%s_%s", cacheId, normalizedCategory)
	}

	cacheId = url.QueryEscape(cacheId)
	if len(cacheId) > 127 {
		cacheId = cacheId[:127]
	}

	if debug {
		log.Printf("[DEBUG] Attempting to delete cache key '%s' for org %s. Error: %#v. Cache ID: %s", tmpData.Key, tmpData.OrgId, err, string(cacheId))
	}

	entity := "org_cache"
	err = DeleteKey(ctx, entity, cacheId, org.Id)
	if err != nil {
		//log.Printf("[WARNING] Failed to DELETE cache key '%s' (2) for org %s (delete) (2)", cacheId, tmpData.OrgId)
		resp.WriteHeader(400)
		resp.Write([]byte(`{"success": false, "reason": "Failed to delete key"}`))
		return
	}

	if len(cacheData.WorkflowId) > 0 {
		escapedKey := url.QueryEscape(tmpData.Key)

		DeleteKey(ctx, entity, fmt.Sprintf("%s_%s_%s", org.Id, cacheData.WorkflowId, cacheData.Key), org.Id)
		DeleteKey(ctx, entity, fmt.Sprintf("%s_%s_%s", org.Id, cacheData.WorkflowId, escapedKey), org.Id)

		DeleteKey(ctx, entity, fmt.Sprintf("%s_%s", cacheData.WorkflowId, cacheData.Key), org.Id)
		DeleteKey(ctx, entity, fmt.Sprintf("%s_%s", cacheData.WorkflowId, escapedKey), org.Id)
	}

	DeleteCache(ctx, tmpData.Key)
	DeleteCache(ctx, fmt.Sprintf("%s_%s", entity, tmpData.Key))
	DeleteCache(ctx, fmt.Sprintf("%s_%s", entity, org.Id))
	DeleteCache(ctx, fmt.Sprintf("%s_%s", entity, cacheId))
	DeleteCache(ctx, fmt.Sprintf("%s_%s", entity, url.QueryEscape(cacheId)))

	removeOrgCacheKeysFromListCache(ctx, org.Id, normalizedCategory, []string{cacheData.Key})

	result := ResultChecker{
		Success: true,
		Reason:  fmt.Sprintf("Key '%s' deleted", tmpData.Key),
	}

	if debug { 
		log.Printf("[DEBUG] Successfully Deleted key '%s' for org %s in category '%s'", tmpData.Key, tmpData.OrgId, tmpData.Category)
	}

	// Marshal
	resp.WriteHeader(200)
	jsonResult, err := json.Marshal(result)
	if err != nil {
		log.Printf("[WARNING] Failed to marshal result: %s", err)
		resp.Write([]byte(`{"success": true}`))
		return
	}

	resp.Write([]byte(jsonResult))
}

func HandleSetCacheKey(resp http.ResponseWriter, request *http.Request) {
	cors := HandleCors(resp, request)
	if cors {
		return
	}

	user, usererr := HandleApiAuthentication(resp, request)

	body, err := ioutil.ReadAll(request.Body)
	if err != nil {
		log.Printf("[WARNING] Failed reading body in set cache: %s", err)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false, "reason": "Failed reading body"}`))
		return
	}

	//for key, value := range data.Apps {
	var fileId string
	location := strings.Split(request.URL.String(), "/")
	if location[1] == "api" {
		if len(location) <= 4 {
			log.Printf("Path too short: %d", len(location))
			resp.WriteHeader(400)
			resp.Write([]byte(`{"success": false}`))
			return
		}

		fileId = location[4]
	}

	// Check if body contains "key": <number> and replace it, as it should be a string
	var tmpData CacheKeyDataMini
	err = json.Unmarshal(body, &tmpData)
	if err != nil {
		log.Printf("[WARNING] Failed unmarshalling in setvalue (2): %s", err)
		resp.WriteHeader(400)
		resp.Write([]byte(`{"success": false}`))
		return
	}

	ctx := GetContext(request)
	if len(tmpData.OrgId) == 0 {
		//log.Printf("[INFO] No org id specified. User org: %#v", user.ActiveOrg)
		tmpData.OrgId = user.ActiveOrg.Id
	}

	org, err := GetOrg(ctx, tmpData.OrgId)
	if err != nil {
		log.Printf("[WARNING] Organization doesn't exist: %s", err)
		resp.WriteHeader(500)
		resp.Write([]byte(`{"success": false}`))
		return
	}

	workflowExecution, err := GetWorkflowExecution(ctx, tmpData.ExecutionId)
	if err != nil {
		if len(tmpData.ExecutionId) > 0 {
			log.Printf("[WARNING] Failed getting exec during cache set: %s", err)
			resp.WriteHeader(500)
			resp.Write([]byte(`{"success": false, "reason": "No permission to get execution"}`))
			return
		}

		workflowExecution.Authorization = uuid.NewV4().String()
	}

	if workflowExecution.Authorization != tmpData.Authorization || len(tmpData.Authorization) == 0 || len(workflowExecution.Authorization) == 0 {

		// Get the user?
		if usererr != nil {
			log.Printf("[INFO] Execution auth %s and %s don't match", workflowExecution.Authorization, tmpData.Authorization)
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false, "reason": "Failed authentication"}`))
			return
		} else {
			if user.ActiveOrg.Id != org.Id {
				log.Printf("[INFO] Execution auth %s and %s don't match (2)", workflowExecution.Authorization, tmpData.Authorization)
				resp.WriteHeader(401)
				resp.Write([]byte(`{"success": false, "reason": "Failed authentication"}`))
				return
			}

			tmpData.OrgId = user.ActiveOrg.Id
		}
	} else {
		if workflowExecution.Status != "EXECUTING" {
			log.Printf("[INFO] Workflow '%s' isn't executing (update cache key)", workflowExecution.ExecutionId)
			resp.WriteHeader(400)
			resp.Write([]byte(`{"success": false, "reason": "Workflow isn't executing (4)"}`))
			return
		}

		if workflowExecution.ExecutionOrg != org.Id {
			log.Printf("[INFO] Org '%s' wasn't used to execute %s", org.Id, workflowExecution.ExecutionId)
			resp.WriteHeader(403)
			resp.Write([]byte(`{"success": false, "reason": "Bad organization specified"}`))
			return
		}
	}

	if tmpData.OrgId != fileId {
		log.Printf("[INFO] OrgId '%s' and '%s' don't match (set cache)", tmpData.OrgId, fileId)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false, "reason": "Organization ID's don't match"}`))
		return
	}

	if len(tmpData.Value) == 0 && len(tmpData.Enrichments) == 0 {
		resp.WriteHeader(400)
		resp.Write([]byte(`{"success": false, "reason": "Value can't be empty"}`))
		return
	}

	if strings.ToLower(tmpData.Category) == "default" {
		tmpData.Category = ""
	}

	tmpData.Key = strings.Trim(tmpData.Key, " ")

	// This is just to ensure that input data doesn't get directly set in the database
	parsedKey := CacheKeyData{
		Category:           tmpData.Category,
		Key:                tmpData.Key,
		Value:              tmpData.Value,
		Enrichments:        tmpData.Enrichments,
		ExecutionId:        tmpData.ExecutionId,
		Authorization:      tmpData.Authorization,
		SuborgDistribution: tmpData.SuborgDistribution,
		Tags:               tmpData.Tags,

		IgnoreSecurityRules: tmpData.IgnoreSecurityRules, // Makes sure we don't stop manual requests even if security rules exist. Basically a rule.
		OrgId:               user.ActiveOrg.Id,
		UpdatedBy:           user.Username,
	}

	if len(user.ActiveOrg.Id) == 0 {
		parsedKey.OrgId = tmpData.OrgId
	}

	existed, err := SetDatastoreKeyBulk(ctx, []CacheKeyData{parsedKey})
	if err != nil {
		log.Printf("[ERROR] Failed to set cache key '%s' for org %s", tmpData.Key, tmpData.OrgId)
		resp.WriteHeader(500)
		resp.Write([]byte(`{"success": false, "reason": "Failed to set data. Please try again, or contact support@shuffler.io"}`))
		return
	}

	if len(existed) == 0 {
		//log.Printf("[INFO] Successfully set key '%s' for org '%s' (%s). Category: %s", tmpData.Key, org.Name, tmpData.OrgId, tmpData.Category)
	} else {
		//log.Printf("[INFO] Successfully set key '%s' for org '%s' (%s). New key: %#v. Category: %s", tmpData.Key, org.Name, tmpData.OrgId, !existed[0].Existed, tmpData.Category)
	}

	type returnStruct struct {
		Success     bool               `json:"success"`
		KeysExisted []DatastoreKeyMini `json:"keys_existed"`
	}

	returnData := returnStruct{
		Success:     true,
		KeysExisted: existed,
	}

	b, err := json.Marshal(returnData)
	if err != nil {
		b = []byte(`{"success": true}`)
	}

	resp.WriteHeader(200)
	resp.Write(b)
}

func handleRunDatastoreAutomation(ctx context.Context, cacheData CacheKeyData, automation DatastoreAutomation) error {
	if len(cacheData.OrgId) == 0 {
		return errors.New("CacheKeyData.OrgId is required for handleRunAutomation")
	}

	if len(cacheData.Category) == 0 {
		return errors.New("CacheKeyData.Category is required for handleRunAutomation")
	}
    
	if ctx == nil {
		ctx = context.Background()
	}

	parsedName := strings.ReplaceAll(strings.ToLower(automation.Name), " ", "_")

	// These are ran pre-execution
	if parsedName == "security_rules" {
		return nil
	}

	contentLength := len(cacheData.Value)

	// Skip category automations if the key value did not change (e.g. enrichment-only write-backs or identical writes)
	skipAutomationKey := fmt.Sprintf("datastore_unchanged_%s_%s_%s", cacheData.OrgId, cacheData.Category, cacheData.Key)
	if unchangedData, err := GetCache(ctx, skipAutomationKey); err == nil && unchangedData != nil {
		if debug {
			log.Printf("[DEBUG] Skipping automation '%s' for key %s in category %s: value unchanged (%d bytes)", parsedName, cacheData.Key, cacheData.Category, contentLength)
		}
		return nil
	}

	// Unified per-key cooldown cache across all automations (5-second TTL like Enrich)
	automationCacheKey := fmt.Sprintf("automation_wait_%s_%s_%s_%s", parsedName, cacheData.OrgId, cacheData.Category, cacheData.Key)
	if existingLock, err := GetCache(ctx, automationCacheKey); err == nil && existingLock != nil {
		if debug {
			log.Printf("[DEBUG] Per-key cooldown hit for automation '%s' on key %s in category %s - skipping", parsedName, cacheData.Key, cacheData.Category)
		}
		return nil
	}
	SetCache(ctx, automationCacheKey, []byte(fmt.Sprintf("%d", contentLength)), 5000, true)

	// Unmarshal cacheData.Value to parsedOutput
	parsedOutput := map[string]interface{}{}
	if err := json.Unmarshal([]byte(cacheData.Value), &parsedOutput); err != nil {
		//log.Printf("[ERROR] Failed to unmarshal cacheData.Value: %s", err)
		parsedOutput = map[string]interface{}{}
		parsedOutput["value"] = cacheData.Value
	}

	if parsedOutput == nil {
		parsedOutput = map[string]interface{}{}
	}

	parsedOutput["shuffle_datastore"] = map[string]interface{}{
		"action":              "update",
		"key":                 cacheData.Key,
		"category":            cacheData.Category,
		"org_id":              cacheData.OrgId,
		"timestamp":           cacheData.Edited,
		"workflow_id":         cacheData.WorkflowId,
		"suborg_distribution": cacheData.SuborgDistribution,
		"tags":                cacheData.Tags,
	}

	marshalledBody, err := json.Marshal(parsedOutput)
	if err != nil {
		log.Printf("[ERROR] Failed to marshal parsedOutput. Key %s, Category: %s, org: %s, err: %s", cacheData.Key, cacheData.Category, cacheData.OrgId, err)
		return err
	}

	backendUrl := "https://shuffler.io"
	if len(os.Getenv("BASE_URL")) > 0 {
		backendUrl = os.Getenv("BASE_URL")
	}

	if len(os.Getenv("SHUFFLE_CLOUDRUN_URL")) > 0 && strings.Contains(os.Getenv("SHUFFLE_CLOUDRUN_URL"), "http") {
		backendUrl = os.Getenv("SHUFFLE_CLOUDRUN_URL")
	}

	org, err := GetOrg(ctx, cacheData.OrgId)
	if err != nil {
		return err
	}

	foundApikey := ""
	for _, user := range org.Users {
		foundUser, err := GetUser(ctx, user.Id)
		if err != nil {
			continue
		}

		if len(foundUser.Role) == 0 || foundUser.Role == "org-reader" {
			continue
		}

		if len(foundUser.ApiKey) > 0 {
			foundApikey = foundUser.ApiKey
			break
		}
	}

	if parsedName == "run_ai_agent" {
		if len(automation.Options) == 0 {
			log.Printf("[ERROR] AI agent: No options provided for run_ai_agent automation for key %s in category %s", cacheData.Key, cacheData.Category)
			return errors.New("No options provided for run_ai_agent automation")
		}

		log.Printf("[INFO] AI agent: Handling 'run_ai_agent' automation for key '%s' in category '%s'", cacheData.Key, cacheData.Category)
		if len(foundApikey) == 0 {
			log.Printf("[ERROR] No admin user with API key found for org %s", cacheData.OrgId)
			return errors.New("No admin user with API key found")
		}

		// Already handled check
		for optionKey, option := range automation.Options {
			// 'remove' icon in the UI does this
			if option.Disabled {
				continue
			}

			if len(option.Value) < 10 {
				//log.Printf("[DEBUG] Actions info too short: %s - skipping", option.Key)
				continue
			}

			agentTagName := fmt.Sprintf("agent-%s", option.Key)
			if ArrayContains(cacheData.Tags, agentTagName) {
				continue
			}

			// Check if previous has finished/timed out
			// This allows next to run. Default agent cache timeout is 30 seconds~
			if optionKey > 0 {
				oldKey := automation.Options[optionKey-1]
				oldCacheName := fmt.Sprintf("%s_%s_%s_%s", cacheData.Key, cacheData.Category, cacheData.OrgId, oldKey.Key)
				_, err := GetCache(ctx, oldCacheName)
				if err == nil {
					if debug { 
						log.Printf("[DEBUG] PREV agent cache hit for %s - skipping for now", oldCacheName)
					}

					continue
				}
			}

			// As a fallback in case of slow datastore update
			// Prevents super quick reruns
			cacheName := fmt.Sprintf("%s_%s_%s_%s", cacheData.Key, cacheData.Category, cacheData.OrgId, option.Key)
			_, err := GetCache(ctx, cacheName)
			if err == nil {
				//log.Printf("[DEBUG] Cache hit for %s - skipping to avoid re-running agent", cacheName)
				continue
			}

			// 30 seconds
			SetCache(ctx, cacheName, []byte("1"), 60000, true)
			if !strings.Contains(option.Key, "action") {
				log.Printf("[WARNING] Agent option key %s does not contain 'action' - skipping to avoid confusion. This may cause the agent to not run if no other options are present.", option.Key)
				continue
			}

			// Makes sure we don't re-run the same twice
			cacheData.Tags = append(cacheData.Tags, agentTagName)
			err = SetDatastoreKeyMeta(ctx, cacheData)
			if err != nil {
				log.Printf("[ERROR] Failed to set cache key after running AI agent: %s", err)
			}

			template := option.Template
			if len(template) == 0 {
				template = option.Skill
			}

			// Fallback for legacy configs without explicit template
			if len(template) == 0 {
				if strings.Contains(cacheData.Category, "incident") {
					template = "incident-handler"
				} else if strings.Contains(cacheData.Category, "vuln") {
					template = "vulnerability"
				}
			}

			// Normalize known aliases
			if template == "incident-response" {
				template = "incident-handler"
			} else if template == "vulnerability-agent" || template == "vulnerability-management" {
				template = "vulnerability"
			} else if template == "build-workflows" {
				template = "workflow-edit"
			}

			requiredApps := []string{"shuffle-datastore"}
			if template == "vulnerability" || strings.Contains(cacheData.Category, "vuln") {
				requiredApps = append(requiredApps, "shuffle_vulnerabilities", "shuffle_software_and_packages")
			} else if template == "incident-handler" || strings.Contains(cacheData.Category, "incident") {
				requiredApps = append(requiredApps, "shuffle_incidents")
			}

			for _, req := range requiredApps {
				if !ArrayContains(option.Apps, req) {
					option.Apps = append(option.Apps, req)
				}
			}

			allowedApps := strings.Join(option.Apps, ",")
			/*
			parsedParams := []map[string]string{
				map[string]string{
					"name":  "app_name",
					"value": allowedApps,
				},
				map[string]string{
					"name":  "action",
					"value": "API",
				},
			}

			// option.Value += fmt.Sprintf("\n%s", cacheData.Value)
			parsedParams = append(parsedParams, map[string]string{
				"name":  "input",
				"value": fmt.Sprintf("TASK: %s\n\nKey: %s\nCategory: %s\n\nRAW DATA:\n%s", option.Value, cacheData.Key, cacheData.Category, cacheData.Value),
			})

			//agentUrl := fmt.Sprintf("%s/api/v1/apps/agent_starter/run", backendUrl)
			agentStartRequest := AgentStartRequest{
				//ID          string              `json:"id"`
				Name:        "agent",
				AppName:     "AI Agent",
				AppID:       "shuffle_agent",
				AppVersion:  "1.0.0",
				//Environment: "cloud",
				Parameters:  parsedParams,
			}
			*/

			agentUrl := fmt.Sprintf("%s/api/v1/agent", backendUrl)
			agentStartRequest := MCPRequest{
				Method: "tools/call",
				Params: MCPRequestParams{
					ToolName: allowedApps,
					Template: template,
					Input: MCPRequestInput{
						Text: fmt.Sprintf("TASK: %s\n\nKey: %s\nCategory: %s\n\nRAW DATA:\n%s", option.Value, cacheData.Key, cacheData.Category, cacheData.Value),
					},
				},
			}

			newParsedBody, err := json.Marshal(agentStartRequest)
			if err != nil {
				log.Printf("[ERROR] Failed to marshal body for ai agent execution: %s", err)
				return err
			}

			client := GetExternalClient(agentUrl)
			req, err := http.NewRequest(
				"POST",
				agentUrl,
				bytes.NewBuffer(newParsedBody),
			)

			if err != nil {
				log.Printf("[ERROR] Failed to create request for enrichment workflow execution: %s", err)
				return err
			}

			req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", foundApikey))
			req.Header.Set("Org-Id", cacheData.OrgId)
			req.Header.Set("X-Internal-Caller", "handleRunDatastoreAutomation")

			go client.Do(req)

			/*
			resp, err := 
			if err != nil {
				log.Printf("[ERROR] Failed to run ai agent execution request: %s", err)
				return err
			}

			defer resp.Body.Close()
			body, err := ioutil.ReadAll(resp.Body)
			if err != nil {
				log.Printf("[ERROR] Failed to read response body from AI AGENT execution request: %s", err)
				return err
			}

			if debug {
				log.Printf("[DEBUG] RESP FOR RUNNING AI AGENT (%d): %s", resp.StatusCode, string(body))
			}
			*/

			break
		}

	} else if parsedName == "enrich" {
		// Prevent recursion on automated enrichment write-backs while allowing
		// user-modified content to trigger enrichment immediately.
		cacheKey := fmt.Sprintf("enrich_wait_%s_%s_%s", cacheData.OrgId, cacheData.Category, cacheData.Key)
		contentLength := len(cacheData.Value)

		data, err := GetCache(ctx, cacheKey)
		if err == nil && data != nil {
			cachedVal := ""
			switch v := data.(type) {
			case []byte:
				cachedVal = string(v)
			case string:
				cachedVal = v
			default:
				cachedVal = fmt.Sprintf("%v", data)
			}

			// If the content length is identical to what was recently enriched within the last 5s, skip
			if cachedVal == fmt.Sprintf("%d", contentLength) {
				if debug {
					log.Printf("[DEBUG] Enrich automation skipped for key %s in category %s: content length unchanged (%d bytes)", cacheData.Key, cacheData.Category, contentLength)
				}
				return nil
			}
		}

		if debug { 
			log.Printf("[DEBUG] Running enrich automation for key %s in category %s (length: %d bytes)", cacheData.Key, cacheData.Category, contentLength)
		}

		// Store enriched content length for 60s so delayed enrichment write-backs with identical content do not re-trigger enrich,
		// while user edits that change content length can still run after the 5-second automation_wait cooldown.
		var timeout int32 = 60000
		SetCache(ctx, cacheKey, []byte(fmt.Sprintf("%d", contentLength)), timeout, true)

		// Send the data into shuffle_tools => parse_ioc?
		// Or generate a workflow that runs for it? :thinking:

		// Example process:
		// 1. Ingest IOC (hash/IP/domain/alert) => inject into datastore category
		// 2. Query reputation + passive DNS + WHOIS + SSL CT.
		// 3. Run lookup in historic sightings (SIEM, MISP).
		// 4. If file hash: submit to sandbox + static YARA.
		// 5. Map results to ATT&CK techniques and assign a risk score.
		// 6. Push enriched alert to SIEM/EDR/SOAR for automated playbook or analyst triage.
		// 7. If high confidence, add to blocklists / trigger containment / share via STIX/TAXII or MISP.

		// Getting started:
		// 1. Check for enrichments key. Stop if it exists.
		/*
			types := []iocParser.IndicatorType{
				iocParser.IPV4,
				iocParser.URL_LINK,
				iocParser.Domain,
				iocParser.Email,
			}
			foundIocs := iocParser.Parse(string(marshalledBody), types)
			log.Printf("RESP: %#v", foundIocs)
			if len(foundIocs) == 0 {
				log.Printf("[DEBUG] No IOCs found to enrich.")
				return nil
			}

			log.Printf("[DEBUG] Found %d IOCs to enrich.", len(foundIocs))
			for _, foundIoc := range foundIocs {
				log.Printf("[DEBUG] Found IOC: %#v", foundIoc)
			}
		*/

		if len(foundApikey) == 0 {
			log.Printf("[ERROR] No admin user with API key found for org %s", cacheData.OrgId)
			return errors.New("No admin user with API key found")
		}

		// Uses the same as the API /api/v*/workflows/generate  
		seedString := fmt.Sprintf("%s_Enable Threat feeds_webhook", cacheData.OrgId)

		hash := sha1.New()
		hash.Write([]byte(seedString))
		hashBytes := hash.Sum(nil)

		uuidBytes := make([]byte, 16)
		copy(uuidBytes, hashBytes)
		relevantWorkflowId := uuid.Must(uuid.FromBytes(uuidBytes)).String()

		// FIXME: If workflow doesn't exist - generate it 
		fullUrl := fmt.Sprintf("%s/api/v1/workflows/%s/execute", backendUrl, relevantWorkflowId)
		if debug { 
			log.Printf("[DEBUG] Running enrich automation workflow %s for key %s in category %s", relevantWorkflowId, cacheData.Key, cacheData.Category)
		}

		executionRequest := ExecutionRequest{
			ExecutionArgument: string(marshalledBody),
			ExecutionSource:   fmt.Sprintf("datastore|%s|%s", cacheData.Category, cacheData.Key),
		}

		newParsedBody, err := json.Marshal(executionRequest)
		if err != nil {
			log.Printf("[ERROR] Failed to marshal body for enrichment workflow execution: %s", err)
			return err
		}

		client := GetExternalClient(fullUrl)
		req, err := http.NewRequest(
			"POST",
			fullUrl,
			bytes.NewBuffer(newParsedBody),
		)

		if err != nil {
			log.Printf("[ERROR] Failed to create request for enrichment workflow execution: %s", err)
			return err
		}

		req.Header.Add("Authorization", fmt.Sprintf("Bearer %s", foundApikey))
		req.Header.Add("Org-Id", cacheData.OrgId)

		resp, err := client.Do(req)
		if err != nil {
			log.Printf("[ERROR] Failed to send enrichment workflow execution request: %s", err)
			return err
		}

		defer resp.Body.Close()
		body, err := ioutil.ReadAll(resp.Body)
		if err != nil {
			log.Printf("[ERROR] Failed to read response body from enrichment workflow execution request: %s", err)
			return err
		}

		if resp.StatusCode != 200 { 
			log.Printf("[ERROR] Enrichment workflow execution request failed with status code %d. Body: %s", resp.StatusCode, string(body))
		}

		if debug { 
			log.Printf("[DEBUG] RESP FOR RUNNING ENRICHMENT (%d): %s", resp.StatusCode, string(body))
		}

	} else if parsedName == "run_workflow" {
		if len(automation.Options) == 0 {
			log.Printf("[ERROR] No options provided for 'run_workflow' automation for key %s in category %s", cacheData.Key, cacheData.Category)
			return errors.New("No options provided for 'run_workflow' automation")
		}

		for _, option := range automation.Options {
			if option.Key != "workflow_id" {
				continue
			}

			if len(option.Value) == 0 {
				continue
			}

			cacheData.WorkflowId = option.Value
			workflowIds := strings.Split(option.Value, ",")


			formattedBodyStruct := ExecutionRequest{
				ExecutionSource:   fmt.Sprintf("datastore_%s_%s", cacheData.Category, cacheData.Key),
				ExecutionArgument: string(marshalledBody),
			}

			marshalledFormattedBody, err := json.Marshal(formattedBodyStruct)
			if err != nil {
				log.Printf("[ERROR] Failed in marshalling data in 'run_workflow' datastore automation for workflow %s", cacheData.WorkflowId)
			} else {
				marshalledBody = marshalledFormattedBody
			}

			handled := []string{}
			for _, workflowId := range workflowIds {
				workflowId = strings.TrimSpace(workflowId)
				if ArrayContains(handled, workflowId) {
					continue
				}

				handled = append(handled, workflowId)

				workflowCacheKey := fmt.Sprintf("workflow_wait_%s_%s_%s_%s", cacheData.OrgId, cacheData.Category, cacheData.Key, workflowId)
				if wfData, err := GetCache(ctx, workflowCacheKey); err == nil && wfData != nil {
					if debug {
						log.Printf("[DEBUG] Skipping run_workflow %s for key %s in category %s: per-key workflow cooldown active", workflowId, cacheData.Key, cacheData.Category)
					}
					continue
				}
				SetCache(ctx, workflowCacheKey, []byte(fmt.Sprintf("%d", contentLength)), 10000, true)

				go handleDatastoreAutomationRequest(ctx, marshalledBody, cacheData, automation, fmt.Sprintf("/api/v1/workflows/%s/execute", workflowId), "run_workflow")
			}

			break
		}

	} else if parsedName == "send_webhook" {
		if len(automation.Options) == 0 {
			log.Printf("[ERROR] No options provided for 'run_workflow' automation for key %s in category %s", cacheData.Key, cacheData.Category)
			return errors.New("No options provided for 'run_workflow' automation")
		}

		return handleDatastoreAutomationRequest(ctx, marshalledBody, cacheData, automation, "/api/v1/apps/HTTP/run", "webhook")

		// Send the webhook using the HTTP app with a POST request

	} else {
		return fmt.Errorf("Unknown automation name %s", automation.Name)
	}

	return nil
}

// ---- Security records (incidents, vulnerabilities) for agents and MCP ----
// Compact lists, one record, field-level updates and incident comments over the datastore categories the
// security UI uses. Every read and write goes through the datastore routes themselves (InternalRouter, with
// the caller's own auth), so their permission and RBAC checks still apply.

var securityRecordCategories = map[string]string{
	"incidents":       "shuffle-security_incidents",
	"vulnerabilities": "shuffle-security_vulns",
}

// OCSF ids, as the security UI maps them (status_id and severity_id are what it reads)
var incidentStatuses = []string{"", "New", "In Progress", "Resolved", "On Hold", "Escalated", "Merged"}
var incidentSeverities = []string{"", "Informational", "Low", "Medium", "High", "Critical"}

// Sends a request to another route of this backend as the same caller
func forwardInternalRequest(request *http.Request, method, path, contentType string, body []byte) (int, []byte) {
	if InternalRouter == nil {
		return 500, []byte(`{"success": false, "reason": "Internal router not ready"}`)
	}

	internal := httptest.NewRequest(method, path, bytes.NewReader(body))
	for _, header := range []string{"Authorization", "Cookie", "Org-Id", "Agent-Execution-Id"} {
		if value := request.Header.Get(header); len(value) > 0 {
			internal.Header.Set(header, value)
		}
	}
	internal.Header.Set("Content-Type", contentType)

	recorder := httptest.NewRecorder()
	InternalRouter.ServeHTTP(recorder, internal)
	return recorder.Code, recorder.Body.Bytes()
}

// /api/v1/security/{kind}[/{id}[/comments]] -> kind, category, id
func parseSecurityRecordPath(request *http.Request) (string, string, string) {
	location := strings.Split(strings.Trim(request.URL.Path, "/"), "/")
	if len(location) < 4 {
		return "", "", ""
	}

	kind := location[3]
	id := ""
	if len(location) >= 5 {
		id, _ = url.PathUnescape(location[4])
	}
	return kind, securityRecordCategories[kind], id
}

// First non-empty value among dot paths, e.g. "finding_info.title"
func securityRecordField(record map[string]interface{}, paths ...string) interface{} {
	for _, path := range paths {
		var current interface{} = record
		for _, part := range strings.Split(path, ".") {
			object, ok := current.(map[string]interface{})
			if !ok {
				current = nil
				break
			}
			current = object[part]
		}

		if current != nil && fmt.Sprintf("%v", current) != "" {
			return current
		}
	}
	return nil
}

func securityRecordLabel(labels []string, id interface{}, fallback interface{}) string {
	if number, ok := id.(float64); ok && int(number) > 0 && int(number) < len(labels) {
		return strings.ToLower(strings.ReplaceAll(labels[int(number)], " ", "_"))
	}
	if fallback != nil {
		return strings.ToLower(strings.ReplaceAll(fmt.Sprintf("%v", fallback), " ", "_"))
	}
	return ""
}

// One record in a list. Values come from free-form records, so they keep their JSON type;
// fields the record doesn't have are left out.
type securityRecordSummary struct {
	Id       string      `json:"id,omitempty"`
	Created  int64       `json:"created"`
	Edited   int64       `json:"edited"`
	Title    interface{} `json:"title,omitempty"`
	Status   interface{} `json:"status,omitempty"`
	Severity interface{} `json:"severity,omitempty"`

	// Incidents
	Assignee     interface{} `json:"assignee,omitempty"`
	CreatedTime  interface{} `json:"created_time,omitempty"`
	ModifiedTime interface{} `json:"modified_time,omitempty"`

	// Vulnerabilities
	Category    interface{} `json:"category,omitempty"`
	AssetName   interface{} `json:"asset_name,omitempty"`
	CveId       interface{} `json:"cve_id,omitempty"`
	PackageName interface{} `json:"package_name,omitempty"`
	LastSeen    interface{} `json:"last_seen,omitempty"`
}

// nil for an empty label, so it is left out like a missing field
func securityRecordLabelValue(label string) interface{} {
	if len(label) == 0 {
		return nil
	}
	return label
}

func securityRecordRow(kind string, key CacheKeyData, record map[string]interface{}) securityRecordSummary {
	field := func(paths ...string) interface{} { return securityRecordField(record, paths...) }
	row := securityRecordSummary{Id: key.Key, Created: key.Created, Edited: key.Edited}

	if kind == "incidents" {
		row.Title = field("title", "finding_info.title", "message")
		row.Status = securityRecordLabelValue(securityRecordLabel(incidentStatuses, field("status_id"), field("status")))
		row.Severity = securityRecordLabelValue(securityRecordLabel(incidentSeverities, field("severity_id"), field("severity")))
		row.Assignee = field("metadata.extensions.custom_attributes.assignee", "assignee")
		row.CreatedTime = field("created_time", "time")
		row.ModifiedTime = field("modified_time")
		return row
	}

	row.Title = field("title")
	row.Severity = field("severity")
	row.Status = field("status")
	row.Category = field("category")
	row.AssetName = field("asset_name")
	row.CveId = field("cve_id")
	row.PackageName = field("package_name")
	row.LastSeen = field("last_seen")
	return row
}

type securityRecordsResponse struct {
	Success    bool                    `json:"success"`
	Kind       string                  `json:"kind"`
	Count      int                     `json:"count"`
	Records    []securityRecordSummary `json:"records"`
	NextCursor string                  `json:"next_cursor,omitempty"`
	Next       string                  `json:"next"`
}

type securityRecordResponse struct {
	Success bool                   `json:"success"`
	Kind    string                 `json:"kind"`
	Id      string                 `json:"id"`
	Record  map[string]interface{} `json:"record"` // free-form: the record as stored
}

type securityRecordUpdateResponse struct {
	Success bool     `json:"success"`
	Kind    string   `json:"kind"`
	Id      string   `json:"id"`
	Changed []string `json:"changed"`
}

// A comment as the security UI reads it from metadata.extensions.custom_attributes.comments
type incidentComment struct {
	Author    string `json:"author"`
	Timestamp string `json:"timestamp"`
	Text      string `json:"text"`
}

type incidentCommentResponse struct {
	Success  bool   `json:"success"`
	Id       string `json:"id"`
	Comments int    `json:"comments"`
}

// GET /api/v1/security/{kind}?query=&status=&severity=&limit=&cursor=
func HandleListSecurityRecords(resp http.ResponseWriter, request *http.Request) {
	if HandleCors(resp, request) {
		return
	}
	if _, err := HandleApiAuthentication(resp, request); err != nil {
		writeJSONReason(resp, 401, "Authentication failed")
		return
	}

	kind, category, _ := parseSecurityRecordPath(request)
	if len(category) == 0 {
		writeJSONReason(resp, 400, "Use /api/v1/security/incidents or /api/v1/security/vulnerabilities")
		return
	}

	params := request.URL.Query()
	query := strings.ToLower(strings.TrimSpace(params.Get("query")))
	status := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(params.Get("status")), " ", "_"))
	severity := strings.ToLower(strings.TrimSpace(params.Get("severity")))
	limit, _ := strconv.Atoi(params.Get("limit"))
	if limit <= 0 {
		limit = 25
	} else if limit > 100 {
		limit = 100
	}

	// Filters scan at most 500 records per call. Move them into the datastore query if categories grow past that.
	rows := []securityRecordSummary{}
	cursor := params.Get("cursor")
	for scanned := 0; scanned < 500; {
		// Ask only for what still fits, so a page never holds matches past the limit that the cursor would skip
		path := fmt.Sprintf("/api/v2/datastore/category/%s?top=%d", url.PathEscape(category), limit-len(rows))
		if len(cursor) > 0 {
			path += "&cursor=" + url.QueryEscape(cursor)
		}

		code, body := forwardInternalRequest(request, "GET", path, "application/json", nil)
		if code >= 300 {
			writeJSONBody(resp, code, body)
			return
		}

		page := CacheReturn{}
		if err := json.Unmarshal(body, &page); err != nil {
			log.Printf("[ERROR] Security records: unreadable datastore page for %s: %s", category, err)
			writeJSONReason(resp, 500, "Failed reading the records")
			return
		}
		for _, key := range page.Keys {
			if len(query) > 0 && !strings.Contains(strings.ToLower(key.Key+" "+key.Value), query) {
				continue
			}

			// A value that isn't a JSON object still lists, by its key and dates
			record := map[string]interface{}{}
			if err := json.Unmarshal([]byte(key.Value), &record); err != nil {
				record = map[string]interface{}{}
			}
			row := securityRecordRow(kind, key, record)
			wrongStatus := len(status) > 0 && row.Status != status
			wrongSeverity := len(severity) > 0 && row.Severity != severity
			if wrongStatus || wrongSeverity {
				continue
			}
			rows = append(rows, row)
		}

		scanned += len(page.Keys)
		cursor = page.Cursor
		if len(page.Keys) == 0 || len(cursor) == 0 || len(rows) >= limit {
			break
		}
	}

	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Edited > rows[j].Edited })

	output := securityRecordsResponse{Success: true, Kind: kind, Count: len(rows), Records: rows}
	if len(cursor) > 0 {
		output.NextCursor = cursor
		output.Next = "More records exist: pass next_cursor as cursor to continue."
	} else {
		output.Next = "Get one record by its id for the full details."
	}
	writeJSON(resp, 200, output)
}

// Reads one record through the datastore route: the record, or the route's own error
func getSecurityRecord(request *http.Request, category, id string) (map[string]interface{}, int, []byte) {
	code, body := forwardInternalRequest(request, "GET", fmt.Sprintf("/api/v2/datastore/category/%s/%s", url.PathEscape(category), url.PathEscape(id)), "application/json", nil)
	if code >= 300 {
		return nil, code, body
	}

	key := CacheKeyData{}
	record := map[string]interface{}{}
	if err := json.Unmarshal(body, &key); err != nil || json.Unmarshal([]byte(key.Value), &record) != nil {
		return nil, 404, []byte(failureJSON(fmt.Sprintf("Record '%s' not found or not JSON", id)))
	}
	return record, code, body
}

func saveSecurityRecord(request *http.Request, category, id string, record map[string]interface{}) (int, []byte) {
	value, _ := json.Marshal(record)
	// Like a manual save in the UI: the whole record, without re-running the category's automations
	body, _ := json.Marshal([]CacheKeyData{{Key: id, Value: string(value), Category: category, IgnoreSecurityRules: true}})
	return forwardInternalRequest(request, "POST", "/api/v2/datastore", "application/json", body)
}

// GET /api/v1/security/{kind}/{id}
func HandleGetSecurityRecord(resp http.ResponseWriter, request *http.Request) {
	if HandleCors(resp, request) {
		return
	}
	if _, err := HandleApiAuthentication(resp, request); err != nil {
		writeJSONReason(resp, 401, "Authentication failed")
		return
	}

	kind, category, id := parseSecurityRecordPath(request)
	if len(category) == 0 || len(id) == 0 {
		writeJSONReason(resp, 400, "Use /api/v1/security/{incidents|vulnerabilities}/{id}")
		return
	}

	record, code, body := getSecurityRecord(request, category, id)
	if record == nil {
		writeJSONBody(resp, code, body)
		return
	}

	writeJSON(resp, 200, securityRecordResponse{Success: true, Kind: kind, Id: id, Record: record})
}

// PATCH /api/v1/security/{kind}/{id}: merges the body into the record (nested objects merge, lists of
// objects with an id merge by id, anything else is replaced) and saves it. For incidents, status and
// severity accept the names (e.g. "resolved", "high") and keep status_id and severity_id in step.
func HandleUpdateSecurityRecord(resp http.ResponseWriter, request *http.Request) {
	if HandleCors(resp, request) {
		return
	}
	if _, err := HandleApiAuthentication(resp, request); err != nil {
		writeJSONReason(resp, 401, "Authentication failed")
		return
	}

	kind, category, id := parseSecurityRecordPath(request)
	changes := map[string]interface{}{}
	body, _ := ioutil.ReadAll(request.Body)
	if len(category) == 0 || len(id) == 0 || json.Unmarshal(body, &changes) != nil || len(changes) == 0 {
		writeJSONReason(resp, 400, "Send the fields to change as a JSON object to /api/v1/security/{incidents|vulnerabilities}/{id}")
		return
	}

	record, code, errorBody := getSecurityRecord(request, category, id)
	if record == nil {
		writeJSONBody(resp, code, errorBody)
		return
	}

	if kind == "incidents" {
		for _, pair := range []struct {
			name   string
			labels []string
		}{{"status", incidentStatuses}, {"severity", incidentSeverities}} {
			value, ok := changes[pair.name].(string)
			if !ok {
				continue
			}

			normalized := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(value), " ", "_"))
			if normalized == "closed" {
				normalized = "resolved"
			}
			found := false
			for index, label := range pair.labels {
				if index > 0 && strings.ToLower(strings.ReplaceAll(label, " ", "_")) == normalized {
					changes[pair.name], changes[pair.name+"_id"], found = label, index, true
				}
			}
			if !found {
				options := []string{}
				for _, label := range pair.labels[1:] {
					options = append(options, strings.ToLower(strings.ReplaceAll(label, " ", "_")))
				}
				writeJSONReason(resp, 400, fmt.Sprintf("Unknown %s '%s'. Use one of: %s", pair.name, value, strings.Join(options, ", ")))
				return
			}
		}
		changes["modified_time"] = time.Now().UTC().Format(time.RFC3339)
	}

	updated := mergeJSON(record, changes)
	if code, body := saveSecurityRecord(request, category, id, updated); code >= 300 {
		writeJSONBody(resp, code, body)
		return
	}

	changed := []string{}
	for name := range changes {
		changed = append(changed, name)
	}
	sort.Strings(changed)
	writeJSON(resp, 200, securityRecordUpdateResponse{Success: true, Kind: kind, Id: id, Changed: changed})
}

// POST /api/v1/security/incidents/{id}/comments {"text": "..."}: appends a comment as the caller
func HandleAddIncidentComment(resp http.ResponseWriter, request *http.Request) {
	if HandleCors(resp, request) {
		return
	}
	user, err := HandleApiAuthentication(resp, request)
	if err != nil {
		writeJSONReason(resp, 401, "Authentication failed")
		return
	}

	_, category, id := parseSecurityRecordPath(request)
	input := struct {
		Text string `json:"text"`
	}{}
	body, _ := ioutil.ReadAll(request.Body)
	bodyErr := json.Unmarshal(body, &input)
	if bodyErr != nil || category != securityRecordCategories["incidents"] || len(id) == 0 || len(strings.TrimSpace(input.Text)) == 0 {
		writeJSONReason(resp, 400, `Send {"text": "..."} to /api/v1/security/incidents/{id}/comments`)
		return
	}

	record, code, errorBody := getSecurityRecord(request, category, id)
	if record == nil {
		writeJSONBody(resp, code, errorBody)
		return
	}

	// Comments live where the UI reads them: metadata.extensions.custom_attributes.comments
	path := []string{"metadata", "extensions", "custom_attributes"}
	current := record
	for _, part := range path {
		next, ok := current[part].(map[string]interface{})
		if !ok {
			next = map[string]interface{}{}
			current[part] = next
		}
		current = next
	}

	now := time.Now().UTC().Format(time.RFC3339)
	comments, _ := current["comments"].([]interface{})
	current["comments"] = append(comments, incidentComment{
		Author:    user.Username,
		Timestamp: now,
		Text:      strings.TrimSpace(input.Text),
	})
	record["modified_time"] = now

	if code, body := saveSecurityRecord(request, category, id, record); code >= 300 {
		writeJSONBody(resp, code, body)
		return
	}

	writeJSON(resp, 200, incidentCommentResponse{Success: true, Id: id, Comments: len(comments) + 1})
}
