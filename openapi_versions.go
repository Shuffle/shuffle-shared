package shuffle

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"cloud.google.com/go/datastore"
	"github.com/shuffle/opensearch-go/v4/opensearchapi"
)

// Version snapshots use separate keys; the app ID used by authentication stays stable.
func OpenAPIAppVersionID(appID, version string) string {
	sum := md5.Sum([]byte("openapi-version:" + appID + ":" + version))
	return hex.EncodeToString(sum[:])
}

func SetOpenAPIAppVersion(ctx context.Context, app WorkflowApp, spec ParsedOpenApi) error {
	if app.ID == "" || app.AppVersion == "" || !app.Generated || spec.Body == "" {
		return fmt.Errorf("cannot preserve an incomplete OpenAPI app version")
	}
	key := OpenAPIAppVersionID(app.ID, app.AppVersion)
	if err := SetOpenApiDatastore(ctx, key, spec); err != nil {
		return err
	}
	app.RevisionId = key
	if project.DbType == "opensearch" {
		data, err := json.Marshal(app)
		if err != nil {
			return err
		}
		return indexEs(ctx, "app_revisions", key, data)
	}
	_, err := project.Dbclient.Put(ctx, datastore.NameKey("app_revisions", key, nil), &app)
	return err
}

func GetOpenAPIAppVersion(ctx context.Context, current WorkflowApp, version string) (WorkflowApp, error) {
	if version == "" || version == current.AppVersion {
		return current, nil
	}
	available := false
	for _, item := range current.Versions {
		if item.ID == current.ID && item.Version == version {
			available = true
			break
		}
	}
	if !current.Generated || !available {
		return WorkflowApp{}, fmt.Errorf("app version %s is not available", version)
	}
	key := OpenAPIAppVersionID(current.ID, version)
	var saved WorkflowApp
	if project.DbType == "opensearch" {
		response, err := project.Es.Document.Get(ctx, opensearchapi.DocumentGetReq{Index: strings.ToLower(GetESIndexPrefix("app_revisions")), DocumentID: key})
		if err != nil {
			return saved, err
		}
		res := response.Inspect().Response
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return saved, fmt.Errorf("app version snapshot is unavailable (HTTP %d)", res.StatusCode)
		}
		var document struct {
			Source WorkflowApp `json:"_source"`
		}
		if err := json.NewDecoder(io.LimitReader(res.Body, 32*1024*1024)).Decode(&document); err != nil {
			return saved, err
		}
		saved = document.Source
	} else if err := project.Dbclient.Get(ctx, datastore.NameKey("app_revisions", key, nil), &saved); err != nil {
		return saved, err
	}
	if saved.ID != current.ID || saved.AppVersion != version || saved.Name != current.Name {
		return WorkflowApp{}, fmt.Errorf("app version snapshot does not match the requested app")
	}
	// Historical sharing settings must not override today's access policy.
	saved.Owner, saved.ReferenceOrg = current.Owner, current.ReferenceOrg
	saved.Public, saved.Sharing = current.Public, current.Sharing
	saved.Contributors, saved.PublishedId = current.Contributors, current.PublishedId
	saved.Versions, saved.LoopVersions = current.Versions, current.LoopVersions
	return saved, nil
}

func OpenAPIAppVersions(current WorkflowApp, previous *WorkflowApp) []AppVersion {
	versions := []AppVersion{}
	if previous != nil {
		for _, item := range append(append([]AppVersion{}, previous.Versions...), AppVersion{ID: current.ID, Version: previous.AppVersion}) {
			if item.ID != current.ID || item.Version == current.AppVersion || item.Version == "" {
				continue
			}
			found := false
			for _, saved := range versions {
				found = found || saved.Version == item.Version
			}
			if !found {
				versions = append(versions, item)
			}
		}
	}
	return append(versions, AppVersion{ID: current.ID, Version: current.AppVersion})
}
