// Copyright (c) 2026 CrowdStrike, Inc.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package falcon

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/gofalcon/falcon/client/cloud_security_detections"
	"github.com/go-openapi/runtime"
	"golang.org/x/oauth2"
)

const iomQueries = "CspmEvaluationsIomQueries"

func TestStatusCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		err      error
		wantCode int
		wantOK   bool
	}{
		{"runtime.APIError", runtime.NewAPIError("op", nil, 418), 418, true},
		{"typed 403", cloud_security_detections.NewCspmEvaluationsIomQueriesForbidden(), 403, true},
		{"wrapped typed 429", fmt.Errorf("ctx: %w", cloud_security_detections.NewCspmEvaluationsIomQueriesTooManyRequests()), 429, true},
		{"plain error", errors.New("dial tcp: connection refused"), 0, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			code, ok := StatusCode(tt.err)
			if code != tt.wantCode || ok != tt.wantOK {
				t.Errorf("StatusCode() = (%d, %v), want (%d, %v)", code, ok, tt.wantCode, tt.wantOK)
			}
		})
	}
}

func TestHandleAPIError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want string
	}{
		{"generic 403 names scope", runtime.NewAPIError("op", nil, 403), "Required scope: " + string(ScopeCloudDetectionsRead)},
		{"typed 403 names scope", cloud_security_detections.NewCspmEvaluationsIomQueriesForbidden(), "Required scope: " + string(ScopeCloudDetectionsRead)},
		{"typed 401", cloud_security_detections.NewCspmEvaluationsIomQueriesUnauthorized(), "authentication failed (HTTP 401)"},
		{"typed 429", cloud_security_detections.NewCspmEvaluationsIomQueriesTooManyRequests(), "rate limited (HTTP 429)"},
		{"typed 500", cloud_security_detections.NewCspmEvaluationsIomQueriesInternalServerError(), "Falcon API server error"},
		{"plain error keeps operation", errors.New("boom"), iomQueries + ": boom"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := HandleAPIError(tt.err, iomQueries)
			if got == nil || !strings.Contains(got.Error(), tt.want) {
				t.Errorf("HandleAPIError() = %v, want it to contain %q", got, tt.want)
			}
		})
	}
}

func TestHandleAPIError_Nil(t *testing.T) {
	t.Parallel()
	if err := HandleAPIError(nil, iomQueries); err != nil {
		t.Errorf("HandleAPIError(nil) = %v, want nil", err)
	}
}

func TestHandleAPIError_Unauthorized(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"generic 401", runtime.NewAPIError("op", nil, 401), true},
		{"typed 401", cloud_security_detections.NewCspmEvaluationsIomQueriesUnauthorized(), true},
		{"403", runtime.NewAPIError("op", nil, 403), false},
		{"plain error", errors.New("boom"), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := errors.Is(HandleAPIError(tt.err, iomQueries), ErrUnauthorized); got != tt.want {
				t.Errorf("errors.Is(HandleAPIError(), ErrUnauthorized) = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsAuthError(t *testing.T) {
	t.Parallel()

	tokenErr := func(status int) error {
		return &url.Error{Op: "Get", URL: "https://api.example/x", Err: &oauth2.RetrieveError{
			Response: &http.Response{StatusCode: status},
		}}
	}
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"API 401", HandleAPIError(runtime.NewAPIError("op", nil, 401), iomQueries), true},
		{"API 403", HandleAPIError(runtime.NewAPIError("op", nil, 403), iomQueries), false},
		{"token request 400", HandleAPIError(tokenErr(400), iomQueries), true},
		{"token request 401", HandleAPIError(tokenErr(401), iomQueries), true},
		{"token request 403", HandleAPIError(tokenErr(403), iomQueries), true},
		{"token request 503", HandleAPIError(tokenErr(503), iomQueries), false},
		{"autodiscover refused", errors.New("Client authentication failed, ensure your client id and client secret are valid"), true},
		{"autodiscover network error", errors.New("could not autodiscover Falcon cloud region: dial tcp: i/o timeout"), false},
		{"plain error", errors.New("boom"), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := IsAuthError(tt.err); got != tt.want {
				t.Errorf("IsAuthError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestHandleAPIError_KeepsChainForPlainErrors(t *testing.T) {
	t.Parallel()
	base := errors.New("boom")
	if got := HandleAPIError(base, iomQueries); !errors.Is(got, base) {
		t.Errorf("HandleAPIError() = %v, want it to wrap %v", got, base)
	}
}

// operationArg matches the operation string a HandleAPIError call passes.
var operationArg = regexp.MustCompile(`HandleAPIError\([^,]+, "([^"]+)"\)`)

// TestScopeRequirementsKeysAreUsed checks that every scopeRequirements key is
// an operation name some HandleAPIError call passes. The table is an exact
// lookup, so a key that no call passes never shows its scope on a 403.
func TestScopeRequirementsKeysAreUsed(t *testing.T) {
	t.Parallel()
	used := map[string]bool{}
	for _, dir := range []string{".", "../cmd", "../cmdutil"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path) //nolint:gosec // reads this repository's own source
			if err != nil {
				return err
			}
			for _, m := range operationArg.FindAllStringSubmatch(string(src), -1) {
				used[m[1]] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// Some operation names reach HandleAPIError through a variable rather
	// than a literal at the call.
	for _, viaVariable := range []string{
		"ClusterCombined", "ContainerCombined", "CombinedImageDetail", // kubernetes list()
		"BatchInitSessions", "BatchCmd", "BatchActiveResponderCmd", "BatchAdminCmd", // rtr op
	} {
		used[viaVariable] = true
	}
	// These commands pass a human-readable operation, such as "query IOM
	// findings", so their keys here never match and a 403 shows no scope.
	// Remove a key from this list when its call sites pass the operation name.
	unmatched := []string{
		"CloudSecurityAssetsQueries", "CloudSecurityAssetsEntitiesGet",
		"CombinedCloudRisks",
		"CspmEvaluationsIomQueries", "CspmEvaluationsIomEntities",
		"QueryComplianceFrameworks", "QueryComplianceControls",
		"CloudComplianceFrameworkPostureSummaries", "CloudComplianceRulePostureSummaries",
		"QuerySuppressionRules", "GetSuppressionRules",
	}
	for op := range scopeRequirements {
		if !used[op] && !slices.Contains(unmatched, op) {
			t.Errorf("scopeRequirements has %q, but no HandleAPIError call passes it", op)
		}
	}
	for _, op := range unmatched {
		if used[op] {
			t.Errorf("a HandleAPIError call now passes %q; remove it from the unmatched list", op)
		}
	}
}

// TestHandleAPIError_PostureNotFound checks that a 404 from cloud-compliance
// frameworks or rules names both causes: unknown IDs, which is what the API
// answers live, or a tenant without the posture feature. Other operations
// keep the short text.
func TestHandleAPIError_PostureNotFound(t *testing.T) {
	t.Parallel()
	for op, want := range map[string]string{
		"get compliance rule posture summaries": "get compliance rule posture summaries: " + PostureNotFound,
		"query policy rules":                    "query policy rules: " + PostureNotFound,
		"get compliance controls":               "get compliance controls: resource not found (HTTP 404)",
	} {
		if got := HandleAPIError(runtime.NewAPIError("op", nil, 404), op).Error(); got != want {
			t.Errorf("HandleAPIError(404, %q) = %q, want %q", op, got, want)
		}
	}
}
