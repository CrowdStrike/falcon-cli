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
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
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

// indirectOperations names the HandleAPIError calls whose operation is not a
// string literal at the call, by file, enclosing function and argument, with
// the literals the argument takes. A new indirect call fails the test until
// it is added here.
var indirectOperations = map[string][]string{
	// const op = "BatchInitSessions".
	"rtr/rtr.go InitBatch op": {"BatchInitSessions"},
	// op := p.Level.Operation(); rtr's TestLevel checks the names.
	"rtr/rtr.go Execute op": {"BatchCmd", "BatchActiveResponderCmd", "BatchAdminCmd"},
	// frameworkOps and ruleOps.
	"compliance/compliance.go postures ops.query":     {"QueryComplianceFrameworks", "QueryRule"},
	"compliance/compliance.go postures ops.summaries": {"CloudComplianceFrameworkPostureSummaries", "CloudComplianceRulePostureSummaries"},
}

// handleAPIErrorOperations returns the operation of every HandleAPIError call
// in the API and command packages: each string literal passed, and the
// literals indirectOperations gives for the other calls. It fails the test
// on an indirect call that indirectOperations does not list.
func handleAPIErrorOperations(t *testing.T) map[string][]string {
	t.Helper()
	ops := map[string][]string{} // operation -> call sites
	for _, dir := range []string{".", "../cmd", "../cmdutil"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			rel := filepath.ToSlash(path)
			for _, decl := range file.Decls {
				fn := "" // the enclosing function; "" outside one
				if f, ok := decl.(*ast.FuncDecl); ok {
					fn = f.Name.Name
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					opArg, ok := operationArg(call)
					if !ok {
						return true
					}
					where := fmt.Sprintf("%s:%d", rel, fset.Position(call.Pos()).Line)
					if lit, ok := opArg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						op, _ := strconv.Unquote(lit.Value)
						ops[op] = append(ops[op], where)
						return true
					}
					if rel == "errors.go" || rel == "items.go" {
						return true // HandleAPIError, ItemsResult and their helpers
					}
					arg := types.ExprString(opArg)
					key := strings.Join([]string{strings.TrimPrefix(rel, "./"), fn, arg}, " ")
					names, ok := indirectOperations[key]
					if !ok {
						t.Errorf("%s passes %s to HandleAPIError in %s; pass a gofalcon operation name, or list %q in indirectOperations", where, arg, fn, key)
					}
					for _, op := range names {
						ops[op] = append(ops[op], where)
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return ops
}

// operationArg returns the operation argument of a call to HandleAPIError
// (err, operation) or ItemsResult (operation, ids, resp, err).
func operationArg(call *ast.CallExpr) (ast.Expr, bool) {
	name := ""
	switch f := call.Fun.(type) {
	case *ast.Ident:
		name = f.Name
	case *ast.SelectorExpr:
		name = f.Sel.Name
	}
	switch {
	case name == "HandleAPIError" && len(call.Args) == 2:
		return call.Args[1], true
	case name == "ItemsResult" && len(call.Args) == 4:
		return call.Args[0], true
	}
	return nil, false
}

// TestScopeRequirementsMatchTheCalls checks the table both ways. Every
// operation a HandleAPIError call passes is a key, so a 403 names its scope,
// and every key is an operation some call passes: the table is an exact
// lookup, so any other key is dead.
func TestScopeRequirementsMatchTheCalls(t *testing.T) {
	t.Parallel()
	ops := handleAPIErrorOperations(t)
	for op, where := range ops {
		if _, ok := scopeRequirements[op]; !ok {
			t.Errorf("%s passes %q to HandleAPIError, but scopeRequirements has no scope for it", strings.Join(where, ", "), op)
		}
	}
	for op := range scopeRequirements {
		if _, ok := ops[op]; !ok {
			t.Errorf("scopeRequirements has %q, but no HandleAPIError call passes it", op)
		}
	}
}

// TestHandleAPIError_PostureNotFound checks that a 404 from the posture
// summaries of cloud-compliance frameworks and rules names both causes:
// unknown IDs, which is what the API answers live, or a tenant without the
// posture feature. Other operations, also QueryRule, which cloud-policies
// shares, keep the short text.
func TestHandleAPIError_PostureNotFound(t *testing.T) {
	t.Parallel()
	for op, want := range map[string]string{
		"CloudComplianceRulePostureSummaries":      "CloudComplianceRulePostureSummaries: " + PostureNotFound,
		"CloudComplianceFrameworkPostureSummaries": "CloudComplianceFrameworkPostureSummaries: " + PostureNotFound,
		"QueryRule":             "QueryRule: resource not found (HTTP 404)",
		"GetComplianceControls": "GetComplianceControls: resource not found (HTTP 404)",
	} {
		if got := HandleAPIError(runtime.NewAPIError("op", nil, 404), op).Error(); got != want {
			t.Errorf("HandleAPIError(404, %q) = %q, want %q", op, got, want)
		}
	}
}

// TestHandleAPIError_CWPPNote checks that a 403 on the container security
// calls adds the CWPP note, as the product may be missing, and that other
// operations don't.
func TestHandleAPIError_CWPPNote(t *testing.T) {
	t.Parallel()
	const note = "Falcon Cloud Workload Protection (CWPP) product"
	for _, op := range []string{"ClusterCombined", "ContainerCombined", "CombinedImageDetail", "ReadCombinedVulnerabilities", "ReadCombinedDetections"} {
		if got := HandleAPIError(runtime.NewAPIError("op", nil, 403), op).Error(); !strings.Contains(got, note) {
			t.Errorf("HandleAPIError(403, %q) = %q, want the CWPP note", op, got)
		}
	}
	if got := HandleAPIError(runtime.NewAPIError("op", nil, 403), "CombinedCloudRisks").Error(); strings.Contains(got, note) {
		t.Errorf("HandleAPIError(403, CombinedCloudRisks) = %q, want no CWPP note", got)
	}
}
