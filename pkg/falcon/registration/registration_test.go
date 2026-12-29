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

package registration_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/registration"
	"github.com/crowdstrike/gofalcon/falcon/client"
)

const (
	awsQueryPath    = "/cloud-security-registration-aws/queries/account/v1"
	awsEntitiesPath = "/cloud-security-registration-aws/entities/account/v1"
	azureListPath   = "/cloud-connect-cspm-azure/entities/account/v1"
	azureRegPath    = "/cloud-security-registration-azure/entities/registrations/v1"
	gcpListPath     = "/cloud-connect-cspm-gcp/entities/account/v1"
	gcpRegPath      = "/cloud-security-registration-google-cloud/entities/registrations/v1"
	ociListPath     = "/cloud-security-registration-oci/combined/accounts/v1"
	ociEntitiesPath = "/cloud-security-registration-oci/entities/accounts/v1"
)

// request is what a test handler records about one API request.
type request struct {
	method string
	path   string
	query  string
	ids    []string
	body   map[string]any
}

// recorder serves canned responses and records every request it receives.
type recorder struct {
	t       *testing.T
	mu      sync.Mutex
	reqs    []request
	respond func(r request) (int, any)
}

func (rec *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	got := request{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, ids: r.URL.Query()["ids"]}
	if b, err := io.ReadAll(r.Body); err == nil && len(b) > 0 {
		if err := json.Unmarshal(b, &got.body); err != nil {
			rec.t.Errorf("decode request body %q: %v", b, err)
		}
	}
	rec.mu.Lock()
	rec.reqs = append(rec.reqs, got)
	rec.mu.Unlock()
	status, body := rec.respond(got)
	falcontest.WriteJSON(rec.t, w, status, body)
}

func (rec *recorder) requests() []request {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return append([]request(nil), rec.reqs...)
}

func newRecorder(t *testing.T, respond func(r request) (int, any)) (*recorder, *client.CrowdStrikeAPISpecification) {
	t.Helper()
	rec := &recorder{t: t, respond: respond}
	return rec, falcontest.NewClient(t, rec)
}

// only returns a recorded request, failing the test unless exactly one was
// sent with the given method and path.
func only(t *testing.T, rec *recorder, method, path string) request {
	t.Helper()
	reqs := rec.requests()
	if len(reqs) != 1 {
		t.Fatalf("got %d requests, want 1: %+v", len(reqs), reqs)
	}
	if reqs[0].method != method || reqs[0].path != path {
		t.Fatalf("request = %s %s, want %s %s", reqs[0].method, reqs[0].path, method, path)
	}
	return reqs[0]
}

// firstResource returns body["resources"][0], or body["resource"] when the
// request carries a single resource.
func firstResource(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	if res, ok := body["resource"].(map[string]any); ok {
		return res
	}
	list, ok := body["resources"].([]any)
	if !ok || len(list) != 1 {
		t.Fatalf("request body resources = %v, want one resource", body["resources"])
	}
	res, ok := list[0].(map[string]any)
	if !ok {
		t.Fatalf("request body resource = %v, want an object", list[0])
	}
	return res
}

func resources(items ...map[string]any) map[string]any {
	return map[string]any{"resources": items}
}

func TestListAWSAccounts_EntitiesError(t *testing.T) {
	t.Parallel()
	_, c := newRecorder(t, func(r request) (int, any) {
		if r.path == awsQueryPath {
			return http.StatusOK, map[string]any{"resources": []string{"111"}}
		}
		return http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}}
	})

	_, _, err := registration.ListAWSAccounts(t.Context(), c, registration.AWSListParams{Limit: 10}, nil)
	if err == nil || !strings.HasPrefix(err.Error(), "CloudRegistrationAwsGetAccounts: access denied (HTTP 403)") {
		t.Fatalf("ListAWSAccounts() error = %v, want a CloudRegistrationAwsGetAccounts 403", err)
	}
}

func TestGetAWSAccounts(t *testing.T) {
	t.Parallel()
	rec, c := newRecorder(t, func(_ request) (int, any) {
		return http.StatusOK, resources(map[string]any{"account_id": "111"})
	})

	got, err := registration.GetAWSAccounts(t.Context(), c, []string{"111", "222"})
	if err != nil {
		t.Fatalf("GetAWSAccounts() error = %v", err)
	}
	if len(got) != 1 || got[0].AccountID != "111" {
		t.Errorf("GetAWSAccounts() = %v, want account 111", got)
	}
	if ids := only(t, rec, http.MethodGet, awsEntitiesPath).ids; strings.Join(ids, ",") != "111,222" {
		t.Errorf("ids = %v, want 111,222", ids)
	}
}

func TestGetAWSAccounts_MultiStatusIsNil(t *testing.T) {
	t.Parallel()
	_, c := newRecorder(t, func(_ request) (int, any) {
		return http.StatusMultiStatus, resources(map[string]any{"account_id": "111"})
	})

	got, err := registration.GetAWSAccounts(t.Context(), c, []string{"111"})
	if err != nil {
		t.Fatalf("GetAWSAccounts() error = %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Errorf("GetAWSAccounts() = %#v, want an empty, non-nil slice on a 207 response", got)
	}
}

func TestGetAWSAccounts_Batches(t *testing.T) {
	t.Parallel()
	rec, c := newRecorder(t, func(r request) (int, any) {
		res := []map[string]any{}
		for _, id := range r.ids {
			res = append(res, map[string]any{"account_id": id})
		}
		return http.StatusOK, resources(res...)
	})

	ids := make([]string, 0, falcon.MaxIDsPerRequest+1)
	for i := range falcon.MaxIDsPerRequest + 1 {
		ids = append(ids, fmt.Sprintf("a%03d", i))
	}
	got, err := registration.GetAWSAccounts(t.Context(), c, ids)
	if err != nil {
		t.Fatalf("GetAWSAccounts() error = %v", err)
	}
	if len(got) != len(ids) || got[0].AccountID != ids[0] || got[len(got)-1].AccountID != ids[len(ids)-1] {
		t.Errorf("GetAWSAccounts() returned %d accounts, want %d in order", len(got), len(ids))
	}
	reqs := rec.requests()
	if len(reqs) != 2 {
		t.Fatalf("got %d requests, want 2", len(reqs))
	}
	sizes := []int{len(reqs[0].ids), len(reqs[1].ids)}
	if sizes[0]+sizes[1] != len(ids) || sizes[0] > falcon.MaxIDsPerRequest || sizes[1] > falcon.MaxIDsPerRequest {
		t.Errorf("batch sizes = %v, want at most %d each, %d in all", sizes, falcon.MaxIDsPerRequest, len(ids))
	}
}

func TestCreateAWSAccount(t *testing.T) {
	t.Parallel()
	rec, c := newRecorder(t, func(_ request) (int, any) {
		return http.StatusCreated, resources(map[string]any{"account_id": "111", "account_name": "prod"})
	})

	got, err := registration.CreateAWSAccount(t.Context(), c, registration.AWSCreateParams{AccountID: "111", AccountType: "organization"})
	if err != nil {
		t.Fatalf("CreateAWSAccount() error = %v", err)
	}
	if len(got) != 1 || got[0].AccountID != "111" || got[0].AccountName != "prod" {
		t.Errorf("CreateAWSAccount() = %v, want account 111 (prod)", got)
	}
	res := firstResource(t, only(t, rec, http.MethodPost, awsEntitiesPath).body)
	if res["account_id"] != "111" || res["account_type"] != "organization" {
		t.Errorf("request resource = %v, want account_id 111 and account_type organization", res)
	}
}

func TestUpdateAWSAccount(t *testing.T) {
	t.Parallel()
	rec, c := newRecorder(t, func(_ request) (int, any) {
		return http.StatusOK, resources(map[string]any{"account_id": "111"})
	})

	got, err := registration.UpdateAWSAccount(t.Context(), c, registration.AWSUpdateParams{AccountID: "111"})
	if err != nil {
		t.Fatalf("UpdateAWSAccount() error = %v", err)
	}
	if len(got) != 1 || got[0].AccountID != "111" {
		t.Errorf("UpdateAWSAccount() = %v, want account 111", got)
	}
	res := firstResource(t, only(t, rec, http.MethodPatch, awsEntitiesPath).body)
	if res["account_id"] != "111" {
		t.Errorf("request resource = %v, want account_id 111", res)
	}
}

func TestDeleteAWSAccounts(t *testing.T) {
	t.Parallel()
	rec, c := newRecorder(t, func(_ request) (int, any) {
		return http.StatusOK, map[string]any{}
	})

	if err := registration.DeleteAWSAccounts(t.Context(), c, []string{"111", "222"}); err != nil {
		t.Fatalf("DeleteAWSAccounts() error = %v", err)
	}
	if ids := only(t, rec, http.MethodDelete, awsEntitiesPath).ids; strings.Join(ids, ",") != "111,222" {
		t.Errorf("ids = %v, want 111,222", ids)
	}
}

func TestListAzureAccounts(t *testing.T) {
	t.Parallel()
	rec, c := newRecorder(t, func(_ request) (int, any) {
		return http.StatusOK, resources(map[string]any{"tenant_id": "t1"})
	})

	got, _, err := registration.ListAzureAccounts(t.Context(), c, registration.ListParams{Limit: 25}, nil)
	if err != nil {
		t.Fatalf("ListAzureAccounts() error = %v", err)
	}
	if len(got) != 1 || got[0].TenantID != "t1" {
		t.Errorf("ListAzureAccounts() = %v, want tenant t1", got)
	}
	if q := only(t, rec, http.MethodGet, azureListPath).query; !strings.Contains(q, "limit=25") {
		t.Errorf("query = %q, want limit=25", q)
	}
}

func TestCreateAzureRegistration(t *testing.T) {
	t.Parallel()
	rec, c := newRecorder(t, func(_ request) (int, any) {
		return http.StatusCreated, resources(map[string]any{"tenant_id": "t1"})
	})

	got, err := registration.CreateAzureRegistration(t.Context(), c, "t1")
	if err != nil {
		t.Fatalf("CreateAzureRegistration() error = %v", err)
	}
	if len(got) != 1 || got[0].TenantID == nil || *got[0].TenantID != "t1" {
		t.Errorf("CreateAzureRegistration() = %v, want tenant t1", got)
	}
	res := firstResource(t, only(t, rec, http.MethodPost, azureRegPath).body)
	if res["tenant_id"] != "t1" {
		t.Errorf("request resource = %v, want tenant_id t1", res)
	}
}

func TestDeleteAzureRegistrations(t *testing.T) {
	t.Parallel()
	rec, c := newRecorder(t, func(_ request) (int, any) {
		return http.StatusOK, map[string]any{}
	})

	if err := registration.DeleteAzureRegistrations(t.Context(), c, []string{"t1", "t2"}); err != nil {
		t.Fatalf("DeleteAzureRegistrations() error = %v", err)
	}
	if q := only(t, rec, http.MethodDelete, azureRegPath).query; q != "tenant_ids=t1&tenant_ids=t2" && q != "tenant_ids=t1%2Ct2" {
		t.Errorf("query = %q, want tenant_ids t1 and t2", q)
	}
}

func TestListGCPAccounts(t *testing.T) {
	t.Parallel()
	rec, c := newRecorder(t, func(_ request) (int, any) {
		return http.StatusOK, resources(map[string]any{"project_id": "p1"})
	})

	got, _, err := registration.ListGCPAccounts(t.Context(), c, registration.ListParams{Limit: 25}, nil)
	if err != nil {
		t.Fatalf("ListGCPAccounts() error = %v", err)
	}
	if len(got) != 1 || got[0].ProjectID != "p1" {
		t.Errorf("ListGCPAccounts() = %v, want project p1", got)
	}
	if q := only(t, rec, http.MethodGet, gcpListPath).query; !strings.Contains(q, "limit=25") {
		t.Errorf("query = %q, want limit=25", q)
	}
}

func TestCreateGCPRegistration(t *testing.T) {
	t.Parallel()
	rec, c := newRecorder(t, func(_ request) (int, any) {
		return http.StatusCreated, resources(map[string]any{"infra_project_id": "infra"})
	})

	got, err := registration.CreateGCPRegistration(t.Context(), c, registration.GCPCreateParams{
		EntityID:         "123",
		InfraProjectID:   "infra",
		DeploymentMethod: "service_account",
	})
	if err != nil {
		t.Fatalf("CreateGCPRegistration() error = %v", err)
	}
	if len(got) != 1 || got[0].InfraProjectID != "infra" {
		t.Errorf("CreateGCPRegistration() = %v, want infra project infra", got)
	}
	res := firstResource(t, only(t, rec, http.MethodPost, gcpRegPath).body)
	entity, _ := res["entity_id"].([]any)
	if len(entity) != 1 || entity[0] != "123" || res["infra_project_id"] != "infra" || res["deployment_method"] != "service_account" {
		t.Errorf("request resource = %v, want entity_id [123], infra_project_id infra, deployment_method service_account", res)
	}
}

func TestDeleteGCPRegistrations(t *testing.T) {
	t.Parallel()
	rec, c := newRecorder(t, func(_ request) (int, any) {
		return http.StatusOK, map[string]any{}
	})

	if err := registration.DeleteGCPRegistrations(t.Context(), c, []string{"a", "b"}); err != nil {
		t.Fatalf("DeleteGCPRegistrations() error = %v", err)
	}
	if ids := only(t, rec, http.MethodDelete, gcpRegPath).ids; len(ids) != 1 || ids[0] != "a,b" {
		t.Errorf("ids = %q, want a single comma-joined value a,b", ids)
	}
}

func TestListOCITenancies(t *testing.T) {
	t.Parallel()
	rec, c := newRecorder(t, func(_ request) (int, any) {
		return http.StatusOK, resources(map[string]any{"registration_id": "r1"})
	})

	got, _, err := registration.ListOCITenancies(t.Context(), c, registration.ListParams{Limit: 25}, nil)
	if err != nil {
		t.Fatalf("ListOCITenancies() error = %v", err)
	}
	if len(got) != 1 || got[0].RegistrationID == nil || *got[0].RegistrationID != "r1" {
		t.Errorf("ListOCITenancies() = %v, want registration r1", got)
	}
	if q := only(t, rec, http.MethodGet, ociListPath).query; !strings.Contains(q, "limit=25") {
		t.Errorf("query = %q, want limit=25", q)
	}
}

func TestCreateOCITenancy(t *testing.T) {
	t.Parallel()
	rec, c := newRecorder(t, func(_ request) (int, any) {
		return http.StatusCreated, resources(map[string]any{"tenancy_ocid": "ocid1"})
	})

	got, err := registration.CreateOCITenancy(t.Context(), c, registration.OCICreateParams{
		TenancyOCID: "ocid1",
		HomeRegion:  "us-ashburn-1",
		UserEmail:   "admin@example.com",
	})
	if err != nil {
		t.Fatalf("CreateOCITenancy() error = %v", err)
	}
	if len(got) != 1 || got[0].TenancyOcid == nil || *got[0].TenancyOcid != "ocid1" {
		t.Errorf("CreateOCITenancy() = %v, want tenancy ocid1", got)
	}
	res := firstResource(t, only(t, rec, http.MethodPost, ociEntitiesPath).body)
	products, isList := res["products"].([]any)
	if res["tenancy_ocid"] != "ocid1" || res["home_region"] != "us-ashburn-1" || res["user_email"] != "admin@example.com" || !isList || len(products) != 0 {
		t.Errorf("request resource = %v, want the tenancy fields and an empty products list", res)
	}
}

func TestDeleteOCITenancies(t *testing.T) {
	t.Parallel()
	rec, c := newRecorder(t, func(_ request) (int, any) {
		return http.StatusOK, map[string]any{}
	})

	if err := registration.DeleteOCITenancies(t.Context(), c, []string{"r1", "r2"}); err != nil {
		t.Fatalf("DeleteOCITenancies() error = %v", err)
	}
	if ids := only(t, rec, http.MethodDelete, ociEntitiesPath).ids; strings.Join(ids, ",") != "r1,r2" {
		t.Errorf("ids = %v, want r1,r2", ids)
	}
}

func TestAPIErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		operation string
		call      func(ctx context.Context, c *client.CrowdStrikeAPISpecification) error
	}{
		{"CloudRegistrationAwsQueryAccounts", func(ctx context.Context, c *client.CrowdStrikeAPISpecification) error {
			_, _, err := registration.ListAWSAccounts(ctx, c, registration.AWSListParams{Limit: 10}, nil)
			return err
		}},
		{"CloudRegistrationAwsGetAccounts", func(ctx context.Context, c *client.CrowdStrikeAPISpecification) error {
			_, err := registration.GetAWSAccounts(ctx, c, []string{"111"})
			return err
		}},
		{"CloudRegistrationAwsCreateAccount", func(ctx context.Context, c *client.CrowdStrikeAPISpecification) error {
			_, err := registration.CreateAWSAccount(ctx, c, registration.AWSCreateParams{AccountID: "111"})
			return err
		}},
		{"CloudRegistrationAwsUpdateAccount", func(ctx context.Context, c *client.CrowdStrikeAPISpecification) error {
			_, err := registration.UpdateAWSAccount(ctx, c, registration.AWSUpdateParams{AccountID: "111"})
			return err
		}},
		{"CloudRegistrationAwsDeleteAccount", func(ctx context.Context, c *client.CrowdStrikeAPISpecification) error {
			return registration.DeleteAWSAccounts(ctx, c, []string{"111"})
		}},
		{"GetCSPMAzureAccount", func(ctx context.Context, c *client.CrowdStrikeAPISpecification) error {
			_, _, err := registration.ListAzureAccounts(ctx, c, registration.ListParams{Limit: 10}, nil)
			return err
		}},
		{"CloudRegistrationAzureCreateRegistration", func(ctx context.Context, c *client.CrowdStrikeAPISpecification) error {
			_, err := registration.CreateAzureRegistration(ctx, c, "t1")
			return err
		}},
		{"CloudRegistrationAzureDeleteRegistration", func(ctx context.Context, c *client.CrowdStrikeAPISpecification) error {
			return registration.DeleteAzureRegistrations(ctx, c, []string{"t1"})
		}},
		{"GetCSPMGCPAccount", func(ctx context.Context, c *client.CrowdStrikeAPISpecification) error {
			_, _, err := registration.ListGCPAccounts(ctx, c, registration.ListParams{Limit: 10}, nil)
			return err
		}},
		{"CloudRegistrationGcpCreateRegistration", func(ctx context.Context, c *client.CrowdStrikeAPISpecification) error {
			_, err := registration.CreateGCPRegistration(ctx, c, registration.GCPCreateParams{EntityID: "1"})
			return err
		}},
		{"CloudRegistrationGcpDeleteRegistration", func(ctx context.Context, c *client.CrowdStrikeAPISpecification) error {
			return registration.DeleteGCPRegistrations(ctx, c, []string{"a"})
		}},
		{"CloudSecurityRegistrationOciGetAccount", func(ctx context.Context, c *client.CrowdStrikeAPISpecification) error {
			_, _, err := registration.ListOCITenancies(ctx, c, registration.ListParams{Limit: 10}, nil)
			return err
		}},
		{"CloudSecurityRegistrationOciCreateAccount", func(ctx context.Context, c *client.CrowdStrikeAPISpecification) error {
			_, err := registration.CreateOCITenancy(ctx, c, registration.OCICreateParams{TenancyOCID: "ocid1"})
			return err
		}},
		{"CloudSecurityRegistrationOciDeleteAccount", func(ctx context.Context, c *client.CrowdStrikeAPISpecification) error {
			return registration.DeleteOCITenancies(ctx, c, []string{"r1"})
		}},
	}
	for _, tt := range tests {
		t.Run(tt.operation, func(t *testing.T) {
			t.Parallel()
			_, c := newRecorder(t, func(_ request) (int, any) {
				return http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}}
			})
			err := tt.call(t.Context(), c)
			want := tt.operation + ": access denied (HTTP 403)"
			if err == nil || !strings.HasPrefix(err.Error(), want) {
				t.Fatalf("error = %v, want prefix %q", err, want)
			}
		})
	}
}
