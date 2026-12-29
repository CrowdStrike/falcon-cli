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

package falcon_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/compliance"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/groups"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/policies"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/registration"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/suppression"
	"github.com/crowdstrike/gofalcon/falcon/client"
)

// TestDeletes_ReportEachFailedID checks every delete that takes many IDs
// against the responses the APIs give when some IDs fail: a 207, a 200 with
// errors, and a 404 whose errors name the IDs. Only the IDs the errors name
// fail; a 404 whose errors name no ID fails the whole call.
func TestDeletes_ReportEachFailedID(t *testing.T) {
	t.Parallel()
	type deleteFunc func(context.Context, *client.CrowdStrikeAPISpecification, []string) error
	deletes := []struct {
		name     string
		del      deleteFunc
		statuses []int // the statuses with a body that the API's spec gives
	}{
		{"aws", registration.DeleteAWSAccounts, []int{http.StatusOK, http.StatusMultiStatus}},
		{"oci", registration.DeleteOCITenancies, []int{http.StatusOK, http.StatusMultiStatus}},
		{"azure", registration.DeleteAzureRegistrations, []int{http.StatusOK}},
		{"gcp", registration.DeleteGCPRegistrations, []int{http.StatusOK, http.StatusNotFound}},
		{"compliance controls", compliance.DeleteControls, []int{http.StatusOK, http.StatusNotFound}},
		{"policy rules", policies.DeleteRules, []int{http.StatusOK, http.StatusNotFound}},
		{"rule overrides", policies.DeleteOverrides, []int{http.StatusOK, http.StatusNotFound}},
		{"suppression rules", suppression.Delete, []int{http.StatusOK, http.StatusBadRequest}},
		{"cloud groups", groups.Delete, []int{http.StatusNotFound}},
	}
	for _, d := range deletes {
		for _, status := range d.statuses {
			t.Run(d.name+" "+http.StatusText(status), func(t *testing.T) {
				t.Parallel()
				c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					falcontest.WriteJSON(t, w, status, map[string]any{
						"errors":    []map[string]any{{"code": 404, "id": "B", "message": "not found"}},
						"resources": []any{},
					})
				}))
				err := d.del(t.Context(), c, []string{"a", "b"})
				var items *falcon.ItemErrors
				if !errors.As(err, &items) {
					t.Fatalf("error = %v, want an *ItemErrors", err)
				}
				if len(items.Failed) != 1 || !strings.Contains(items.Failed["b"], "not found (HTTP 404)") {
					t.Errorf("Failed = %v, want only b, with its error", items.Failed)
				}
			})
		}
	}

	for _, d := range deletes {
		t.Run(d.name+" error with no ID", func(t *testing.T) {
			t.Parallel()
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				falcontest.WriteJSON(t, w, http.StatusNotFound, map[string]any{
					"errors": []map[string]any{{"code": 404, "message": "not found"}},
				})
			}))
			err := d.del(t.Context(), c, []string{"a", "b"})
			var items *falcon.ItemErrors
			if err == nil || errors.As(err, &items) {
				t.Errorf("error = %v, want the whole call to fail", err)
			}
		})
		t.Run(d.name+" ok", func(t *testing.T) {
			t.Parallel()
			c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"errors": []any{}, "resources": []any{}})
			}))
			if err := d.del(t.Context(), c, []string{"a", "b"}); err != nil {
				t.Errorf("error = %v, want nil", err)
			}
		})
	}
}

// TestItemsResult_SuccessWithErrorsNamingNoID checks that a success status
// whose body has errors that name no ID is a failure of the whole call.
func TestItemsResult_SuccessWithErrorsNamingNoID(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		falcontest.WriteJSON(t, w, http.StatusMultiStatus, map[string]any{
			"errors": []map[string]any{{"code": 500, "message": "partial outage"}},
		})
	}))
	err := registration.DeleteAWSAccounts(t.Context(), c, []string{"a"})
	var items *falcon.ItemErrors
	if err == nil || errors.As(err, &items) || !strings.Contains(err.Error(), "CloudRegistrationAwsDeleteAccount: partial outage") {
		t.Errorf("error = %v, want the whole call to fail with the message", err)
	}
}
