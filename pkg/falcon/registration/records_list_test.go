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
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/registration"
	"github.com/crowdstrike/gofalcon/falcon/client"
)

// recordsProvider is one of the providers whose list endpoint returns records
// by offset and limit: Azure, GCP and OCI.
type recordsProvider struct {
	name    string
	path    string
	idField string
	maxPage int64
	// list calls the List function of the provider and returns the number
	// of results, the first and last ID and the total.
	list func(ctx context.Context, c *client.CrowdStrikeAPISpecification, limit int64, all bool) (n int, first, last string, total int64, err error)
}

var recordsProviders = []recordsProvider{
	{
		name: "azure", path: "/cloud-connect-cspm-azure/entities/account/v1", idField: "tenant_id", maxPage: registration.MaxAzurePage,
		list: func(ctx context.Context, c *client.CrowdStrikeAPISpecification, limit int64, all bool) (int, string, string, int64, error) {
			got, total, err := registration.ListAzureAccounts(ctx, c, registration.ListParams{Limit: limit, All: all}, nil)
			if err != nil || len(got) == 0 {
				return len(got), "", "", total, err
			}
			return len(got), got[0].TenantID, got[len(got)-1].TenantID, total, nil
		},
	},
	{
		name: "gcp", path: "/cloud-connect-cspm-gcp/entities/account/v1", idField: "project_id", maxPage: registration.MaxGCPPage,
		list: func(ctx context.Context, c *client.CrowdStrikeAPISpecification, limit int64, all bool) (int, string, string, int64, error) {
			got, total, err := registration.ListGCPAccounts(ctx, c, registration.ListParams{Limit: limit, All: all}, nil)
			if err != nil || len(got) == 0 {
				return len(got), "", "", total, err
			}
			return len(got), got[0].ProjectID, got[len(got)-1].ProjectID, total, nil
		},
	},
	{
		name: "oci", path: "/cloud-security-registration-oci/combined/accounts/v1", idField: "registration_id", maxPage: registration.MaxOCIPage,
		list: func(ctx context.Context, c *client.CrowdStrikeAPISpecification, limit int64, all bool) (int, string, string, int64, error) {
			got, total, err := registration.ListOCITenancies(ctx, c, registration.ListParams{Limit: limit, All: all}, nil)
			if err != nil || len(got) == 0 {
				return len(got), "", "", total, err
			}
			return len(got), *got[0].RegistrationID, *got[len(got)-1].RegistrationID, total, nil
		},
	},
}

// records serves total records of a provider by offset and limit, with the
// total, and records the limit and offset of each request. With noContent,
// it answers HTTP 204 with no body, as the OCI endpoint does when no tenancy
// is registered.
type records struct {
	p         recordsProvider
	total     int
	noContent bool

	mu      sync.Mutex
	limits  []string
	offsets []string
}

func (f *records) handler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != f.p.path {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		f.mu.Lock()
		f.limits = append(f.limits, q.Get("limit"))
		f.offsets = append(f.offsets, q.Get("offset"))
		f.mu.Unlock()
		if f.noContent {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		offset, _ := strconv.Atoi(q.Get("offset"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		page := []map[string]any{}
		for i := offset; i < min(offset+limit, f.total); i++ {
			page = append(page, map[string]any{f.p.idField: fmt.Sprintf("r%d", i)})
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"resources": page,
			"meta":      map[string]any{"pagination": map[string]any{"total": f.total}},
		})
	})
}

func TestRecordsList_Walk(t *testing.T) {
	t.Parallel()
	for _, p := range recordsProviders {
		page := p.maxPage
		s := strconv.FormatInt
		tests := []struct {
			name        string
			total       int
			limit       int64
			all         bool
			wantN       int
			wantLimits  []string
			wantOffsets []string
		}{
			{name: "limit under one page", total: int(page), limit: 30, wantN: 30, wantLimits: []string{"30"}, wantOffsets: []string{"0"}},
			{name: "limit over one page asks only for the rest", total: int(3 * page), limit: 2*page + 7, wantN: int(2*page + 7), wantLimits: []string{s(page, 10), s(page, 10), "7"}, wantOffsets: []string{"0", s(page, 10), s(2*page, 10)}},
			{name: "no limit is one full page", total: int(3 * page), wantN: int(page), wantLimits: []string{s(page, 10)}, wantOffsets: []string{"0"}},
			{name: "all", total: int(2*page + 5), all: true, wantN: int(2*page + 5), wantLimits: []string{s(page, 10), s(page, 10), s(page, 10)}, wantOffsets: []string{"0", s(page, 10), s(2*page, 10)}},
			{name: "every match returned stops on the total", total: 3, limit: 30, wantN: 3, wantLimits: []string{"30"}, wantOffsets: []string{"0"}},
		}
		for _, tt := range tests {
			t.Run(p.name+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				api := &records{p: p, total: tt.total}
				c := falcontest.NewClient(t, api.handler(t))
				n, first, last, total, err := p.list(t.Context(), c, tt.limit, tt.all)
				if err != nil {
					t.Fatalf("error = %v", err)
				}
				if n != tt.wantN || total != int64(tt.total) {
					t.Errorf("got %d results, total %d; want %d, %d", n, total, tt.wantN, tt.total)
				}
				if wantLast := fmt.Sprintf("r%d", tt.wantN-1); first != "r0" || last != wantLast {
					t.Errorf("results run from %q to %q, want r0 to %s", first, last, wantLast)
				}
				if !slices.Equal(api.limits, tt.wantLimits) || !slices.Equal(api.offsets, tt.wantOffsets) {
					t.Errorf("limits %v, offsets %v; want %v, %v", api.limits, api.offsets, tt.wantLimits, tt.wantOffsets)
				}
			})
		}
	}
}

// TestRecordsList_Empty checks that no match, and the HTTP 204 that the OCI
// endpoint sends for it, give an empty non-nil slice.
func TestRecordsList_Empty(t *testing.T) {
	t.Parallel()
	for _, p := range recordsProviders {
		for _, noContent := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/no content %v", p.name, noContent), func(t *testing.T) {
				t.Parallel()
				if noContent && p.name != "oci" {
					t.Skip("only the OCI endpoint answers 204")
				}
				api := &records{p: p, noContent: noContent}
				c := falcontest.NewClient(t, api.handler(t))
				n, _, _, _, err := p.list(t.Context(), c, 5, false)
				if err != nil || n != 0 {
					t.Fatalf("got %d results, error %v; want none and no error", n, err)
				}
			})
		}
	}
}

// TestRecordsList_NoWindow checks that the walk does not stop at 10,000: the
// endpoints have no depth window.
func TestRecordsList_NoWindow(t *testing.T) {
	t.Parallel()
	for _, p := range recordsProviders {
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			api := &records{p: p, total: 12192}
			c := falcontest.NewClient(t, api.handler(t))
			n, _, _, total, err := p.list(t.Context(), c, 0, true)
			if err != nil || n != 12192 || total != 12192 {
				t.Fatalf("got %d results, total %d, error %v; want 12192, 12192, nil", n, total, err)
			}
		})
	}
}
