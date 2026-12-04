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

package doctor_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/doctor"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

func TestCheck(t *testing.T) {
	t.Parallel()
	c := falcontest.NewClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("limit"); got != "1" {
			t.Errorf("%s: limit = %q, want 1", r.URL.Path, got)
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/cloud-security-assets/"):
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []string{}})
		case strings.HasPrefix(r.URL.Path, "/container-security/combined/clusters"):
			falcontest.WriteJSON(t, w, http.StatusNotFound, map[string]any{"errors": []any{}})
		case strings.HasPrefix(r.URL.Path, "/container-security/combined/images"):
			w.WriteHeader(http.StatusTeapot)
		default:
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": []any{}})
		}
	}))

	got := doctor.Check(t.Context(), c)

	want := []doctor.Result{
		{Operation: doctor.OpCloudSecurityAssetsQueries, Status: doctor.StatusOK},
		{Operation: doctor.OpCombinedDetections, Status: doctor.StatusOK},
		{Operation: doctor.OpQuerySuppressionRules, Status: doctor.StatusOK},
		{Operation: doctor.OpQueryComplianceFrameworks, Status: doctor.StatusOK},
		{Operation: doctor.OpClusterCombined, Status: doctor.StatusNotProvisioned},
		{Operation: doctor.OpCombinedImageDetail, Status: doctor.StatusError},
		{Operation: doctor.OpReadCombinedVulnerabilities, Status: doctor.StatusOK},
	}
	if !slices.Equal(got, want) {
		t.Errorf("Check() =\n%v\nwant\n%v", got, want)
	}
}
