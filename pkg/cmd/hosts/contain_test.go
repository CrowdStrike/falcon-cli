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

package hosts

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/hosts"
	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	hostsapi "github.com/crowdstrike/gofalcon/falcon/client/hosts"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

func makeTargets(n int) []target {
	targets := make([]target, n)
	for i := range targets {
		targets[i] = target{ID: fmt.Sprintf("id%03d", i), Hostname: fmt.Sprintf("host-%03d", i)}
	}
	return targets
}

func apiError(code int32, id, msg string) *models.MsaAPIError {
	return &models.MsaAPIError{Code: &code, ID: id, Message: &msg}
}

// performActionErr wraps err the way hosts.PerformAction does.
func performActionErr(err error) error {
	return falcon.HandleAPIError(err, "PerformActionV2")
}

func resultsOf(results []actionResult) []string {
	out := make([]string, len(results))
	for i, r := range results {
		out[i] = r.Result
	}
	return out
}

func TestValidateSelection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		ids     []string
		filter  string
		wantErr string
	}{
		{"ids only", []string{"a"}, "", ""},
		{"filter only", nil, "status:'normal'", ""},
		{"both", []string{"a"}, "status:'normal'", "not both"},
		{"neither", nil, "", "at least one device ID or --filter"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateSelection(tt.ids, tt.filter)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("validateSelection() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("validateSelection() = %v, want error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestPerformBatchesSplitsAtSize(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		n         int
		wantSizes []int
	}{
		{"single host", 1, []int{1}},
		{"exactly one batch", hosts.MaxActionIDs, []int{hosts.MaxActionIDs}},
		{"one over the limit", hosts.MaxActionIDs + 1, []int{hosts.MaxActionIDs, 1}},
		{"several batches", 250, []int{100, 100, 50}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			targets := makeTargets(tt.n)
			var sizes []int
			var sent []string
			submit := func(ids []string) (*models.MsaReplyAffectedEntities, error) {
				sizes = append(sizes, len(ids))
				sent = append(sent, ids...)
				return &models.MsaReplyAffectedEntities{}, nil
			}

			results, err := performBatches(targets, submit)
			if err != nil {
				t.Fatalf("performBatches() error = %v", err)
			}
			if !slices.Equal(sizes, tt.wantSizes) {
				t.Errorf("batch sizes = %v, want %v", sizes, tt.wantSizes)
			}
			if len(sent) != tt.n || sent[0] != targets[0].ID || sent[tt.n-1] != targets[tt.n-1].ID {
				t.Errorf("sent %d IDs in the wrong order", len(sent))
			}
			if got := countAccepted(results); got != tt.n {
				t.Errorf("accepted = %d, want %d", got, tt.n)
			}
		})
	}
}

func TestPerformBatchesStopsOnErrorWithoutPayload(t *testing.T) {
	t.Parallel()

	targets := makeTargets(250)
	calls := 0
	submit := func(_ []string) (*models.MsaReplyAffectedEntities, error) {
		calls++
		if calls == 2 {
			return nil, performActionErr(hostsapi.NewPerformActionV2TooManyRequests())
		}
		return &models.MsaReplyAffectedEntities{}, nil
	}

	results, err := performBatches(targets, submit)
	if err == nil {
		t.Fatal("performBatches() error = nil, want the rate-limit error")
	}
	if calls != 2 {
		t.Errorf("submit called %d times, want 2 (stop after the failing batch)", calls)
	}
	if len(results) != len(targets) {
		t.Fatalf("got %d results, want one per target (%d)", len(results), len(targets))
	}
	if got := countAccepted(results); got != 100 {
		t.Errorf("accepted = %d, want 100", got)
	}
	if !strings.Contains(results[150].Error, "rate limited") {
		t.Errorf("failed batch error = %q, want the rate-limit hint", results[150].Error)
	}
	if !strings.HasPrefix(results[249].Error, "not attempted:") {
		t.Errorf("later batch error = %q, want a not-attempted note", results[249].Error)
	}
}

func TestPerformBatchesKeepsGoingOnPerHostErrors(t *testing.T) {
	t.Parallel()

	targets := makeTargets(3)
	conflict := hostsapi.NewPerformActionV2Conflict()
	conflict.Payload = &models.MsaReplyAffectedEntities{
		Resources: []*models.MsaAffectedEntity{{ID: &targets[0].ID}, {ID: &targets[2].ID}},
		Errors:    []*models.MsaAPIError{apiError(409, "", "Device "+targets[1].ID+" is already contained")},
	}
	submit := func(_ []string) (*models.MsaReplyAffectedEntities, error) {
		return conflict.Payload, performActionErr(conflict)
	}

	results, err := performBatches(targets, submit)
	if err != nil {
		t.Fatalf("performBatches() error = %v, want nil for a per-host failure", err)
	}
	want := []string{resultAccepted, resultFailed, resultAccepted}
	if got := resultsOf(results); !slices.Equal(got, want) {
		t.Errorf("results = %v, want %v", got, want)
	}
	if !strings.Contains(results[1].Error, "already contained (code 409)") {
		t.Errorf("error = %q, want the API message and code", results[1].Error)
	}
}

func TestBatchResults(t *testing.T) {
	t.Parallel()

	batch := []target{{ID: "AAA"}, {ID: "bbb"}, {ID: "ccc"}}
	aaa, bbb := "aaa", "BBB"

	tests := []struct {
		name    string
		payload *models.MsaReplyAffectedEntities
		callErr error
		want    []string
		wantErr []string
	}{
		{
			name:    "no resources and no errors means all accepted",
			payload: &models.MsaReplyAffectedEntities{},
			want:    []string{resultAccepted, resultAccepted, resultAccepted},
			wantErr: []string{"", "", ""},
		},
		{
			name: "only listed resources are accepted, case-insensitively",
			payload: &models.MsaReplyAffectedEntities{
				Resources: []*models.MsaAffectedEntity{{ID: &aaa}, {ID: &bbb}},
			},
			want:    []string{resultAccepted, resultAccepted, resultFailed},
			wantErr: []string{"", "", "not acknowledged by the API"},
		},
		{
			name: "error attributed by id field",
			payload: &models.MsaReplyAffectedEntities{
				Errors: []*models.MsaAPIError{apiError(404, "ccc", "not found")},
			},
			want:    []string{resultAccepted, resultAccepted, resultFailed},
			wantErr: []string{"", "", "not found (code 404)"},
		},
		{
			name: "unattributed error fails every unlisted host",
			payload: &models.MsaReplyAffectedEntities{
				Resources: []*models.MsaAffectedEntity{{ID: &aaa}},
				Errors:    []*models.MsaAPIError{apiError(500, "", "internal error")},
			},
			callErr: performActionErr(hostsapi.NewPerformActionV2InternalServerError()),
			want:    []string{resultAccepted, resultFailed, resultFailed},
			wantErr: []string{"", "internal error (code 500)", "internal error (code 500)"},
		},
		{
			name: "unattributed error with no resources does not assume success",
			payload: &models.MsaReplyAffectedEntities{
				Errors: []*models.MsaAPIError{apiError(400, "", "bad ids")},
			},
			want:    []string{resultFailed, resultFailed, resultFailed},
			wantErr: []string{"bad ids (code 400)", "bad ids (code 400)", "bad ids (code 400)"},
		},
		{
			name:    "call error with empty payload uses the API error hint",
			payload: nil,
			callErr: performActionErr(hostsapi.NewPerformActionV2BadRequest()),
			want:    []string{resultFailed, resultFailed, resultFailed},
			wantErr: []string{"", "", ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			results := batchResults(batch, tt.payload, tt.callErr)
			if got := resultsOf(results); !slices.Equal(got, tt.want) {
				t.Errorf("results = %v, want %v", got, tt.want)
			}
			for i, r := range results {
				if tt.wantErr[i] != "" && r.Error != tt.wantErr[i] {
					t.Errorf("results[%d].Error = %q, want %q", i, r.Error, tt.wantErr[i])
				}
				if r.Result == resultFailed && r.Error == "" {
					t.Errorf("results[%d] failed with no error message", i)
				}
			}
		})
	}
}

func TestConfirm(t *testing.T) {
	t.Parallel()

	tests := []struct {
		input string
		want  bool
	}{
		{"y\n", true},
		{"YES\n", true},
		{"  yes  \n", true},
		{"yes", true},
		{"n\n", false},
		{"\n", false},
		{"", false},
		{"yess\n", false},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%q", tt.input), func(t *testing.T) {
			t.Parallel()
			var w bytes.Buffer
			got, err := confirm(strings.NewReader(tt.input), &w, "Contain 2 hosts? [y/N]: ")
			if err != nil {
				t.Fatalf("confirm() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("confirm(%q) = %v, want %v", tt.input, got, tt.want)
			}
			if w.String() != "Contain 2 hosts? [y/N]: " {
				t.Errorf("prompt = %q", w.String())
			}
		})
	}
}

func TestConfirmActionRefusesWhenNonInteractive(t *testing.T) {
	t.Parallel()

	ios := &iostreams.IOStreams{In: nil, Out: &bytes.Buffer{}, ErrOut: &bytes.Buffer{}}
	err := confirmAction(ios, containAction, 3)
	if err == nil || !strings.Contains(err.Error(), "refusing to contain 3 hosts") || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("confirmAction() = %v, want a refusal that mentions --yes", err)
	}
}

func TestPreview(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		action  containmentAction
		targets []target
		want    string
	}{
		{
			name:    "single host",
			action:  containAction,
			targets: []target{{ID: "a", Hostname: "web-01"}},
			want:    "1 host will be network contained: web-01",
		},
		{
			name:    "falls back to the ID when hostname is empty",
			action:  uncontainAction,
			targets: []target{{ID: "a", Hostname: "web-01"}, {ID: "b"}},
			want:    "2 hosts will have network containment lifted: web-01, b",
		},
		{
			name:    "truncates after the preview limit",
			action:  containAction,
			targets: makeTargets(previewNames + 3),
			want:    "8 hosts will be network contained: host-000, host-001, host-002, host-003, host-004 and 3 more",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := preview(tt.action, tt.targets); got != tt.want {
				t.Errorf("preview() =\n  %q\nwant\n  %q", got, tt.want)
			}
		})
	}
}

func TestSummarize(t *testing.T) {
	t.Parallel()

	ok := actionResult{Result: resultAccepted}
	bad := actionResult{Result: resultFailed}
	skip := actionResult{Result: resultSkipped}

	tests := []struct {
		name     string
		results  []actionResult
		abortErr error
		wantErr  string
		wantOut  string
	}{
		{"all accepted", []actionResult{ok, ok}, nil, "", "Request accepted for 2 hosts"},
		{"partial failure", []actionResult{ok, bad, skip}, nil, "contain: 1 of 3 hosts accepted, 2 not changed", ""},
		{"abort includes API hint", []actionResult{ok, bad}, performActionErr(hostsapi.NewPerformActionV2Forbidden()), "Required scope: Hosts: Write", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var w bytes.Buffer
			err := summarize(&w, containAction, tt.results, tt.abortErr)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("summarize() = %v, want nil", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("summarize() = %v, want error containing %q", err, tt.wantErr)
			}
			if !strings.Contains(w.String(), tt.wantOut) {
				t.Errorf("output = %q, want it to contain %q", w.String(), tt.wantOut)
			}
		})
	}
}

func TestActionResultTableDef(t *testing.T) {
	t.Parallel()

	row := actionResultTableDef.RowFunc(actionResult{DeviceID: "a", Hostname: "h", Status: "normal", Result: resultFailed, Error: "e"})
	if want := []string{"a", "h", "normal", resultFailed, "e"}; !slices.Equal(row, want) {
		t.Errorf("row = %q, want %q", row, want)
	}
	if got := actionResultTableDef.RowFunc("wrong type"); len(got) != len(actionResultHeaders) {
		t.Errorf("wrong-type row has %d columns, want %d", len(got), len(actionResultHeaders))
	}
}
