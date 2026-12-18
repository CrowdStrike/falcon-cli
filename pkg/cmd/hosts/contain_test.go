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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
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

// TestAbortedIsCancel checks that declining the prompt is a cancellation,
// which the CLI turns into its cancel exit code.
func TestAbortedIsCancel(t *testing.T) {
	t.Parallel()
	if !errors.Is(errAborted, cmdutil.ErrCancel) {
		t.Errorf("errAborted = %v, want it to match cmdutil.ErrCancel", errAborted)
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

const actionPath = "/devices/entities/devices-actions/v2"

var (
	macHost = map[string]any{"device_id": "2c3d4e5f60718293a4b5c6d7e8f90a1b", "hostname": "mbp-22", "status": "normal"}
	dbHost  = map[string]any{"device_id": "3d4e5f60718293a4b5c6d7e8f90a1b2c", "hostname": "db-02", "status": "normal"}
)

// actionAPI configures the fake device API for the containment tests.
type actionAPI struct {
	// forbidden makes PerformActionV2 return HTTP 403.
	forbidden bool
	// conflictID makes PerformActionV2 answer 409 for that host and accept
	// the rest.
	conflictID string
	// generated, when positive, makes the filter query return that many
	// synthetic hosts on one page.
	generated int
	// empty makes the filter query match nothing.
	empty bool
}

// generatedID is the device ID of synthetic host i.
func generatedID(i int) string { return fmt.Sprintf("%032x", i+1) }

// newActionEnv serves a two-page filter query (web and win, then mac and
// db), the details endpoint for web and win, and PerformActionV2.
func newActionEnv(t *testing.T, api actionAPI) (*cmdtest.Env, *cmdtest.Recorder) {
	t.Helper()
	rec := cmdtest.NewRecorder(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.Method + " " + r.URL.Path {
		case http.MethodGet + " " + combinedPath:
			page := map[string]any{"total": 4, "next": nextCursor}
			devices := []any{webHost, winHost}
			switch {
			case api.empty:
				page, devices = map[string]any{"total": 0}, []any{}
			case api.generated > 0:
				page, devices = map[string]any{"total": api.generated}, nil
				for i := range api.generated {
					devices = append(devices, map[string]any{"device_id": generatedID(i), "hostname": fmt.Sprintf("lab-%03d", i), "status": "normal"})
				}
			case r.URL.Query().Has("offset"):
				page, devices = map[string]any{"total": 4}, []any{macHost, dbHost}
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"meta": map[string]any{"pagination": page}, "resources": devices})
		case http.MethodPost + " " + detailsPath:
			writeDetails(t, w, string(body), webHost, winHost)
		case http.MethodPost + " " + actionPath:
			if api.forbidden {
				falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": []any{map[string]any{"code": 403, "message": "access denied"}}})
				return
			}
			ids := actionIDs(t, string(body))
			status, accepted, apiErrors := http.StatusAccepted, []any{}, []any{}
			for _, id := range ids {
				if id == api.conflictID {
					status = http.StatusConflict
					apiErrors = append(apiErrors, map[string]any{"code": 409, "message": "Device " + id + " is already contained"})
					continue
				}
				accepted = append(accepted, map[string]any{"id": id, "path": ""})
			}
			falcontest.WriteJSON(t, w, status, map[string]any{"resources": accepted, "errors": apiErrors})
		default:
			http.NotFound(w, r)
		}
	}))
	return cmdtest.NewEnv(t, rec), rec
}

func actionIDs(t *testing.T, body string) []string {
	t.Helper()
	var req struct {
		IDs []string `json:"ids"`
	}
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatalf("decode action body: %v", err)
	}
	return req.IDs
}

// actionCalls returns the action_name and IDs of every PerformActionV2 call.
func actionCalls(t *testing.T, rec *cmdtest.Recorder) (names []string, ids [][]string) {
	t.Helper()
	for _, r := range rec.Requests(actionPath) {
		names = append(names, r.Query.Get("action_name"))
		ids = append(ids, actionIDs(t, r.Body))
	}
	return names, ids
}

func TestContainment(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		wantErr    string
		wantErrOut []string
		wantOut    []string // regexps
		wantAction string
		wantIDs    [][]string
	}{
		{
			name:       "contains a host by ID",
			args:       []string{"contain", webID, "--yes"},
			wantErrOut: []string{"1 host will be network contained: web-01", "Request accepted for 1 host"},
			wantOut:    []string{`DEVICE_ID\s+HOSTNAME\s+STATUS\s+RESULT\s+ERROR`, webID + `\s+web-01\s+normal\s+accepted`},
			wantAction: "contain",
			wantIDs:    [][]string{{webID}},
		},
		{
			name:       "lifts containment",
			args:       []string{"uncontain", webID, "-y"},
			wantErrOut: []string{"will have network containment lifted"},
			wantAction: "lift_containment",
			wantIDs:    [][]string{{webID}},
		},
		{
			name:       "skips IDs with no host and exits non-zero",
			args:       []string{"contain", webID, unknownID, "--yes"},
			wantErr:    "1 of 2 hosts accepted, 1 not changed",
			wantErrOut: []string{"Not found, skipping: " + unknownID},
			wantOut:    []string{unknownID + `\s+skipped\s+host not found`},
			wantAction: "contain",
			wantIDs:    [][]string{{webID}},
		},
		{
			name:       "selects every page of a filter",
			args:       []string{"contain", "--filter", "platform_name:'Linux'", "--yes"},
			wantErrOut: []string{"4 hosts will be network contained: web-01, WIN-07, mbp-22, db-02"},
			wantOut:    []string{`db-02`},
			wantAction: "contain",
			wantIDs:    [][]string{{webID, winID, deviceID(macHost), deviceID(dbHost)}},
		},
		{
			name:       "dry run lists the hosts and sends nothing",
			args:       []string{"uncontain", "--filter", "platform_name:'Linux'", "--dry-run"},
			wantErrOut: []string{"4 hosts will have network containment lifted"},
			wantOut:    []string{winID + `\s+WIN-07\s+contained\s+dry run`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, rec := newActionEnv(t, actionAPI{})

			out, errOut, err := env.Run(NewHostsCmd(env.Factory), tt.args...)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("error = %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
			for _, s := range tt.wantErrOut {
				if !strings.Contains(errOut, s) {
					t.Errorf("stderr missing %q:\n%s", s, errOut)
				}
			}
			for _, re := range tt.wantOut {
				if !regexp.MustCompile(re).MatchString(out) {
					t.Errorf("stdout does not match %s:\n%s", re, out)
				}
			}
			names, ids := actionCalls(t, rec)
			if len(ids) != len(tt.wantIDs) {
				t.Fatalf("action calls = %d, want %d", len(ids), len(tt.wantIDs))
			}
			for i := range ids {
				if names[i] != tt.wantAction || !slices.Equal(ids[i], tt.wantIDs[i]) {
					t.Errorf("call %d = %s %q, want %s %q", i, names[i], ids[i], tt.wantAction, tt.wantIDs[i])
				}
			}
		})
	}
}

func TestContainment_FilterQuery(t *testing.T) {
	t.Parallel()
	env, rec := newActionEnv(t, actionAPI{})

	if _, _, err := env.Run(NewHostsCmd(env.Factory), "contain", "--filter", "platform_name:'Linux'", "--yes"); err != nil {
		t.Fatalf("contain error = %v", err)
	}
	queries := rec.Requests(combinedPath)
	if len(queries) != 2 {
		t.Fatalf("host queries = %d, want 2 pages", len(queries))
	}
	first, second := queries[0].Query, queries[1].Query
	if first.Get("filter") != "platform_name:'Linux'" || first.Get("limit") != "10000" || first.Has("offset") {
		t.Errorf("first query = %v, want the filter, limit 10000 and no offset", first)
	}
	if second.Get("offset") != nextCursor {
		t.Errorf("second query offset = %q, want the next-page token", second.Get("offset"))
	}
}

func TestContainment_BatchesOver100Hosts(t *testing.T) {
	t.Parallel()
	env, rec := newActionEnv(t, actionAPI{generated: 230})

	out, errOut, err := env.Run(NewHostsCmd(env.Factory), "contain", "--filter", "tags:'lab'", "--yes", "--output", "json")
	if err != nil {
		t.Fatalf("contain error = %v", err)
	}
	if want := "230 hosts will be network contained: lab-000, lab-001, lab-002, lab-003, lab-004 and 225 more"; !strings.Contains(errOut, want) {
		t.Errorf("stderr = %q, want %q", errOut, want)
	}
	_, ids := actionCalls(t, rec)
	var sizes []int
	var sent []string
	for _, batch := range ids {
		sizes = append(sizes, len(batch))
		sent = append(sent, batch...)
	}
	if !slices.Equal(sizes, []int{100, 100, 30}) {
		t.Errorf("batch sizes = %v, want [100 100 30]", sizes)
	}
	if sent[0] != generatedID(0) || sent[229] != generatedID(229) {
		t.Errorf("hosts were not sent in order")
	}
	var results []map[string]any
	if err := json.Unmarshal([]byte(out), &results); err != nil {
		t.Fatalf("stdout is not JSON: %v", err)
	}
	if len(results) != 230 || results[0]["result"] != "accepted" || results[0]["hostname"] != "lab-000" {
		t.Errorf("results = %d, first = %v", len(results), results[0])
	}
}

func TestContainment_Failures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		api     actionAPI
		args    []string
		wantErr []string
		wantOut []string // regexps; empty means stdout must be empty
		notErr  string
	}{
		{
			name:    "a per-host failure is reported and fails the run",
			api:     actionAPI{conflictID: winID},
			args:    []string{"contain", "--filter", "platform_name:'Linux'", "--yes", "--no-truncate"},
			wantErr: []string{"contain: 3 of 4 hosts accepted, 1 not changed"},
			wantOut: []string{
				winID + `\s+WIN-07\s+contained\s+failed\s+Device ` + winID + ` is already contained \(code 409\)`,
				webID + `\s+web-01\s+normal\s+accepted`,
			},
			notErr: "Request accepted",
		},
		{
			name:    "403 names the write scope",
			api:     actionAPI{forbidden: true},
			args:    []string{"contain", webID, "--yes"},
			wantErr: []string{"PerformActionV2: access denied (HTTP 403)", "Required scope: Hosts: Write"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, _ := newActionEnv(t, tt.api)

			out, errOut, err := env.Run(NewHostsCmd(env.Factory), tt.args...)
			if err == nil {
				t.Fatal("expected an error")
			}
			for _, s := range tt.wantErr {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("error = %v, want it to contain %q", err, s)
				}
			}
			if len(tt.wantOut) == 0 && out != "" {
				t.Errorf("stdout = %q, want empty", out)
			}
			for _, re := range tt.wantOut {
				if !regexp.MustCompile(re).MatchString(out) {
					t.Errorf("stdout does not match %s:\n%s", re, out)
				}
			}
			if tt.notErr != "" && strings.Contains(errOut, tt.notErr) {
				t.Errorf("stderr contains %q:\n%s", tt.notErr, errOut)
			}
		})
	}
}

// TestContainment_NothingSent covers runs that must not call PerformActionV2.
func TestContainment_NothingSent(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		api         actionAPI
		args        []string
		wantErr     string // empty means the run succeeds
		wantErrOut  string
		wantNoQuery bool // no request at all, not even a host lookup
	}{
		{name: "no ID matches a host", args: []string{"contain", unknownID, "--yes"}, wantErr: "none of the 1 device IDs matched a host"},
		{
			name:       "no --yes when it cannot prompt",
			args:       []string{"contain", "--filter", "platform_name:'Linux'"},
			wantErr:    "refusing to contain 4 hosts without confirmation",
			wantErrOut: "4 hosts will be network contained",
		},
		{name: "a filter that matches nothing", api: actionAPI{empty: true}, args: []string{"contain", "--filter", "hostname:'none'", "--yes"}, wantErrOut: "No hosts match the filter"},
		{name: "no IDs and no filter", args: []string{"contain", "--yes"}, wantErr: "at least one device ID or --filter", wantNoQuery: true},
		{name: "both IDs and filter", args: []string{"contain", webID, "--filter", "status:'normal'", "--yes"}, wantErr: "not both", wantNoQuery: true},
		{name: "blank IDs only", args: []string{"uncontain", " ", "--yes"}, wantErr: "at least one device ID or --filter", wantNoQuery: true},
		{name: "malformed FQL", args: []string{"contain", "--filter", "hostname", "--yes"}, wantErr: "invalid FQL filter", wantNoQuery: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env, rec := newActionEnv(t, tt.api)

			out, errOut, err := env.Run(NewHostsCmd(env.Factory), tt.args...)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("error = %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
			if tt.wantErr == "" && out != "" {
				t.Errorf("stdout = %q, want empty", out)
			}
			if !strings.Contains(errOut, tt.wantErrOut) {
				t.Errorf("stderr = %q, want it to contain %q", errOut, tt.wantErrOut)
			}
			if n := len(rec.Requests(actionPath)); n != 0 {
				t.Errorf("sent %d PerformActionV2 calls, want none", n)
			}
			if tt.wantNoQuery && len(rec.Requests("")) != 0 {
				t.Errorf("sent %d requests, want none", len(rec.Requests("")))
			}
		})
	}
}
