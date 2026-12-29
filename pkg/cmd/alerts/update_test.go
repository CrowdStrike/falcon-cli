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

package alerts

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/alerts"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

const (
	alertsEntitiesPath = "/alerts/entities/alerts/v2"
	alertsUpdatePath   = "/alerts/entities/alerts/v3"
)

// updateAPI is a fake Alerts API for update: the entities endpoint returns
// the known alerts among the IDs it is sent, and the update endpoint
// succeeds unless the batch holds failID.
type updateAPI struct {
	known  map[string]string // composite ID -> status
	failID string
}

func (a updateAPI) handler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			CompositeIDs []string `json:"composite_ids"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case alertsEntitiesPath:
			if !strings.Contains(r.URL.RawQuery, "include_hidden=true") {
				t.Errorf("lookup query %q: want include_hidden=true, so hidden alerts can be updated", r.URL.RawQuery)
			}
			var found []map[string]any
			for _, id := range body.CompositeIDs {
				if status, ok := a.known[id]; ok {
					found = append(found, map[string]any{"composite_id": id, "status": status, "display_name": "Alert " + id})
				}
			}
			if len(found) == 0 {
				falcontest.WriteJSON(t, w, http.StatusBadRequest, map[string]any{
					"errors": []map[string]any{{"code": 400, "message": "at least one identifier should be present in the request"}},
				})
				return
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": found})
		case alertsUpdatePath:
			if a.failID != "" && slices.Contains(body.CompositeIDs, a.failID) {
				falcontest.WriteJSON(t, w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "denied"}}})
				return
			}
			falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
				"meta": map[string]any{"writes": map[string]any{"resources_affected": len(body.CompositeIDs)}},
			})
		default:
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
	})
}

func newUpdateEnv(t *testing.T, api updateAPI) (*cmdtest.Env, *cmdtest.Recorder) {
	t.Helper()
	rec := cmdtest.NewRecorder(api.handler(t))
	return cmdtest.NewEnv(t, rec), rec
}

func decodeResults(t *testing.T, stdout string) []updateResult {
	t.Helper()
	var got []updateResult
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("stdout is not a JSON array of results: %v\n%s", err, stdout)
	}
	return got
}

func TestUpdate_OneAlertWithYes(t *testing.T) {
	t.Parallel()
	env, rec := newUpdateEnv(t, updateAPI{known: map[string]string{"a": "new"}})

	out, errOut, err := env.Run(NewAlertsCmd(env.Factory), "update", "a", "--status", "closed", "--yes", "--output", "json")
	if err != nil {
		t.Fatalf("update error = %v\nstderr: %s", err, errOut)
	}
	got := decodeResults(t, out)
	if len(got) != 1 || got[0] != (updateResult{CompositeID: "a", Name: "Alert a", Status: "new", Result: resultUpdated}) {
		t.Errorf("results = %+v, want alert a updated from new", got)
	}
	if !strings.Contains(errOut, `1 alert will change: update_status="closed"`) || !strings.Contains(errOut, "Updated 1 alert.") {
		t.Errorf("stderr = %q, want the change summary and the outcome", errOut)
	}
	if n := len(rec.Requests(alertsUpdatePath)); n != 1 {
		t.Errorf("update requests = %d, want 1", n)
	}
}

// TestUpdate_DryRunLooksUpAndSendsNothing checks the dry-run plan: every
// read runs, the alerts and the unknown IDs print in the --output format,
// the changes go to stderr, and nothing is sent to the update endpoint.
func TestUpdate_DryRunLooksUpAndSendsNothing(t *testing.T) {
	t.Parallel()
	env, rec := newUpdateEnv(t, updateAPI{known: map[string]string{"a": "new", "b": "in_progress"}})

	out, errOut, err := env.Run(NewAlertsCmd(env.Factory), "update", "a", "b", "missing", "a",
		"--status", "CLOSED", "--add-tag", "t1,t2", "--show-in-ui=false", "--dry-run", "--output", "json")
	if err != nil {
		t.Fatalf("update --dry-run error = %v", err)
	}
	got := decodeResults(t, out)
	want := []updateResult{
		{CompositeID: "a", Name: "Alert a", Status: "new", Result: resultDryRun},
		{CompositeID: "b", Name: "Alert b", Status: "in_progress", Result: resultDryRun},
		{CompositeID: "missing", Result: resultNotFound},
	}
	if !slices.Equal(got, want) {
		t.Errorf("results = %+v\nwant %+v", got, want)
	}
	for _, s := range []string{"2 alerts will change:", `update_status="closed"`, `add_tag="t1"`, `add_tag="t2"`, `show_in_ui="false"`, "Not found, skipping 1 ID"} {
		if !strings.Contains(errOut, s) {
			t.Errorf("stderr missing %q:\n%s", s, errOut)
		}
	}
	if n := len(rec.Requests(alertsUpdatePath)); n != 0 {
		t.Errorf("update requests = %d, want none with --dry-run", n)
	}
}

// TestUpdate_DryRunNeedsNoYes checks that a dry run from stdin, where no
// prompt is possible, still runs: it changes nothing, so it asks nothing.
func TestUpdate_DryRunNeedsNoYes(t *testing.T) {
	t.Parallel()
	env, rec := newUpdateEnv(t, updateAPI{known: map[string]string{"a": "new", "b": "new"}})
	env.Factory.IOStreams.In = io.NopCloser(strings.NewReader("a\nb\n"))

	out, _, err := env.Run(NewAlertsCmd(env.Factory), "update", "-", "--status", "closed", "--dry-run", "--output", "json")
	if err != nil {
		t.Fatalf("update - --dry-run error = %v", err)
	}
	if got := decodeResults(t, out); len(got) != 2 || got[0].Result != resultDryRun || got[1].Result != resultDryRun {
		t.Errorf("results = %+v, want both alerts as dry run", got)
	}
	if n := len(rec.Requests(alertsUpdatePath)); n != 0 {
		t.Errorf("update requests = %d, want none", n)
	}
}

func TestUpdate_StdinWithYes(t *testing.T) {
	t.Parallel()
	env, rec := newUpdateEnv(t, updateAPI{known: map[string]string{"a": "new", "b": "new"}})
	env.Factory.IOStreams.In = io.NopCloser(strings.NewReader("a\nb\n"))

	_, errOut, err := env.Run(NewAlertsCmd(env.Factory), "update", "-", "--status", "closed", "--yes")
	if err != nil {
		t.Fatalf("update - --yes error = %v\nstderr: %s", err, errOut)
	}
	reqs := rec.Requests(alertsUpdatePath)
	if len(reqs) != 1 || !strings.Contains(reqs[0].Body, `"composite_ids":["a","b"]`) {
		t.Errorf("update requests = %+v, want one with a and b", reqs)
	}
}

func TestUpdate_NoneFound(t *testing.T) {
	t.Parallel()
	env, rec := newUpdateEnv(t, updateAPI{})

	out, _, err := env.Run(NewAlertsCmd(env.Factory), "update", "x", "--status", "closed", "--yes", "--output", "json")
	if err == nil || !strings.Contains(err.Error(), "none of the 1 IDs matched an alert") {
		t.Fatalf("error = %v, want none matched", err)
	}
	if got := decodeResults(t, out); len(got) != 1 || got[0].Result != resultNotFound {
		t.Errorf("results = %+v, want x not found", got)
	}
	if n := len(rec.Requests(alertsUpdatePath)); n != 0 {
		t.Errorf("update requests = %d, want none", n)
	}
}

// TestUpdate_ReportsEachBatch checks a run whose second batch fails: the
// first batch is updated, the second failed, the third not attempted, and
// the command exits non-zero with the counts.
func TestUpdate_ReportsEachBatch(t *testing.T) {
	t.Parallel()
	n := 2*alerts.MaxIDsPerRequest + 5
	known := make(map[string]string, n)
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("id-%04d", i)
		known[ids[i]] = "new"
	}
	failID := ids[alerts.MaxIDsPerRequest+1]
	env, rec := newUpdateEnv(t, updateAPI{known: known, failID: failID})
	env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(strings.Join(ids, "\n")))

	out, _, err := env.Run(NewAlertsCmd(env.Factory), "update", "-", "--status", "closed", "--yes", "--output", "json")
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("%d of %d alerts updated", alerts.MaxIDsPerRequest, n)) {
		t.Fatalf("error = %v, want the updated count", err)
	}
	counts := map[string]int{}
	for _, r := range decodeResults(t, out) {
		counts[r.Result]++
	}
	want := map[string]int{resultUpdated: alerts.MaxIDsPerRequest, resultFailed: alerts.MaxIDsPerRequest, resultNotAttempted: 5}
	if fmt.Sprint(counts) != fmt.Sprint(want) {
		t.Errorf("result counts = %v, want %v", counts, want)
	}
	if got := len(rec.Requests(alertsUpdatePath)); got != 2 {
		t.Errorf("update requests = %d, want 2: the run stops at the failed batch", got)
	}
}

func TestUpdate_FirstBatchFailureReturnsAPIError(t *testing.T) {
	t.Parallel()
	env, _ := newUpdateEnv(t, updateAPI{known: map[string]string{"a": "new"}, failID: "a"})

	out, _, err := env.Run(NewAlertsCmd(env.Factory), "update", "a", "--status", "closed", "--yes")
	if err == nil || !strings.Contains(err.Error(), "UpdateV3") {
		t.Fatalf("error = %v, want the API error", err)
	}
	if out != "" {
		t.Errorf("stdout = %q, want nothing when no alert changed", out)
	}
}

func TestUpdateBatches(t *testing.T) {
	t.Parallel()
	alert := func(id string) *models.DetectsAlert { return &models.DetectsAlert{CompositeID: &id} }
	targets := []*models.DetectsAlert{alert("a"), alert("b")}
	results, err := updateBatches(targets, func([]string) error { return errors.New("boom\nmore detail") })
	if err == nil || len(results) != 2 || results[0].Result != resultFailed || results[0].Error != "boom" {
		t.Errorf("updateBatches() = %+v, %v; want both failed with the first error line", results, err)
	}
}

func TestDedupe(t *testing.T) {
	t.Parallel()
	if got := dedupe([]string{"b", "a", "b", "c", "a"}); !slices.Equal(got, []string{"b", "a", "c"}) {
		t.Errorf("dedupe() = %v, want [b a c]", got)
	}
}

// TestUpdate_PromptOnTerminal drives the prompt through a faked terminal: a
// single alert asks too, "n" changes nothing, and "y" sends the update.
func TestUpdate_PromptOnTerminal(t *testing.T) {
	t.Parallel()
	for answer, wantUpdates := range map[string]int{"n\n": 0, "y\n": 1} {
		env, rec := newUpdateEnv(t, updateAPI{known: map[string]string{"a": "new"}})
		env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(answer))
		env.Factory.IOStreams.SetForcePrompt(true)

		_, errOut, err := env.Run(NewAlertsCmd(env.Factory), "update", "a", "--status", "closed")
		if wantUpdates == 0 && !errors.Is(err, errUpdateAborted) {
			t.Errorf("answer %q: error = %v, want errUpdateAborted", answer, err)
		}
		if wantUpdates == 1 && err != nil {
			t.Errorf("answer %q: error = %v", answer, err)
		}
		if !strings.Contains(errOut, "Update 1 alert? [y/N]: ") {
			t.Errorf("answer %q: stderr = %q, want the prompt", answer, errOut)
		}
		if got := len(rec.Requests(alertsUpdatePath)); got != wantUpdates {
			t.Errorf("answer %q: update requests = %d, want %d", answer, got, wantUpdates)
		}
	}
}

func TestUpdate_ScriptWithoutYesIsRefusedFirst(t *testing.T) {
	t.Parallel()
	env, rec := newUpdateEnv(t, updateAPI{known: map[string]string{"a": "new"}})

	_, _, err := env.Run(NewAlertsCmd(env.Factory), "update", "a", "--status", "closed")
	if err == nil || !strings.Contains(err.Error(), "refusing to update 1 alert") || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("error = %v, want a refusal that names --yes", err)
	}
	if got := rec.Requests(""); len(got) != 0 {
		t.Errorf("requests = %d, want none before the refusal", len(got))
	}
}
