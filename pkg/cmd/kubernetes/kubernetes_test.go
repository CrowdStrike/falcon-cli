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

package kubernetes

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

// pagedClusters serves the cluster combined endpoint with total clusters,
// paged by the request's offset and limit.
func pagedClusters(t *testing.T, total int) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		page := []map[string]any{}
		for i := offset; i < min(offset+limit, total); i++ {
			page = append(page, map[string]any{"cluster_id": fmt.Sprintf("c-%d", i)})
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{
			"resources": page,
			"meta":      map[string]any{"pagination": map[string]any{"total": total}},
		})
	})
}

func TestClusters_AllPastTheOffsetCapFailsAfterPrinting(t *testing.T) {
	t.Parallel()
	env := cmdtest.NewEnv(t, pagedClusters(t, 12000))

	out, errOut, err := env.Run(NewKubernetesCmd(env.Factory), "clusters", "--all", "--output", "json")
	if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "(10000) and more clusters match") {
		t.Fatalf("clusters error = %v, want ErrIncomplete at the 10000 cap", err)
	}
	var got []map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("stdout is not a JSON array: %v", err)
	}
	if len(got) != 10000 {
		t.Errorf("printed %d clusters, want the 10000 fetched", len(got))
	}
	if errOut != "" {
		t.Errorf("stderr = %q, want empty: the error reports the truncation", errOut)
	}
}

func TestClusters_AllWithinTheCapSucceeds(t *testing.T) {
	t.Parallel()
	env := cmdtest.NewEnv(t, pagedClusters(t, 10000))

	out, _, err := env.Run(NewKubernetesCmd(env.Factory), "clusters", "--all", "--output", "json")
	if err != nil {
		t.Fatalf("clusters error = %v, want nil: exactly 10000 matches is not truncation", err)
	}
	var got []map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil || len(got) != 10000 {
		t.Errorf("printed %d clusters (err %v), want 10000", len(got), err)
	}
}

func TestClusters_MaxResultsStopsWithoutError(t *testing.T) {
	t.Parallel()
	env := cmdtest.NewEnv(t, pagedClusters(t, 12000))

	out, _, err := env.Run(NewKubernetesCmd(env.Factory), "clusters", "--all", "--max-results", "250", "--output", "json")
	if err != nil {
		t.Fatalf("clusters error = %v, want nil: --max-results asked to stop", err)
	}
	var got []map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil || len(got) != 250 {
		t.Errorf("printed %d clusters (err %v), want 250", len(got), err)
	}
}

// TestListCommandsHaveMaxResults checks that every list command that can hit
// the 10000 cap offers --max-results, the way to stop sooner and succeed.
func TestListCommandsHaveMaxResults(t *testing.T) {
	t.Parallel()
	root := NewKubernetesCmd(cmdtest.NewEnv(t, http.NotFoundHandler()).Factory)
	for _, name := range []string{"clusters", "containers", "images", "detections"} {
		cmd, _, err := root.Find([]string{name})
		if err != nil {
			t.Fatalf("find %s: %v", name, err)
		}
		if cmd.Flags().Lookup("max-results") == nil {
			t.Errorf("kubernetes %s has no --max-results", name)
		}
	}
}
