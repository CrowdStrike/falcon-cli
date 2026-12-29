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

package compliance_test

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/compliance"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

// knownIDs is a posture endpoint that, like the API, answers the whole
// request with HTTP 404 when any ID is not in known. It records the IDs of
// each request.
type knownIDs struct {
	known []string
	mu    sync.Mutex
	calls [][]string
}

func (k *knownIDs) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ids := r.URL.Query()["ids"]
		k.mu.Lock()
		k.calls = append(k.calls, ids)
		k.mu.Unlock()
		res := []map[string]any{}
		for _, id := range ids {
			if !slices.Contains(k.known, id) {
				falcontest.WriteJSON(t, w, http.StatusNotFound, map[string]any{"errors": []map[string]any{{"code": 404, "message": "not found"}}})
				return
			}
			res = append(res, map[string]any{"id": id, "name": id})
		}
		falcontest.WriteJSON(t, w, http.StatusOK, map[string]any{"resources": res})
	})
}

// TestPostures_GetRetriesEachIDOn404 checks that a get by ID that gets a 404
// for its batch asks for each ID alone, returns what it finds and leaves out
// the IDs that get a 404, and that a 404 for every ID is the feature hint.
func TestPostures_GetRetriesEachIDOn404(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		known     []string
		ids       []string
		want      []string
		wantCalls int
		wantErr   bool
	}{
		{name: "one unknown", known: []string{"a", "c"}, ids: []string{"a", "b", "c"}, want: []string{"a", "c"}, wantCalls: 4},
		{name: "all known", known: []string{"a", "b"}, ids: []string{"a", "b"}, want: []string{"a", "b"}, wantCalls: 1},
		{name: "all unknown", ids: []string{"a", "b"}, wantCalls: 3, wantErr: true},
		{name: "one unknown ID alone", ids: []string{"a"}, wantCalls: 1, wantErr: true},
	}
	type fetch func(*knownIDs, *testing.T, []string) ([]string, error)
	endpoints := map[string]fetch{
		"frameworks": func(k *knownIDs, t *testing.T, ids []string) ([]string, error) {
			got, _, err := compliance.FrameworkPostures(t.Context(), falcontest.NewClient(t, k.handler(t)), compliance.PosturesParams{IDs: ids}, nil)
			var names []string
			for _, s := range got {
				names = append(names, falcon.Deref(s.ID))
			}
			return names, err
		},
		"rules": func(k *knownIDs, t *testing.T, ids []string) ([]string, error) {
			got, _, err := compliance.RulePostures(t.Context(), falcontest.NewClient(t, k.handler(t)), compliance.PosturesParams{IDs: ids}, nil)
			var names []string
			for _, s := range got {
				names = append(names, falcon.Deref(s.ID))
			}
			return names, err
		},
	}
	for name, get := range endpoints {
		for _, tt := range tests {
			t.Run(name+" "+tt.name, func(t *testing.T) {
				t.Parallel()
				k := &knownIDs{known: tt.known}
				got, err := get(k, t, tt.ids)
				if tt.wantErr {
					if err == nil || !strings.Contains(err.Error(), falcon.PostureNotFound) {
						t.Errorf("error = %v, want the posture 404 hint", err)
					}
				} else if err != nil || !slices.Equal(got, tt.want) {
					t.Errorf("got %v, %v; want %v", got, err, tt.want)
				}
				if len(k.calls) != tt.wantCalls {
					t.Errorf("calls = %v, want %d", k.calls, tt.wantCalls)
				}
			})
		}
	}
}
