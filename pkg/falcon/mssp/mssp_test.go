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

package mssp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/falcontest"
)

const (
	queryChildrenPath    = "/mssp/queries/children/v1"
	childrenEntitiesPath = "/mssp/entities/children/GET/v2"
)

// fakeChildren is a fake Flight Control API holding n child CIDs. It pages
// QueryChildren by offset and limit, answers GetChildrenV2 for the IDs it is
// sent, and records what it received. Like the live API, GetChildrenV2
// answers 200 when every ID is a child, 207 when some are, and 404 when none
// are, with one "cid, <id>, was not found" error per unknown ID.
type fakeChildren struct {
	t         *testing.T
	ids       []string
	forbidden bool
	// reverse answers each GetChildrenV2 batch in reverse order.
	reverse bool
	// plain404 answers GetChildrenV2 with a 404 that names no CID, as a
	// wrong path or a missing feature would.
	plain404 bool

	mu      sync.Mutex
	offsets []string
	batches [][]string
}

func newFakeChildren(t *testing.T, n int) *fakeChildren {
	f := &fakeChildren{t: t}
	for i := range n {
		f.ids = append(f.ids, fmt.Sprintf("%032x", i+1))
	}
	return f
}

func (f *fakeChildren) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.forbidden {
		falcontest.WriteJSON(f.t, w, http.StatusForbidden, map[string]any{"errors": []map[string]any{{"code": 403, "message": "access denied"}}})
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == queryChildrenPath:
		q := r.URL.Query()
		f.offsets = append(f.offsets, q.Get("offset"))
		offset, _ := strconv.Atoi(q.Get("offset"))
		limit, _ := strconv.Atoi(q.Get("limit"))
		end := min(offset+limit, len(f.ids))
		page := []string{}
		if offset < end {
			page = f.ids[offset:end]
		}
		falcontest.WriteJSON(f.t, w, http.StatusOK, map[string]any{
			"meta":      map[string]any{"pagination": map[string]any{"offset": offset, "limit": limit, "total": len(f.ids)}},
			"resources": page,
		})
	case r.Method == http.MethodPost && r.URL.Path == childrenEntitiesPath:
		var body struct {
			IDs []string `json:"ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			f.t.Errorf("decode GetChildrenV2 body: %v", err)
		}
		f.batches = append(f.batches, body.IDs)
		if f.plain404 {
			falcontest.WriteJSON(f.t, w, http.StatusNotFound, map[string]any{"errors": []map[string]any{{"code": 404, "message": "Not Found"}}, "resources": []any{}})
			return
		}
		resources := []map[string]any{}
		errs := []map[string]any{}
		for _, id := range body.IDs {
			if slices.Contains(f.ids, id) {
				resources = append(resources, map[string]any{"child_cid": id, "name": "child " + id[28:], "checksum": "4f"})
			} else {
				errs = append(errs, map[string]any{"code": 404, "id": id, "message": "cid, " + id + ", was not found"})
			}
		}
		if f.reverse {
			slices.Reverse(resources)
		}
		status := http.StatusOK
		switch {
		case len(resources) == 0 && len(errs) > 0:
			status = http.StatusNotFound
		case len(errs) > 0:
			status = http.StatusMultiStatus
		}
		falcontest.WriteJSON(f.t, w, status, map[string]any{"resources": resources, "errors": errs, "meta": map[string]any{}})
	default:
		falcontest.WriteJSON(f.t, w, http.StatusNotFound, map[string]any{"errors": []map[string]any{{"code": 404, "message": "not found"}}})
	}
}

func TestListChildren(t *testing.T) {
	t.Parallel()

	t.Run("limit is the number of children, and the walk stops there", func(t *testing.T) {
		t.Parallel()
		fake := newFakeChildren(t, 250)
		c := falcontest.NewClient(t, fake)

		got, total, err := ListChildren(t.Context(), c, ListParams{Limit: 130}, nil)
		if err != nil {
			t.Fatalf("ListChildren() error = %v", err)
		}
		if len(got) != 130 || total != 250 {
			t.Errorf("ListChildren() = %d children of %d, want 130 of 250", len(got), total)
		}
		if want := []string{"0", "100"}; !slices.Equal(fake.offsets, want) {
			t.Errorf("QueryChildren offsets = %v, want %v", fake.offsets, want)
		}
	})

	t.Run("keeps the QueryChildren order when GetChildrenV2 reorders a batch", func(t *testing.T) {
		t.Parallel()
		fake := newFakeChildren(t, 150)
		fake.reverse = true
		c := falcontest.NewClient(t, fake)

		got, _, err := ListChildren(t.Context(), c, ListParams{All: true}, nil)
		if err != nil {
			t.Fatalf("ListChildren() error = %v", err)
		}
		var cids []string
		for _, ch := range got {
			cids = append(cids, *ch.ChildCid)
		}
		if !slices.Equal(cids, fake.ids) {
			t.Errorf("children are not in QueryChildren order: first %v", cids[:3])
		}
	})

	t.Run("pages through every child and describes them in batches of 100", func(t *testing.T) {
		t.Parallel()
		fake := newFakeChildren(t, 250)
		c := falcontest.NewClient(t, fake)

		got, total, err := ListChildren(t.Context(), c, ListParams{All: true}, nil)
		if err != nil {
			t.Fatalf("ListChildren() error = %v", err)
		}
		if total != 250 {
			t.Errorf("total = %d, want 250", total)
		}
		if len(got) != 250 {
			t.Fatalf("ListChildren() returned %d children, want 250", len(got))
		}
		var cids []string
		for _, ch := range got {
			cids = append(cids, *ch.ChildCid)
		}
		if !slices.Equal(cids, fake.ids) {
			t.Errorf("children are not in API order")
		}
		if want := []string{"0", "100", "200"}; !slices.Equal(fake.offsets, want) {
			t.Errorf("QueryChildren offsets = %v, want %v", fake.offsets, want)
		}
		var sizes []int
		for _, b := range fake.batches {
			sizes = append(sizes, len(b))
		}
		slices.Sort(sizes)
		if want := []int{50, 100, 100}; !slices.Equal(sizes, want) {
			t.Errorf("GetChildrenV2 batch sizes = %v, want %v", sizes, want)
		}
	})

	t.Run("no children returns an empty slice and no entities request", func(t *testing.T) {
		t.Parallel()
		fake := newFakeChildren(t, 0)
		c := falcontest.NewClient(t, fake)

		got, _, err := ListChildren(t.Context(), c, ListParams{All: true}, nil)
		if err != nil {
			t.Fatalf("ListChildren() error = %v", err)
		}
		if got == nil || len(got) != 0 {
			t.Errorf("ListChildren() = %v, want an empty non-nil slice", got)
		}
		if len(fake.batches) != 0 {
			t.Errorf("GetChildrenV2 called %d times, want 0", len(fake.batches))
		}
	})

	t.Run("403 names the Flight Control scope", func(t *testing.T) {
		t.Parallel()
		fake := newFakeChildren(t, 1)
		fake.forbidden = true
		c := falcontest.NewClient(t, fake)

		_, _, err := ListChildren(t.Context(), c, ListParams{All: true}, nil)
		if err == nil || !strings.Contains(err.Error(), "Required scope: Flight Control: Read") {
			t.Errorf("ListChildren() error = %v, want the Flight Control scope", err)
		}
	})
}

func TestGetChildren(t *testing.T) {
	t.Parallel()

	unknown := strings.Repeat("e", 32)

	t.Run("all known (200) returns every child", func(t *testing.T) {
		t.Parallel()
		fake := newFakeChildren(t, 2)
		c := falcontest.NewClient(t, fake)

		got, err := GetChildren(t.Context(), c, fake.ids)
		if err != nil {
			t.Fatalf("GetChildren() error = %v", err)
		}
		if len(got) != 2 {
			t.Errorf("GetChildren() returned %d children, want 2", len(got))
		}
		if len(fake.offsets) != 0 {
			t.Errorf("QueryChildren called %d times, want 0", len(fake.offsets))
		}
	})

	t.Run("some unknown (207) returns the known CIDs", func(t *testing.T) {
		t.Parallel()
		fake := newFakeChildren(t, 2)
		c := falcontest.NewClient(t, fake)

		got, err := GetChildren(t.Context(), c, []string{fake.ids[1], unknown})
		if err != nil {
			t.Fatalf("GetChildren() error = %v", err)
		}
		if len(got) != 1 || *got[0].ChildCid != fake.ids[1] {
			t.Errorf("GetChildren() = %v, want only %s", got, fake.ids[1])
		}
	})

	// gofalcon has no reader for this 404 (crowdstrike/gofalcon#801), so
	// GetChildren decodes it and treats it as a batch with no child.
	t.Run("all unknown (404) returns no children and no error", func(t *testing.T) {
		t.Parallel()
		fake := newFakeChildren(t, 1)
		c := falcontest.NewClient(t, fake)

		got, err := GetChildren(t.Context(), c, []string{unknown, strings.Repeat("d", 32)})
		if err != nil {
			t.Fatalf("GetChildren() error = %v", err)
		}
		if got == nil || len(got) != 0 {
			t.Errorf("GetChildren() = %v, want an empty non-nil slice", got)
		}
	})

	t.Run("one all-unknown batch of many keeps the other batches", func(t *testing.T) {
		t.Parallel()
		fake := newFakeChildren(t, 150)
		c := falcontest.NewClient(t, fake)

		// Batch 1 is 100 known CIDs, batch 2 is 100 unknown ones (a 404),
		// and batch 3 is the other 50 known CIDs.
		ids := slices.Clone(fake.ids[:100])
		for i := range 100 {
			ids = append(ids, fmt.Sprintf("%032x", 0xe000+i))
		}
		ids = append(ids, fake.ids[100:]...)

		got, err := GetChildren(t.Context(), c, ids)
		if err != nil {
			t.Fatalf("GetChildren() error = %v", err)
		}
		var cids []string
		for _, ch := range got {
			cids = append(cids, *ch.ChildCid)
		}
		if !slices.Equal(cids, fake.ids) {
			t.Errorf("GetChildren() returned %d children, want the 150 known ones in order", len(cids))
		}
		if len(fake.batches) != 3 {
			t.Errorf("GetChildrenV2 requests = %d, want 3", len(fake.batches))
		}
	})

	t.Run("a 404 that names no requested CID stays an error", func(t *testing.T) {
		t.Parallel()
		fake := newFakeChildren(t, 1)
		fake.plain404 = true
		c := falcontest.NewClient(t, fake)

		_, err := GetChildren(t.Context(), c, fake.ids)
		if err == nil || !strings.Contains(err.Error(), "GetChildrenV2: resource not found (HTTP 404)") {
			t.Errorf("GetChildren() error = %v, want the HTTP 404", err)
		}
	})

	t.Run("403 names the Flight Control scope", func(t *testing.T) {
		t.Parallel()
		fake := newFakeChildren(t, 1)
		fake.forbidden = true
		c := falcontest.NewClient(t, fake)

		_, err := GetChildren(t.Context(), c, fake.ids)
		if err == nil || !strings.Contains(err.Error(), "Required scope: Flight Control: Read") {
			t.Errorf("GetChildren() error = %v, want the Flight Control scope", err)
		}
	})
}
