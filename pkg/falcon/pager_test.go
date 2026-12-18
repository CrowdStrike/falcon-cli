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

package falcon

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crowdstrike/gofalcon/falcon/models"
)

var errBoom = errors.New("boom")

// fakeOffsetAPI serves n numbered items in pages. pageCap emulates APIs that
// silently cap the page size; reportTotal controls whether the total is sent.
type fakeOffsetAPI struct {
	n           int64
	pageCap     int64
	reportTotal bool
	failAt      int64 // offset that fails; -1 for none

	calls []int64 // PageOffset fetches pages one at a time
}

func (f *fakeOffsetAPI) fetch(_ context.Context, offset, limit int64) ([]int64, int64, error) {
	f.calls = append(f.calls, offset)
	if offset == f.failAt {
		return nil, 0, errBoom
	}
	if f.pageCap > 0 && (limit <= 0 || limit > f.pageCap) {
		limit = f.pageCap
	}
	var items []int64
	for i := offset; i < f.n && i < offset+limit; i++ {
		items = append(items, i)
	}
	var total int64
	if f.reportTotal {
		total = f.n
	}
	return items, total, nil
}

func seq(from, to int64) []int64 {
	var s []int64
	for i := from; i < to; i++ {
		s = append(s, i)
	}
	return s
}

func TestPageOffset(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		api       fakeOffsetAPI
		req       PageRequest
		want      []int64
		wantCalls []int64
		wantErr   error
	}{
		{
			name:      "single page without all",
			api:       fakeOffsetAPI{n: 25, reportTotal: true, failAt: -1},
			req:       PageRequest{Offset: 5, Limit: 10},
			want:      seq(5, 15),
			wantCalls: []int64{5},
		},
		{
			name:      "multi page with total",
			api:       fakeOffsetAPI{n: 25, reportTotal: true, failAt: -1},
			req:       PageRequest{Limit: 10, All: true},
			want:      seq(0, 25),
			wantCalls: []int64{0, 10, 20},
		},
		{
			name:      "multi page without total stops on short page",
			api:       fakeOffsetAPI{n: 25, failAt: -1},
			req:       PageRequest{Limit: 10, All: true},
			want:      seq(0, 25),
			wantCalls: []int64{0, 10, 20},
		},
		{
			name:      "exact multiple with total needs no extra request",
			api:       fakeOffsetAPI{n: 30, reportTotal: true, failAt: -1},
			req:       PageRequest{Limit: 10, All: true},
			want:      seq(0, 30),
			wantCalls: []int64{0, 10, 20},
		},
		{
			name:      "exact multiple without total ends on empty page",
			api:       fakeOffsetAPI{n: 30, failAt: -1},
			req:       PageRequest{Limit: 10, All: true},
			want:      seq(0, 30),
			wantCalls: []int64{0, 10, 20, 30},
		},
		{
			name:      "empty result",
			api:       fakeOffsetAPI{n: 0, reportTotal: true, failAt: -1},
			req:       PageRequest{Limit: 10, All: true},
			want:      []int64{},
			wantCalls: []int64{0},
		},
		{
			name:      "unset limit uses max limit",
			api:       fakeOffsetAPI{n: 12, reportTotal: true, failAt: -1},
			req:       PageRequest{Limit: 0, MaxLimit: 5, All: true},
			want:      seq(0, 12),
			wantCalls: []int64{0, 5, 10},
		},
		{
			name:      "limit above max limit is clamped",
			api:       fakeOffsetAPI{n: 12, reportTotal: true, failAt: -1},
			req:       PageRequest{Limit: 500, MaxLimit: 5, All: true},
			want:      seq(0, 12),
			wantCalls: []int64{0, 5, 10},
		},
		{
			name:      "silent server cap does not end paging early when total is known",
			api:       fakeOffsetAPI{n: 12, pageCap: 4, reportTotal: true, failAt: -1},
			req:       PageRequest{Limit: 10, All: true},
			want:      seq(0, 12),
			wantCalls: []int64{0, 4, 8},
		},
		{
			name:      "starts from offset with all",
			api:       fakeOffsetAPI{n: 25, reportTotal: true, failAt: -1},
			req:       PageRequest{Offset: 15, Limit: 10, All: true},
			want:      seq(15, 25),
			wantCalls: []int64{15},
		},
		{
			name:      "max offset truncates and reports it",
			api:       fakeOffsetAPI{n: 50, reportTotal: true, failAt: -1},
			req:       PageRequest{Limit: 10, All: true, MaxOffset: 25},
			want:      seq(0, 25),
			wantCalls: []int64{0, 10, 20},
			wantErr:   ErrMaxOffset,
		},
		{
			name:      "max offset equal to total is not truncation",
			api:       fakeOffsetAPI{n: 30, reportTotal: true, failAt: -1},
			req:       PageRequest{Limit: 10, All: true, MaxOffset: 30},
			want:      seq(0, 30),
			wantCalls: []int64{0, 10, 20},
		},
		{
			name:      "max offset above total",
			api:       fakeOffsetAPI{n: 12, reportTotal: true, failAt: -1},
			req:       PageRequest{Limit: 10, All: true, MaxOffset: 100},
			want:      seq(0, 12),
			wantCalls: []int64{0, 10},
		},
		{
			name:      "max results stops and reports it",
			api:       fakeOffsetAPI{n: 50, reportTotal: true, failAt: -1},
			req:       PageRequest{Limit: 10, All: true, MaxResults: 15},
			want:      seq(0, 15),
			wantCalls: []int64{0, 10},
			wantErr:   ErrMaxResults,
		},
		{
			name:      "max results below max offset wins",
			api:       fakeOffsetAPI{n: 50, reportTotal: true, failAt: -1},
			req:       PageRequest{Limit: 10, All: true, MaxOffset: 30, MaxResults: 20},
			want:      seq(0, 20),
			wantCalls: []int64{0, 10},
			wantErr:   ErrMaxResults,
		},
		{
			name:      "max offset below max results wins",
			api:       fakeOffsetAPI{n: 50, reportTotal: true, failAt: -1},
			req:       PageRequest{Limit: 10, All: true, MaxOffset: 20, MaxResults: 40},
			want:      seq(0, 20),
			wantCalls: []int64{0, 10},
			wantErr:   ErrMaxOffset,
		},
		{
			name:      "max results equal to total is not a stop",
			api:       fakeOffsetAPI{n: 20, reportTotal: true, failAt: -1},
			req:       PageRequest{Limit: 10, All: true, MaxResults: 20},
			want:      seq(0, 20),
			wantCalls: []int64{0, 10},
		},
		{
			name:      "error mid way stops paging",
			api:       fakeOffsetAPI{n: 50, reportTotal: true, failAt: 20},
			req:       PageRequest{Limit: 10, All: true},
			wantCalls: []int64{0, 10, 20},
			wantErr:   errBoom,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := tt.api
			got, err := PageOffset(context.Background(), tt.req, api.fetch)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr != nil && !errors.Is(tt.wantErr, ErrMaxOffset) && !errors.Is(tt.wantErr, ErrMaxResults) && got != nil {
				t.Errorf("got %v on error, want nil", got)
			}
			if tt.wantErr == nil && tt.req.All && got == nil {
				t.Error("got nil slice, want non-nil so JSON renders []")
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("items = %v, want %v", got, tt.want)
			}
			if !slices.Equal(api.calls, tt.wantCalls) {
				t.Errorf("offsets requested = %v, want %v", api.calls, tt.wantCalls)
			}
		})
	}
}

func TestPageOffset_CancelledContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	_, err := PageOffset(ctx, PageRequest{Limit: 1, All: true}, func(_ context.Context, offset, _ int64) ([]int64, int64, error) {
		calls++
		cancel()
		return []int64{offset}, 100, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if calls != 1 {
		t.Errorf("calls = %d, want 1", calls)
	}
}

func TestPageToken(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		pages      [][]string // page i is served for token "t<i>"; page 0 for ""
		failAt     int        // page index that fails; -1 for none
		lastHasTok bool       // last page still returns a next token
		want       []string
		wantTokens []string
		wantErr    error
	}{
		{
			name:       "multi page",
			pages:      [][]string{{"a", "b"}, {"c", "d"}, {"e"}},
			failAt:     -1,
			want:       []string{"a", "b", "c", "d", "e"},
			wantTokens: []string{"", "t1", "t2"},
		},
		{
			name:       "single page",
			pages:      [][]string{{"a"}},
			failAt:     -1,
			want:       []string{"a"},
			wantTokens: []string{""},
		},
		{
			name:       "empty",
			pages:      [][]string{{}},
			failAt:     -1,
			want:       []string{},
			wantTokens: []string{""},
		},
		{
			name:       "exact multiple ends on empty page with a token",
			pages:      [][]string{{"a", "b"}, {"c", "d"}, {}},
			failAt:     -1,
			lastHasTok: true,
			want:       []string{"a", "b", "c", "d"},
			wantTokens: []string{"", "t1", "t2"},
		},
		{
			name:       "error mid way stops paging",
			pages:      [][]string{{"a", "b"}, {"c", "d"}, {"e"}},
			failAt:     1,
			wantTokens: []string{"", "t1"},
			wantErr:    errBoom,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var tokens []string
			fetch := func(_ context.Context, token string, limit int64) ([]string, string, error) {
				if limit != 2 {
					t.Errorf("limit = %d, want 2", limit)
				}
				tokens = append(tokens, token)
				i := 0
				if token != "" {
					i, _ = strconv.Atoi(token[1:])
				}
				if i == tt.failAt {
					return nil, "", errBoom
				}
				next := ""
				if i+1 < len(tt.pages) || tt.lastHasTok {
					next = fmt.Sprintf("t%d", i+1)
				}
				return tt.pages[i], next, nil
			}
			got, err := PageToken(context.Background(), 2, fetch)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if (got == nil) != (tt.wantErr != nil) {
				t.Errorf("got nil = %v, want nil only on error", got == nil)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("items = %v, want %v", got, tt.want)
			}
			if !slices.Equal(tokens, tt.wantTokens) {
				t.Errorf("tokens = %q, want %q", tokens, tt.wantTokens)
			}
		})
	}
}

func ids(n int) []string {
	s := make([]string, n)
	for i := range s {
		s[i] = fmt.Sprintf("id-%03d", i)
	}
	return s
}

func TestFetchBatched(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		ids         []string
		opts        BatchOptions
		wantBatches int
		wantErr     bool
	}{
		{name: "empty", ids: nil, opts: BatchOptions{Size: 10}, wantBatches: 0},
		{name: "single batch", ids: ids(7), opts: BatchOptions{Size: 10}, wantBatches: 1},
		{name: "exact multiple", ids: ids(30), opts: BatchOptions{Size: 10}, wantBatches: 3},
		{name: "remainder batch", ids: ids(31), opts: BatchOptions{Size: 10, Concurrency: 2}, wantBatches: 4},
		{name: "batch size one", ids: ids(5), opts: BatchOptions{Size: 1, Concurrency: 5}, wantBatches: 5},
		{name: "invalid size", ids: ids(5), opts: BatchOptions{Size: 0}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var batches atomic.Int32
			// Later batches finish first, so the result order only holds if
			// FetchBatched reassembles batches by position.
			fetch := func(_ context.Context, batch []string) ([]string, error) {
				n := batches.Add(1)
				time.Sleep(time.Duration(10-min(n, 10)) * time.Millisecond)
				if len(batch) > tt.opts.Size {
					t.Errorf("batch of %d exceeds size %d", len(batch), tt.opts.Size)
				}
				return slices.Clone(batch), nil
			}
			got, err := FetchBatched(context.Background(), tt.ids, tt.opts, fetch)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if got == nil {
				t.Error("got nil slice, want non-nil so JSON renders []")
			}
			if !slices.Equal(got, tt.ids) {
				t.Errorf("order not preserved:\n got %v\nwant %v", got, tt.ids)
			}
			if int(batches.Load()) != tt.wantBatches {
				t.Errorf("batches = %d, want %d", batches.Load(), tt.wantBatches)
			}
		})
	}
}

func TestFetchBatched_ConcurrencyLimit(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		concurrency int
		wantMax     int32
	}{
		{name: "limit 1 serialises", concurrency: 1, wantMax: 1},
		{name: "limit 3", concurrency: 3, wantMax: 3},
		{name: "default", concurrency: 0, wantMax: DefaultBatchConcurrency},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var inFlight, peak atomic.Int32
			// Hold every request until enough are running to reach the limit,
			// so the peak is the limit rather than a timing accident.
			release := make(chan struct{})
			var once sync.Once
			fetch := func(ctx context.Context, batch []string) ([]string, error) {
				n := inFlight.Add(1)
				defer inFlight.Add(-1)
				for {
					p := peak.Load()
					if n <= p || peak.CompareAndSwap(p, n) {
						break
					}
				}
				if n >= tt.wantMax {
					once.Do(func() { close(release) })
				}
				select {
				case <-release:
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(2 * time.Second):
					return nil, errors.New("limit never reached")
				}
				return batch, nil
			}
			_, err := FetchBatched(context.Background(), ids(20), BatchOptions{Size: 1, Concurrency: tt.concurrency}, fetch)
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if got := peak.Load(); got != tt.wantMax {
				t.Errorf("peak in flight = %d, want %d", got, tt.wantMax)
			}
		})
	}
}

func TestFetchBatched_ErrorCancelsRest(t *testing.T) {
	t.Parallel()
	var started atomic.Int32
	var cancelled atomic.Int32
	fetch := func(ctx context.Context, batch []string) ([]string, error) {
		started.Add(1)
		if batch[0] == "id-000" {
			return nil, errBoom
		}
		select {
		case <-ctx.Done():
			cancelled.Add(1)
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
			return batch, nil
		}
	}
	got, err := FetchBatched(context.Background(), ids(100), BatchOptions{Size: 1, Concurrency: 3}, fetch)
	if !errors.Is(err, errBoom) {
		t.Fatalf("err = %v, want %v", err, errBoom)
	}
	if got != nil {
		t.Errorf("got %v on error, want nil", got)
	}
	// The failing batch plus at most the two already running ones.
	if n := started.Load(); n > 3 {
		t.Errorf("started %d batches after the first error, want at most 3", n)
	}
	if n := cancelled.Load(); n != started.Load()-1 {
		t.Errorf("cancelled = %d, want %d (every in-flight batch but the failing one)", n, started.Load()-1)
	}
}

func TestFetchBatched_CancelledParent(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var calls atomic.Int32
	_, err := FetchBatched(ctx, ids(10), BatchOptions{Size: 2}, func(_ context.Context, batch []string) ([]string, error) {
		calls.Add(1)
		return batch, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if calls.Load() != 0 {
		t.Errorf("calls = %d, want 0", calls.Load())
	}
}

func TestClampLimit(t *testing.T) {
	t.Parallel()
	tests := []struct {
		limit, max, want int64
	}{
		{limit: 0, max: 100, want: 100},
		{limit: 50, max: 100, want: 50},
		{limit: 100, max: 100, want: 100},
		{limit: 500, max: 100, want: 100},
		{limit: -1, max: 100, want: 100},
		{limit: 50, max: 0, want: 50},
	}
	for _, tt := range tests {
		if got := ClampLimit(tt.limit, tt.max); got != tt.want {
			t.Errorf("ClampLimit(%d, %d) = %d, want %d", tt.limit, tt.max, got, tt.want)
		}
	}
}

func TestMetaTotal(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		meta *models.MsaMetaInfo
		want int64
	}{
		{name: "nil meta", meta: nil, want: 0},
		{name: "nil pagination", meta: &models.MsaMetaInfo{}, want: 0},
		{name: "nil total", meta: &models.MsaMetaInfo{Pagination: &models.MsaPaging{}}, want: 0},
		{name: "total", meta: &models.MsaMetaInfo{Pagination: &models.MsaPaging{Total: Ptr(int64(42))}}, want: 42},
	}
	for _, tt := range tests {
		if got := MetaTotal(tt.meta); got != tt.want {
			t.Errorf("%s: MetaTotal = %d, want %d", tt.name, got, tt.want)
		}
	}
}
