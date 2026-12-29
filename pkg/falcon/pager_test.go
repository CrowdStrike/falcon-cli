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

func seq(from, to int64) []int64 {
	var s []int64
	for i := from; i < to; i++ {
		s = append(s, i)
	}
	return s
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

// walkAPI serves n numbered items, by offset or by token, with the total.
// With stickyToken it returns a next token even after the last item, as some
// APIs do, so only an empty page ends the walk. pageCap, when positive, is a
// page size the API applies without saying so.
type walkAPI struct {
	n           int64
	reportTotal bool
	stickyToken bool
	pageCap     int64
	failAt      int // number of the request that fails, from 1; 0 for none

	limits []int64
	starts []string
}

func (f *walkAPI) page(start, limit int64) ([]int64, int64, error) {
	f.limits = append(f.limits, limit)
	if len(f.limits) == f.failAt {
		return nil, 0, errBoom
	}
	if f.pageCap > 0 {
		limit = min(limit, f.pageCap)
	}
	items := seq(start, min(f.n, start+limit))
	var total int64
	if f.reportTotal {
		total = f.n
	}
	return items, total, nil
}

func (f *walkAPI) offset(_ context.Context, offset, limit int64) ([]int64, int64, error) {
	f.starts = append(f.starts, strconv.FormatInt(offset, 10))
	return f.page(offset, limit)
}

func (f *walkAPI) token(_ context.Context, token string, limit int64) ([]int64, string, int64, error) {
	f.starts = append(f.starts, token)
	var start int64
	if token != "" {
		start, _ = strconv.ParseInt(token[1:], 10, 64)
	}
	items, total, err := f.page(start, limit)
	next := ""
	if end := start + int64(len(items)); end < f.n || (f.stickyToken && len(items) > 0) {
		next = fmt.Sprintf("t%d", end)
	}
	return items, next, total, err
}

func TestWalkOffset(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		api        walkAPI
		req        WalkRequest
		wantItems  int64
		wantLimits []int64
		wantErr    error
	}{
		{name: "want over one page asks only for the rest", api: walkAPI{n: 50000, reportTotal: true}, req: WalkRequest{Want: 2500, MaxPage: 1000}, wantItems: 2500, wantLimits: []int64{1000, 1000, 500}},
		{name: "want under one page is one small request", api: walkAPI{n: 50000, reportTotal: true}, req: WalkRequest{Want: 5, MaxPage: 1000}, wantItems: 5, wantLimits: []int64{5}},
		{name: "want of zero walks every page", api: walkAPI{n: 2100, reportTotal: true}, req: WalkRequest{MaxPage: 1000}, wantItems: 2100, wantLimits: []int64{1000, 1000, 1000}},
		{name: "offset at the total needs no extra request", api: walkAPI{n: 2000, reportTotal: true}, req: WalkRequest{MaxPage: 1000}, wantItems: 2000, wantLimits: []int64{1000, 1000}},
		{name: "want over the total stops at the total", api: walkAPI{n: 1200, reportTotal: true}, req: WalkRequest{Want: 5000, MaxPage: 1000}, wantItems: 1200, wantLimits: []int64{1000, 1000}},
		{name: "empty page", api: walkAPI{n: 0, reportTotal: true}, req: WalkRequest{MaxPage: 1000}, wantItems: 0, wantLimits: []int64{1000}},
		{name: "silent page cap does not end the walk when the total is known", api: walkAPI{n: 1800, reportTotal: true, pageCap: 500}, req: WalkRequest{MaxPage: 1000}, wantItems: 1800, wantLimits: []int64{1000, 1000, 1000, 1000}},
		{name: "silent page cap with want asks for the rest", api: walkAPI{n: 50000, reportTotal: true, pageCap: 500}, req: WalkRequest{Want: 1200, MaxPage: 1000}, wantItems: 1200, wantLimits: []int64{1000, 700, 200}},
		{name: "no total ends on a short page", api: walkAPI{n: 1500}, req: WalkRequest{MaxPage: 1000}, wantItems: 1500, wantLimits: []int64{1000, 1000}},
		{name: "no total ends on an empty page", api: walkAPI{n: 2000}, req: WalkRequest{MaxPage: 1000}, wantItems: 2000, wantLimits: []int64{1000, 1000, 1000}},
		{name: "depth with no total stops the walk at the depth", api: walkAPI{n: 50000}, req: WalkRequest{MaxPage: 1000, MaxDepth: 2500}, wantItems: 2500, wantLimits: []int64{1000, 1000, 500}, wantErr: ErrMaxOffset},
		{name: "want over the depth with no total stops at the depth", api: walkAPI{n: 50000}, req: WalkRequest{Want: 4000, MaxPage: 1000, MaxDepth: 2500}, wantItems: 2500, wantLimits: []int64{1000, 1000, 500}, wantErr: ErrMaxOffset},
		{name: "total at the depth is not a stop", api: walkAPI{n: 2500, reportTotal: true}, req: WalkRequest{MaxPage: 1000, MaxDepth: 2500}, wantItems: 2500, wantLimits: []int64{1000, 1000, 500}},
		{name: "want over the depth, small total, is not a stop", api: walkAPI{n: 1500, reportTotal: true}, req: WalkRequest{Want: 4000, MaxPage: 1000, MaxDepth: 2500}, wantItems: 1500, wantLimits: []int64{1000, 1000}},
		{name: "want at the depth is not a stop", api: walkAPI{n: 50000, reportTotal: true}, req: WalkRequest{Want: 2500, MaxPage: 1000, MaxDepth: 2500}, wantItems: 2500, wantLimits: []int64{1000, 1000, 500}},
		{name: "total under the depth is not a stop", api: walkAPI{n: 1500, reportTotal: true}, req: WalkRequest{MaxPage: 1000, MaxDepth: 2500}, wantItems: 1500, wantLimits: []int64{1000, 1000}},
		{name: "api error", api: walkAPI{n: 50000, reportTotal: true, failAt: 2}, req: WalkRequest{MaxPage: 1000}, wantLimits: []int64{1000, 1000}, wantErr: errBoom},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := tt.api
			got, total, err := WalkOffset(context.Background(), tt.req, api.offset)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if errors.Is(tt.wantErr, errBoom) {
				if err != errBoom || got != nil { //nolint:errorlint // the API error must come back unwrapped
					t.Errorf("WalkOffset() = %v, %v; want nil and the API error unwrapped", got, err)
				}
			} else if got == nil || !slices.Equal(got, seq(0, tt.wantItems)) {
				t.Errorf("items = %d, want %d in order and non-nil", len(got), tt.wantItems)
			}
			if tt.wantErr == nil && tt.api.reportTotal && total != tt.api.n {
				t.Errorf("total = %d, want %d", total, tt.api.n)
			}
			if !slices.Equal(api.limits, tt.wantLimits) {
				t.Errorf("request limits = %v, want %v", api.limits, tt.wantLimits)
			}
		})
	}
}

// TestWalkOffset_PastTheDepthFailsFast checks that a walk that needs more
// results than MaxDepth, by the first total, returns a *DepthError after one
// request, with no results and before OnPage, so nothing warns or prints.
func TestWalkOffset_PastTheDepthFailsFast(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		want int64
	}{
		{name: "all", want: 0},
		{name: "want over the depth", want: 2501},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := &walkAPI{n: 50000, reportTotal: true}
			calls := 0
			got, total, err := WalkOffset(context.Background(), WalkRequest{Want: tt.want, MaxPage: 1000, MaxDepth: 2500, OnPage: func(int64, int64) error {
				calls++
				return nil
			}}, api.offset)
			depth, ok := errors.AsType[*DepthError](err)
			if !ok || depth.Depth != 2500 || depth.Total != 50000 {
				t.Fatalf("err = %v, want *DepthError{2500, 50000}", err)
			}
			if errors.Is(err, ErrMaxOffset) {
				t.Errorf("err = %v is ErrMaxOffset, which means results were returned", err)
			}
			if got != nil || total != 50000 {
				t.Errorf("WalkOffset() = %v, %d; want nil and the total", got, total)
			}
			if len(api.limits) != 1 || calls != 0 {
				t.Errorf("requests = %d, OnPage calls = %d; want 1 and 0", len(api.limits), calls)
			}
		})
	}
}

func TestWalkToken(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		api        walkAPI
		req        WalkRequest
		wantItems  int64
		wantLimits []int64
		wantTokens []string
		wantErr    error
	}{
		{name: "want over one page asks only for the rest", api: walkAPI{n: 50000, reportTotal: true}, req: WalkRequest{Want: 2500, MaxPage: 1000}, wantItems: 2500, wantLimits: []int64{1000, 1000, 500}, wantTokens: []string{"", "t1000", "t2000"}},
		{name: "stops at want while the API has more", api: walkAPI{n: 50000, reportTotal: true}, req: WalkRequest{Want: 1000, MaxPage: 1000}, wantItems: 1000, wantLimits: []int64{1000}, wantTokens: []string{""}},
		{name: "want of zero walks every page", api: walkAPI{n: 2100, reportTotal: true}, req: WalkRequest{MaxPage: 1000}, wantItems: 2100, wantLimits: []int64{1000, 1000, 1000}, wantTokens: []string{"", "t1000", "t2000"}},
		{name: "no next token ends the walk", api: walkAPI{n: 1500, reportTotal: true}, req: WalkRequest{Want: 5000, MaxPage: 1000}, wantItems: 1500, wantLimits: []int64{1000, 1000}, wantTokens: []string{"", "t1000"}},
		{name: "empty page ends the walk", api: walkAPI{n: 2000, reportTotal: true, stickyToken: true}, req: WalkRequest{MaxPage: 1000}, wantItems: 2000, wantLimits: []int64{1000, 1000, 1000}, wantTokens: []string{"", "t1000", "t2000"}},
		{name: "empty result", api: walkAPI{n: 0}, req: WalkRequest{MaxPage: 1000}, wantItems: 0, wantLimits: []int64{1000}, wantTokens: []string{""}},
		{name: "depth does not apply", api: walkAPI{n: 3000, reportTotal: true}, req: WalkRequest{MaxPage: 1000, MaxDepth: 1500}, wantItems: 3000, wantLimits: []int64{1000, 1000, 1000}, wantTokens: []string{"", "t1000", "t2000"}},
		{name: "api error", api: walkAPI{n: 50000, failAt: 2}, req: WalkRequest{MaxPage: 1000}, wantLimits: []int64{1000, 1000}, wantTokens: []string{"", "t1000"}, wantErr: errBoom},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			api := tt.api
			got, total, err := WalkToken(context.Background(), tt.req, api.token)
			if err != tt.wantErr { //nolint:errorlint // the API error must come back unwrapped
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if tt.wantErr != nil {
				if got != nil {
					t.Errorf("items = %v, want nil on error", got)
				}
			} else if got == nil || !slices.Equal(got, seq(0, tt.wantItems)) {
				t.Errorf("items = %d, want %d in order and non-nil", len(got), tt.wantItems)
			}
			if tt.wantErr == nil && tt.api.reportTotal && total != tt.api.n {
				t.Errorf("total = %d, want %d", total, tt.api.n)
			}
			if !slices.Equal(api.limits, tt.wantLimits) {
				t.Errorf("request limits = %v, want %v", api.limits, tt.wantLimits)
			}
			if !slices.Equal(api.starts, tt.wantTokens) {
				t.Errorf("tokens = %q, want %q", api.starts, tt.wantTokens)
			}
		})
	}
}

// walkers runs the same test on WalkOffset and WalkToken.
var walkers = map[string]func(ctx context.Context, req WalkRequest, api *walkAPI) ([]int64, int64, error){
	"offset": func(ctx context.Context, req WalkRequest, api *walkAPI) ([]int64, int64, error) {
		return WalkOffset(ctx, req, api.offset)
	},
	"token": func(ctx context.Context, req WalkRequest, api *walkAPI) ([]int64, int64, error) {
		return WalkToken(ctx, req, api.token)
	},
}

func TestWalk_OnPage(t *testing.T) {
	t.Parallel()
	for name, walk := range walkers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			api := &walkAPI{n: 50000, reportTotal: true}
			var progress []string
			_, _, err := walk(context.Background(), WalkRequest{Want: 2500, MaxPage: 1000, OnPage: func(fetched, total int64) error {
				progress = append(progress, fmt.Sprintf("%d/%d", fetched, total))
				return nil
			}}, api)
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if want := []string{"1000/50000", "2000/50000", "2500/50000"}; !slices.Equal(progress, want) {
				t.Errorf("progress = %v, want %v", progress, want)
			}
		})
	}
}

func TestWalk_OnPageErrorStopsAfterTheFirstRequest(t *testing.T) {
	t.Parallel()
	stop := errors.New("stop")
	for name, walk := range walkers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			api := &walkAPI{n: 50000, reportTotal: true}
			got, _, err := walk(context.Background(), WalkRequest{Want: 5000, MaxPage: 1000, MaxDepth: 10000, OnPage: func(int64, int64) error { return stop }}, api)
			if err != stop || got != nil { //nolint:errorlint // the onPage error must come back unchanged
				t.Fatalf("walk = %v, %v; want nil and the onPage error unchanged", got, err)
			}
			if len(api.limits) != 1 {
				t.Errorf("requests = %d, want 1", len(api.limits))
			}
		})
	}
}

func TestWalk_CancelledContext(t *testing.T) {
	t.Parallel()
	for name, walk := range walkers {
		t.Run(name+"/before the first request", func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			api := &walkAPI{n: 50000, reportTotal: true}
			got, _, err := walk(ctx, WalkRequest{MaxPage: 1000}, api)
			if !errors.Is(err, context.Canceled) || got != nil {
				t.Fatalf("walk = %v, %v; want nil, context.Canceled", got, err)
			}
			if len(api.limits) != 0 {
				t.Errorf("requests = %d, want 0", len(api.limits))
			}
		})
		t.Run(name+"/between requests", func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			api := &walkAPI{n: 50000, reportTotal: true}
			got, _, err := walk(ctx, WalkRequest{MaxPage: 1000, OnPage: func(int64, int64) error { cancel(); return nil }}, api)
			if !errors.Is(err, context.Canceled) || got != nil {
				t.Fatalf("walk = %v, %v; want nil, context.Canceled", got, err)
			}
			if len(api.limits) != 1 {
				t.Errorf("requests = %d, want 1", len(api.limits))
			}
		})
	}
}

func TestWalk_PageSizeMustBePositive(t *testing.T) {
	t.Parallel()
	for name, walk := range walkers {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			api := &walkAPI{n: 50}
			got, _, err := walk(context.Background(), WalkRequest{}, api)
			if err == nil || got != nil {
				t.Fatalf("walk = %v, %v; want nil and an error", got, err)
			}
			if len(api.limits) != 0 {
				t.Errorf("requests = %d, want 0", len(api.limits))
			}
		})
	}
}

func TestWant(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		limit int64
		all   bool
		want  int64
	}{
		{limit: 30, want: 30},
		{limit: 1500, want: 1500},
		{limit: 0, want: 500},
		{limit: -1, want: 500},
		{limit: 30, all: true, want: 0},
		{limit: 0, all: true, want: 0},
	} {
		if got := Want(tt.limit, tt.all, 500); got != tt.want {
			t.Errorf("Want(%d, %v, 500) = %d, want %d", tt.limit, tt.all, got, tt.want)
		}
	}
}
