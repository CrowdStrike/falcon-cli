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

	"github.com/crowdstrike/gofalcon/falcon/models"
	"golang.org/x/sync/errgroup"
)

const (
	// DefaultBatchConcurrency is the number of detail requests FetchBatched
	// keeps in flight when BatchOptions.Concurrency is not set.
	DefaultBatchConcurrency = 4
	// MaxIDsPerRequest is the number of IDs sent per entities (detail)
	// request. Entities endpoints that document a cap allow 100 IDs on GET.
	MaxIDsPerRequest = 100
)

// ErrMaxOffset reports that PageOffset stopped at PageRequest.MaxOffset, or
// WalkOffset at WalkRequest.MaxDepth, with a full last page: the API can have
// more results. When the API reports no total, there may be none left. Both
// return it together with the results fetched so far.
var ErrMaxOffset = errors.New("reached the deepest offset this API can page to")

// DepthError is the error WalkOffset returns after the first page when the
// walk needs more results than WalkRequest.MaxDepth: it could never return
// them all, so it stops before it fetches the rest.
type DepthError struct {
	// Depth is WalkRequest.MaxDepth.
	Depth int64
	// Total is the number of matches the API reported on the first page.
	Total int64
}

func (e *DepthError) Error() string {
	return fmt.Sprintf("about %d results match and this API can page only to %d", e.Total, e.Depth)
}

// ErrMaxResults reports that PageOffset stopped at PageRequest.MaxResults, as
// the caller asked, while the API still had more results. PageOffset returns
// it together with the results fetched so far.
var ErrMaxResults = errors.New("stopped at --max-results")

// PageRequest selects the pages a list command fetches, built from the
// --offset, --limit and --all flags.
type PageRequest struct {
	// Offset is the first result to fetch.
	Offset int64
	// Limit is the number of results per request.
	Limit int64
	// MaxLimit is the largest page size the API accepts. With All, Limit is
	// clamped to it; see ClampLimit.
	MaxLimit int64
	// All fetches every page from Offset onwards instead of a single page.
	All bool
	// MaxOffset, when positive, is the largest offset+limit the API accepts.
	// With All, paging stops there and returns ErrMaxOffset.
	MaxOffset int64
	// MaxResults, when positive, is the number of results to stop at. With
	// All, paging stops there and returns ErrMaxResults. When it is below
	// the results left before MaxOffset, it takes precedence.
	MaxResults int64
}

// OffsetPageFunc fetches up to limit results starting at offset. It returns
// the results and the total number of matches the API reports, or 0 when the
// API does not report one.
type OffsetPageFunc[T any] func(ctx context.Context, offset, limit int64) (items []T, total int64, err error)

// TokenPageFunc fetches up to limit results after the given page token; the
// first page has an empty token. It returns the results and the token for the
// next page, which is empty on the last page.
type TokenPageFunc[T any] func(ctx context.Context, token string, limit int64) (items []T, next string, err error)

// BatchOptions controls how FetchBatched splits and parallelises ID lookups.
type BatchOptions struct {
	// Size is the maximum number of IDs per request. It must be positive.
	Size int
	// Concurrency is the maximum number of requests in flight. Values below 1
	// use DefaultBatchConcurrency.
	Concurrency int
}

// ClampLimit returns the page size to use when fetching every page: limit,
// or maxLimit when limit is not positive or exceeds it. A maxLimit of 0 means
// the API has no known maximum and limit is returned as is.
func ClampLimit(limit, maxLimit int64) int64 {
	if maxLimit > 0 && (limit <= 0 || limit > maxLimit) {
		return maxLimit
	}
	return limit
}

// PageOffset returns one page at req.Offset or, with req.All, every page from
// req.Offset onwards, in API order.
//
// Paging stops at the first empty page, once the offset reaches the total the
// API reports, or, when the API reports no total, after a page shorter than
// the page size. Relying on the total first keeps APIs that silently cap the
// page size from ending the walk early. With req.MaxResults set, paging stops
// once it has that many results and returns them with ErrMaxResults; with
// req.MaxOffset set, it stops before going past that offset and returns the
// results so far with ErrMaxOffset. Either error is returned only when the
// API has more results. Any other error stops paging and is returned unwrapped, with
// no results, so callers can pass it to HandleAPIError. With req.All the
// result is never nil on success.
//
// PageOffset serves the --offset, --limit (page size) and --max-results flags.
// A command whose --limit is the number of results uses WalkOffset.
func PageOffset[T any](ctx context.Context, req PageRequest, fetch OffsetPageFunc[T]) ([]T, error) {
	if !req.All {
		items, _, err := fetch(ctx, req.Offset, req.Limit)
		return items, err
	}

	limit := ClampLimit(req.Limit, req.MaxLimit)
	all := []T{}
	for offset := req.Offset; ; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pageLimit := limit
		if req.MaxResults > 0 {
			if int64(len(all)) >= req.MaxResults {
				return all, fmt.Errorf("%w (%d)", ErrMaxResults, req.MaxResults)
			}
			pageLimit = min(pageLimit, req.MaxResults-int64(len(all)))
		}
		if req.MaxOffset > 0 {
			if offset >= req.MaxOffset {
				return all, fmt.Errorf("%w (%d)", ErrMaxOffset, req.MaxOffset)
			}
			pageLimit = min(pageLimit, req.MaxOffset-offset)
		}
		items, total, err := fetch(ctx, offset, pageLimit)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
		offset += int64(len(items))

		switch {
		case len(items) == 0:
			return all, nil
		case total > 0 && offset >= total:
			return all, nil
		case total <= 0 && pageLimit > 0 && int64(len(items)) < pageLimit:
			return all, nil
		}
	}
}

// PageToken returns every page of a token-paged API, in API order, using
// limit as the page size. Paging stops when the API returns no next token or
// an empty page. The first error stops paging and is returned unwrapped. On
// success the result is never nil. A command whose --limit is the number of
// results uses WalkToken.
func PageToken[T any](ctx context.Context, limit int64, fetch TokenPageFunc[T]) ([]T, error) {
	all := []T{}
	for token := ""; ; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		items, next, err := fetch(ctx, token, limit)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
		if next == "" || len(items) == 0 {
			return all, nil
		}
		token = next
	}
}

// WalkRequest describes a walk through the pages of a list API for a command
// that pages for the user: it asks for a number of results, not for a page.
type WalkRequest struct {
	// Want is the number of results to return, or 0 for every result.
	Want int64
	// MaxPage is the largest page the API returns, and must be positive.
	// Each request asks for MaxPage results, or for the results still needed
	// when that is fewer.
	MaxPage int64
	// MaxDepth, when positive, is the deepest offset+limit an offset-paged
	// API accepts. WalkOffset never asks past it: a walk that needs more
	// fails after the first page with a *DepthError, and a walk that only
	// gets there later stops with ErrMaxOffset.
	MaxDepth int64
	// OnPage, when not nil, is called after every page with the number of
	// results fetched so far and the total the API reported. An error from
	// it stops the walk at once and is returned unchanged.
	OnPage func(fetched, total int64) error
}

// Want returns WalkRequest.Want for a list command's --limit and --all:
// 0 (every result) with all, else limit, or one full page of page results
// when limit is below 1.
func Want(limit int64, all bool, page int64) int64 {
	switch {
	case all:
		return 0
	case limit < 1:
		return page
	default:
		return limit
	}
}

// TokenWalkFunc fetches up to limit results after the given page token; the
// first page has an empty token. It returns the results, the token for the
// next page (empty on the last page) and the total number of matches the API
// reports, or 0 when it reports none.
type TokenWalkFunc[T any] func(ctx context.Context, token string, limit int64) (items []T, next string, total int64, err error)

// pageLimit returns the page size for the next request of req once got
// results have been fetched.
func (req WalkRequest) pageLimit(got int64) int64 {
	if req.Want > 0 {
		return min(req.MaxPage, req.Want-got)
	}
	return req.MaxPage
}

// check reports a request that the walk can't page with.
func (req WalkRequest) check() error {
	if req.MaxPage <= 0 {
		return fmt.Errorf("walk page size must be positive, got %d", req.MaxPage)
	}
	return nil
}

// pastDepth reports whether a walk of req needs more results than
// req.MaxDepth, given the total the API reported. An unknown total (0) is
// never past it.
func (req WalkRequest) pastDepth(total int64) bool {
	if req.MaxDepth <= 0 || total <= 0 {
		return false
	}
	want := total
	if req.Want > 0 {
		want = min(req.Want, total)
	}
	return want > req.MaxDepth
}

// page reports a page that brings the walk to got results, of about total,
// to req.OnPage, and reports whether the walk has enough results.
func (req WalkRequest) page(got, total int64) (enough bool, err error) {
	if req.OnPage != nil {
		if err := req.OnPage(got, total); err != nil {
			return false, err
		}
	}
	return req.Want > 0 && got >= req.Want, nil
}

// WalkOffset fetches the results of an offset-paged API from offset 0, in API
// order, and returns them with the total the API reported last.
//
// The walk stops once it has req.Want results, on an empty page, once the
// offset reaches the total, or, when the API reports no total, after a page
// shorter than the page size.
//
// With req.MaxDepth set, a walk that needs more results than that, by the
// total on the first page, returns a *DepthError with no results, before
// req.OnPage is called. A walk that gets to the depth later, because the API
// reports no total or the total grew, stops there and returns the results so
// far with an error wrapping ErrMaxOffset.
//
// An error from fetch or req.OnPage, or the end of ctx, stops the walk and is
// returned unchanged, with no results. A req.MaxPage that is not positive is
// an error, before any request. On success the result is never nil.
func WalkOffset[T any](ctx context.Context, req WalkRequest, fetch OffsetPageFunc[T]) ([]T, int64, error) {
	if err := req.check(); err != nil {
		return nil, 0, err
	}
	all := []T{}
	var total int64
	for offset := int64(0); ; {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		limit := req.pageLimit(int64(len(all)))
		if req.MaxDepth > 0 {
			if offset >= req.MaxDepth {
				return all, total, fmt.Errorf("%w (%d)", ErrMaxOffset, req.MaxDepth)
			}
			limit = min(limit, req.MaxDepth-offset)
		}
		items, t, err := fetch(ctx, offset, limit)
		if err != nil {
			return nil, 0, err
		}
		if offset == 0 && req.pastDepth(t) {
			return nil, t, &DepthError{Depth: req.MaxDepth, Total: t}
		}
		all = append(all, items...)
		offset += int64(len(items))
		total = t
		enough, err := req.page(int64(len(all)), total)
		if err != nil {
			return nil, 0, err
		}
		switch {
		case enough, len(items) == 0:
			return all, total, nil
		case total > 0 && offset >= total:
			return all, total, nil
		case total <= 0 && limit > 0 && int64(len(items)) < limit:
			return all, total, nil
		}
	}
}

// WalkToken fetches the results of a token-paged API, in API order, and
// returns them with the total the API reported last. The walk stops once it
// has req.Want results, when the API returns no next token, or on an empty
// page. req.MaxDepth does not apply. An error from fetch or req.OnPage, or the
// end of ctx, stops the walk and is returned unchanged, with no results. A
// req.MaxPage that is not positive is an error, before any request. On
// success the result is never nil.
func WalkToken[T any](ctx context.Context, req WalkRequest, fetch TokenWalkFunc[T]) ([]T, int64, error) {
	if err := req.check(); err != nil {
		return nil, 0, err
	}
	all := []T{}
	for token := ""; ; {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		items, next, total, err := fetch(ctx, token, req.pageLimit(int64(len(all))))
		if err != nil {
			return nil, 0, err
		}
		all = append(all, items...)
		enough, err := req.page(int64(len(all)), total)
		if err != nil {
			return nil, 0, err
		}
		if enough || next == "" || len(items) == 0 {
			return all, total, nil
		}
		token = next
	}
}

// FetchBatched splits ids into batches of at most opts.Size, fetches them with
// at most opts.Concurrency requests in flight, and returns the results with
// the batches in the order of ids. Within a batch, results keep the order the
// API returns them in.
//
// The first error cancels the context passed to the other requests, skips the
// batches not yet started, and is returned unwrapped. On success the result
// is never nil, so JSON output renders an empty list as [].
func FetchBatched[T any](ctx context.Context, ids []string, opts BatchOptions, fetch func(ctx context.Context, ids []string) ([]T, error)) ([]T, error) {
	if opts.Size <= 0 {
		return nil, fmt.Errorf("batch size must be positive, got %d", opts.Size)
	}
	concurrency := opts.Concurrency
	if concurrency < 1 {
		concurrency = DefaultBatchConcurrency
	}

	batches := slices.Collect(slices.Chunk(ids, opts.Size))
	results := make([][]T, len(batches))

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(concurrency)
	for i, batch := range batches {
		if gctx.Err() != nil {
			break
		}
		g.Go(func() error {
			// A slot may free up only after another batch failed.
			if err := gctx.Err(); err != nil {
				return err
			}
			items, err := fetch(gctx, batch)
			if err != nil {
				return err
			}
			results[i] = items
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	// The loop above stops early without an error when ctx itself ends.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if all := slices.Concat(results...); all != nil {
		return all, nil
	}
	return []T{}, nil
}

// MetaTotal returns the total number of matches from a standard response meta
// block, or 0 when it is missing.
func MetaTotal(meta *models.MsaMetaInfo) int64 {
	if meta == nil || meta.Pagination == nil {
		return 0
	}
	return Deref(meta.Pagination.Total)
}
