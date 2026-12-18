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

// ErrMaxOffset reports that PageOffset stopped at PageRequest.MaxOffset while
// the API still had more results. PageOffset returns it together with the
// results fetched so far.
var ErrMaxOffset = errors.New("reached the deepest offset this API can page to")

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
// success the result is never nil.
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
