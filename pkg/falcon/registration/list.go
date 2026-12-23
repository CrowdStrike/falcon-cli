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
package registration

import (
	"context"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
)

// ListParams selects the registrations a List function returns for the
// providers whose list endpoint pages records by offset: Azure, GCP and OCI.
type ListParams struct {
	// Limit is the number of registrations to return. The List function
	// fetches as many pages as that takes. Values below 1 mean one full
	// page. All overrides it.
	Limit int64
	// All returns every registration.
	All bool
}

// walkRecords walks an offset-paged list endpoint that returns records,
// maxPage at a time, as p selects. fetch gets one page and returns its
// records and the total; it calls falcon.HandleAPIError itself. On success
// the result is never nil.
func walkRecords[T any](ctx context.Context, p ListParams, maxPage int64, onPage func(fetched, total int64) error, fetch falcon.OffsetPageFunc[T]) ([]T, int64, error) {
	want := p.Limit
	if want < 1 {
		want = maxPage
	}
	if p.All {
		want = 0
	}
	req := falcon.WalkRequest{Want: want, MaxPage: maxPage, OnPage: onPage}
	resources, total, err := falcon.WalkOffset(ctx, req, fetch)
	if err != nil {
		return nil, 0, err
	}
	return resources, total, nil
}
