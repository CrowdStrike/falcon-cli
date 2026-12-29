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

package rtr

import (
	"context"
	"regexp"
	"slices"
	"strconv"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/real_time_response_admin"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

const (
	// MaxLibraryPage is the largest page of IDs the scripts and put-files
	// queries return. They reject a larger limit with HTTP 400.
	MaxLibraryPage = int64(200)
	// MaxLibraryDepth is the deepest offset+limit the scripts and put-files
	// queries accept. Past it, they fail with HTTP 500.
	MaxLibraryDepth = int64(10000)
	// librarySort is sent when the caller gives no sort. Without a sort the
	// queries can return the same ID on more than one page.
	librarySort = "created_timestamp|asc"
	// privateFilter selects private scripts, which the default scripts query
	// leaves out.
	privateFilter = "permission_type:'private'"
)

// LibraryFile is a custom RTR script or put-file. Both share one model.
type LibraryFile = models.EmpowerapiRemoteCommandPutFileV2

// LibraryParams selects the scripts or put-files a list call returns.
type LibraryParams struct {
	// Filter is an FQL expression.
	Filter string
	// Sort is an FQL sort expression. When empty, files are returned oldest
	// first.
	Sort string
}

// ScriptsParams selects the custom scripts ListScripts returns.
type ScriptsParams struct {
	LibraryParams
	// IncludePrivate also returns private scripts, including those of other
	// users. It has no effect when Filter already names permission_type.
	IncludePrivate bool
}

// mentionsPermission matches a filter that names the permission_type field
// outside a quoted value.
var (
	mentionsPermission = regexp.MustCompile(`(?:^|[(+,])\s*permission_type\s*:`)
	quotedValue        = regexp.MustCompile(`'(?:[^'\\]|\\.)*'`)
)

func namesPermission(filter string) bool {
	return mentionsPermission.MatchString(quotedValue.ReplaceAllString(filter, "''"))
}

// ListScripts returns every custom RTR script that matches p, without its
// content. The default query leaves out private scripts; set
// p.IncludePrivate to add them. The result is never nil.
func ListScripts(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ScriptsParams) ([]*LibraryFile, error) {
	filters := []string{p.Filter}
	if p.IncludePrivate && !namesPermission(p.Filter) {
		private := privateFilter
		if p.Filter != "" {
			private = "(" + p.Filter + ")+" + privateFilter
		}
		filters = append(filters, private)
	}

	var ids []string
	for _, filter := range filters {
		page, err := queryLibraryIDs(ctx, LibraryParams{Filter: filter, Sort: p.Sort}, func(ctx context.Context, q libraryQuery) (*models.BinservapiMsaPutFileResponse, error) {
			params := real_time_response_admin.NewRTRListScriptsParamsWithContext(ctx)
			params.Filter, params.Sort, params.Offset, params.Limit = q.filter, q.sort, q.offset, q.limit
			resp, err := c.RealTimeResponseAdmin.RTRListScripts(params)
			if err != nil {
				return nil, falcon.HandleAPIError(err, "RTRListScripts")
			}
			return resp.Payload, nil
		})
		if err != nil {
			return nil, err
		}
		ids = append(ids, page...)
	}

	scripts, err := GetScripts(ctx, c, dedupe(ids))
	if err != nil {
		return nil, err
	}
	for _, s := range scripts {
		s.Content = ""
	}
	return scripts, nil
}

// GetScripts returns the custom RTR scripts with the given IDs, content
// included, in the order of ids. IDs that do not exist are left out. The
// result is never nil.
func GetScripts(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*LibraryFile, error) {
	return getLibraryFiles(ctx, ids, func(ctx context.Context, batch []string) ([]*LibraryFile, error) {
		params := real_time_response_admin.NewRTRGetScriptsV2ParamsWithContext(ctx)
		params.Ids = batch
		resp, err := c.RealTimeResponseAdmin.RTRGetScriptsV2(params)
		if err != nil {
			return nil, falcon.HandleAPIError(err, "RTRGetScriptsV2")
		}
		if resp.Payload == nil {
			return nil, nil
		}
		return resp.Payload.Resources, nil
	})
}

// ListPutFiles returns every RTR put-file that matches p. Only metadata is
// returned; file contents are never downloaded. The result is never nil.
func ListPutFiles(ctx context.Context, c *client.CrowdStrikeAPISpecification, p LibraryParams) ([]*LibraryFile, error) {
	ids, err := queryLibraryIDs(ctx, p, func(ctx context.Context, q libraryQuery) (*models.BinservapiMsaPutFileResponse, error) {
		params := real_time_response_admin.NewRTRListPutFilesParamsWithContext(ctx)
		params.Filter, params.Sort, params.Offset, params.Limit = q.filter, q.sort, q.offset, q.limit
		resp, err := c.RealTimeResponseAdmin.RTRListPutFiles(params)
		if err != nil {
			return nil, falcon.HandleAPIError(err, "RTRListPutFiles")
		}
		return resp.Payload, nil
	})
	if err != nil {
		return nil, err
	}
	return GetPutFiles(ctx, c, dedupe(ids))
}

// GetPutFiles returns the metadata of the RTR put-files with the given IDs,
// in the order of ids. IDs that do not exist are left out. The result is
// never nil.
func GetPutFiles(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string) ([]*LibraryFile, error) {
	files, err := getLibraryFiles(ctx, ids, func(ctx context.Context, batch []string) ([]*LibraryFile, error) {
		params := real_time_response_admin.NewRTRGetPutFilesV2ParamsWithContext(ctx)
		params.Ids = batch
		resp, err := c.RealTimeResponseAdmin.RTRGetPutFilesV2(params)
		if err != nil {
			return nil, falcon.HandleAPIError(err, "RTRGetPutFilesV2")
		}
		if resp.Payload == nil {
			return nil, nil
		}
		return resp.Payload.Resources, nil
	})
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		f.Content = ""
	}
	return files, nil
}

// libraryQuery holds the query parameters shared by the scripts and
// put-files query endpoints, ready to assign to the generated params.
type libraryQuery struct {
	filter, sort, offset *string
	limit                *int64
}

// queryLibraryIDs pages through a scripts or put-files query and returns
// every ID, in API order. When more match than MaxLibraryDepth, it returns a
// *falcon.DepthError after the first page, or, when the API reports no total,
// an error wrapping falcon.ErrMaxOffset at the window.
func queryLibraryIDs(ctx context.Context, p LibraryParams, call func(context.Context, libraryQuery) (*models.BinservapiMsaPutFileResponse, error)) ([]string, error) {
	sort := p.Sort
	if sort == "" {
		sort = librarySort
	}
	ids, _, err := falcon.WalkOffset(ctx, falcon.WalkRequest{MaxPage: MaxLibraryPage, MaxDepth: MaxLibraryDepth},
		func(ctx context.Context, offset, limit int64) ([]string, int64, error) {
			payload, err := call(ctx, libraryQuery{
				filter: falcon.StringPtr(p.Filter),
				sort:   &sort,
				offset: falcon.Ptr(strconv.FormatInt(offset, 10)),
				limit:  &limit,
			})
			if err != nil || payload == nil {
				return nil, 0, err
			}
			return payload.Resources, falcon.MetaTotal(payload.Meta), nil
		})
	if err != nil {
		return nil, err
	}
	return ids, nil
}

// getLibraryFiles fetches files by ID in batches and returns them in the
// order of ids, dropping IDs the API did not return. The entities endpoints
// answer an unknown ID with 200 and no resource.
func getLibraryFiles(ctx context.Context, ids []string, fetch func(context.Context, []string) ([]*LibraryFile, error)) ([]*LibraryFile, error) {
	if len(ids) == 0 {
		// A get with no IDs returns the first page of files, not none.
		return []*LibraryFile{}, nil
	}
	files, err := falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: falcon.MaxIDsPerRequest}, fetch)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]*LibraryFile, len(files))
	for _, f := range files {
		if f != nil && f.ID != "" {
			byID[f.ID] = f
		}
	}
	out := make([]*LibraryFile, 0, len(ids))
	for _, id := range ids {
		if f, ok := byID[id]; ok {
			out = append(out, f)
		}
	}
	return out, nil
}

// dedupe drops repeated IDs, keeping the first of each.
func dedupe(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	return slices.DeleteFunc(slices.Clone(ids), func(id string) bool {
		if seen[id] {
			return true
		}
		seen[id] = true
		return false
	})
}
