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

// Package alerts calls the Falcon unified Alerts API (/alerts/*), which
// serves alerts from every product (endpoint, identity, Next-Gen SIEM, cloud
// workload, mobile and others) through one set of endpoints.
package alerts

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/alerts"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

const (
	// MaxPageSize is the largest page the combined (cursor) endpoint returns.
	MaxPageSize = int64(1000)
	// MaxQueryWindow is the deepest offset+limit the offset-paged query
	// endpoint accepts. Only free-text search (Query) uses that endpoint.
	MaxQueryWindow = int64(10000)
	// MaxIDsPerRequest is the largest number of composite IDs the entities
	// endpoints accept in one request; more returns HTTP 413.
	MaxIDsPerRequest = 1000
)

// ErrMaxResults reports that List stopped at ListParams.MaxResults while the
// API still had more results. List returns it with the results so far. It is
// falcon.ErrMaxResults, the error every --max-results walk stops with.
var ErrMaxResults = falcon.ErrMaxResults

// ListParams selects the alerts List returns.
type ListParams struct {
	// Filter is an FQL expression. Callers join any shortcut flags into it.
	Filter string
	// Query is free-text search across alert metadata (the API's q). It
	// forces the offset-paged endpoint, which stops at MaxQueryWindow.
	Query string
	// Sort is an FQL sort expression such as "created_timestamp|desc".
	Sort string
	// Limit is the page size. 0 means MaxPageSize.
	Limit int64
	// After resumes a cursor walk from a token a previous page returned.
	After string
	// All fetches every page instead of one.
	All bool
	// MaxResults, when positive, stops an All walk once this many alerts
	// were fetched and returns ErrMaxResults.
	MaxResults int64
	// IncludeHidden returns alerts hidden from the console (show_in_ui
	// false). The API includes them by default; List does not.
	IncludeHidden bool
}

// Page reports the progress of a List walk after each page.
type Page struct {
	// Fetched is the number of alerts fetched so far.
	Fetched int64
	// Total is the number of matches the API reported on this page. It can
	// move while paging, as alerts are created or expire.
	Total int64
	// Next is the cursor for the next page, empty on the last page or for
	// offset-paged walks.
	Next string
}

// ListResult is the outcome of a List call.
type ListResult struct {
	Alerts []*models.DetectsAlert
	// Total is the number of matches the API reported on the last page.
	Total int64
	// Next is the cursor to pass as ListParams.After to continue, empty
	// when there are no more pages.
	Next string
}

// List returns the alerts that match p. It uses the combined endpoint, which
// pages with a cursor and has no depth limit, unless p.Query is set: only the
// offset-paged query endpoint supports free-text search. onPage, when not nil,
// is called after every page. On success Alerts is never nil.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage func(Page)) (*ListResult, error) {
	if p.Query != "" {
		return listByQuery(ctx, c, p, onPage)
	}

	limit := falcon.ClampLimit(p.Limit, MaxPageSize)
	filter := visibleFilter(p.Filter, p.IncludeHidden)
	res := &ListResult{Alerts: []*models.DetectsAlert{}}
	for after := p.After; ; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pageLimit := limit
		if p.MaxResults > 0 {
			pageLimit = min(limit, p.MaxResults-int64(len(res.Alerts)))
		}
		params := alerts.NewPostCombinedAlertsV1Params().WithContext(ctx).WithBody(&models.DetectsapiPostCombinedAlertsV1RequestSwagger{
			Filter: filter,
			Sort:   p.Sort,
			Limit:  int32(pageLimit), //nolint:gosec // bounded by MaxPageSize
			After:  after,
		})
		resp, err := c.Alerts.PostCombinedAlertsV1(params)
		if err != nil {
			return nil, falcon.HandleAPIError(err, "PostCombinedAlertsV1")
		}
		if resp.Payload == nil {
			return res, nil
		}
		res.Alerts = append(res.Alerts, resp.Payload.Resources...)
		res.Next = ""
		if m := resp.Payload.Meta; m != nil && m.Pagination != nil {
			res.Next = m.Pagination.After
			res.Total = int64(falcon.Deref(m.Pagination.Total))
		}
		if onPage != nil {
			onPage(Page{Fetched: int64(len(res.Alerts)), Total: res.Total, Next: res.Next})
		}
		if !p.All || res.Next == "" || len(resp.Payload.Resources) == 0 {
			return res, nil
		}
		if p.MaxResults > 0 && int64(len(res.Alerts)) >= p.MaxResults {
			return res, fmt.Errorf("%w (%d of about %d)", ErrMaxResults, len(res.Alerts), res.Total)
		}
		after = res.Next
	}
}

// listByQuery serves free-text search: it pages IDs from the query endpoint
// by offset, then fetches the alerts in batches.
func listByQuery(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage func(Page)) (*ListResult, error) {
	var total int64
	queryPage := func(ctx context.Context, offset, limit int64) ([]string, int64, error) {
		params := alerts.NewQueryV2Params().WithContext(ctx).
			WithQ(&p.Query).
			WithFilter(falcon.StringPtr(p.Filter)).
			WithSort(falcon.StringPtr(p.Sort)).
			WithIncludeHidden(&p.IncludeHidden).
			WithLimit(&limit).
			WithOffset(&offset)
		resp, err := c.Alerts.QueryV2(params)
		if err != nil || resp.Payload == nil {
			return nil, 0, err
		}
		total = falcon.MetaTotal(resp.Payload.Meta)
		if onPage != nil {
			onPage(Page{Fetched: offset + int64(len(resp.Payload.Resources)), Total: total})
		}
		return resp.Payload.Resources, total, nil
	}

	maxWindow := MaxQueryWindow
	if p.MaxResults > 0 && p.MaxResults < maxWindow {
		maxWindow = p.MaxResults
	}
	req := falcon.PageRequest{
		Limit:     falcon.ClampLimit(p.Limit, MaxPageSize),
		MaxLimit:  MaxPageSize,
		All:       p.All,
		MaxOffset: maxWindow,
	}
	ids, pageErr := falcon.PageOffset(ctx, req, queryPage)
	if pageErr != nil && !errors.Is(pageErr, falcon.ErrMaxOffset) {
		return nil, falcon.HandleAPIError(pageErr, "QueryV2")
	}
	found, err := Get(ctx, c, ids, p.IncludeHidden)
	if err != nil {
		return nil, err
	}
	res := &ListResult{Alerts: found, Total: total}
	if errors.Is(pageErr, falcon.ErrMaxOffset) {
		if p.MaxResults > 0 && p.MaxResults < MaxQueryWindow {
			return res, fmt.Errorf("%w (%d of about %d)", ErrMaxResults, len(found), total)
		}
		return res, pageErr
	}
	return res, nil
}

// visibleFilter joins show_in_ui:true to filter unless includeHidden is set.
func visibleFilter(filter string, includeHidden bool) string {
	if includeHidden {
		return filter
	}
	return JoinFilters(filter, "show_in_ui:true")
}

// JoinFilters joins FQL expressions with AND. Each non-empty part is wrapped
// in parentheses when it contains an OR (a comma outside brackets), so the
// join cannot change its meaning.
func JoinFilters(parts ...string) string {
	var kept []string
	for _, part := range parts {
		if part == "" {
			continue
		}
		if hasTopLevelOr(part) {
			part = "(" + part + ")"
		}
		kept = append(kept, part)
	}
	return strings.Join(kept, "+")
}

// hasTopLevelOr reports whether s has a comma outside quotes, brackets and
// parentheses, which FQL reads as OR.
func hasTopLevelOr(s string) bool {
	depth := 0
	inQuote := false
	for _, r := range s {
		switch {
		case r == '\'':
			inQuote = !inQuote
		case inQuote:
		case r == '[' || r == '(':
			depth++
		case r == ']' || r == ')':
			depth--
		case r == ',' && depth == 0:
			return true
		}
	}
	return false
}

// Get returns the alerts with the given composite IDs, in batches of
// MaxIDsPerRequest. IDs the API does not know are left out of the result.
// On success the result is never nil.
func Get(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string, includeHidden bool) ([]*models.DetectsAlert, error) {
	if len(ids) == 0 {
		return []*models.DetectsAlert{}, nil
	}
	found, err := falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.DetectsAlert, error) {
		params := alerts.NewGetV2Params().WithContext(ctx).
			WithIncludeHidden(&includeHidden).
			WithBody(&models.DetectsapiPostEntitiesAlertsV2Request{CompositeIds: batch})
		resp, err := c.Alerts.GetV2(params)
		if noneMatched(err) {
			return nil, nil
		}
		if err != nil || resp.Payload == nil {
			return nil, err
		}
		return resp.Payload.Resources, nil
	})
	if err != nil {
		return nil, falcon.HandleAPIError(err, "GetV2")
	}
	return found, nil
}

// noneMatched reports the HTTP 400 that the entities endpoints return when
// none of the IDs in a request is a known alert. Get and Update treat it as a
// batch with no matches, as they treat a batch where only some IDs match.
func noneMatched(err error) bool {
	var errs []*models.MsaAPIError
	if bad, ok := errors.AsType[*alerts.GetV2BadRequest](err); ok && bad.Payload != nil {
		errs = bad.Payload.Errors
	} else if bad, ok := errors.AsType[*alerts.UpdateV3BadRequest](err); ok && bad.Payload != nil {
		errs = bad.Payload.Errors
	}
	for _, e := range errs {
		if strings.Contains(falcon.Deref(e.Message), "at least one identifier should be present") {
			return true
		}
	}
	return false
}

// Statuses are the status values the API accepts for an alert.
var Statuses = []string{"new", "in_progress", "reopened", "closed"}

// UpdateParams lists the changes Update applies. Nil and empty fields are
// left unchanged.
type UpdateParams struct {
	Status *string
	// AssignTo is the user ID (an email address) to assign the alerts to.
	AssignTo        *string
	Unassign        bool
	AddTags         []string
	RemoveTags      []string
	RemoveTagPrefix *string
	Comment         *string
	ShowInUI        *bool
}

// Actions returns the API action parameters for p, in a fixed order:
// assignment, status, tags, visibility, then the comment.
func (p UpdateParams) Actions() []*models.MsaspecActionParameter {
	var out []*models.MsaspecActionParameter
	add := func(name, value string) {
		out = append(out, &models.MsaspecActionParameter{Name: new(name), Value: new(value)})
	}
	if p.Unassign {
		add("unassign", "")
	}
	if p.AssignTo != nil {
		add("assign_to_user_id", *p.AssignTo)
	}
	if p.Status != nil {
		add("update_status", strings.ToLower(*p.Status))
	}
	for _, t := range p.AddTags {
		add("add_tag", t)
	}
	for _, t := range p.RemoveTags {
		add("remove_tag", t)
	}
	if p.RemoveTagPrefix != nil {
		add("remove_tags_by_prefix", *p.RemoveTagPrefix)
	}
	if p.ShowInUI != nil {
		add("show_in_ui", fmt.Sprint(*p.ShowInUI))
	}
	if p.Comment != nil {
		add("append_comment", *p.Comment)
	}
	return out
}

// Validate reports a missing or invalid change before any request is sent.
func (p UpdateParams) Validate() error {
	if len(p.Actions()) == 0 {
		return errors.New("no changes given: set at least one of --status, --assign, --unassign, --add-tag, --remove-tag, --remove-tag-prefix, --comment or --show-in-ui")
	}
	if p.Status != nil && !slices.ContainsFunc(Statuses, func(s string) bool { return strings.EqualFold(s, *p.Status) }) {
		return fmt.Errorf("invalid --status %q: use one of %s", *p.Status, strings.Join(Statuses, ", "))
	}
	if p.Comment != nil && len([]rune(*p.Comment)) > 1024 {
		return errors.New("--comment is longer than the 1024 characters the API accepts")
	}
	return nil
}

// Update applies p to the alerts with the given composite IDs, in batches of
// MaxIDsPerRequest, one batch at a time. It returns the number of alerts the
// API reports as changed. A failed batch stops the update; the batches before
// it are already applied.
func Update(ctx context.Context, c *client.CrowdStrikeAPISpecification, ids []string, p UpdateParams) (int64, error) {
	if err := p.Validate(); err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, errors.New("no alert IDs given")
	}
	actions := p.Actions()
	var affected int64
	for batch := range slices.Chunk(ids, MaxIDsPerRequest) {
		params := alerts.NewUpdateV3Params().WithContext(ctx).WithBody(&models.DetectsapiPatchEntitiesAlertsV3Request{
			CompositeIds:     batch,
			ActionParameters: actions,
		})
		resp, err := c.Alerts.UpdateV3(params)
		if noneMatched(err) {
			continue
		}
		if err != nil {
			return affected, falcon.HandleAPIError(err, "UpdateV3")
		}
		if resp.Payload != nil && resp.Payload.Meta != nil && resp.Payload.Meta.Writes != nil {
			affected += int64(falcon.Deref(resp.Payload.Meta.Writes.ResourcesAffected))
		}
		if resp.Payload != nil && len(resp.Payload.Errors) > 0 {
			e := resp.Payload.Errors[0]
			return affected, fmt.Errorf("update alerts: %s (code %d)", falcon.Deref(e.Message), falcon.Deref(e.Code))
		}
	}
	return affected, nil
}

// Count returns the number of alerts that match filter, from the total the
// combined endpoint reports for a one-alert page.
func Count(ctx context.Context, c *client.CrowdStrikeAPISpecification, filter string, includeHidden bool) (int64, error) {
	res, err := List(ctx, c, ListParams{Filter: filter, Limit: 1, IncludeHidden: includeHidden}, nil)
	if err != nil {
		return 0, err
	}
	return res.Total, nil
}

// Bucket is one group in an aggregation result.
type Bucket struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}

// AggregateParams describes a single terms or date-histogram aggregation.
type AggregateParams struct {
	// Field is the alert field to group by, such as product or severity_name.
	Field string
	// Filter is an FQL expression that selects the alerts to count.
	Filter string
	// Interval, when set, makes a date histogram on Field (a timestamp)
	// with this interval, such as "day" or "week". Otherwise it is a terms
	// aggregation.
	Interval string
	// Size is the maximum number of buckets for a terms aggregation.
	Size int32
	// IncludeHidden counts alerts hidden from the console too.
	IncludeHidden bool
}

// Aggregate counts the alerts that match p, grouped by p.Field.
func Aggregate(ctx context.Context, c *client.CrowdStrikeAPISpecification, p AggregateParams) ([]Bucket, error) {
	req := &models.DetectsapiAggregateAlertQueryRequest{
		Name:   new(p.Field),
		Field:  new(p.Field),
		Filter: falcon.StringPtr(visibleFilter(p.Filter, p.IncludeHidden)),
		Type:   new("terms"),
	}
	if p.Interval != "" {
		req.Type = new("date_histogram")
		req.Interval = new(p.Interval)
	} else if p.Size > 0 {
		req.Size = new(p.Size)
	}
	// The visibility condition is in the filter, so include_hidden stays
	// true: the API then applies only the filter.
	params := alerts.NewGetAggregateV2Params().WithContext(ctx).
		WithIncludeHidden(new(true)).
		WithBody([]*models.DetectsapiAggregateAlertQueryRequest{req})
	resp, err := c.Alerts.GetAggregateV2(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "GetAggregateV2")
	}
	out := []Bucket{}
	if resp.Payload == nil {
		return out, nil
	}
	for _, r := range resp.Payload.Resources {
		for _, b := range r.Buckets {
			v := b.KeyAsString
			if v == "" {
				v = fmt.Sprint(b.Label)
			}
			out = append(out, Bucket{Value: v, Count: falcon.Deref(b.Count)})
		}
	}
	return out, nil
}
