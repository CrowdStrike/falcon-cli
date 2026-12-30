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
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/real_time_response_audit"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

const (
	// MaxAuditPage is the largest page the audit endpoint returns. It
	// rejects a larger limit with HTTP 400.
	MaxAuditPage = int64(1000)
	// auditTries is how many times one audit page is requested when the API
	// reports that it could not list sessions, which happens intermittently.
	auditTries = 3
	// transientAuditError is the message of that intermittent failure.
	transientAuditError = "could not list active sessions"
)

// auditRetryDelay is the wait between audit retries. Tests shorten it.
var auditRetryDelay = time.Second

// AuditParams selects the sessions ListAudit returns.
type AuditParams struct {
	// Filter is an FQL expression.
	Filter string
	// Sort is an FQL sort expression (e.g. "created_at|desc").
	Sort string
	// Limit is the number of sessions to return. ListAudit fetches as many
	// pages as that takes, and asks each page for no more than it still
	// needs. Values below 1 mean MaxAuditPage. All overrides it.
	Limit int64
	// All returns every matching session.
	All bool
	// WithCommands includes each session's command log. Command lines can
	// hold sensitive arguments.
	WithCommands bool
}

// AuditResult is the outcome of ListAudit.
type AuditResult struct {
	// Sessions are the matching sessions. It is never nil.
	Sessions []*models.DomainSession
	// Total is the number of matching sessions the API reports, or 0.
	Total int64
}

// ListAudit returns the RTR sessions of every user and API client in the
// CID, from the RTR audit log. It follows the API's page token itself, at
// once. A page that fails with the API's intermittent "could not list active
// sessions" error is requested again, up to three tries in all. onPage, when
// not nil, is called after every page with the sessions fetched so far and
// the total; an error from it stops the walk and ListAudit returns it
// unchanged.
func ListAudit(ctx context.Context, c *client.CrowdStrikeAPISpecification, p AuditParams, onPage func(fetched, total int64) error) (AuditResult, error) {
	sessions, total, err := falcon.WalkToken(ctx, falcon.WalkRequest{Want: falcon.Want(p.Limit, p.All, MaxAuditPage), MaxPage: MaxAuditPage, OnPage: onPage},
		func(ctx context.Context, token string, limit int64) ([]*models.DomainSession, string, int64, error) {
			page, err := auditPageWithRetry(ctx, c, p, token, limit)
			if err != nil {
				return nil, "", 0, falcon.HandleAPIError(err, "RTRAuditSessions")
			}
			return page.Sessions, page.Next, page.Total, nil
		})
	if err != nil {
		return AuditResult{}, err
	}
	return AuditResult{Sessions: sessions, Total: total}, nil
}

// auditPageWithRetry fetches one page, and requests it again after
// auditRetryDelay when it fails with transientAuditError, up to auditTries
// tries in all.
func auditPageWithRetry(ctx context.Context, c *client.CrowdStrikeAPISpecification, p AuditParams, token string, limit int64) (*auditPage, error) {
	for try := 1; ; try++ {
		page, err := fetchAuditPage(ctx, c, p, token, limit)
		if err == nil || try == auditTries || !strings.Contains(err.Error(), transientAuditError) {
			return page, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(auditRetryDelay):
		}
	}
}

// auditPage is one page of the audit log.
type auditPage struct {
	Sessions []*models.DomainSession
	Next     string
	Total    int64
}

func fetchAuditPage(ctx context.Context, c *client.CrowdStrikeAPISpecification, p AuditParams, token string, limit int64) (*auditPage, error) {
	params := real_time_response_audit.NewRTRAuditSessionsParamsWithContext(ctx)
	params.Filter = falcon.StringPtr(p.Filter)
	params.Sort = falcon.StringPtr(p.Sort)
	params.Limit = falcon.Ptr(strconv.FormatInt(limit, 10))
	// The next-page token goes in offset; a numeric offset is rejected.
	params.Offset = falcon.StringPtr(token)
	params.WithCommandInfo = falcon.Ptr(p.WithCommands)

	resp, err := c.RealTimeResponseAudit.RTRAuditSessions(params)
	if err != nil {
		return nil, err
	}
	page := &auditPage{}
	if resp.Payload == nil {
		return page, nil
	}
	if err := apiErrors(resp.Payload.Errors); err != nil {
		return nil, err
	}
	page.Sessions = resp.Payload.Resources
	if m := resp.Payload.Meta; m != nil && m.Pagination != nil {
		page.Next = m.Pagination.Next
		page.Total = m.Pagination.Total
	}
	return page, nil
}

func apiErrors(errs []*models.MsaAPIError) error {
	if msgs := ErrorMessages(errs); len(msgs) > 0 {
		return fmt.Errorf("%s", strings.Join(msgs, "; "))
	}
	return nil
}
