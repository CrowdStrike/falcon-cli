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

// Package rtr calls the Falcon Real Time Response (RTR) batch and session APIs.
package rtr

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/real_time_response"
	"github.com/crowdstrike/gofalcon/falcon/client/real_time_response_admin"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// Level is an RTR permission level. Each level has its own batch command
// endpoint and API scope, and each level accepts every command of the levels
// below it.
type Level int

// RTR permission levels, lowest first.
const (
	LevelReadOnly Level = iota
	LevelActiveResponder
	LevelAdmin
)

// Levels lists every level, lowest first.
var Levels = []Level{LevelReadOnly, LevelActiveResponder, LevelAdmin}

// String returns the level's name as used by the --level flag.
func (l Level) String() string {
	switch l {
	case LevelReadOnly:
		return "read-only"
	case LevelActiveResponder:
		return "active-responder"
	case LevelAdmin:
		return "admin"
	default:
		return fmt.Sprintf("level(%d)", int(l))
	}
}

// Operation returns the gofalcon operation that runs a batch command at this
// level. It is also the key for scope hints in falcon.HandleAPIError.
func (l Level) Operation() string {
	switch l {
	case LevelAdmin:
		return "BatchAdminCmd"
	case LevelActiveResponder:
		return "BatchActiveResponderCmd"
	default:
		return "BatchCmd"
	}
}

// HostSession is the state of one host in a batch, as returned by the batch
// session and batch command endpoints.
type HostSession = models.DomainMultiStatusSensorResponse

// InitBatchParams describes a batch session to open.
type InitBatchParams struct {
	// HostIDs are the device IDs to open sessions on.
	HostIDs []string
	// Timeout is how long the RTR cloud waits for hosts to connect.
	Timeout time.Duration
	// QueueOffline queues the session for hosts that are offline.
	QueueOffline bool
}

// InitBatch opens a batch session and returns its ID and the per-host
// session state, keyed by device ID. API errors are wrapped with
// falcon.HandleAPIError and keep their chain, so callers can test for
// context.DeadlineExceeded.
func InitBatch(ctx context.Context, c *client.CrowdStrikeAPISpecification, p InitBatchParams) (string, map[string]HostSession, error) {
	const op = "BatchInitSessions"
	params := real_time_response.NewBatchInitSessionsParamsWithContext(ctx)
	params.TimeoutDuration = falcon.Ptr(p.Timeout.String())
	params.Body = &models.DomainBatchInitSessionRequest{
		HostIds:      p.HostIDs,
		QueueOffline: falcon.Ptr(p.QueueOffline),
	}

	resp, err := c.RealTimeResponse.BatchInitSessions(params)
	if err != nil {
		return "", nil, falcon.HandleAPIError(err, op)
	}
	pl := resp.Payload
	if pl == nil || falcon.Deref(pl.BatchID) == "" {
		var apiErrs []*models.MsaAPIError
		if pl != nil {
			apiErrs = pl.Errors
		}
		return "", nil, fmt.Errorf("%s: no batch session was created%s", op, joinedErrors(apiErrs))
	}
	return *pl.BatchID, pl.Resources, nil
}

// ExecuteParams describes a command to run in an open batch session.
type ExecuteParams struct {
	// BatchID is the ID returned by InitBatch.
	BatchID string
	// HostIDs limits the command to these hosts of the batch.
	HostIDs []string
	// Level selects the batch command endpoint.
	Level Level
	// BaseCommand is the RTR base command (e.g. "ls").
	BaseCommand string
	// CommandString is the full command line.
	CommandString string
	// Timeout is how long the RTR cloud waits for hosts to answer.
	Timeout time.Duration
	// Persist stores the command, which is what queues it for offline hosts.
	Persist bool
}

// Execute runs a command on the hosts of a batch session through the batch
// endpoint for p.Level and returns the per-host results, keyed by device or
// session ID. It returns no error and no results when the API answered
// without any. API errors keep their chain, as for InitBatch.
func Execute(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ExecuteParams) (map[string]HostSession, error) {
	op := p.Level.Operation()
	body := &models.DomainBatchExecuteCommandRequest{
		BaseCommand:   falcon.Ptr(p.BaseCommand),
		BatchID:       falcon.Ptr(p.BatchID),
		CommandString: falcon.Ptr(p.CommandString),
		OptionalHosts: p.HostIDs,
		PersistAll:    falcon.Ptr(p.Persist),
	}
	timeout := falcon.Ptr(p.Timeout.String())

	var (
		payload *models.DomainMultiCommandExecuteResponseWrapper
		err     error
	)
	switch p.Level {
	case LevelAdmin:
		params := real_time_response_admin.NewBatchAdminCmdParamsWithContext(ctx)
		params.Body, params.TimeoutDuration = body, timeout
		var resp *real_time_response_admin.BatchAdminCmdCreated
		if resp, err = c.RealTimeResponseAdmin.BatchAdminCmd(params); err == nil {
			payload = resp.Payload
		}
	case LevelActiveResponder:
		params := real_time_response.NewBatchActiveResponderCmdParamsWithContext(ctx)
		params.Body, params.TimeoutDuration = body, timeout
		var resp *real_time_response.BatchActiveResponderCmdCreated
		if resp, err = c.RealTimeResponse.BatchActiveResponderCmd(params); err == nil {
			payload = resp.Payload
		}
	default:
		params := real_time_response.NewBatchCmdParamsWithContext(ctx)
		params.Body, params.TimeoutDuration = body, timeout
		var resp *real_time_response.BatchCmdCreated
		if resp, err = c.RealTimeResponse.BatchCmd(params); err == nil {
			payload = resp.Payload
		}
	}
	if err != nil {
		return nil, falcon.HandleAPIError(err, op)
	}

	if payload == nil || payload.Combined == nil || len(payload.Combined.Resources) == 0 {
		if payload != nil && len(payload.Errors) > 0 {
			return nil, fmt.Errorf("%s: command was not run%s", op, joinedErrors(payload.Errors))
		}
		return nil, nil
	}
	return payload.Combined.Resources, nil
}

const (
	// MaxSessionsPage is the largest page of session IDs ListSessions asks
	// for. The API's error for a larger limit names 100 as the maximum,
	// though live it accepts limits up to 1000.
	MaxSessionsPage = int64(100)
	// MaxSessionsDepth is the deepest offset+limit the sessions query
	// accepts. Past it, the API fails with HTTP 400 "could not list active
	// sessions" or returns an empty page with a total of 0.
	MaxSessionsDepth = int64(10000)
)

// SessionsParams selects the sessions ListSessions returns.
type SessionsParams struct {
	// Filter is an FQL expression.
	Filter string
	// Sort is an FQL sort expression.
	Sort string
	// Limit is the number of sessions to return. ListSessions fetches as many
	// pages as that takes. Values below 1 mean MaxSessionsPage. All overrides
	// it.
	Limit int64
	// All returns every matching session.
	All bool
}

// ListSessions returns the RTR sessions created by the calling API client,
// in API order, and the number of matches the API reports. It walks the
// session IDs with a numeric offset, at most MaxSessionsDepth deep, then
// fetches the records in batches. onPage, when not nil, is called after every
// page of IDs with the IDs fetched so far and the total; an error from it
// stops the walk and ListSessions returns it unchanged. A walk past
// MaxSessionsDepth returns a *falcon.DepthError or falcon.ErrMaxOffset, as
// falcon.WalkOffset does. On success the result is never nil.
func ListSessions(ctx context.Context, c *client.CrowdStrikeAPISpecification, p SessionsParams, onPage func(fetched, total int64) error) ([]*models.DomainSession, int64, error) {
	want := p.Limit
	if want < 1 {
		want = MaxSessionsPage
	}
	if p.All {
		want = 0
	}
	req := falcon.WalkRequest{Want: want, MaxPage: MaxSessionsPage, MaxDepth: MaxSessionsDepth, OnPage: onPage}
	ids, total, err := falcon.WalkOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]string, int64, error) {
		params := real_time_response.NewRTRListAllSessionsParamsWithContext(ctx)
		params.Limit = &limit
		params.Offset = falcon.Ptr(strconv.FormatInt(offset, 10))
		params.Filter = falcon.StringPtr(p.Filter)
		params.Sort = falcon.StringPtr(p.Sort)
		resp, err := c.RealTimeResponse.RTRListAllSessions(params)
		if err != nil {
			return nil, 0, falcon.HandleAPIError(err, "RTRListAllSessions")
		}
		if resp.Payload == nil {
			return nil, 0, nil
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
	if err != nil && !errors.Is(err, falcon.ErrMaxOffset) {
		return nil, total, err
	}
	sessions, ferr := falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: falcon.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.DomainSession, error) {
		params := real_time_response.NewRTRListSessionsParamsWithContext(ctx)
		params.Body = &models.MsaIdsRequest{Ids: batch}
		resp, err := c.RealTimeResponse.RTRListSessions(params)
		if err != nil {
			return nil, falcon.HandleAPIError(err, "RTRListSessions")
		}
		if resp.Payload == nil {
			return nil, nil
		}
		return resp.Payload.Resources, nil
	})
	if ferr != nil {
		return nil, 0, ferr
	}
	return sessions, total, err
}

// ErrorMessages formats API errors as "message (code N)" strings, skipping
// nil entries.
func ErrorMessages(apiErrs []*models.MsaAPIError) []string {
	var msgs []string
	for _, e := range apiErrs {
		if e == nil {
			continue
		}
		msg := falcon.Deref(e.Message)
		if code := falcon.Deref(e.Code); code != 0 {
			msg = fmt.Sprintf("%s (code %d)", msg, code)
		}
		msgs = append(msgs, strings.TrimSpace(msg))
	}
	return msgs
}

func joinedErrors(apiErrs []*models.MsaAPIError) string {
	msgs := ErrorMessages(apiErrs)
	if len(msgs) == 0 {
		return ""
	}
	return ": " + strings.Join(msgs, "; ")
}
