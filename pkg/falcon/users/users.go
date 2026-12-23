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

// Package users calls the Falcon user management APIs.
package users

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/user_management"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// MaxListPage is the largest page the users query endpoint returns. It
// rejects a larger limit with HTTP 400. Live, it pages to any offset, so List
// sets no depth window.
const MaxListPage = int64(500)

// emailsPerQuery caps how many uid clauses Lookup puts in one FQL filter.
const emailsPerQuery = 100

// Role actions accepted by ChangeRoles.
const (
	ActionGrant  = "grant"
	ActionRevoke = "revoke"
)

// ErrNotFound is returned by Lookup when a user reference matches no user.
var ErrNotFound = errors.New("user not found")

// ListParams selects the users List returns.
type ListParams struct {
	// Filter is an FQL expression.
	Filter string
	// Sort is an FQL sort expression (e.g. "uid|asc").
	Sort string
	// Limit is the number of users to return. List fetches as many pages as
	// that takes. Values below 1 mean MaxListPage. All overrides it.
	Limit int64
	// All returns every matching user.
	All bool
}

// List returns the users matching p, in API order, and the number of
// matches the API reports. It walks the user IDs first, then fetches the
// records in batches. onPage, when not nil, is called after every page of IDs
// with the IDs fetched so far and the total; an error from it stops the walk
// and List returns it unchanged. On success the result is never nil.
func List(ctx context.Context, c *client.CrowdStrikeAPISpecification, p ListParams, onPage func(fetched, total int64) error) ([]*models.DomainUser, int64, error) {
	want := p.Limit
	if want < 1 {
		want = MaxListPage
	}
	if p.All {
		want = 0
	}
	req := falcon.WalkRequest{Want: want, MaxPage: MaxListPage, OnPage: onPage}
	ids, total, err := falcon.WalkOffset(ctx, req, func(ctx context.Context, offset, limit int64) ([]string, int64, error) {
		qp := user_management.NewQueryUserV1Params().WithContext(ctx)
		qp.Limit = &limit
		qp.Offset = &offset
		qp.Filter = falcon.StringPtr(p.Filter)
		qp.Sort = falcon.StringPtr(p.Sort)
		resp, err := c.UserManagement.QueryUserV1(qp)
		if err != nil {
			return nil, 0, falcon.HandleAPIError(err, "QueryUserV1")
		}
		if resp.Payload == nil {
			return nil, 0, nil
		}
		return resp.Payload.Resources, falcon.MetaTotal(resp.Payload.Meta), nil
	})
	if err != nil {
		return nil, 0, err
	}
	users, err := falcon.FetchBatched(ctx, ids, falcon.BatchOptions{Size: falcon.MaxIDsPerRequest}, func(ctx context.Context, batch []string) ([]*models.DomainUser, error) {
		return retrieve(ctx, c, batch)
	})
	if err != nil {
		return nil, 0, err
	}
	return users, total, nil
}

// IsEmail reports whether ref is a login email rather than a UUID.
func IsEmail(ref string) bool {
	return strings.Contains(ref, "@")
}

// Lookup resolves each ref, a user UUID or login email, to its user record.
// Both are matched case-insensitively. The result keeps the order of refs and
// lists a user once even if several refs name it. If any ref matches no user,
// Lookup returns an error wrapping ErrNotFound that names every missing ref.
func Lookup(ctx context.Context, c *client.CrowdStrikeAPISpecification, refs []string) ([]*models.DomainUser, error) {
	var emails []string
	uuids := map[string]struct{}{}
	var uuidOrder []string
	addUUID := func(id string) {
		if _, ok := uuids[id]; !ok {
			uuids[id] = struct{}{}
			uuidOrder = append(uuidOrder, id)
		}
	}

	for _, ref := range refs {
		if IsEmail(ref) {
			emails = append(emails, ref)
		} else {
			addUUID(strings.ToLower(ref))
		}
	}

	for start := 0; start < len(emails); start += emailsPerQuery {
		batch := emails[start:min(start+emailsPerQuery, len(emails))]
		p := user_management.NewQueryUserV1Params().WithContext(ctx)
		p.Filter = falcon.Ptr(emailFilter(batch))
		p.Limit = falcon.Int64Ptr(int64(len(batch)))
		resp, err := c.UserManagement.QueryUserV1(p)
		if err != nil {
			return nil, falcon.HandleAPIError(err, "QueryUserV1")
		}
		if resp.Payload != nil {
			for _, id := range resp.Payload.Resources {
				addUUID(strings.ToLower(id))
			}
		}
	}

	byUUID := map[string]*models.DomainUser{}
	byEmail := map[string]*models.DomainUser{}
	if len(uuidOrder) > 0 {
		found, err := retrieve(ctx, c, uuidOrder)
		if err != nil {
			return nil, err
		}
		for _, u := range found {
			if u == nil {
				continue
			}
			byUUID[strings.ToLower(u.UUID)] = u
			byEmail[strings.ToLower(u.UID)] = u
		}
	}

	var users []*models.DomainUser
	var missing []string
	seen := map[*models.DomainUser]bool{}
	for _, ref := range refs {
		var u *models.DomainUser
		if IsEmail(ref) {
			u = byEmail[strings.ToLower(ref)]
		} else {
			u = byUUID[strings.ToLower(ref)]
		}
		switch {
		case u == nil:
			missing = append(missing, ref)
		case !seen[u]:
			seen[u] = true
			users = append(users, u)
		}
	}

	if len(missing) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, strings.Join(missing, ", "))
	}
	return users, nil
}

func retrieve(ctx context.Context, c *client.CrowdStrikeAPISpecification, uuids []string) ([]*models.DomainUser, error) {
	p := user_management.NewRetrieveUsersGETV1Params().WithContext(ctx)
	p.Body = &models.MsaspecIdsRequest{Ids: uuids}
	resp, err := c.UserManagement.RetrieveUsersGETV1(p)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "RetrieveUsersGETV1")
	}
	if resp.Payload == nil {
		return nil, nil
	}
	return resp.Payload.Resources, nil
}

// fqlQuote returns v as a single-quoted FQL string literal.
func fqlQuote(v string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
}

// emailFilter builds an FQL filter that matches any of the login emails.
func emailFilter(emails []string) string {
	clauses := make([]string, len(emails))
	for i, e := range emails {
		clauses[i] = "uid:" + fqlQuote(e)
	}
	return strings.Join(clauses, ",")
}

// CreateParams describes the user Create makes.
type CreateParams struct {
	// Email is the user's Falcon login.
	Email     string
	FirstName string
	LastName  string
}

// Create makes a Falcon console user and returns its record.
func Create(ctx context.Context, c *client.CrowdStrikeAPISpecification, p CreateParams) (*models.DomainUser, error) {
	params := user_management.NewCreateUserV1Params().WithContext(ctx)
	params.Body = &models.DomainCreateUserRequest{
		UID:       p.Email,
		FirstName: p.FirstName,
		LastName:  p.LastName,
	}
	resp, err := c.UserManagement.CreateUserV1(params)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "CreateUserV1")
	}
	if resp.Payload == nil || len(resp.Payload.Resources) == 0 || resp.Payload.Resources[0] == nil {
		if resp.Payload != nil {
			if err := payloadErrors(resp.Payload.Errors); err != nil {
				return nil, fmt.Errorf("CreateUserV1: %w", err)
			}
		}
		return nil, errors.New("CreateUserV1: the API returned no user record")
	}
	return resp.Payload.Resources[0], nil
}

// Delete permanently deletes the user with the given UUID.
func Delete(ctx context.Context, c *client.CrowdStrikeAPISpecification, uuid string) error {
	p := user_management.NewDeleteUserV1Params().WithContext(ctx)
	p.UserUUID = uuid
	if _, err := c.UserManagement.DeleteUserV1(p); err != nil {
		return falcon.HandleAPIError(err, "DeleteUserV1")
	}
	return nil
}

// ListRoles returns every role that can be granted in the customer account.
// It never returns a nil slice on success.
func ListRoles(ctx context.Context, c *client.CrowdStrikeAPISpecification) ([]*models.DomainRole, error) {
	qresp, err := c.UserManagement.QueriesRolesV1(user_management.NewQueriesRolesV1Params().WithContext(ctx))
	if err != nil {
		return nil, falcon.HandleAPIError(err, "QueriesRolesV1")
	}
	var ids []string
	if qresp.Payload != nil {
		ids = qresp.Payload.Resources
	}
	if len(ids) == 0 {
		return []*models.DomainRole{}, nil
	}

	rp := user_management.NewEntitiesRolesGETV2Params().WithContext(ctx)
	rp.Body = &models.MsaspecIdsRequest{Ids: ids}
	rresp, err := c.UserManagement.EntitiesRolesGETV2(rp)
	if err != nil {
		return nil, falcon.HandleAPIError(err, "EntitiesRolesGETV2")
	}
	if rresp.Payload == nil || rresp.Payload.Resources == nil {
		return []*models.DomainRole{}, nil
	}
	return rresp.Payload.Resources, nil
}

// RoleChange describes a grant or revoke of roles for one user.
type RoleChange struct {
	// Action is ActionGrant or ActionRevoke.
	Action string
	// CID is the customer the roles apply to: a bare, lowercase CID.
	CID string
	// UUID is the user's UUID.
	UUID    string
	RoleIDs []string
}

// ChangeRoles grants or revokes roles for a single user. Errors the API
// reports in an otherwise successful response are returned too.
func ChangeRoles(ctx context.Context, c *client.CrowdStrikeAPISpecification, r RoleChange) error {
	p := user_management.NewUserRolesActionV1Params().WithContext(ctx)
	p.Body = &models.FlightcontrolapiGrantInput{
		Action:  r.Action,
		Cid:     r.CID,
		UUID:    r.UUID,
		RoleIds: r.RoleIDs,
	}
	resp, err := c.UserManagement.UserRolesActionV1(p)
	if err != nil {
		return falcon.HandleAPIError(err, "UserRolesActionV1")
	}
	if resp.Payload != nil {
		if err := payloadErrors(resp.Payload.Errors); err != nil {
			return fmt.Errorf("UserRolesActionV1: %w", err)
		}
	}
	return nil
}

// payloadErrors joins the errors reported in an otherwise successful response body.
func payloadErrors(apiErrs []*models.MsaAPIError) error {
	var errs []error
	for _, e := range apiErrs {
		if e != nil && e.Message != nil {
			errs = append(errs, errors.New(*e.Message))
		}
	}
	return errors.Join(errs...)
}
