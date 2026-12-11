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

package e2e_test

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/crowdstrike/falcon-cli/pkg/falcon/rtr"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// The RTR specs only read: sessions, the script and put-file libraries, and
// the audit log. rtr run opens sessions on hosts, so it has no live spec.
var _ = Describe("rtr", Label("rtr"), func() {
	It("lists sessions within the limit", func(ctx SpecContext) {
		sessions := call(ctx, func(ctx context.Context) ([]*models.DomainSession, error) {
			return rtr.ListSessions(ctx, apiClient, rtr.SessionsParams{Limit: pageSize})
		})
		within(sessions)
	})

	It("lists scripts without their content, and gets them back", func(ctx SpecContext) {
		scripts := call(ctx, func(ctx context.Context) ([]*rtr.LibraryFile, error) {
			return rtr.ListScripts(ctx, apiClient, rtr.ScriptsParams{})
		})
		for _, s := range scripts {
			Expect(s.Content).To(BeEmpty(), "ListScripts returned script content")
		}
		if len(scripts) == 0 {
			Skip("the tenant has no RTR scripts")
		}

		id := scripts[0].ID
		got := call(ctx, func(ctx context.Context) ([]*rtr.LibraryFile, error) {
			return rtr.GetScripts(ctx, apiClient, []string{id, "not-a-script-id"})
		})
		Expect(got).To(HaveLen(1))
		Expect(got[0].ID).To(Equal(id))
	})

	It("lists put-files without their content", func(ctx SpecContext) {
		files := call(ctx, func(ctx context.Context) ([]*rtr.LibraryFile, error) {
			return rtr.ListPutFiles(ctx, apiClient, rtr.LibraryParams{})
		})
		for _, f := range files {
			Expect(f.Content).To(BeEmpty(), "ListPutFiles returned file content")
		}
	})

	It("pages the audit log and reports whether there is more", Label("pagination"), func(ctx SpecContext) {
		first := call(ctx, func(ctx context.Context) (rtr.AuditResult, error) {
			return rtr.ListAudit(ctx, apiClient, rtr.AuditParams{Limit: 1})
		})
		Expect(len(first.Sessions)).To(BeNumerically("<=", 1))
		if first.Total > 1 {
			Expect(first.More).To(BeTrue())
		}

		withCommands := call(ctx, func(ctx context.Context) (rtr.AuditResult, error) {
			return rtr.ListAudit(ctx, apiClient, rtr.AuditParams{Limit: 1, WithCommands: true})
		})
		Expect(len(withCommands.Sessions)).To(BeNumerically("<=", 1))
	})
})
