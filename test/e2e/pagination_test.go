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
	"net/http"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("falcon fcs --all", Label("fcs", "pagination"), func() {

	// iom list pages its ID query with an after token.
	Describe("iom list (token paging)", Label("iom"), func() {
		const (
			queryPath    = "/cloud-security-evaluations/queries/ioms/v1"
			entitiesPath = "/cloud-security-evaluations/entities/ioms/v1"
		)
		var pages map[string]string

		BeforeEach(func() {
			pages = map[string]string{
				"":           "iom_query_page1.json",
				"tok-page-2": "iom_query_page2.json",
			}
		})

		serve := func() (*requestLog, func(...string) (string, error)) {
			server, log := newPagedMockServer(
				[]pagedRoute{{method: http.MethodGet, prefix: queryPath, param: "after", pages: pages}},
				[]route{{method: http.MethodGet, prefix: entitiesPath, fixture: "iom_entities_paged.json"}},
			)
			DeferCleanup(server.Close)
			f, stdout := newTestFactory(server)
			return log, func(args ...string) (string, error) { return runFCS(f, stdout, args...) }
		}

		It("follows the after token across every page", func() {
			log, run := serve()

			out, err := run("iom", "list", "--all", "--limit", "2")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("rule-page1-a"))
			Expect(out).To(ContainSubstring("rule-page1-b"))
			Expect(out).To(ContainSubstring("rule-page2-c"))

			Expect(log.paramsFor(queryPath, "after")).To(Equal([]string{"", "tok-page-2"}))
			Expect(log.paramsFor(queryPath, "limit")).To(Equal([]string{"2", "2"}))
			Expect(log.paramsFor(queryPath, "offset")).To(Equal([]string{"", ""}))
			// All three IDs fit in one entities batch.
			Expect(log.queriesFor(entitiesPath)).To(HaveLen(1))
			Expect(log.queriesFor(entitiesPath)[0]["ids"]).To(Equal([]string{"iom-001", "iom-002", "iom-003"}))
		})

		It("uses the API maximum page size when --limit is not set", func() {
			log, run := serve()

			out, err := run("iom", "list", "--all")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(log.paramsFor(queryPath, "limit")).To(HaveEach("1000"))
		})

		It("applies --grep to the combined pages", func() {
			_, run := serve()

			out, err := run("iom", "list", "--all", "--limit", "2", "--grep", "page2")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("rule-page2-c"))
			Expect(out).NotTo(ContainSubstring("rule-page1-a"))
		})

		It("fails without partial output when a later page fails", func() {
			delete(pages, "tok-page-2")
			log, run := serve()

			out, err := run("iom", "list", "--all", "--limit", "2")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("query IOM findings"))
			Expect(out).NotTo(ContainSubstring("rule-page1-a"))
			Expect(log.queriesFor(entitiesPath)).To(BeEmpty())
		})
	})

	// risks list pages a combined endpoint with a numeric offset.
	Describe("risks list (offset paging)", Label("risks"), func() {
		const risksPath = "/cloud-security-risks/combined/cloud-risks/v1"
		var pages map[string]string

		BeforeEach(func() {
			pages = map[string]string{
				"0": "risks_page1.json",
				"2": "risks_page2.json",
			}
		})

		serve := func() (*requestLog, func(...string) (string, error)) {
			server, log := newPagedMockServer(
				[]pagedRoute{{method: http.MethodGet, prefix: risksPath, param: "offset", pages: pages}},
				nil,
			)
			DeferCleanup(server.Close)
			f, stdout := newTestFactory(server)
			return log, func(args ...string) (string, error) { return runFCS(f, stdout, args...) }
		}

		It("walks offsets until the reported total", func() {
			log, run := serve()

			out, err := run("risks", "list", "--all", "--limit", "2")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("risk-001"))
			Expect(out).To(ContainSubstring("risk-002"))
			Expect(out).To(ContainSubstring("risk-003"))
			Expect(log.paramsFor(risksPath, "offset")).To(Equal([]string{"0", "2"}))
			Expect(log.paramsFor(risksPath, "limit")).To(Equal([]string{"2", "2"}))
		})

		It("still fetches a single page without --all", func() {
			log, run := serve()

			out, err := run("risks", "list", "--limit", "2")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("risk-002"))
			Expect(out).NotTo(ContainSubstring("risk-003"))
			Expect(log.paramsFor(risksPath, "offset")).To(Equal([]string{"0"}))
		})

		It("applies --sort-by across pages", func() {
			_, run := serve()

			out, err := run("risks", "list", "--all", "--limit", "2", "--sort-by", "-provider", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			gcp := strings.Index(out, "risk-003")
			azure := strings.Index(out, "risk-002")
			aws := strings.Index(out, "risk-001")
			Expect(gcp).To(BeNumerically(">=", 0))
			Expect(gcp).To(BeNumerically("<", azure))
			Expect(azure).To(BeNumerically("<", aws))
		})

		It("renders an empty JSON list when nothing matches", func() {
			pages = map[string]string{"0": "assets_query_empty.json"}
			_, run := serve()

			out, err := run("risks", "list", "--all", "--output", "json")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(strings.TrimSpace(out)).To(Equal("[]"))
		})

		It("rejects --all with --offset", func() {
			_, run := serve()

			_, err := run("risks", "list", "--all", "--offset", "10")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("[all offset]"))
		})
	})
})
