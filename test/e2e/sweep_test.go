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
	"fmt"
	"strings"

	. "github.com/onsi/ginkgo/v2"
)

// The sweep deletes what an interrupted write run left behind. It is not a
// test: `make test-e2e` leaves it out, and `make e2e-sweep` runs only it. It
// needs FALCON_E2E_WRITE like the write specs, and it only deletes objects
// whose name starts with e2ePrefix.
var _ = Describe("sweep", Label("sweep"), func() {
	BeforeEach(requireWrites)

	It("deletes leftover cloud groups", func(ctx SpecContext) {
		groups := falcon("cloud-groups", "list", "--all", "--filter", "name:*'"+e2ePrefix+"*'").records(ctx)
		var ids []string
		for _, g := range groups {
			// The filter is a wildcard match, so check the prefix again
			// before anything is deleted.
			if name := str(g, "name"); strings.HasPrefix(name, e2ePrefix) {
				ids = append(ids, str(g, "id"))
				fmt.Fprintf(GinkgoWriter, "deleting cloud group %s (%s)\n", str(g, "id"), name)
			}
		}
		if len(ids) == 0 {
			Skip("no leftover cloud groups")
		}
		falcon(append(append([]string{"cloud-groups", "delete"}, ids...), "--yes")...).ok(ctx)
	})

	It("deletes leftover suppression rules", func(ctx SpecContext) {
		rules := falcon("suppression", "list", "--all", "--filter", "name:*'"+e2ePrefix+"*'").records(ctx)
		var ids []string
		for _, r := range rules {
			if name := str(r, "name"); strings.HasPrefix(name, e2ePrefix) {
				ids = append(ids, str(r, "id"))
				fmt.Fprintf(GinkgoWriter, "deleting suppression rule %s (%s)\n", str(r, "id"), name)
			}
		}
		if len(ids) == 0 {
			Skip("no leftover suppression rules")
		}
		falcon(append(append([]string{"suppression", "delete"}, ids...), "--yes")...).ok(ctx)
	})
})
