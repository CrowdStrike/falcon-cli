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
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("flight-control", Label("flight-control"), func() {
	It("get returns the child CIDs that list returns", func(ctx SpecContext) {
		list := falcon("flight-control", "list").records(ctx)
		needData(len(list), 1, "child CIDs")
		cids := field(list, "child_cid")
		if len(cids) > 2 {
			cids = cids[:2]
		}
		got := falcon(append([]string{"flight-control", "get"}, cids...)...).records(ctx)
		Expect(field(got, "child_cid")).To(ConsistOf(cids))
	})

	const unknown = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

	// The API answers 207 when some CIDs are unknown, and the command prints
	// the known ones, then names the rest.
	It("prints the known child, then fails naming an unknown CID", func(ctx SpecContext) {
		list := falcon("flight-control", "list").records(ctx)
		needData(len(list), 1, "child CIDs")
		cid := str(list[0], "child_cid")
		res := falcon("flight-control", "get", cid, unknown, "--output", "json").fails(ctx, "1 of 2 IDs did not match any child CID: "+unknown)
		Expect(field(mustRecords(res), "child_cid")).To(Equal([]string{cid}))
	})

	// The API answers 404 when every CID is unknown. The command reads that
	// as no child found, prints an empty list, and names the CID.
	It("prints nothing, then fails naming the CID, when no CID is known", func(ctx SpecContext) {
		res := falcon("flight-control", "get", unknown, "--output", "json").fails(ctx, "1 of 1 IDs did not match any child CID: "+unknown)
		Expect(mustRecords(res)).To(BeEmpty())
	})

	It("rejects a value that is not a CID before calling the API", func(ctx SpecContext) {
		falcon("flight-control", "get", "not-a-cid").fails(ctx, "not a CID")
	})
})
