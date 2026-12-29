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

package compliance

import (
	"github.com/crowdstrike/gofalcon/falcon/client/cloud_security_compliance"
	"github.com/go-openapi/runtime"
	"github.com/go-openapi/strfmt"
)

// repeatedIDs sends ids as one ids= parameter for each ID.
//
// The spec gives the posture summaries endpoints a csv ids parameter, so
// gofalcon sends ids=a,b,c. Live, the API answers that with HTTP 404 "not
// found", even for IDs it knows; it needs ids=a&ids=b&ids=c. The option
// runs the generated writer, then sets ids again.
func repeatedIDs(ids []string) cloud_security_compliance.ClientOption {
	return func(op *runtime.ClientOperation) {
		gen := op.Params
		op.Params = runtime.ClientRequestWriterFunc(func(r runtime.ClientRequest, reg strfmt.Registry) error {
			if err := gen.WriteToRequest(r, reg); err != nil {
				return err
			}
			if len(ids) == 0 {
				return nil
			}
			return r.SetQueryParam("ids", ids...)
		})
	}
}
