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

package kubernetes

import (
	"testing"

	"github.com/crowdstrike/gofalcon/falcon/models"
)

// TestTableDates checks that every date column prints YYYY-MM-DD, as the
// command standard says, and not the API's full time string.
func TestTableDates(t *testing.T) {
	t.Parallel()
	ts := "2026-12-21T10:04:05Z"
	for _, tt := range []struct {
		name string
		row  []string
		col  int
	}{
		{"images CREATED", imageTableDef.RowFunc(&models.ModelsAPICustomerAndImage{CreatedAt: &ts}), 3},
		{"containers FIRST_SEEN", containerTableDef.RowFunc(&models.ModelsContainer{FirstSeen: ts}), 4},
		{"detections LAST_DETECTED", detectionTableDef.RowFunc(&models.ModelsAPICombinedDetections{LastDetected: &ts}), 5},
	} {
		if got := tt.row[tt.col]; got != "2026-12-21" {
			t.Errorf("%s = %q, want 2026-12-21", tt.name, got)
		}
	}
}
