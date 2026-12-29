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

package hosts

import (
	"strconv"
	"time"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/go-openapi/strfmt"
)

// hostHeaders are the table columns for host output. Names are usable with
// --columns and --sort-by.
var hostHeaders = []string{
	"HOSTNAME", "PLATFORM", "OS_VERSION", "STATUS",
	"LAST_SEEN", "AGENT_VERSION", "LOCAL_IP", "TAGS", "GROUPS", "DEVICE_ID",
}

// hostTableDef renders *models.DeviceapiDeviceSwagger as a table row.
var hostTableDef = &output.TableDefinition{
	Headers: hostHeaders,
	ID:      "DEVICE_ID",
	RowFunc: func(item any) []string {
		d, ok := item.(*models.DeviceapiDeviceSwagger)
		if !ok {
			return make([]string, len(hostHeaders))
		}
		return hostRow(d)
	},
}

// hostRow maps a device record to the hostHeaders columns.
func hostRow(d *models.DeviceapiDeviceSwagger) []string {
	if d == nil {
		return make([]string, len(hostHeaders))
	}
	return []string{
		d.Hostname,
		d.PlatformName,
		d.OsVersion,
		d.Status,
		formatTimestamp(d.LastSeen),
		d.AgentVersion,
		d.LocalIP,
		strconv.Itoa(len(d.Tags)),
		strconv.Itoa(len(d.Groups)),
		falcon.Deref(d.DeviceID),
	}
}

// formatTimestamp renders an RFC 3339 device timestamp as "YYYY-MM-DD".
// The device API returns timestamps as plain strings; anything that does not
// parse is shown verbatim so no information is lost.
func formatTimestamp(s string) string {
	if s == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	dt := strfmt.DateTime(t)
	return cmdutil.FormatDate(&dt)
}
