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

package alerts

import (
	"fmt"
	"slices"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
)

// Column is one table column of an alert.
type Column struct {
	Header string
	Value  func(a *models.DetectsAlert) string
}

// extra returns a product-specific field that the gofalcon model does not
// declare, as text. Lists of strings are joined with commas.
func extra(a *models.DetectsAlert, key string) string {
	v, ok := a.DetectsAlertAdditionalProperties[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case []any:
		parts := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok && s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	default:
		return fmt.Sprint(t)
	}
}

func extraCol(header, key string) Column {
	return Column{Header: header, Value: func(a *models.DetectsAlert) string { return extra(a, key) }}
}

// alertName is the name the console shows for an alert: its display name,
// or its name when it has none.
func alertName(a *models.DetectsAlert) string {
	if n := falcon.Deref(a.DisplayName); n != "" {
		return n
	}
	return falcon.Deref(a.Name)
}

// The common columns. Every product fills them.
var (
	colCreated  = Column{"CREATED", func(a *models.DetectsAlert) string { return cmdutil.FormatDate(a.CreatedTimestamp) }}
	colProduct  = Column{"PRODUCT", func(a *models.DetectsAlert) string { return falcon.Deref(a.Product) }}
	colSeverity = Column{"SEVERITY", func(a *models.DetectsAlert) string { return falcon.Deref(a.SeverityName) }}
	colStatus   = Column{"STATUS", func(a *models.DetectsAlert) string { return falcon.Deref(a.Status) }}
	colName     = Column{"NAME", alertName}
	colAssigned = Column{"ASSIGNED", func(a *models.DetectsAlert) string { return falcon.Deref(a.AssignedToName) }}
	// colID is always the last column and is never truncated, so it can be
	// copied in full.
	colID = Column{"COMPOSITE_ID", func(a *models.DetectsAlert) string { return falcon.Deref(a.CompositeID) }}
)

// Product-specific columns, used by the catalog in catalog.go.
var (
	colHost = Column{"HOST", func(a *models.DetectsAlert) string {
		if a.Device != nil {
			return a.Device.Hostname
		}
		return ""
	}}
	colUser          = Column{"USER", func(a *models.DetectsAlert) string { return a.UserName }}
	colFile          = Column{"FILE", func(a *models.DetectsAlert) string { return a.Filename }}
	colTactic        = Column{"TACTIC", func(a *models.DetectsAlert) string { return falcon.Deref(a.Tactic) }}
	colTechnique     = Column{"TECHNIQUE", func(a *models.DetectsAlert) string { return falcon.Deref(a.Technique) }}
	colHosts         = extraCol("HOSTS", "host_names")
	colUsers         = extraCol("USERS", "user_names")
	colCluster       = extraCol("CLUSTER", "cluster_name")
	colNamespace     = extraCol("NAMESPACE", "namespace")
	colResource      = extraCol("RESOURCE", "resource_name")
	colDetectionType = extraCol("DETECTION_TYPE", "detection_type")
	colSourceAccount = extraCol("SOURCE_ACCOUNT", "source_account_name")
	colCloud         = extraCol("CLOUD", "cloud_provider")
	colCloudAccount  = extraCol("CLOUD_ACCOUNT", "cloud_account_id")
	colRegion        = extraCol("REGION", "cloud_region")
	colEvent         = extraCol("EVENT", "event_name")
	colModel         = extraCol("MODEL", "mobile_model")
	colOSVersion     = extraCol("OS_VERSION", "os_version")
	colDataRule      = extraCol("RULE", "fdp_detection_rule_name")
	colDomain        = extraCol("DOMAIN", "domain")
	colRegistrar     = extraCol("REGISTRAR", "registrar")
	colReconRule     = extraCol("RULE", "rule_name")
	colReconSource   = extraCol("SOURCE", "source")
	colAIApp         = extraCol("APP", "app_name")
	colVerdict       = extraCol("VERDICT", "verdict")
)

// columnsFor returns the table columns for a list of alerts: the common
// columns, then the columns of the product when exactly one catalog product
// is selected, then the ID.
func columnsFor(products []string) []Column {
	cols := []Column{colCreated, colProduct, colSeverity, colStatus, colName}
	if len(products) == 1 {
		if p, ok := LookupProduct(products[0]); ok {
			// The product column says the same thing on every row.
			cols = []Column{colCreated, colSeverity, colStatus, colName}
			cols = append(cols, p.Columns...)
		}
	}
	return append(cols, colAssigned, colID)
}

// allColumns returns every column an alert table can have:
// the common columns, the columns of every catalog product, and the ID last.
// --columns and --sort-by accept these names; a name that is not in the
// table for the --product given is an error when the table is printed.
func allColumns() []Column {
	var all []Column
	add := func(cols ...Column) {
		for _, c := range cols {
			if !slices.ContainsFunc(all, func(a Column) bool { return a.Header == c.Header }) {
				all = append(all, c)
			}
		}
	}
	add(colCreated, colProduct, colSeverity, colStatus, colName)
	for _, p := range Products {
		add(p.Columns...)
	}
	add(colAssigned, colID)
	return all
}

// columnsHelp returns the Columns section of the alerts list help: the
// columns of every table, then the columns that each --product adds.
func columnsHelp() string {
	headers := func(cols ...Column) []string {
		out := make([]string, len(cols))
		for i, c := range cols {
			out[i] = c.Header
		}
		return out
	}
	groups := []cmdutil.ColumnGroup{{
		Label:   "Always",
		Columns: headers(colCreated, colSeverity, colStatus, colName, colAssigned, colID),
	}, {
		Label:   "Without one --product",
		Columns: headers(colProduct),
	}}
	for _, p := range Products {
		if len(p.Columns) > 0 {
			groups = append(groups, cmdutil.ColumnGroup{Label: "--product " + p.Name, Columns: headers(p.Columns...)})
		}
	}
	return cmdutil.ColumnsHelp(groups...)
}

// alertTable returns a table definition for the given columns.
func alertTable(cols []Column) *output.TableDefinition {
	headers := make([]string, len(cols))
	for i, c := range cols {
		headers[i] = c.Header
	}
	return &output.TableDefinition{
		Headers: headers,
		ID:      colID.Header,
		RowFunc: func(item any) []string {
			row := make([]string, len(cols))
			a, ok := item.(*models.DetectsAlert)
			if !ok || a == nil {
				return row
			}
			for i, c := range cols {
				row[i] = c.Value(a)
			}
			return row
		},
	}
}
