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
package cloudgroups

import (
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/groups"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewCmdAggregate represents the cloud-groups aggregate command.
func NewCmdAggregate(f *factory.Factory) *cobra.Command {
	var (
		groupBy string
		out     string
		table   cmdutil.TableFormattingOptions
	)

	cmd := &cobra.Command{
		Use:         "aggregate",
		Short:       "Count cloud groups, grouped by a field",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudGroupsRead),
		Long: templates.LongDesc(`
			Count the cloud groups for each value of one field, the most
			first. Use it to find the values that --filter takes. The API
			has no aggregate endpoint, so the CLI reads every group and
			counts them. A group with no value isn't counted; for owner, a
			group counts for its first owner.`),
		Example: templates.Examples(`
			# The environments in use, and how many groups each has
			falcon cloud-groups aggregate --group-by environment

			# Then list the groups of one of them
			falcon cloud-groups list --filter "environment:'prod'"

			# Only the business units, one per line
			falcon cloud-groups aggregate --group-by business_unit --columns value --no-headers
		`),
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := f.FalconClient()
			if err != nil {
				return err
			}
			buckets, err := groups.Aggregate(cmd.Context(), c, groupBy)
			if err != nil {
				return err
			}
			return output.NewPrinter(output.Format(out), bucketTable, table.ToOutputTableOptions()).Print(f.IOStreams.Out, buckets)
		},
	}

	cmdutil.StringChoiceVar(cmd, &groupBy, "group-by", "", "Field to count by", groups.GroupByFields)
	_ = cmd.MarkFlagRequired("group-by")
	cmdutil.AddOutputFlag(cmd, &out)
	cmdutil.AddTableFormattingFlags(cmd, &table, bucketTable)
	return cmd
}

// bucketTable is the table of Aggregate's buckets: the value of the
// --group-by field, then the count. A bucket is not a record, so the table
// has no ID.
var bucketTable = &output.TableDefinition{
	Headers: []string{"VALUE", "COUNT"},
	RowFunc: func(item any) []string {
		b, ok := item.(groups.Bucket)
		if !ok {
			return []string{"", ""}
		}
		return []string{b.Value, fmt.Sprint(b.Count)}
	},
}
