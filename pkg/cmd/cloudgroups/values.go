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
	"slices"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/groups"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

func NewCmdValues(f *factory.Factory) *cobra.Command {
	var field string

	cmd := &cobra.Command{
		Use:         "values",
		Short:       "List valid values for a filterable field",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudGroupsRead),
		Long: templates.LongDesc(`
			Fetch all cloud groups and return the distinct non-empty values for a field.
			Use this to discover valid FQL filter values — the CLI equivalent of a UI dropdown.

			Supported fields: environment, business_unit, business_impact, owner`),
		Example: templates.Examples(`
			# See what environments exist (use in --filter)
			falcon cloud-groups values --field environment

			# See what business units exist
			falcon cloud-groups values --field business_unit

			# Then filter by one of those values
			falcon cloud-groups list --filter "environment:'production'"
		`),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !slices.Contains(groups.ValueFields, field) {
				return cmdutil.FlagErrorf("unknown field %q\n  Supported fields: %s\n\n  Example: falcon cloud-groups values --field environment",
					field, strings.Join(groups.ValueFields, ", "))
			}

			falconClient, err := f.FalconClient()
			if err != nil {
				return err
			}

			values, err := groups.DistinctValues(cmd.Context(), falconClient, field)
			if err != nil {
				return err
			}

			if len(values) == 0 {
				fmt.Fprintf(f.IOStreams.Out, "No values found for field %q (all groups have it empty).\n", field)
				return nil
			}

			fmt.Fprintf(f.IOStreams.Out, "Valid values for %q:\n", field)
			for _, v := range values {
				fmt.Fprintf(f.IOStreams.Out, "  %s\n", v)
			}
			fmt.Fprintf(f.IOStreams.Out, "\nUse in a filter: --filter \"%s:'%s'\"\n", field, values[0])
			return nil
		},
	}

	cmd.Flags().StringVar(&field, "field", "", "Field to list values for (environment, business_unit, business_impact, owner)")
	_ = cmd.MarkFlagRequired("field")
	return cmd
}
