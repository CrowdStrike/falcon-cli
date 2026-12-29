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

package cloudpolicies

import (
	"fmt"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewPoliciesCmd represents the cloud-policies command group.
func NewPoliciesCmd(f *factory.Factory) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "cloud-policies",
		Short: "Manage cloud security policies and rules",
		Annotations: cmdutil.Annotations(
			falcon.ScopeCloudPoliciesRead,
			falcon.ScopeCloudPoliciesWrite,
		),
		Long: templates.LongDesc(`
            Manage Falcon Cloud Security policies, rules, and related resources.
            Provides full lifecycle management for custom and default policy rules.`),
		Example: templates.Examples(`
            # List all policy rules
            falcon cloud-policies rules list

            # Get a specific rule by ID
            falcon cloud-policies rules get <uuid>

            # Create a custom rule
            falcon cloud-policies rules create --name "My Rule" --description "Checks for X" --provider AWS --logic "resource.public == true"

            # Delete a rule
            falcon cloud-policies rules delete <uuid>
        `),
	}

	cmd.AddCommand(
		NewRulesCmd(f),
		NewOverridesCmd(f),
	)
	return cmd
}

var ruleTableDef = &output.TableDefinition{
	Headers: []string{"NAME", "SEVERITY", "PROVIDER", "DOMAIN", "UPDATED_AT", "UUID"},
	ID:      "UUID",
	RowFunc: func(item any) []string {
		r, ok := item.(*models.ApimodelsRule)
		if !ok || r == nil {
			return nil
		}

		severity := ""
		if r.Severity != nil {
			severity = severityName(*r.Severity)
		}

		return []string{
			deref(r.Name),
			severity,
			deref(r.Provider),
			deref(r.Domain),
			cmdutil.FormatDate(&r.UpdatedAt),
			deref(r.UUID),
		}
	},
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// severityNames are the names of the rule severity levels, by the number the
// API uses: 0 is the most severe.
var severityNames = []string{"Critical", "High", "Medium", "Informational"}

// severityName returns the name of the rule severity level n, or n itself
// for a level the CLI doesn't know.
func severityName(n int64) string {
	if n >= 0 && n < int64(len(severityNames)) {
		return severityNames[n]
	}
	return fmt.Sprint(n)
}
