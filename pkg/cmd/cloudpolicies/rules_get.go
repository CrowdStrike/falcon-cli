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
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/policies"
	"github.com/crowdstrike/gofalcon/falcon/models"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

// NewCmdRulesGet represents the cloud-policies rules get command.
func NewCmdRulesGet(f *factory.Factory) *cobra.Command {
	return cmdutil.NewGetCmd(f, cmdutil.GetCmd[*models.ApimodelsRule]{
		Arg:         "uuid",
		Noun:        "policy rule",
		IDs:         "policy rule UUIDs",
		Short:       "Get policy rules by ID",
		Annotations: cmdutil.Annotations(falcon.ScopeCloudPoliciesRead),
		Long:        `Get one or more Falcon Cloud Security policy rules by their UUIDs.`,
		Example: templates.Examples(`
			# Get a rule
			falcon cloud-policies rules get <uuid>

			# Get several rules
			falcon cloud-policies rules get <uuid> <uuid>

			# Get every critical AWS rule, as JSON
			falcon cloud-policies rules list --all --filter "rule_provider:'AWS'+rule_severity:'Critical'" --columns uuid --no-headers |
			  falcon cloud-policies rules get - --output json
		`),
		Table: ruleTableDef,
		Get:   policies.GetRules,
		ID:    func(r *models.ApimodelsRule) string { return deref(r.UUID) },
	})
}
