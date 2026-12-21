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

package doctor

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/falcon/doctor"
	"github.com/crowdstrike/falcon-cli/pkg/output"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

type probeStatus = doctor.Status

const (
	probeOK           = doctor.StatusOK
	probeAccessDenied = doctor.StatusAccessDenied
	probeNotFound     = doctor.StatusNotProvisioned
	probeError        = doctor.StatusError
)

type probeResult struct {
	Command string      `json:"command"`
	Scope   string      `json:"scope"`
	Status  probeStatus `json:"status"`
	Detail  string      `json:"detail,omitempty"`
}

// probeLabels names, for each endpoint doctor.Check probes, the commands
// that depend on it and the API scope they need.
var probeLabels = map[string]struct{ Command, Scope string }{
	doctor.OpCloudSecurityAssetsQueries:  {"cloud-assets list / risks list / iom list", "CSPM Assessment: Read"},
	doctor.OpCombinedDetections:          {"iac list", "IaC Security: Read"},
	doctor.OpQuerySuppressionRules:       {"suppression list / cloud-groups list", "CSPM Registration: Read"},
	doctor.OpQueryComplianceFrameworks:   {"cloud-compliance frameworks / rules", "CSPM Registration: Read + Compliance posture feature"},
	doctor.OpClusterCombined:             {"kubernetes clusters / containers", "Falcon Container Image: Read"},
	doctor.OpCombinedImageDetail:         {"kubernetes images", "Falcon Container Image: Read"},
	doctor.OpReadCombinedVulnerabilities: {"container-vulnerabilities list", "Falcon Container Image: Read"},
}

// doctorTableDef renders probe results through the shared output package.
// NOTE: For fancier table rendering (borders, colors), consider adopting a
// library like github.com/jedib0t/go-pretty or github.com/olekukonko/tablewriter.
var doctorTableDef = &output.TableDefinition{
	Headers: []string{"COMMAND", "SCOPE", "STATUS"},
	RowFunc: func(item any) []string {
		r, ok := item.(*probeResult)
		if !ok {
			return nil
		}
		return []string{r.Command, r.Scope, statusIcon(r.Status)}
	},
}

// NewCmdDoctor returns a command that probes each Cloud Security scope group
// and reports which commands will work with the current API credentials.
func NewCmdDoctor(f *factory.Factory) *cobra.Command {
	var outputFmt string

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check API client permissions for Cloud Security commands",
		Long: templates.LongDesc(`
			Probe each Falcon Cloud Security API endpoint with the current credentials
			and report which commands will work, which are missing scopes, and which
			require a feature that is not provisioned in this tenant.

			This is the OAuth2 equivalent of the Falcon console permission checker.
			It makes lightweight read requests (limit=1) to one representative endpoint
			per scope group.`),
		Example: templates.Examples(`
			# Check Cloud Security command permissions
			falcon doctor

			# Check with a specific profile
			falcon doctor --profile prod

			# Machine-readable output
			falcon doctor --output json
		`),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDoctor(cmd, f, outputFmt)
		},
	}

	cmdutil.AddOutputFlagFor(cmd, &outputFmt, output.FormatTable, output.FormatJSON)
	return cmd
}

func runDoctor(cmd *cobra.Command, f *factory.Factory, outputFmt string) error {
	cfg, err := f.Config()
	if err != nil {
		return err
	}

	falconClient, err := f.FalconClient()
	if err != nil {
		return err
	}

	checks := doctor.Check(cmd.Context(), falconClient)
	results := make([]*probeResult, 0, len(checks))
	for _, c := range checks {
		detail := ""
		switch c.Status {
		case probeAccessDenied:
			detail = "HTTP 403 — add scope or check CWPP product provisioning"
		case probeNotFound:
			detail = "HTTP 404 — feature not provisioned in this tenant"
		case probeError:
			detail = "unexpected error"
		}
		label := probeLabels[c.Operation]
		results = append(results, &probeResult{
			Command: label.Command,
			Scope:   label.Scope,
			Status:  c.Status,
			Detail:  detail,
		})
	}

	if outputFmt == string(output.FormatJSON) {
		return printDoctorJSON(f, results)
	}

	// Print client ID prefix for context
	if cfg.ClientID != "" {
		fmt.Fprintf(f.IOStreams.Out, "\nChecking permissions for client: %s...\n\n", cfg.ClientID[:min(8, len(cfg.ClientID))])
	}

	printer := output.NewPrinter(output.FormatTable, doctorTableDef)
	if err := printer.Print(f.IOStreams.Out, results); err != nil {
		return err
	}

	// Summary footer
	missingScopes := map[string][]string{}
	ok, denied, notFound, errCount := 0, 0, 0, 0
	for _, r := range results {
		switch r.Status {
		case probeOK:
			ok++
		case probeAccessDenied:
			denied++
			basescope := strings.Split(r.Scope, " +")[0]
			missingScopes[basescope] = append(missingScopes[basescope], r.Command)
		case probeNotFound:
			notFound++
		default:
			errCount++
		}
	}

	out := f.IOStreams.Out
	fmt.Fprintln(out)
	if len(missingScopes) > 0 {
		fmt.Fprintln(out, "Missing scopes — add at https://falcon.crowdstrike.com/api-clients-and-keys:")
		for scope, cmds := range missingScopes {
			fmt.Fprintf(out, "  • %s\n", scope)
			fmt.Fprintf(out, "    Commands: %s\n", strings.Join(cmds, ", "))
		}
		fmt.Fprintln(out)
		fmt.Fprintln(out, "  Note: If the scope is already enabled, the Falcon Cloud Workload Protection")
		fmt.Fprintln(out, "  (CWPP) product may not be provisioned in this tenant.")
		fmt.Fprintln(out, "  Contact your Falcon admin to verify product entitlements.")
		fmt.Fprintln(out)
	}
	fmt.Fprintf(out, "Results: ✅ %d available  ❌ %d access denied  ⚠️  %d not provisioned\n\n", ok, denied, notFound+errCount)
	return nil
}

func printDoctorJSON(f *factory.Factory, results []*probeResult) error {
	enc := json.NewEncoder(f.IOStreams.Out)
	enc.SetIndent("", "  ")
	return enc.Encode(results)
}

func statusIcon(s probeStatus) string {
	switch s {
	case probeOK:
		return "✅"
	case probeAccessDenied:
		return "❌"
	case probeNotFound:
		return "⚠️ "
	default:
		return "⚠️ "
	}
}
