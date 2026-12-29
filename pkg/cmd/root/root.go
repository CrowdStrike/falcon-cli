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

package root

import (
	"fmt"

	"github.com/crowdstrike/falcon-cli/internal/version"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/alerts"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/auth"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/cloudassets"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/cloudcompliance"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/cloudgroups"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/cloudpolicies"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/cloudregistration"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/containervulnerabilities"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/flightcontrol"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/hosts"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/iac"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/imageassessment"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/iom"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/kubernetes"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/maintenancetoken"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/risks"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/rtr"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/suppression"
	"github.com/crowdstrike/falcon-cli/pkg/cmd/users"
	versionCmd "github.com/crowdstrike/falcon-cli/pkg/cmd/version"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/crowdstrike/falcon-cli/pkg/iostreams"
	"github.com/crowdstrike/falcon-cli/pkg/utils"
	"github.com/spf13/cobra"
	"k8s.io/kubectl/pkg/util/templates"
)

var (
	shortDesc = `The CrowdStrike Falcon CLI`

	longDesc = templates.LongDesc(
		`The CrowdStrike Falcon CLI allows you to work effortlessly
        with the CrowdStrike Falcon platform.

        AI agents and scripts: run 'falcon help agents' for how to read
        output, page, and change state safely.
    `)
)

// Help groups for the root command's subcommands.
const (
	groupCloudSecurity = "cloud-security"
	groupPlatform      = "platform"
)

type Options struct {
	IO *iostreams.IOStreams
}

// NewCmdRoot represents the base command when called without any subcommands.
func NewCmdRoot(f *factory.Factory, _ string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "falcon <command> <subcommand> [flags]",
		Short: shortDesc,
		Long:  longDesc,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runRoot(cmd, &Options{IO: f.IOStreams})
		},
	}

	cmd.PersistentFlags().String("config", "", "config file (default is $HOME/.falcon/config.yaml)")
	cmd.PersistentFlags().Bool("verbose", false, "Enable verbose logging")
	cmd.PersistentFlags().Bool("version", false, "Show version")
	cmd.PersistentFlags().Bool("help", false, "Show help for command")
	cmd.PersistentFlags().StringP("cid", "f", "", "The Falcon Customer ID (CID)")
	cmd.PersistentFlags().StringP("client-id", "u", "", "The Falcon API Oauth client ID")
	cmd.PersistentFlags().StringP("client-secret", "s", "", "The Falcon API Oauth client secret")
	cmd.PersistentFlags().StringP("member-cid", "m", "", "Flight Control (MSSP) child CID to act on")
	cmd.PersistentFlags().StringP("cloud", "r", "autodiscover", "The Falcon API Cloud Region")
	cmd.PersistentFlags().String("base-url", "", "Override the Falcon API base URL (e.g. https://api.crowdstrike.com)")
	cmd.PersistentFlags().StringP("profile", "p", "", "Use a specific profile from your config file")
	cmd.PersistentFlags().Bool("read-only", false, "Refuse commands that change tenant state (create, update, delete, contain, ...); --dry-run still works")

	// Cloud vault settings. Each one is also read from the config file and
	// its FALCON_* env var, such as FALCON_AWS_SECRET_NAME.
	cmd.PersistentFlags().String("aws-secret-name", "", "AWS Secrets Manager secret that holds the settings")
	cmd.PersistentFlags().String("aws-secret-region", "", "AWS region of --aws-secret-name")
	cmd.PersistentFlags().String("azure-vault-name", "", "Azure Key Vault that holds the settings")
	cmd.PersistentFlags().String("azure-managed-identity-client-id", "", "Client ID of the Azure user-assigned managed identity for --azure-vault-name")
	cmd.PersistentFlags().String("gcp-project-id", "", "GCP project whose Secret Manager holds the settings")
	cmd.PersistentFlags().String("oci-vault-name", "", "OCI Vault that holds the settings")
	cmd.PersistentFlags().String("oci-compartment-id", "", "OCID of the compartment of --oci-vault-name")

	// Add subcommands. Resource commands sit at the top level and are grouped
	// by product area in help output only; auth, version, help and completion
	// stay ungrouped and appear under "Additional Commands".
	cmd.AddGroup(
		&cobra.Group{ID: groupCloudSecurity, Title: "Cloud Security Commands:"},
		&cobra.Group{ID: groupPlatform, Title: "Platform Commands:"},
	)

	cmd.AddCommand(versionCmd.NewCmdVersion(f))
	cmd.AddCommand(auth.NewAuthCmd(f))
	cmd.AddCommand(newAgentsTopic())

	addGrouped(cmd, groupCloudSecurity,
		cloudassets.NewAssetsCmd(f),
		cloudcompliance.NewComplianceCmd(f),
		cloudgroups.NewGroupsCmd(f),
		cloudpolicies.NewPoliciesCmd(f),
		cloudregistration.NewRegistrationCmd(f),
		containervulnerabilities.NewVulnerabilitiesCmd(f),
		iac.NewIACCmd(f),
		imageassessment.NewImageAssessmentCmd(f),
		iom.NewIOMCmd(f),
		kubernetes.NewKubernetesCmd(f),
		risks.NewRisksCmd(f),
		suppression.NewSuppressionCmd(f),
	)
	addGrouped(cmd, groupPlatform,
		alerts.NewAlertsCmd(f),
		flightcontrol.NewFlightControlCmd(f),
		hosts.NewHostsCmd(f),
		maintenancetoken.NewMaintenanceTokenCmd(f),
		rtr.NewRTRCmd(f),
		users.NewUsersCmd(f),
	)

	cmdutil.MakeGroupsStrict(cmd)
	utils.DisableAuthCheck(cmd)
	cmd.SetUsageTemplate(usageTemplate)

	return cmd
}

// addGrouped registers subs on parent under the help group groupID.
func addGrouped(parent *cobra.Command, groupID string, subs ...*cobra.Command) {
	for _, sub := range subs {
		sub.GroupID = groupID
		parent.AddCommand(sub)
	}
}

func runRoot(cmd *cobra.Command, opts *Options) error {
	if cmd.Flags().Changed("version") {
		_, err := fmt.Fprint(opts.IO.Out, version.Version)
		return err
	}

	return cmd.Help()
}
