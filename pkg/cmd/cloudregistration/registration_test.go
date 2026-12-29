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

package cloudregistration

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
	"github.com/crowdstrike/falcon-cli/pkg/cmdutil"
	"github.com/crowdstrike/falcon-cli/pkg/factory"
	"github.com/spf13/cobra"
)

const (
	awsEntitiesPath = "/cloud-security-registration-aws/entities/account/v1"
	azureRegPath    = "/cloud-security-registration-azure/entities/registrations/v1"
	gcpRegPath      = "/cloud-security-registration-google-cloud/entities/registrations/v1"
	ociEntitiesPath = "/cloud-security-registration-oci/entities/accounts/v1"
	accountID       = "123456789012"
)

// idCommands are the commands that take the ID of an existing record as a
// positional argument.
var idCommands = []struct {
	name   string
	newCmd func(f *factory.Factory) *cobra.Command
	path   string
	noun   string
}{
	{"aws delete", NewCmdAWSDelete, awsEntitiesPath, "AWS account IDs"},
	{"azure delete", newCmdAzureDelete, azureRegPath, "Azure tenant IDs"},
	{"gcp delete", newCmdGCPDelete, gcpRegPath, "GCP registration IDs"},
	{"oci delete", newCmdOCIDelete, ociEntitiesPath, "OCI registration IDs"},
}

func TestCommands(t *testing.T) {
	t.Parallel()
	api := cmdtest.Routes{
		http.MethodGet + " " + awsEntitiesPath:    cmdtest.OK(map[string]any{"resources": []any{map[string]any{"account_id": accountID, "account_name": "prod"}}}),
		http.MethodPatch + " " + awsEntitiesPath:  cmdtest.OK(map[string]any{"resources": []any{map[string]any{"account_id": accountID}}}),
		http.MethodDelete + " " + awsEntitiesPath: cmdtest.OK(map[string]any{}),
		http.MethodDelete + " " + azureRegPath:    cmdtest.OK(map[string]any{}),
		http.MethodDelete + " " + gcpRegPath:      cmdtest.OK(map[string]any{}),
		http.MethodDelete + " " + ociEntitiesPath: cmdtest.OK(map[string]any{}),
	}
	tests := []struct {
		name   string
		newCmd func(f *factory.Factory) *cobra.Command
		args   []string
		want   string
	}{
		{"aws get", NewCmdAWSGet, []string{accountID, "--columns", "account_id,account_name", "--no-headers"}, accountID + "  prod\n"},
		{"aws delete", NewCmdAWSDelete, []string{accountID, "-y", "-o", "csv"}, "RESULT,ERROR,ACCOUNT_ID\ndeleted,," + accountID + "\n"},
		{"azure delete", newCmdAzureDelete, []string{"t1", "t2", "-y", "-o", "csv"}, "RESULT,ERROR,TENANT_ID\ndeleted,,t1\ndeleted,,t2\n"},
		{"gcp delete", newCmdGCPDelete, []string{"g1", "-y", "-o", "csv"}, "RESULT,ERROR,REGISTRATION_ID\ndeleted,,g1\n"},
		{"oci delete", newCmdOCIDelete, []string{"o1", "-y", "-o", "csv"}, "RESULT,ERROR,REGISTRATION_ID\ndeleted,,o1\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			env := cmdtest.NewEnv(t, api.Handler(t))

			out, _, err := env.Run(tt.newCmd(env.Factory), tt.args...)
			if err != nil {
				t.Fatalf("%s error = %v", tt.name, err)
			}
			if out != tt.want {
				t.Errorf("stdout = %q, want %q", out, tt.want)
			}
		})
	}
}

func TestRequiredInputSkipsAPI(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		newCmd  func(f *factory.Factory) *cobra.Command
		args    []string
		wantErr string
	}{
		{"aws get", NewCmdAWSGet, nil, "requires at least 1 arg(s)"},
		{"aws delete", NewCmdAWSDelete, nil, "requires at least 1 arg(s)"},
		{"azure delete", newCmdAzureDelete, nil, "requires at least 1 arg(s)"},
		{"gcp delete", newCmdGCPDelete, nil, "requires at least 1 arg(s)"},
		{"oci delete", newCmdOCIDelete, nil, "requires at least 1 arg(s)"},
		{"aws get", NewCmdAWSGet, []string{"--ids", accountID}, "unknown flag: --ids"},
		{"aws delete", NewCmdAWSDelete, []string{"--ids", accountID}, "unknown flag: --ids"},
		{"azure delete", newCmdAzureDelete, []string{"--tenant-ids", "t1"}, "unknown flag: --tenant-ids"},
		{"gcp delete", newCmdGCPDelete, []string{"--ids", "g1"}, "unknown flag: --ids"},
		{"oci delete", newCmdOCIDelete, []string{"--ids", "o1"}, "unknown flag: --ids"},
		{"aws get", NewCmdAWSGet, []string{accountID, "-"}, `"-" reads AWS account IDs from stdin`},
		{"azure delete", newCmdAzureDelete, []string{"t1", "-"}, `"-" reads Azure tenant IDs from stdin`},
	}
	for _, tt := range tests {
		t.Run(tt.name+" "+strings.Join(tt.args, " "), func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
			env := cmdtest.NewEnv(t, rec)

			_, _, err := env.Run(tt.newCmd(env.Factory), tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want %q", err, tt.wantErr)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}
}

// TestWritesNeedConfirmation checks that a write without --yes is refused
// before any request, and that --dry-run prints the plan and sends nothing.
func TestWritesNeedConfirmation(t *testing.T) {
	t.Parallel()
	writes := []struct {
		name   string
		newCmd func(f *factory.Factory) *cobra.Command
		args   []string
	}{
		{"aws delete", NewCmdAWSDelete, []string{accountID}},
		{"azure delete", newCmdAzureDelete, []string{"t1"}},
		{"gcp delete", newCmdGCPDelete, []string{"g1"}},
		{"oci delete", newCmdOCIDelete, []string{"o1"}},
	}
	for _, w := range writes {
		t.Run(w.name+" without --yes", func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
			env := cmdtest.NewEnv(t, rec)

			_, _, err := env.Run(w.newCmd(env.Factory), w.args...)
			if err == nil || !strings.Contains(err.Error(), "re-run with --yes") {
				t.Fatalf("error = %v, want a refusal that names --yes", err)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
		t.Run(w.name+" --dry-run", func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
			env := cmdtest.NewEnv(t, rec)

			out, _, err := env.Run(w.newCmd(env.Factory), append(w.args, "--dry-run")...)
			if err != nil {
				t.Fatalf("--dry-run error = %v", err)
			}
			if !strings.HasPrefix(out, "Would ") {
				t.Errorf("stdout = %q, want the plan", out)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}

}

// TestAWSGet_StdinAndMissing checks that get reads IDs from stdin with "-",
// and that an ID that matches no account fails after the accounts it found.
func TestAWSGet_StdinAndMissing(t *testing.T) {
	t.Parallel()
	rec := cmdtest.NewRecorder(cmdtest.Routes{
		http.MethodGet + " " + awsEntitiesPath: cmdtest.OK(map[string]any{"resources": []any{map[string]any{"account_id": accountID}}}),
	}.Handler(t))
	env := cmdtest.NewEnv(t, rec)
	env.Factory.IOStreams.In = io.NopCloser(strings.NewReader(accountID + "\n\nnope\n" + accountID + "\n"))

	out, _, err := env.Run(NewCmdAWSGet(env.Factory), "-", "--columns", "account_id", "--no-headers")
	if !errors.Is(err, cmdutil.ErrIncomplete) || !strings.Contains(err.Error(), "1 of 2 IDs did not match any AWS account: nope") {
		t.Fatalf("error = %v, want ErrIncomplete naming nope", err)
	}
	if out != accountID+"\n" {
		t.Errorf("stdout = %q, want the account found", out)
	}
	reqs := rec.Requests(awsEntitiesPath)
	if len(reqs) != 1 || strings.Join(reqs[0].Query["ids"], ",") != accountID+",nope" {
		t.Errorf("requests = %+v, want one with ids %s,nope", reqs, accountID)
	}
}

// TestDelete_StdinNeedsYes checks that IDs from stdin need --yes.
func TestDelete_StdinNeedsYes(t *testing.T) {
	t.Parallel()
	for _, c := range idCommands {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{}.Handler(t))
			env := cmdtest.NewEnv(t, rec)
			env.Factory.IOStreams.In = io.NopCloser(strings.NewReader("id1\n"))

			_, _, err := env.Run(c.newCmd(env.Factory), "-")
			if err == nil || !strings.Contains(err.Error(), "re-run with --yes") {
				t.Fatalf("error = %v, want a refusal that names --yes", err)
			}
			if n := len(rec.Requests("")); n != 0 {
				t.Errorf("sent %d requests, want none", n)
			}
		})
	}
}

// TestDelete_StdinWithYes checks that IDs from stdin are deleted with --yes.
func TestDelete_StdinWithYes(t *testing.T) {
	t.Parallel()
	for _, c := range idCommands {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(cmdtest.Routes{
				http.MethodDelete + " " + c.path: cmdtest.OK(map[string]any{}),
			}.Handler(t))
			env := cmdtest.NewEnv(t, rec)
			env.Factory.IOStreams.In = io.NopCloser(strings.NewReader("id1\nid2\n"))

			out, _, err := env.Run(c.newCmd(env.Factory), "-", "--yes", "-o", "csv")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasSuffix(out, "\ndeleted,,id1\ndeleted,,id2\n") {
				t.Errorf("stdout = %q, want id1 and id2 deleted", out)
			}
			if n := len(rec.Requests(c.path)); n != 1 {
				t.Errorf("sent %d requests, want 1", n)
			}
		})
	}
}

// TestCreate_ChoiceFlags checks the default account type and deployment
// method that aws and gcp create send, and that a value in another case gets
// the API's case.
func TestCreate_ChoiceFlags(t *testing.T) {
	t.Parallel()
	routes := cmdtest.Routes{
		http.MethodPost + " " + awsEntitiesPath: {Status: http.StatusCreated, Body: map[string]any{"resources": []any{map[string]any{"account_id": accountID}}}},
		http.MethodPost + " " + gcpRegPath:      {Status: http.StatusCreated, Body: map[string]any{"resources": []any{map[string]any{"infra_project_id": "p", "registration_id": "r1"}}}},
	}
	for _, tt := range []struct {
		name   string
		newCmd func(f *factory.Factory) *cobra.Command
		path   string
		args   []string
		field  string
		want   string
		wantID string
	}{
		{"aws default", NewCmdAWSCreate, awsEntitiesPath, []string{"--account-id", accountID}, "account_type", "commercial", accountID},
		{"aws gov", NewCmdAWSCreate, awsEntitiesPath, []string{"--account-id", accountID, "--account-type", "GOV"}, "account_type", "gov", accountID},
		{"gcp default", newCmdGCPCreate, gcpRegPath, []string{"--entity-id", "1", "--infra-project-id", "p"}, "deployment_method", "terraform-native", "r1"},
		{"gcp infra manager", newCmdGCPCreate, gcpRegPath, []string{"--entity-id", "1", "--infra-project-id", "p", "--deployment-method", "Infrastructure-Manager"}, "deployment_method", "infrastructure-manager", "r1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rec := cmdtest.NewRecorder(routes.Handler(t))
			env := cmdtest.NewEnv(t, rec)
			out, _, err := env.Run(tt.newCmd(env.Factory), append(tt.args, "--yes")...)
			if err != nil {
				t.Fatal(err)
			}
			if out != tt.wantID+"\n" {
				t.Errorf("stdout = %q, want the new ID alone", out)
			}
			resources, _ := rec.Requests(tt.path)[0].JSON(t)["resources"].([]any)
			if len(resources) != 1 {
				t.Fatalf("resources = %v, want one", resources)
			}
			res, _ := resources[0].(map[string]any)
			if got := res[tt.field]; got != tt.want {
				t.Errorf("%s = %v, want %s", tt.field, got, tt.want)
			}
		})
	}
}
