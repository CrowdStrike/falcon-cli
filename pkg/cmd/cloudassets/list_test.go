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

package cloudassets

import (
	"net/http"
	"testing"

	"github.com/crowdstrike/falcon-cli/internal/cmdtest"
)

func TestList(t *testing.T) {
	t.Parallel()
	api := cmdtest.Routes{
		http.MethodGet + " /cloud-security-assets/queries/resources/v1": cmdtest.OK(map[string]any{"resources": []string{"a1", "a2"}}),
		http.MethodGet + " /cloud-security-assets/entities/resources/v1": cmdtest.OK(map[string]any{"resources": []any{
			map[string]any{"id": "a1", "resource_name": "my-ec2", "resource_type": "ec2:instance", "cloud_provider": "aws", "region": "us-east-1", "account_id": "1234"},
			map[string]any{"id": "a2", "resource_name": "my-vault", "resource_type": "keyvault", "cloud_provider": "azure", "region": "eastus", "account_id": "sub-1"},
		}}),
	}
	env := cmdtest.NewEnv(t, api.Handler(t))

	out, _, err := env.Run(NewAssetsCmd(env.Factory), "list", "--output", "csv", "--sort-by", "-provider")
	if err != nil {
		t.Fatalf("list error = %v", err)
	}
	want := "ID,NAME,TYPE,PROVIDER,REGION,ACCOUNT\n" +
		"a2,my-vault,keyvault,azure,eastus,sub-1\n" +
		"a1,my-ec2,ec2:instance,aws,us-east-1,1234\n"
	if out != want {
		t.Errorf("stdout =\n%s\nwant\n%s", out, want)
	}
}
