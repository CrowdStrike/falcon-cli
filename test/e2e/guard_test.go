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

package e2e_test

import (
	"context"
	"os"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/crowdstrike/falcon-cli/pkg/config"
	gofalcon "github.com/crowdstrike/gofalcon/falcon"
	"github.com/crowdstrike/gofalcon/falcon/client/sensor_download"
)

// writeCID is the CID that the write specs may change. It is empty unless
// FALCON_E2E_WRITE names the CID that the API client belongs to.
var writeCID string

// checkWriteGuard compares FALCON_E2E_WRITE with the CID of the API client.
// No falcon command prints the CID, so the guard asks the API directly. A
// mismatch fails the whole suite: someone loaded the wrong .env file, and
// the write specs must not run on that tenant.
func checkWriteGuard(guard string) {
	GinkgoHelper()
	cfg := config.Config{
		ClientID:     os.Getenv("FALCON_CLIENT_ID"),
		ClientSecret: os.Getenv("FALCON_CLIENT_SECRET"),
		MemberCID:    os.Getenv("FALCON_MEMBER_CID"),
		Cloud:        os.Getenv("FALCON_CLOUD"),
		BaseURL:      os.Getenv("FALCON_BASE_URL"),
	}
	if cfg.Cloud == "" {
		cfg.Cloud = "autodiscover"
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	apiCfg := cfg.APIConfig("e2e")
	apiCfg.Context = ctx
	// gofalcon's debug transport would log the bearer token.
	apiCfg.Debug = false
	c, err := gofalcon.NewClient(apiCfg)
	Expect(err).NotTo(HaveOccurred(), "write guard: could not build an API client")

	resp, err := c.SensorDownload.GetSensorInstallersCCIDByQuery(
		sensor_download.NewGetSensorInstallersCCIDByQueryParamsWithContext(ctx))
	Expect(err).NotTo(HaveOccurred(),
		"write guard: could not read the CID of the API client (it needs the Sensor download: Read scope)")
	Expect(resp.Payload.Resources).To(HaveLen(1), "write guard: the API returned no CID")

	// The CCID is the CID, a dash, and a two-character checksum.
	cid, _, _ := strings.Cut(resp.Payload.Resources[0], "-")
	Expect(strings.EqualFold(cid, guard)).To(BeTrue(),
		"FALCON_E2E_WRITE does not match the CID of FALCON_CLIENT_ID; check that you loaded the right .env file")
	writeCID = strings.ToLower(cid)
}

// requireWrites skips the spec unless FALCON_E2E_WRITE allowed writes to
// this tenant.
func requireWrites() {
	if writeCID == "" {
		Skip("set FALCON_E2E_WRITE=<CID of the test tenant> to run specs that create and delete objects")
	}
}
