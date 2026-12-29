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

import "strings"

// This file is the static catalog of alert products. Completion, --help and
// the table columns read it; none of them call the API.
//
// It is written by hand for the prototype, from the product values and the
// fields that each product fills on a large test tenant (December 2026). The
// proposal (docs/proposals/alerts.md) describes a generator that a scheduled
// CI job runs with tenant credentials to keep the values and fields current.
// The descriptions and the column choices stay hand-written.

// Product is one value of the alert product field.
type Product struct {
	// Name is the value the API stores in product.
	Name string
	// Description says what the product is, for completion and --help.
	Description string
	// Columns are the extra table columns shown when --product selects
	// only this product. They follow the common columns.
	Columns []Column
}

// Products is every product value known to the CLI, in the order help shows
// them. --product also accepts values that are not in this list.
var Products = []Product{
	{"epp", "Endpoint detections (Falcon Prevent and Insight)", []Column{colHost, colUser, colFile, colTactic}},
	{"ngsiem", "Next-Gen SIEM correlation rule detections", []Column{colTactic, colTechnique}},
	{"cwpp", "Cloud workload: image scans, Kubernetes IOMs, drift", []Column{colCluster, colNamespace, colResource, colDetectionType}},
	{"idp", "Identity Protection", []Column{colSourceAccount, colUsers, colTactic}},
	{"fcs", "Falcon Cloud Security cloud IOAs", []Column{colCloud, colCloudAccount, colRegion, colEvent}},
	{"mobile", "Falcon for Mobile", []Column{colHosts, colUsers, colModel, colOSVersion}},
	{"data-protection", "Falcon Data Protection", []Column{colUsers, colDataRule}},
	{"recon-typosquatting", "Counter Adversary recon: typosquatting domains", []Column{colDomain, colRegistrar, colReconRule}},
	{"recon-general-mentions", "Counter Adversary recon: mentions on monitored sources", []Column{colReconRule, colReconSource}},
	{"recon-exposed-data", "Counter Adversary recon: exposed data and credentials", []Column{colReconRule, colReconSource}},
	{"aidr", "Falcon AIDR (AI detection and response)", []Column{colHosts, colAIApp, colUsers}},
	{"thirdparty", "Third-party detections ingested into Falcon", nil},
	{"automated-lead", "Automated leads from Charlotte AI", nil},
	{"automated-lead-context", "Context alerts that support automated leads", []Column{colHosts, colUsers}},
	{"quickscanpro", "QuickScan Pro file scans", []Column{colHosts, colVerdict}},
	{"xdr", "Insight XDR detections", []Column{colTactic, colTechnique}},
	{"overwatch", "Falcon OverWatch threat hunting", []Column{colHosts}},
	{"cdp", "Cloud data protection", nil},
	{"saas-security", "Falcon Shield SaaS security", []Column{colUsers}},
}

// ProductNames returns the Name of every catalog product.
func ProductNames() []string {
	names := make([]string, len(Products))
	for i, p := range Products {
		names[i] = p.Name
	}
	return names
}

// LookupProduct returns the catalog product with the given name, ignoring
// case.
func LookupProduct(name string) (Product, bool) {
	for _, p := range Products {
		if strings.EqualFold(p.Name, name) {
			return p, true
		}
	}
	return Product{}, false
}
