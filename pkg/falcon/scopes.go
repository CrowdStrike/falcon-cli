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

package falcon

// Scope is a Falcon API scope as the Falcon console's API client editor
// names it, such as "Hosts: Read". The names come from the API scopes table
// on the Falcon docs page "CrowdStrike OAuth2-Based APIs"; the raw OAuth
// scope each one grants is in the comment beside it.
type Scope string

// The API scopes falcon-cli's commands need.
const (
	ScopeAlertsRead                Scope = "Alerts: Read"                                    // alerts:read
	ScopeAlertsWrite               Scope = "Alerts: Write"                                   // alerts:write
	ScopeCloudGroupsRead           Scope = "Cloud Groups V2: Read"                           // asset-groups:read
	ScopeCloudGroupsWrite          Scope = "Cloud Groups V2: Write"                          // asset-groups:write
	ScopeCloudAssetsRead           Scope = "Cloud Security API Assets: Read"                 // cloud-security-assets:read
	ScopeCloudDetectionsRead       Scope = "Cloud Security API Detections: Read"             // cloud-security-detections:read
	ScopeCloudRisksRead            Scope = "Cloud Security API Risks: Read"                  // cloud-security-risks:read
	ScopeCloudPoliciesRead         Scope = "Cloud Security Policies: Read"                   // cloud-security-policies:read
	ScopeCloudPoliciesWrite        Scope = "Cloud Security Policies: Write"                  // cloud-security-policies:write
	ScopeAWSRegistrationRead       Scope = "Cloud Security AWS Registration: Read"           // cloud-aws-registration:read
	ScopeAWSRegistrationWrite      Scope = "Cloud Security AWS Registration: Write"          // cloud-aws-registration:write
	ScopeAzureRegistrationWrite    Scope = "Cloud Security Azure Registration: Write"        // cloud-azure-registration:write
	ScopeGCPRegistrationWrite      Scope = "Cloud Security Google Cloud Registration: Write" // cloud-google-cloud-registration:write
	ScopeOCIRegistrationRead       Scope = "Cloud Security OCI Registration: Read"           // cloud-oci-registration:read
	ScopeOCIRegistrationWrite      Scope = "Cloud Security OCI Registration: Write"          // cloud-oci-registration:write
	ScopeCSPMRegistrationRead      Scope = "CSPM registration: Read"                         // cspm-registration:read
	ScopeContainerImageRead        Scope = "Falcon Container Image: Read"                    // falcon-container-image:read
	ScopeContainerImageWrite       Scope = "Falcon Container Image: Write"                   // falcon-container-image:write
	ScopeFlightControlRead         Scope = "Flight Control: Read"                            // mssp:read
	ScopeHostsRead                 Scope = "Hosts: Read"                                     // devices:read
	ScopeHostsWrite                Scope = "Hosts: Write"                                    // devices:write
	ScopeIaCRead                   Scope = "Infrastructure as Code (IaC): Read"              // iac:read
	ScopeRTRRead                   Scope = "Real time response: Read"                        // real-time-response:read
	ScopeRTRWrite                  Scope = "Real time response: Write"                       // real-time-response:write
	ScopeRTRAdminWrite             Scope = "Real time response (admin): Write"               // real-time-response-admin:write
	ScopeRTRAuditRead              Scope = "Real time response audit: Read"                  // real-time-response-audit:read
	ScopeSensorUpdatePoliciesWrite Scope = "Sensor update policies: Write"                   // sensor-update-policies:write
	ScopeUserManagementRead        Scope = "User Management: Read"                           // usermgmt:read
	ScopeUserManagementWrite       Scope = "User Management: Write"                          // usermgmt:write
)

// With returns s marked as needed only when the given flags are used, such
// as "Hosts: Read (with --filter)".
func (s Scope) With(flags string) Scope { return s + " (with " + Scope(flags) + ")" }

// Without returns s marked as needed only when flag is not used, such as
// "Cloud Security Policies: Read (without --ids)".
func (s Scope) Without(flag string) Scope { return s + " (without " + Scope(flag) + ")" }
