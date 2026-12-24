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

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-openapi/runtime"
	"golang.org/x/oauth2"
)

// scopeRequirements maps the operation names passed to HandleAPIError, the
// gofalcon client method names, to the API scope a 403 means is missing,
// by its Falcon console name. Each scope is the one the swagger security
// block gives for that operation. TestScopeRequirementsMatchTheCalls checks
// that every operation a HandleAPIError call passes is a key, and that every
// key is passed.
//
// Note: ClusterCombined and ContainerCombined use the KubernetesProtection gofalcon
// client but actually call /container-security/* endpoints, so they need
// ScopeContainerImageRead, not a Kubernetes Protection scope.
var scopeRequirements = map[string]Scope{
	// Assets
	"CloudSecurityAssetsQueries":     ScopeCloudAssetsRead,
	"CloudSecurityAssetsEntitiesGet": ScopeCloudAssetsRead,
	// Risks
	"CombinedCloudRisks": ScopeCloudRisksRead,
	// IOM
	"CspmEvaluationsIomQueries":  ScopeCloudDetectionsRead,
	"CspmEvaluationsIomEntities": ScopeCloudDetectionsRead,
	// IaC
	"CombinedDetections": ScopeIaCRead,
	// Compliance
	"QueryComplianceFrameworks":                ScopeCloudPoliciesRead,
	"QueryComplianceControls":                  ScopeCloudPoliciesRead,
	"GetComplianceControls":                    ScopeCloudPoliciesRead,
	"CreateComplianceControl":                  ScopeCloudPoliciesWrite,
	"DeleteComplianceControl":                  ScopeCloudPoliciesWrite,
	"CloudComplianceFrameworkPostureSummaries": ScopeCloudAssetsRead,
	"CloudComplianceRulePostureSummaries":      ScopeCloudAssetsRead,
	// Suppression
	"QuerySuppressionRules":  ScopeCloudPoliciesRead,
	"GetSuppressionRules":    ScopeCloudPoliciesRead,
	"CreateSuppressionRule":  ScopeCloudPoliciesWrite,
	"DeleteSuppressionRules": ScopeCloudPoliciesWrite,
	"UpdateSuppressionRule":  ScopeCloudPoliciesWrite,
	// Policy rules and overrides
	"QueryRule":          ScopeCloudPoliciesRead,
	"GetRule":            ScopeCloudPoliciesRead,
	"CreateRuleMixin0":   ScopeCloudPoliciesWrite,
	"UpdateRule":         ScopeCloudPoliciesWrite,
	"DeleteRuleMixin0":   ScopeCloudPoliciesWrite,
	"GetRuleOverride":    ScopeCloudPoliciesRead,
	"CreateRuleOverride": ScopeCloudPoliciesWrite,
	"DeleteRuleOverride": ScopeCloudPoliciesWrite,
	// Cloud registration
	"CloudRegistrationAwsQueryAccounts":         ScopeAWSRegistrationRead,
	"CloudRegistrationAwsGetAccounts":           ScopeAWSRegistrationRead,
	"CloudRegistrationAwsCreateAccount":         ScopeAWSRegistrationWrite,
	"CloudRegistrationAwsUpdateAccount":         ScopeAWSRegistrationWrite,
	"CloudRegistrationAwsDeleteAccount":         ScopeAWSRegistrationWrite,
	"GetCSPMAzureAccount":                       ScopeCSPMRegistrationRead,
	"CloudRegistrationAzureCreateRegistration":  ScopeAzureRegistrationWrite,
	"CloudRegistrationAzureDeleteRegistration":  ScopeAzureRegistrationWrite,
	"GetCSPMGCPAccount":                         ScopeCSPMRegistrationRead,
	"CloudRegistrationGcpCreateRegistration":    ScopeGCPRegistrationWrite,
	"CloudRegistrationGcpDeleteRegistration":    ScopeGCPRegistrationWrite,
	"CloudSecurityRegistrationOciGetAccount":    ScopeOCIRegistrationRead,
	"CloudSecurityRegistrationOciCreateAccount": ScopeOCIRegistrationWrite,
	"CloudSecurityRegistrationOciDeleteAccount": ScopeOCIRegistrationWrite,
	// Image assessment policies. The table is keyed by method name only:
	// CreatePolicies and UpdatePolicies are also FileVantage methods
	// (fim:write), and CombinedDetections above is also a network-scan
	// method (network-scan:read). These are the container and IaC ones.
	"ReadPolicies":   ScopeContainerImageRead,
	"CreatePolicies": ScopeContainerImageWrite,
	"UpdatePolicies": ScopeContainerImageWrite,
	"DeletePolicy":   ScopeContainerImageWrite,
	// Cloud groups
	"CreateCloudGroupExternal":    ScopeCloudGroupsWrite,
	"UpdateCloudGroupExternal":    ScopeCloudGroupsWrite,
	"DeleteCloudGroupsExternal":   ScopeCloudGroupsWrite,
	"ListCloudGroupsByIDExternal": ScopeCloudGroupsRead,
	"ListCloudGroupsExternal":     ScopeCloudGroupsRead,
	// Kubernetes clusters + containers — /container-security/* endpoints
	"ClusterCombined":   ScopeContainerImageRead,
	"ContainerCombined": ScopeContainerImageRead,
	// Container images
	"CombinedImageDetail": ScopeContainerImageRead,
	// Vulnerabilities and container detections
	"ReadCombinedVulnerabilities": ScopeContainerImageRead,
	"ReadCombinedDetections":      ScopeContainerImageRead,
	// Hosts (CombinedDevicesByFilter also resolves rtr run --filter targets)
	"CombinedDevicesByFilter": ScopeHostsRead,
	"PostDeviceDetailsV2":     ScopeHostsRead,
	"QueryDevicesByFilter":    ScopeHostsRead,
	"PerformActionV2":         ScopeHostsWrite,
	// User management
	"QueryUserV1":        ScopeUserManagementRead,
	"RetrieveUsersGETV1": ScopeUserManagementRead,
	"QueriesRolesV1":     ScopeUserManagementRead,
	"EntitiesRolesGETV2": ScopeUserManagementRead,
	"CreateUserV1":       ScopeUserManagementWrite,
	"DeleteUserV1":       ScopeUserManagementWrite,
	"UserRolesActionV1":  ScopeUserManagementWrite,
	// Flight Control (MSSP) child CIDs
	"QueryChildren": ScopeFlightControlRead,
	"GetChildrenV2": ScopeFlightControlRead,
	// Maintenance tokens
	"RevealUninstallToken": ScopeSensorUpdatePoliciesWrite,
	// Unified alerts
	"PostCombinedAlertsV1": ScopeAlertsRead,
	"QueryV2":              ScopeAlertsRead,
	"GetV2":                ScopeAlertsRead,
	"GetAggregateV2":       ScopeAlertsRead,
	"UpdateV3":             ScopeAlertsWrite,
	// Real Time Response — batch sessions and commands, by RTR role
	"BatchInitSessions":       ScopeRTRRead,
	"BatchCmd":                ScopeRTRRead,
	"BatchActiveResponderCmd": ScopeRTRWrite,
	"BatchAdminCmd":           ScopeRTRAdminWrite,
	"RTRListAllSessions":      ScopeRTRRead,
	"RTRListSessions":         ScopeRTRRead,
	// RTR library and audit log. Reading scripts and put-files needs the
	// admin write scope; the API has no read-only scope for them.
	"RTRListScripts":   ScopeRTRAdminWrite,
	"RTRGetScriptsV2":  ScopeRTRAdminWrite,
	"RTRListPutFiles":  ScopeRTRAdminWrite,
	"RTRGetPutFilesV2": ScopeRTRAdminWrite,
	"RTRAuditSessions": ScopeRTRAuditRead,
}

// cwppOperations are served by cwppcontainersecurityapi. A 403 on these
// may mean either a missing scope OR the CWPP product not being provisioned.
var cwppOperations = map[string]bool{
	"ClusterCombined":             true,
	"ContainerCombined":           true,
	"CombinedImageDetail":         true,
	"ReadCombinedVulnerabilities": true,
	"ReadCombinedDetections":      true,
}

// postureOperations are the posture summaries calls of cloud-compliance
// frameworks and rules. Their 404 may mean unknown IDs (seen live) or, maybe,
// a tenant without the compliance posture feature (not seen: no such tenant
// was at hand), so the error names both. Their ID queries are not here:
// live they answer 200 or 400, and QueryRule also serves cloud-policies.
var postureOperations = map[string]bool{
	"CloudComplianceFrameworkPostureSummaries": true,
	"CloudComplianceRulePostureSummaries":      true,
}

// PostureNotFound is the text of a 404 from a postureOperations operation.
const PostureNotFound = "resource not found (HTTP 404). Check the IDs, or check that the tenant has the Cloud Security compliance posture feature"

// filterHints provides known filter field names for APIs whose 400 responses
// do not include a machine-readable field list. Keyed by the operation string
// passed to HandleAPIError.
var filterHints = map[string]string{
	"ContainerCombined": "cluster_name, namespace, cloud, container_id, " +
		"privileged, running_as_root, allow_privilege_escalation, image_name",
}

// ErrUnauthorized is wrapped by the error HandleAPIError returns for an HTTP
// 401, so callers can detect rejected credentials with errors.Is.
var ErrUnauthorized = errors.New("authentication failed (HTTP 401)")

// autodiscoverAuthFailed starts the error gofalcon's NewClient returns when
// the token request it sends to find the cloud is refused. gofalcon formats
// that error as a string, so there is no type to match.
const autodiscoverAuthFailed = "Client authentication failed"

// IsAuthError reports whether err means the API refused the client
// credentials: an HTTP 401 from HandleAPIError, or a token request that was
// refused. gofalcon reports a refused token request in one of two ways. When
// it autodiscovers the cloud, NewClient fails with a plain error. With the
// cloud or base URL set, the first API call fails with an
// *oauth2.RetrieveError, which gofalcon also stops retrying for a 400, 401 or
// 403.
func IsAuthError(err error) bool {
	if errors.Is(err, ErrUnauthorized) {
		return true
	}
	var re *oauth2.RetrieveError
	if errors.As(err, &re) && re.Response != nil {
		switch re.Response.StatusCode {
		case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden:
			return true
		}
	}
	return err != nil && strings.HasPrefix(err.Error(), autodiscoverAuthFailed)
}

// StatusCode returns the HTTP status code carried by a gofalcon error.
// gofalcon returns a generated typed response (e.g.
// *cloud_security_detections.CspmEvaluationsIomQueriesForbidden) for status
// codes documented in the API spec, and *runtime.APIError for the rest.
func StatusCode(err error) (int, bool) {
	var apiErr *runtime.APIError
	if errors.As(err, &apiErr) {
		return apiErr.Code, true
	}
	var coded interface{ Code() int }
	if errors.As(err, &coded) {
		return coded.Code(), true
	}
	return 0, false
}

// HandleAPIError wraps a gofalcon API error with an actionable message.
// It inspects the HTTP status code (see StatusCode) and maps errors
// to the specific API scope required or missing tenant features.
func HandleAPIError(err error, operation string) error {
	if err == nil {
		return nil
	}

	code, ok := StatusCode(err)
	if !ok {
		// Not an HTTP API error — return as-is with operation context
		return fmt.Errorf("%s: %w", operation, err)
	}

	switch {
	case code == 401:
		return fmt.Errorf("%s: %w\n"+
			"  Check that FALCON_CLIENT_ID and FALCON_CLIENT_SECRET are correct.\n"+
			"  For non-US-1 regions, set FALCON_BASE_URL (e.g. https://api.eu-1.crowdstrike.com).\n"+
			"  Run 'falcon --help' to see all credential options", operation, ErrUnauthorized)

	case code == 403:
		if scope, ok := scopeRequirements[operation]; ok {
			hint := fmt.Sprintf("%s: access denied (HTTP 403)\n"+
				"  Required scope: %s\n\n"+
				"  To add this scope to your API client:\n"+
				"    1. Open https://falcon.crowdstrike.com/api-clients-and-keys\n"+
				"    2. Select your API client → Edit\n"+
				"    3. Enable: %s\n"+
				"    4. Save — update FALCON_CLIENT_SECRET with the new secret",
				operation, scope, scope)
			if cwppOperations[operation] {
				hint += "\n\n  Note: If the scope is already enabled, this command also requires\n" +
					"  the Falcon Cloud Workload Protection (CWPP) product to be provisioned\n" +
					"  in your tenant. Contact your Falcon admin if unsure."
			}
			return fmt.Errorf("%s", hint)
		}
		return fmt.Errorf("%s: access denied (HTTP 403)\n"+
			"  Your API client is missing a required scope.\n"+
			"  Check scopes at: https://falcon.crowdstrike.com/api-clients-and-keys",
			operation)

	case code == 404:
		if postureOperations[operation] {
			return fmt.Errorf("%s: %s", operation, PostureNotFound)
		}
		return fmt.Errorf("%s: resource not found (HTTP 404)", operation)

	case code == 400:
		if hint, ok := filterHints[operation]; ok && strings.Contains(err.Error(), "{}") {
			return fmt.Errorf("%s: invalid filter expression\n  Known filter fields: %s", operation, hint)
		}
		return fmt.Errorf("%s: bad request (HTTP 400) — %s", operation, FirstLine(err.Error()))

	case code == 429:
		return fmt.Errorf("%s: rate limited (HTTP 429) — too many requests, wait and retry", operation)

	case code >= 500:
		return fmt.Errorf("%s: Falcon API server error — try again or check https://status.crowdstrike.com", operation)
	}

	return fmt.Errorf("%s: %w", operation, err)
}

func contains(s string, keywords ...string) bool {
	lower := strings.ToLower(s)
	for _, k := range keywords {
		if strings.Contains(lower, strings.ToLower(k)) {
			return true
		}
	}
	return false
}

// ContainsAnyFold reports whether s contains any of the keywords, case-insensitively.
func ContainsAnyFold(s string, keywords ...string) bool { return contains(s, keywords...) }

// FirstLine returns the first non-empty line of a string, trimmed.
func FirstLine(s string) string {
	for line := range strings.SplitSeq(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			// Trim gofalcon's verbose error prefix like "[POST /path][403] opName  &{..."
			if idx := strings.Index(line, "&{"); idx > 0 {
				line = strings.TrimSpace(line[:idx])
			}
			return line
		}
	}
	return s
}
