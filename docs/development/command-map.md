# Command map

This page names the command for each area of the Falcon API, both the commands that exist and the ones that are not
built yet. Read it before you add a command, so that the new command gets the name it was given here and doesn't take
a name that belongs to another area. The [command standard](command-standard.md) says how a command works once it has
its name.

The map comes from a design review in September 2026. The review mapped each gofalcon client package (at c8b6af8)
to a command under two layouts, by product (`falcon fcs iac list`) and by resource (`falcon iac list`). The CLI uses
the second layout.

## Statuses

| Status | Meaning |
|--------|---------|
| shipped | The command is on `main`. The name is final; changing it breaks scripts. |
| reserved | Use this name when you build the command. To use another name, ask the maintainers in the pull request and change this page in it. |
| review | Placeholder. The product that owns the API was inferred, or the name needed a qualifier such as `cloud-`. The maintainers approve the name in the pull request that builds the command, and the pull request changes this page. |
| removed | The command was removed. Don't reuse the name for something else. |
| unmapped | The package is newer than the review and has no name yet. Propose one in the pull request. |

Only the top-level noun and the sub-resource are reserved. The verbs (`list`, `get`, `create`, ...) come from the
[command standard](command-standard.md#command-layout). A group such as `kubernetes` reserves its sub-resources, so a
row like `kubernetes drift` means `falcon kubernetes drift list`, not `falcon drift`.

## Naming rules

These rules made the names below. Use them for a package that is unmapped, or when a reserved name turns out to be
wrong.

1. Name the command for the resource, not the product that sells it. It sits directly under `falcon`.
2. When the product name is already a domain word (`identity`, `firewall`, `intel`, `kubernetes`), keep it as the
   group and put the resources under it.
3. Replace other brand names with a word that says what the area does: Next-Gen SIEM is `siem`, Foundry is `apps`,
   FileVantage is `file-integrity`. Keep the API's name when there is no better word (`threatgraph`, `malquery`).
4. When another product uses the same noun, or the noun means nothing alone, add a qualifier: `cloud-policies`,
   `host-vulnerabilities`. The tables below list the nouns that collide.
5. A resource is a plural noun in kebab case. A group from rule 2 and an established abbreviation (`iac`, `iom`,
   `rtr`) may be singular.

The first command to ship a noun gets the bare name. Before you take a bare noun, check the collisions below: a second
product that ships the same noun later forces a rename, which breaks scripts.

## Noun collisions

Nouns that more than one gofalcon package uses, and the name each one gets.

| Noun | Commands |
|------|----------|
| policies | `cloud-policies`, `prevention-policies`, `firewall policies`, `device-control policies`, `rtr policies`, `sensor update-policies`, `sensor content-policies`, `image-assessment`, `admission-control` |
| detections | `iom`, `iac`, `kubernetes detections`, `kubernetes runtime-detections`, `network-scans detections`, `endpoint-detections` |
| scans | `on-demand-scans`, `agentless-scans`, `network-scans`, `quick-scan`, `quick-scan-pro` |
| assets | `cloud-assets`, `asset-inventory`, `external-assets`, `saas` |
| groups | `cloud-groups`, `host-groups`, `users groups` |
| compliance | `cloud-compliance`, `kubernetes compliance`, `kubernetes image-compliance`, `saas` |
| vulnerabilities | `container-vulnerabilities`, `serverless vulnerabilities`, `host-vulnerabilities` |
| alerts | `alerts`, `kubernetes alerts`, `saas` |
| cases | `cases`, `mdr cases` |
| lookup-files | `siem`, `apps lookup-files` |
| collections | `apps collections`, `forensics` |
| agents | `agents` (Charlotte AI agents), and `falcon help agents` (the guide for AI agents that use the CLI) |

## Commands by product

Each row is one gofalcon client package, or one command when a package backs two. The product is the one that owns
the API, so it says where a package came from; it isn't part of the command.

### Falcon Cloud Security

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `aspm` | `a_s_p_m` | reserved | Application security posture; /application-security and /aspm-api-gateway. |
| `aspm` | `aspmapi` | reserved | Same resource as a_s_p_m. |
| `admission-control` | `admission_control_policies` | reserved | Kubernetes admission controller policies. |
| `cloud-registration aws` | `cloud_aws_registration` | shipped | "registration" says nothing without "cloud". |
| `cloud-registration azure` | `cloud_azure_registration` | shipped |  |
| `cloud-registration gcp` | `cloud_google_cloud_registration` | shipped |  |
| `cloud-registration oci` | `cloud_oci_registration` | shipped |  |
| `cloud-registration` | `cloud_security_registration_combined` | reserved | Cross-provider registration view: verbs next to the provider groups, such as `cloud-registration list`. |
| `cloud-registration azure`, `cloud-registration gcp` | `cspm_registration` | shipped | Older CSPM registration APIs. No `cspm` command: `azure` and `gcp` call them. |
| `cloud-registration d4c` | `d4c_registration` | reserved | Older Discover-for-Cloud registration APIs. |
| `cloud-registration d4c` | `cloud_connect_aws` | reserved | Older AWS cloud-connect APIs. |
| `cloud-policies` | `cloud_policies` | shipped | Also backs `suppression` and `cloud-compliance controls`. "policies" is in 12 packages. |
| `suppression` | `cloud_policies` | shipped | Suppression rules live in the cloud_policies package. |
| `cloud-groups` | `cloud_security` | shipped | "groups" also means host groups, user groups, IT task groups. |
| `risks` | `cloud_security` | shipped | Only cloud risks use this noun in gofalcon today. |
| `risks timeline` | `cloud_security_risks` | reserved |  |
| `cloud-assets` | `cloud_security_assets` | shipped | "assets" also used by Exposure Management, Discover, and Shield. |
| `cloud-compliance` | `cloud_security_compliance` | shipped | Shield also exposes security-check compliance. |
| `iom` | `cloud_security_detections` | shipped | Indicators of Misconfiguration. |
| `snapshots` | `cloud_snapshots` | reserved | Snapshot scanning deployments. |
| `code-security integrations` | `code_security_scm_integration` | review | SCM connections, branch configs, exclusion rules. Owning product not confirmed. |
| `code-security repositories` | `code_security_scm_inventory` | review | Owning product not confirmed. |
| `kubernetes alerts` | `container_alerts` | reserved |  |
| `kubernetes detections` | `container_detections` | shipped |  |
| `kubernetes image-compliance` | `container_image_compliance` | reserved |  |
| `kubernetes images` | `container_images` | shipped |  |
| `kubernetes packages` | `container_packages` | reserved |  |
| `container-vulnerabilities` | `container_vulnerabilities` | shipped | Spotlight host vulnerabilities and serverless vulnerabilities share the noun. |
| `iac` | `cspg_iacapi` | shipped | IaC detections. |
| `kubernetes drift` | `drift_indicators` | reserved |  |
| `kubernetes registry-credentials` | `falcon_container` | reserved | Pull credentials for the container sensor. |
| `image-assessment reports` | `falcon_container_cli` | reserved |  |
| `registries` | `falcon_container_image` | reserved | Registry connections and image scan inventory. |
| `image-assessment` | `image_assessment_policies` | shipped |  |
| `kubernetes compliance` | `kubernetes_container_compliance` | reserved |  |
| `kubernetes clusters`, `kubernetes containers` | `kubernetes_protection` | shipped | Also K8s cloud accounts, not built yet. |
| `kubernetes runtime-detections` | `runtime_detections` | reserved |  |
| `agentless-scans` | `scanning_orchestrator` | review | /agentless-scanning schedules. Owning product not confirmed. |
| `serverless exports` | `serverless_exports` | reserved |  |
| `serverless vulnerabilities` | `serverless_vulnerabilities` | reserved |  |
| `kubernetes unidentified` | `unidentified_containers` | reserved |  |

### Falcon Insight XDR

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `containment-allowlist` | `containment_allowlist_rules` | review | Network containment allowlist. |
| `ioa-rules` | `custom_ioa` | review | Custom IOA rules apply to Prevent and Insight. |
| `endpoint-detections` | `detects` | review | Older detections API. "detections" also used by cloud, container, runtime, network scan. |
| `iocs` | `ioc` | review | Custom IOC management spans Prevent and Insight. |
| `iocs devices` | `iocs` | review | Older custom IOC device and process lookups. |
| `rtr run`, `rtr sessions` | `real_time_response` | shipped |  |
| `rtr scripts`, `rtr put-files` | `real_time_response_admin` | shipped | Also the admin commands of `rtr run`. The page had `rtr admin`; the library sits directly under `rtr`. |
| `rtr audit` | `real_time_response_audit` | shipped |  |
| `rtr policies` | `response_policies` | review | RTR response policies; grouped under rtr so no qualifier is needed. |
| `threatgraph` | `threatgraph` | review | API name kept in both options. |

### Falcon Prevent

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `prevention-policies` | `prevention_policies` | review |  |
| `exclusions ml` | `ml_exclusions` | review | All exclusion types share the /exclusions API path. |
| `exclusions ioa` | `ioa_exclusions` | review |  |
| `exclusions sensor-visibility` | `sensor_visibility_exclusions` | review |  |
| `exclusions certificate` | `certificate_based_exclusions` | review |  |
| `exclusions app-abuse` | `application_abuse_exclusions` | review | Owning product not confirmed; placed with the other /exclusions APIs. |
| `quarantine` | `quarantine` | review |  |
| `on-demand-scans` | `ods` | review | "scans" also used by network, agentless, image, and quick scans. |

### Falcon Exposure Management

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `host-vulnerabilities` | `spotlight_vulnerabilities` | review | Spotlight is now part of Exposure Management. |
| `host-vulnerabilities metadata` | `spotlight_vulnerability_metadata` | review |  |
| `host-vulnerabilities evaluation-logic` | `spotlight_evaluation_logic` | review |  |
| `host-vulnerabilities supported-evaluations` | `spotlight_supported_evaluation` | review |  |
| `config-assessment` | `configuration_assessment` | review |  |
| `config-assessment evaluation-logic` | `configuration_assessment_evaluation_logic` | review |  |
| `asset-inventory` | `discover` | review | Hosts, applications, accounts, logins. "assets" is taken by cloud assets. |
| `asset-inventory iot` | `discover_iot` | review |  |
| `external-assets` | `exposure_management` | reserved | External attack surface assets and subsidiaries. |
| `network-scans` | `network_scan_scans` | review | Network scanning product placement not confirmed. |
| `network-scans detections` | `network_scan_detections` | review |  |
| `network-scans settings` | `network_scan_global_configs` | review |  |
| `network-scans networks` | `network_scan_networks` | review |  |
| `network-scans runs` | `network_scan_scan_runs` | review |  |
| `network-scans runs reports` | `network_scan_scan_run_reports` | review |  |
| `network-scans scanners` | `network_scan_scanners` | review |  |
| `network-scans templates` | `network_scan_templates` | review |  |
| `network-scans zones` | `network_scan_zones` | review |  |

### Falcon Identity Protection

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `identity policy-rules` | `identity_protection` | reserved | Policy rules and the GraphQL endpoint. |
| `identity sensors` | `identity_entities` | reserved |  |
| `identity passkeys` | `falcon_id` | review | Third-party passkey registries. |

### Falcon Next-Gen SIEM

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `siem` | `ngsiem` | reserved | Search, parsers, dashboards, lookup files, saved queries. |
| `siem correlation-rules` | `correlation_rules` | review |  |
| `siem correlation-rules admin` | `correlation_rules_admin` | review |  |
| `siem federated-connections` | `federated_connections` | reserved |  |

### Falcon Data Replicator

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `fdr schema events` | `event_schema` | review | Falcon Data Replicator schema. |
| `fdr schema fields` | `field_schema` | review |  |

### Falcon Fusion SOAR

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `workflows` | `workflows` | review |  |

### Falcon Foundry

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `apps collections` | `custom_storage` | review | Forensics also has "collections"; the apps group keeps them apart. |
| `apps functions` | `execution` | review | /faas-gateway function execution. |
| `apps api-integrations` | `api_integrations` | review |  |
| `apps search` | `foundry_logscale` | reserved | Saved searches, ingest, repositories. |
| `apps lookup-files` | `foundry_lookup_files` | reserved | NG-SIEM also has lookup files. |

### Falcon Adversary Intelligence

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `intel` | `intel` | reserved | Actors, reports, indicators, rules. |
| `intel feeds` | `intelligence_feeds` | reserved |  |
| `intel graph` | `intelligence_indicator_graph` | reserved |  |
| `intel tailored` | `tailored_intelligence` | reserved |  |
| `intel recon` | `recon` | review | Digital risk monitoring rules and notifications. |
| `intel hunting` | `cao_hunting` | review | Hunting guides and intelligence queries. |
| `sandbox` | `falconx_sandbox` | review | Malware analysis, not intelligence, so domain-first lifts it out. |
| `samples` | `sample_uploads` | review |  |
| `malquery` | `malquery` | review | API name kept in both options. |
| `quick-scan` | `quick_scan` | review |  |
| `quick-scan-pro` | `quick_scan_pro` | review |  |

### Falcon Firewall Management

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `firewall rules` | `firewall_management` | reserved |  |
| `firewall policies` | `firewall_policies` | reserved |  |

### Falcon Device Control

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `device-control policies` | `device_control_policies` | reserved |  |

### Falcon FileVantage

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `file-integrity` | `filevantage` | reserved |  |

### Falcon Data Protection

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `data-protection` | `data_protection_configuration` | reserved | Classifications, policies, content patterns, cloud apps. |

### Falcon for IT

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `it-automation tasks` | `it_automation` | reserved | Tasks, scheduled tasks, policies, task groups, user groups. |

### Falcon Shield

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `saas` | `saas_security` | review | Alerts, assets, users, devices, and compliance for SaaS apps. |

### Falcon AIDR

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `aidr events` | `aidr_events` | reserved |  |

### Charlotte AI (Agentic Studio)

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `agents` | `agents` | review | Elsewhere in the API "agent" means the sensor (aid, agent_version); help text has to make clear these are AI agents. `falcon help agents` is the agent guide topic today, so the first `agents` command has to move or merge that topic. |
| `agents templates` | `agent_templates` | review |  |
| `agents versions` | `agent_versions` | review |  |
| `agents invoke` | `agent_invocation` | review |  |
| `agents models` | `agentic_models` | review |  |
| `agents knowledge-bases` | `knowledge_bases` | review |  |
| `agents knowledge-bases files` | `knowledge_base_files` | review |  |
| `agents knowledge-bases audit` | `knowledge_base_audit_events` | review |  |
| `agents skills` | `skills` | review |  |
| `agents tools` | `tools` | review |  |
| `agents traces` | `spans` | review |  |
| `agents stream` | `stream` | review |  |

### Falcon Complete

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `mdr dashboards` | `falcon_complete_dashboard` | reserved |  |
| `mdr cases` | `message_center` | review | Support cases with the Falcon Complete team. |

### Falcon Forensics

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `forensics` | `operations`, `forensics` | reserved | gofalcon c8b6af8 put /forensics in "operations", which also holds /pluginsonprem calls. v0.26.0 adds a `forensics` package. |

### Falcon for Mobile

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `mobile enrollments` | `mobile_enrollment` | reserved |  |

### Seraphic Enterprise Browser

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `browser` | `seraphic_enterprise_browser` | reserved |  |

### Platform (shared)

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `auth` | `oauth2` | shipped | `auth config`. |
| `sensor download` | `sensor_download` | reserved | An early `sensor download` was removed in #50. |
| `maintenance-token` | `sensor_update_policies` | shipped | `maintenance-token get` uses it. Update policies themselves are reserved as `sensor update-policies`. |
| `sensor content-policies` | `content_update_policies` | reserved |  |
| `sensor installation-tokens` | `installation_tokens` | reserved |  |
| `sensor installation-tokens settings` | `installation_tokens_settings` | reserved |  |
| `maintenance-token` | `maintenance_token` | reserved | Shipped as the top-level `maintenance-token`, not `sensor maintenance-token`. This package (increment the uninstall token) adds a verb there. |
| `sensor usage` | `sensor_usage_api` | reserved |  |
| `sensor content-state` | `device_content` | reserved |  |
| `sensor deployments` | `deployments` | review | /deployment-coordinator. |
| `sensor release-notes` | `release_notes` | review |  |
| `sensor releases` | `releases` | review |  |
| `hosts` | `hosts` | shipped |  |
| `host-groups` | `host_group` | reserved |  |
| `hosts migrations` | `host_migration` | reserved |  |
| `alerts` | `alerts` | shipped | Unified alerts across products. |
| `cases` | `cases` | review |  |
| `cases settings` | `case_management` | review | Access tags, notification groups, SLAs, templates. |
| `cases files` | `case_files` | review |  |
| `users`, `users roles` | `user_management` | shipped |  |
| `users groups` | `profile_groups` | review | User groups under /user-management. |
| `api-clients` | `api_clients` | reserved |  |
| `access-scopes` | `access_scopes` | review |  |
| `audit-logs` | `audit` | reserved |  |
| `flight-control` | `mssp` | shipped | Flight Control. Named for the console, not the API (#92). |
| `downloads` | `downloads_api` | reserved |  |
| `event-streams` | `event_streams` | reserved |  |
| `delivery-settings` | `delivery_settings` | review |  |
| `reports executions` | `report_executions` | reserved |  |
| `reports` | `scheduled_reports` | reserved |  |
| `zero-trust` | `zero_trust_assessment` | review |  |

### The CLI itself

| Command | gofalcon package | Status | Note |
|---|---|---|---|
| `version` | none | shipped | |
| `help agents` | none | shipped | Help topic that prints the [agents guide](../guides/agents.md). |
| `completion`, `help` | none | shipped | Added by Cobra. |

### Not in the review

These gofalcon v0.26.0 packages are newer than the review. Pick a name with the rules above, and add it to the table
of its product in the same pull request.

| API path | gofalcon packages | Status | Note |
|---|---|---|---|
| `/patch-mgmt` | `patch_mgmt`, `app_deployment_configs`, `app_deployment_executions`, `app_host_deployments`, `app_host_deployment_patches`, `deployment_configs`, `deployment_executions`, `host_deployments`, `host_deployment_patches`, `host_deployment_errors` | unmapped | Patch assessments and deployments. One group with sub-resources. |
| `/agentic-studio-evals` | `eval_cases`, `eval_datasets`, `eval_dataset_entries`, `eval_evaluators`, `eval_runs` | unmapped | Charlotte AI evaluations; likely under `agents`. |
| `/configuration-assessment` | `custom_benchmarks` | unmapped | Custom benchmark rules; likely under `config-assessment`. |
| `/fdr` | `fdr_feed_credentials_external` | unmapped | Feed credentials; likely under `fdr`. |
| `/platform-ioa` | `p_i_o_a` | unmapped | Platform IOA rules with overrides. `ioa-rules` is reserved for custom IOA. |
| `/ioa` | `cdrapi` | unmapped | Cloud IOA aggregates. |
| `/assetplatform` | `asset_platform` | unmapped | Asset platform entities. "assets" already collides four ways. |
| `/telemetry` | `telemetry` | unmapped | Metrics in OpenMetrics format. |

## Changing this page

- A pull request that adds a top-level command or a sub-resource changes its row to shipped, with the name on `main`.
- A pull request that removes or renames a command changes its row, and marks a removed name as removed.
- A new top-level noun, and a name that differs from this page, needs a maintainer's approval in the pull request.
- When gofalcon adds a client package, add a row for it.
