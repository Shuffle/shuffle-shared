package shuffle

/*
This file is for blobs that we use throughout Shuffle in many locations. If we want to optimise Shuffle, we need to use structured data stored somewhere, but just creating blobs is a quick way to get a lot of things up and running until it needs proper fixing
*/

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"os"
	"strings"

	uuid "github.com/satori/go.uuid"
)

// Internal auth mapping. Makes sure we don't need auth for them
// as they can just use internal APIs
func IsShuffleApp(app WorkflowApp) bool {
	parsedAppname := strings.ReplaceAll(strings.ToLower(app.Name), " ", "_")

	skipAuthAppnames := []string{"openai", "shuffle_openapi", "shuffle_datastore", "shuffle_workflows", "shuffle_detection", "shuffle_sensors", "shuffle_monitors", "shuffle_host_monitors", "shuffle_apps", "shuffle_workflows_builder", "shuffle_incidents", "shuffle_vulnerabilities"}
	skipAuthAppIds := []string{"5d19dd82517870c68d40cacad9b5ca91", "fc92c1d806df0c96f0c152a7b43b2878", "b82668d868f6dc7ac1dc14caa92c674b", "b598b078fd5c531699fca803c172ce72", "afda48b8d1f7dc7ac3caae87b2c072e9", "7f12d725c356677d28db042170444448", "48a954b9440b3913b8a2620e57b94a75", "7db43ccd25261967b095cfbd467a75cc", "de4ef2287bd41b9d5563e39989643ee6", "48793430d21468f9e371ace402efcd8e", "a92601b227d534edb614986f5beedf52", "39bba3e99693fc1d39620e778c477e8c"} 

	isShuffleApp := false
	if project.Environment == "cloud" && len(app.ID) > 0 {
		for _, appId := range skipAuthAppIds {
			if app.ID == appId {
				isShuffleApp = true
				break
			}
		}
	} else {
		for _, appname := range skipAuthAppnames {
			if parsedAppname == appname {
				isShuffleApp = true
				break
			}
		}
	}

	return isShuffleApp
}

func HandleSingulWorkflowEnablement(ctx context.Context, workflow Workflow, user User, categoryAction CategoryAction) error {
	if len(user.ActiveOrg.Id) == 0 {
		return errors.New("Organization ID is empty. Can't generate workflow.")
	}

	actionType := strings.ReplaceAll(strings.ToLower(categoryAction.Label), " ", "_")
	if actionType == "forward_tickets" || actionType == "forward_incidents" {
		categoryCheck := "shuffle-security_incidents"
		categoryConfig, err := GetDatastoreCategoryConfig(ctx, user.ActiveOrg.Id, categoryCheck)
		if err != nil {
			if strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), "no such entity") || strings.Contains(err.Error(), "doesn't exist") {
				categoryConfig = &DatastoreCategoryUpdate{
					OrgId:       user.ActiveOrg.Id,
					Category:    categoryCheck,
					Automations: []DatastoreAutomation{},
					Settings:    DatastoreCategorySettings{},
				}
			} else {
				return err
			}
		}

		datastoreCategoryConfigEdited := false

		foundRunWorkflow := DatastoreAutomation{
			Name:        "Run workflow",
			Description: "Runs one or more workflows with the updated value as runtime argument",
			Options: []DatastoreAutomationOption{
				DatastoreAutomationOption{
					Key:   "workflow_id",
					Value: workflow.ID,
				},
			},
			Icon:    "",
			Enabled: true,
		}

		automationFound := false
		if len(categoryConfig.Automations) > 0 {
			for automationIndex, automation := range categoryConfig.Automations {
				if strings.ToLower(automation.Name) != "run workflow" {
					continue
				}

				automationFound = true

				workflowIdFound := false
				for optionIndex, option := range automation.Options {
					if option.Key != "workflow_id" {
						continue
					}

					if debug {
						log.Printf("[DEBUG] VALUE: %#v", option.Value)
					}

					workflowIdFound = true

					if !strings.Contains(option.Value, workflow.ID) {
						categoryConfig.Automations[automationIndex].Options[optionIndex].Value = fmt.Sprintf("%s,%s", workflow.ID, categoryConfig.Automations[automationIndex].Options[optionIndex].Value)
					}

					break
				}

				if !workflowIdFound {
					log.Printf("[ERROR] Didn't find workflow ID field in datastore automation for org %s (%s) in category %#v", user.ActiveOrg.Name, user.ActiveOrg.Id, categoryCheck)
					automationOption := DatastoreAutomationOption{
						Key:   "workflow_id",
						Value: workflow.ID,
					}

					categoryConfig.Automations[automationIndex].Options = append(categoryConfig.Automations[automationIndex].Options, automationOption)
				}

				datastoreCategoryConfigEdited = true
				categoryConfig.Automations[automationIndex].Enabled = true
				break
			}
		}

		if !automationFound {
			categoryConfig.Automations = append(categoryConfig.Automations, foundRunWorkflow)
			datastoreCategoryConfigEdited = true
		}

		if datastoreCategoryConfigEdited {
			err := SetDatastoreCategoryConfig(ctx, *categoryConfig)
			if err != nil {
				log.Printf("[ERROR] Failed to update category config for automation enablement: %s", err)
			}
		}

	} else if actionType == "ingest_tickets" {

		if debug { 
			log.Printf("\n\n\n[DEBUG] Enabling Singul workflow for org %s (%s) with workflow ID %s\n\n\n", user.ActiveOrg.Name, user.ActiveOrg.Id, workflow.ID)
		}

		// Enables the automation IF it is not already enabled
		categoryCheck := "shuffle-security_incidents"
		categoryConfig, err := GetDatastoreCategoryConfig(ctx, user.ActiveOrg.Id, categoryCheck)
		if err != nil {
			if strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), "no such entity") || strings.Contains(err.Error(), "doesn't exist") {
				categoryConfig = &DatastoreCategoryUpdate{
					OrgId:       user.ActiveOrg.Id,
					Category:    categoryCheck,
					Automations: []DatastoreAutomation{},
					Settings:    DatastoreCategorySettings{},
				}
			} else {
				log.Printf("[ERROR] Failed to get category config for org %s (%s) in category %#v: %s", user.ActiveOrg.Name, user.ActiveOrg.Id, categoryCheck, err)
				return err
			}
		}

		datastoreCategoryConfigEdited := false

		// 3 year retention
		if categoryConfig.Settings.Timeout == 0 {
			categoryConfig.Settings.Timeout = 94608000
			datastoreCategoryConfigEdited = true
		}

		agentAutomation := DatastoreAutomation{
			Name:        "Run AI Agent",
			Description: "Runs an AI Agent to process the updated value. Uses built-in ShuffleAI configs. Learn more: https://shuffler.io/docs/AI",
			Options: []DatastoreAutomationOption{
				DatastoreAutomationOption{
					Key:      "action",
					Value:    "Triage, investigate, and respond holistically to this incident.\n\nOPERATING POSTURE:\n- Simple, benign, or routine alerts (false positives, authorized scanners, duplicate noise): Act as an AUTONOMOUS RESOLVER. Verify technical evidence, document findings in activity, set status to \"resolved\", and close cleanly with zero open tasks.\n- Complex alerts and confirmed threats (malware, C2 beaconing, ransomware, lateral movement): Act as an ANALYST COPILOT. Do NOT attempt to close the incident autonomously. Your mission is to prepare the case and accelerate the human analyst by correlating telemetry, generating structured response tasks across categories, queuing containment actions for the analyst's approval, and setting status to \"in_progress\" or \"escalated\".\n\nRESPONSE PATHWAYS:\n\n1. AUTO-RESOLVE / CLOSE (Benign, False Positive, Duplicate, or Test ONLY):\n- ONLY if this alert is definitively verified as a false positive, benign administrative activity, authorized test/scan, routine noise, or a duplicate of an existing incident.\n- CRITICAL RULE: NEVER set \"status\" to \"resolved\" if there is an active threat, C2 beaconing, malware, or if ANY open tasks remain. Completing initial triage does NOT resolve the incident.\n- If resolving: Set \"status\" to \"resolved\", add activity entry: {\"ai_handled\": true, \"id\": \"status-{timenow-unix}\", \"type\": \"status\", \"user\": \"@AIAgent\", \"timestamp\": {timenow-unix}, \"content\": \"Resolved: [Specific evidence and rationale explaining why this is benign/FP/duplicate]\"}. Do NOT generate open tasks.\n\n2. ESCALATE: If this is a high/critical severity threat, active compromise, ransomware, credential theft, lateral movement, or high ambiguity requiring human judgment:\n- Update \"severity\" to \"high\" or \"critical\".\n- Set \"status\" to \"escalated\".\n- Add an activity entry: {\"ai_handled\": true, \"id\": \"status-{timenow-unix}\", \"type\": \"status\", \"user\": \"@AIAgent\", \"timestamp\": {timenow-unix}, \"content\": \"Escalated: High-priority threat detected. [Executive threat summary, affected assets/users, and recommended human actions]\"}.\n\n3. CONTAINMENT (BLOCK / ISOLATE / REVOKE):\n- For compromised endpoints: propose or execute host isolation via available EDR tools.\n- For malicious external IPs, domains, or hashes: propose or execute perimeter firewall/DNS blocks.\n- For compromised accounts: propose or execute session revocation or account lock.\n- Disruptive actions are held for the analyst's approval by Shuffle; state the blast radius in the reason.\n\n4. FIX SPAMMY DETECTIONS:\n- If this alert is from a noisy or misconfigured detection rule firing repeatedly on benign operations, propose specific rule tuning/exclusions in the activity log or create a task: {\"assignee\": \"AI Agent\", \"title\": \"Tune detection rule: [Rule Name] to exclude [Pattern]\", \"category\": \"triage\", \"action\": \"tune\", \"source\": \"detection_rule\", \"completed\": false, \"createdBy\": \"ai-agent@shuffler.io\"}.\n\n5. TOOL REQUESTS:\n- Utilize available tools (shuffle-datastore, shuffle_incidents, etc.). If an essential tool (EDR, SIEM, Threat Intel, Firewall) is missing or unauthenticated, explicitly state what tool is required, why, and the specific query/action needed.\n\n6. INVESTIGATION & DOCUMENTATION:\n- If ongoing investigation, containment, or remediation is needed, set \"status\" to \"in_progress\" (or \"escalated\"). NEVER set \"status\" to \"resolved\" while open tasks exist.\n- For triage progress or investigation notes, use type \"comment\", NOT type \"status\": {\"ai_handled\": true, \"id\": \"comment-{timenow-unix}\", \"type\": \"comment\", \"user\": \"@AIAgent\", \"timestamp\": {timenow-unix}, \"content\": \"Triage findings: [Summary of verified facts, indicators, and next steps]\"}.\n- Generate structured tasks in JSON format: {\"tasks\": [{\"assignee\": \"AI Agent\", \"title\": \"Title of task\", \"category\": \"triage/investigation/containment/recovery/communication/documentation\", \"action\": \"isolate/block/revoke/query/tune/document/etc.\", \"source\": \"sentinelone/crowdstrike/okta/splunk/virustotal/manual/etc.\", \"completed\": false, \"createdBy\": \"ai-agent@shuffler.io\"}]}.\n- Document findings, timeline, and MITRE ATT&CK techniques in activity and comments. Leave generated tasks open (completed: false) for the analyst and incident response team to coordinate and track. Do NOT prematurely mark tasks completed or close the incident.\n\nUpdate the internal shuffle datastore with the same key and category 'shuffle-security_incidents'. ONLY send the modified fields in JSON format. Do NOT overwrite unrelated fields.",
					Apps:     []string{"48793430d21468f9e371ace402efcd8e"},
					Disabled: false,
					Template: "incident-handler",
					Skill:    "incident-response",
				},
			},
			Type:     "singul",
			Beta:     true,
			Disabled: false,
			Enabled:  true,
		}

		enrichAutomation := DatastoreAutomation{
			Name:        "Enrich",
			Description: "Enriches the data. Only runs on valid JSON data AND if the 'enrichment' field does not exist.",
			Type:        "singul",
			Icon:        "/images/logos/singul.svg",
			Beta:        false,
			Disabled:    false,
			Enabled:     true,
		}

		securityRuleAutomation := DatastoreAutomation{
			Name:        "Security Rules",
			Description: "Describes security rules that are validated BEFORE an update occurs. This is in order for bad writes to be avoided. Control: allow, deny, merge, overwrite. Logic: if, or, and. Functions: same_shape, is_superset, has_deleted_field",
			Options: []DatastoreAutomationOption{
				DatastoreAutomationOption{
					Key:   "rule",
					Value: "merge if always; deny if has_deleted_field",
				},
			},
			Type:     "",
			Icon:     "",
			Beta:     false,
			Disabled: false,
			Enabled:  true,
		}

		agentFound := false
		enrichFound := false
		securityRuleFound := false

		deleteIndex := []int{}
		if len(categoryConfig.Automations) > 0 {
			for automationIndex, automation := range categoryConfig.Automations {
				if strings.ToLower(automation.Name) == "run ai agent" {
					if agentFound {
						deleteIndex = append(deleteIndex, automationIndex)
						continue
					}

					agentFound = true
					if !automation.Enabled {
						datastoreCategoryConfigEdited = true
						categoryConfig.Automations[automationIndex].Enabled = true
					}

					// So we don't overwrite IF any changes have been made.
					found := false
					changed := false
					for _, agentOption := range agentAutomation.Options {
						for _, currentOptions := range automation.Options {
							if len(currentOptions.Value) > 0 {
								found = true
								break
							}
						}

						if !found {
							automation.Options = append(automation.Options, agentOption)
							changed = true
						}
					}

					for optIdx, curOpt := range automation.Options {
						if len(curOpt.Template) == 0 && len(curOpt.Skill) == 0 {
							automation.Options[optIdx].Template = "incident-handler"
							automation.Options[optIdx].Skill = "incident-response"
							changed = true
						}
					}

					if changed {
						datastoreCategoryConfigEdited = true
						categoryConfig.Automations[automationIndex].Options = automation.Options
						log.Printf("[INFO] Updated options for existing 'Run AI Agent' automation for org %s (%s) in category %#v", user.ActiveOrg.Name, user.ActiveOrg.Id, categoryCheck)
					}

				} else if strings.ToLower(automation.Name) == "enrich" {
					if enrichFound {
						deleteIndex = append(deleteIndex, automationIndex)
						continue
					}

					if !automation.Enabled {
						datastoreCategoryConfigEdited = true
						categoryConfig.Automations[automationIndex].Enabled = true
					}

					enrichFound = true
				} else if strings.ToLower(automation.Name) == "security rules" {
					if securityRuleFound { 
						deleteIndex = append(deleteIndex, automationIndex)
						continue
					}

					if !automation.Enabled {
						datastoreCategoryConfigEdited = true
						categoryConfig.Automations[automationIndex].Enabled = true
						categoryConfig.Automations[automationIndex].Options = securityRuleAutomation.Options
					}

					securityRuleFound = true
				}
			}
		}

		if !agentFound { 
			// Adding them all
			categoryConfig.Automations = append(categoryConfig.Automations, agentAutomation)
			datastoreCategoryConfigEdited = true
		}

		if !enrichFound { 
			// Adding them all
			categoryConfig.Automations = append(categoryConfig.Automations, enrichAutomation)
			datastoreCategoryConfigEdited = true
		}

		if !securityRuleFound { 
			categoryConfig.Automations = append(categoryConfig.Automations, securityRuleAutomation)
			datastoreCategoryConfigEdited = true
		}

		// This is just a cleanup
		if len(deleteIndex) > 0 { 
			// Remove them by running backwards 
			newAutomation := []DatastoreAutomation{}
			for i := len(categoryConfig.Automations) - 1; i >= 0; i-- {
				if ArrayContainsInt(deleteIndex, i) {
					continue
				}

				newAutomation = append(newAutomation, categoryConfig.Automations[i])
			}

			categoryConfig.Automations = newAutomation
			datastoreCategoryConfigEdited = true
		}

		if datastoreCategoryConfigEdited {
			err := SetDatastoreCategoryConfig(ctx, *categoryConfig)
			if err != nil {
				log.Printf("[ERROR] Failed to update category config for automation enablement: %s", err)
			}
		}
	} else if actionType == "enable_threat_feeds_webhook" {
		categoryCheck := "shuffle-security_incidents"
		categoryConfig, err := GetDatastoreCategoryConfig(ctx, user.ActiveOrg.Id, categoryCheck)
		if err != nil {
			if strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), "no such entity") || strings.Contains(err.Error(), "doesn't exist") {
				categoryConfig = &DatastoreCategoryUpdate{
					OrgId:       user.ActiveOrg.Id,
					Category:    categoryCheck,
					Automations: []DatastoreAutomation{},
					Settings:    DatastoreCategorySettings{},
				}
			} else {
				return err
			}
		}

		datastoreCategoryConfigEdited := false

		foundRunWorkflow := DatastoreAutomation{
			Name:        "Enrich",
			Description: "Enriches the data. Uses regex keys and runs a workflow in the background. Added to the 'enrichments' key.",
			Type:        "singul",
			Options: []DatastoreAutomationOption{
				DatastoreAutomationOption{
					Key:   "",
					Value: "",
				},
			},
			Beta:     true,
			Icon:     "/images/logos/singul.svg",
			Enabled:  true,
			Disabled: false,
		}

		automationFound := false
		if len(categoryConfig.Automations) > 0 {
			for automationIndex, automation := range categoryConfig.Automations {
				if strings.ToLower(automation.Name) != "enrich" {
					continue
				}

				automationFound = true
				if !categoryConfig.Automations[automationIndex].Enabled {
					datastoreCategoryConfigEdited = true
					categoryConfig.Automations[automationIndex].Enabled = true
				}
				break
			}
		}

		if !automationFound {
			categoryConfig.Automations = append(categoryConfig.Automations, foundRunWorkflow)
			datastoreCategoryConfigEdited = true
		}

		if datastoreCategoryConfigEdited {
			err := SetDatastoreCategoryConfig(ctx, *categoryConfig)
			if err != nil {
				log.Printf("[ERROR] Failed to update category config for automation enablement: %s", err)
			}
		}
	} else if actionType == "vulnerability_correlation" {
		categoryChecks := []string{"shuffle-security_packages", "shuffle-security_software"}
		for _, categoryCheck := range categoryChecks {
			categoryConfig, err := GetDatastoreCategoryConfig(ctx, user.ActiveOrg.Id, categoryCheck)
			if err != nil {
				if strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), "no such entity") || strings.Contains(err.Error(), "doesn't exist") {
					categoryConfig = &DatastoreCategoryUpdate{
						OrgId:       user.ActiveOrg.Id,
						Category:    categoryCheck,
						Automations: []DatastoreAutomation{},
						Settings:    DatastoreCategorySettings{},
					}
				} else {
					return err
				}
			}

			datastoreCategoryConfigEdited := false

			foundRunWorkflow := DatastoreAutomation{
				Name:        "Run workflow",
				Description: "Runs one or more workflows with the updated value as runtime argument",
				Options: []DatastoreAutomationOption{
					DatastoreAutomationOption{
						Key:   "workflow_id",
						Value: workflow.ID,
					},
				},
				Icon:    "",
				Enabled: true,
			}

			automationFound := false
			if len(categoryConfig.Automations) > 0 {
				for automationIndex, automation := range categoryConfig.Automations {
					if strings.ToLower(automation.Name) != "run workflow" {
						continue
					}

					automationFound = true

					workflowIdFound := false
					for optionIndex, option := range automation.Options {
						if option.Key != "workflow_id" {
							continue
						}

						if debug {
							log.Printf("[DEBUG] VALUE: %#v", option.Value)
						}

						workflowIdFound = true

						if !strings.Contains(option.Value, workflow.ID) {
							if strings.TrimSpace(option.Value) == "" {
								categoryConfig.Automations[automationIndex].Options[optionIndex].Value = workflow.ID
							} else {
								categoryConfig.Automations[automationIndex].Options[optionIndex].Value = fmt.Sprintf("%s,%s", workflow.ID, categoryConfig.Automations[automationIndex].Options[optionIndex].Value)
							}
						}

						break
					}

					if !workflowIdFound {
						log.Printf("[ERROR] Didn't find workflow ID field in datastore automation for org %s (%s) in category %#v", user.ActiveOrg.Name, user.ActiveOrg.Id, categoryCheck)
						automationOption := DatastoreAutomationOption{
							Key:   "workflow_id",
							Value: workflow.ID,
						}

						categoryConfig.Automations[automationIndex].Options = append(categoryConfig.Automations[automationIndex].Options, automationOption)
					}

					datastoreCategoryConfigEdited = true
					categoryConfig.Automations[automationIndex].Enabled = true
					break
				}
			}

			if !automationFound {
				categoryConfig.Automations = append(categoryConfig.Automations, foundRunWorkflow)
				datastoreCategoryConfigEdited = true
			}

			if datastoreCategoryConfigEdited {
				err := SetDatastoreCategoryConfig(ctx, *categoryConfig)
				if err != nil {
					log.Printf("[ERROR] Failed to update category config for automation enablement (vuln comparison): %s", err)
				}
			}
		}

		// Auto-enable "Run AI Agent", Enrich, and Security Rules for shuffle-security_vulns
		vulnCategoryCheck := "shuffle-security_vulns"
		vulnCategoryConfig, err := GetDatastoreCategoryConfig(ctx, user.ActiveOrg.Id, vulnCategoryCheck)
		if err != nil {
			if strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), "no such entity") || strings.Contains(err.Error(), "doesn't exist") {
				vulnCategoryConfig = &DatastoreCategoryUpdate{
					OrgId:       user.ActiveOrg.Id,
					Category:    vulnCategoryCheck,
					Automations: []DatastoreAutomation{},
					Settings:    DatastoreCategorySettings{},
				}
			} else {
				log.Printf("[ERROR] Failed to get category config for org %s (%s) in category %#v: %s", user.ActiveOrg.Name, user.ActiveOrg.Id, vulnCategoryCheck, err)
			}
		}

		if vulnCategoryConfig != nil {
			vulnConfigEdited := false

			// 3 year retention
			if vulnCategoryConfig.Settings.Timeout == 0 {
				vulnCategoryConfig.Settings.Timeout = 94608000
				vulnConfigEdited = true
			}

			vulnAgentAutomation := DatastoreAutomation{
				Name:        "Run AI Agent",
				Description: "Runs an AI Agent to process the updated value. Uses built-in ShuffleAI configs. Learn more: https://shuffler.io/docs/AI",
				Options: []DatastoreAutomationOption{
					DatastoreAutomationOption{
						Key:      "action",
						Value:    "Review, analyze, and remediate this vulnerability. Follow this evaluation process:\n\n1. CLARIFY & DEMYSTIFY:\n- Explain what this CVE/vulnerability actually means in plain, direct language.\n- Identify the exploit mechanism (e.g. remote code execution, SQLi, authentication bypass, DoS, privilege escalation) and attack prerequisites.\n\n2. REAL-WORLD RISK & EXPLOITABILITY:\n- Evaluate exploitability beyond theoretical CVSS: check CISA KEV (known exploited in the wild), EPSS score, and availability of public weaponized PoCs.\n- Assess asset context: determine if the affected software/system is internet-facing or isolated internally.\n- Classify urgency: Immediate Patching, Next Maintenance Window, Scheduled Backlog, or False Positive / Not Applicable.\n\n3. ACTIONABLE REMEDIATION & MITIGATION:\n- Provide exact, copy-pasteable update commands for the package/system (e.g. apt, dnf, apk, npm, pip, docker) to reach a patched version.\n- If patching is immediately disruptive or requires a maintenance window, provide concrete temporary workarounds, configuration tweaks, or compensating controls.\n\n4. VERIFICATION & DOCUMENTATION:\n- Specify how to verify the fix (package query, service status, vulnerability rescan).\n- Update the internal datastore with category 'shuffle-security_vulns' and key. ONLY update modified fields in JSON format.",
						Apps:     []string{"shuffle_vulnerabilities", "shuffle_software_and_packages", "b82668d868f6dc7ac1dc14caa92c674b"},
						Disabled: false,
						Template: "vulnerability",
						Skill:    "vulnerability",
					},
				},
				Type:     "singul",
				Beta:     true,
				Disabled: false,
				Enabled:  true,
			}

			vulnEnrichAutomation := DatastoreAutomation{
				Name:        "Enrich",
				Description: "Enriches the data. Only runs on valid JSON data AND if the 'enrichment' field does not exist.",
				Type:        "singul",
				Icon:        "/images/logos/singul.svg",
				Beta:        false,
				Disabled:    false,
				Enabled:     true,
			}

			vulnSecurityRuleAutomation := DatastoreAutomation{
				Name:        "Security Rules",
				Description: "Describes security rules that are validated BEFORE an update occurs. This is in order for bad writes to be avoided. Control: allow, deny, merge, overwrite. Logic: if, or, and. Functions: same_shape, is_superset, has_deleted_field",
				Options: []DatastoreAutomationOption{
					DatastoreAutomationOption{
						Key:   "rule",
						Value: "merge if always; deny if has_deleted_field",
					},
				},
				Type:     "",
				Icon:     "",
				Beta:     false,
				Disabled: false,
				Enabled:  true,
			}

			vulnAgentFound := false
			vulnEnrichFound := false
			vulnSecurityRuleFound := false

			vulnDeleteIndex := []int{}
			for automationIndex, automation := range vulnCategoryConfig.Automations {
				if strings.ToLower(automation.Name) == "run ai agent" {
					if vulnAgentFound {
						vulnDeleteIndex = append(vulnDeleteIndex, automationIndex)
						continue
					}
					vulnAgentFound = true
					if !automation.Enabled {
						vulnConfigEdited = true
						vulnCategoryConfig.Automations[automationIndex].Enabled = true
					}
					found := false
					for _, opt := range automation.Options {
						if len(opt.Value) > 0 {
							found = true
							break
						}
					}
					if !found {
						vulnCategoryConfig.Automations[automationIndex].Options = vulnAgentAutomation.Options
						vulnConfigEdited = true
					} else {
						for optIdx, opt := range automation.Options {
							if len(opt.Template) == 0 && len(opt.Skill) == 0 {
								vulnCategoryConfig.Automations[automationIndex].Options[optIdx].Template = "vulnerability"
								vulnCategoryConfig.Automations[automationIndex].Options[optIdx].Skill = "vulnerability"
								vulnConfigEdited = true
							}
						}
					}
				} else if strings.ToLower(automation.Name) == "enrich" {
					if vulnEnrichFound {
						vulnDeleteIndex = append(vulnDeleteIndex, automationIndex)
						continue
					}
					vulnEnrichFound = true
					if !automation.Enabled {
						vulnConfigEdited = true
						vulnCategoryConfig.Automations[automationIndex].Enabled = true
					}
				} else if strings.ToLower(automation.Name) == "security rules" {
					if vulnSecurityRuleFound {
						vulnDeleteIndex = append(vulnDeleteIndex, automationIndex)
						continue
					}
					vulnSecurityRuleFound = true
					if !automation.Enabled {
						vulnConfigEdited = true
						vulnCategoryConfig.Automations[automationIndex].Enabled = true
					}
				}
			}

			if len(vulnDeleteIndex) > 0 {
				newAutomations := []DatastoreAutomation{}
				for i, auto := range vulnCategoryConfig.Automations {
					if !ArrayContainsInt(vulnDeleteIndex, i) {
						newAutomations = append(newAutomations, auto)
					}
				}
				vulnCategoryConfig.Automations = newAutomations
				vulnConfigEdited = true
			}

			if !vulnAgentFound {
				vulnCategoryConfig.Automations = append(vulnCategoryConfig.Automations, vulnAgentAutomation)
				vulnConfigEdited = true
			}
			if !vulnEnrichFound {
				vulnCategoryConfig.Automations = append(vulnCategoryConfig.Automations, vulnEnrichAutomation)
				vulnConfigEdited = true
			}
			if !vulnSecurityRuleFound {
				vulnCategoryConfig.Automations = append(vulnCategoryConfig.Automations, vulnSecurityRuleAutomation)
				vulnConfigEdited = true
			}

			if vulnConfigEdited {
				err := SetDatastoreCategoryConfig(ctx, *vulnCategoryConfig)
				if err != nil {
					log.Printf("[ERROR] Failed to update category config for vuln AI agent enablement: %s", err)
				}
			}
		}
	} else if actionType == "assign_&_escalate" || actionType == "schedules_&_phone_notifications" || actionType == "schedules_notifications" || actionType == "phone_notifications" {
		// Assign & Escalate is a specialized operational escalation pipeline
		// (on-call schedule parsing, responder shifts, mobile app paging, AI copilot prompt).
		// It operates strictly in the context of incident response and case management.
		categoryCheck := "shuffle-security_incidents"

		categoryConfig, err := GetDatastoreCategoryConfig(ctx, user.ActiveOrg.Id, categoryCheck)
		if err != nil {
			if strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), "no such entity") || strings.Contains(err.Error(), "doesn't exist") {
				categoryConfig = &DatastoreCategoryUpdate{
					OrgId:       user.ActiveOrg.Id,
					Category:    categoryCheck,
					Automations: []DatastoreAutomation{},
					Settings:    DatastoreCategorySettings{},
				}
			} else {
				return err
			}
		}

		datastoreCategoryConfigEdited := false

		foundRunWorkflow := DatastoreAutomation{
			Name:        "Run workflow",
			Description: "Runs one or more workflows with the updated value as runtime argument",
			Options: []DatastoreAutomationOption{
				DatastoreAutomationOption{
					Key:   "workflow_id",
					Value: workflow.ID,
				},
			},
			Icon:    "",
			Enabled: true,
		}

		automationFound := false
		if len(categoryConfig.Automations) > 0 {
			for automationIndex, automation := range categoryConfig.Automations {
				if strings.ToLower(automation.Name) != "run workflow" {
					continue
				}

				automationFound = true

				workflowIdFound := false
				for optionIndex, option := range automation.Options {
					if option.Key != "workflow_id" {
						continue
					}

					if debug {
						log.Printf("[DEBUG] VALUE: %#v", option.Value)
					}

					workflowIdFound = true

					if !strings.Contains(option.Value, workflow.ID) {
						categoryConfig.Automations[automationIndex].Options[optionIndex].Value = fmt.Sprintf("%s,%s", workflow.ID, categoryConfig.Automations[automationIndex].Options[optionIndex].Value)
					}

					break
				}

				if !workflowIdFound {
					log.Printf("[ERROR] Didn't find workflow ID field in datastore automation for org %s (%s) in category %#v", user.ActiveOrg.Name, user.ActiveOrg.Id, categoryCheck)
					automationOption := DatastoreAutomationOption{
						Key:   "workflow_id",
						Value: workflow.ID,
					}

					categoryConfig.Automations[automationIndex].Options = append(categoryConfig.Automations[automationIndex].Options, automationOption)
				}

				datastoreCategoryConfigEdited = true
				categoryConfig.Automations[automationIndex].Enabled = true
				break
			}
		}

		if !automationFound {
			categoryConfig.Automations = append(categoryConfig.Automations, foundRunWorkflow)
			datastoreCategoryConfigEdited = true
		}

		if datastoreCategoryConfigEdited {
			err := SetDatastoreCategoryConfig(ctx, *categoryConfig)
			if err != nil {
				log.Printf("[ERROR] Failed to update category config for Assign & Escalate enablement: %s", err)
			} else {
				log.Printf("[INFO] Configured Singul 'Assign & Escalate' workflow %s for org %s in %s", workflow.ID, user.ActiveOrg.Id, categoryCheck)
			}
		}
	} else if actionType == "incident_routing" || actionType == "incident_routing_rules" || actionType == "automated_routing" || actionType == "automated_routing_rules" || strings.HasSuffix(actionType, "_routing") || strings.HasSuffix(actionType, "_routing_rules") {
		// Dynamic Routing Rules evaluate declarative boolean condition trees on incoming entities
		// across all datastore categories using $exec.shuffle_datastore.category and execute
		// polymorphic actions (suggest_move, set_severity, add_label, run_agent, etc.).
		resolvedCategory := resolveRoutingDatastoreCategory(actionType, categoryAction)
		routingCategories := []string{
			"shuffle-security_incidents",
			"shuffle-security_vulns",
			"shuffle-security_assets",
			"shuffle-security_infrastructure",
			"shuffle-security_packages",
			"shuffle-security_software",
			"shuffle-security_users",
		}
		if resolvedCategory != "" {
			alreadyIncluded := false
			for _, existingCat := range routingCategories {
				if existingCat == resolvedCategory {
					alreadyIncluded = true
					break
				}
			}
			if !alreadyIncluded {
				routingCategories = append(routingCategories, resolvedCategory)
			}
		}

		for _, categoryCheck := range routingCategories {
			categoryConfig, err := GetDatastoreCategoryConfig(ctx, user.ActiveOrg.Id, categoryCheck)
			if err != nil {
				if strings.Contains(err.Error(), "not found") || strings.Contains(err.Error(), "no such entity") || strings.Contains(err.Error(), "doesn't exist") {
					categoryConfig = &DatastoreCategoryUpdate{
						OrgId:       user.ActiveOrg.Id,
						Category:    categoryCheck,
						Automations: []DatastoreAutomation{},
						Settings:    DatastoreCategorySettings{},
					}
				} else {
					return err
				}
			}

			datastoreCategoryConfigEdited := false

			foundRunWorkflow := DatastoreAutomation{
				Name:        "Run workflow",
				Description: "Runs one or more workflows with the updated value as runtime argument",
				Options: []DatastoreAutomationOption{
					DatastoreAutomationOption{
						Key:   "workflow_id",
						Value: workflow.ID,
					},
				},
				Icon:    "",
				Enabled: true,
			}

			automationFound := false
			if len(categoryConfig.Automations) > 0 {
				for automationIndex, automation := range categoryConfig.Automations {
					if strings.ToLower(automation.Name) != "run workflow" {
						continue
					}

					automationFound = true

					workflowIdFound := false
					for optionIndex, option := range automation.Options {
						if option.Key != "workflow_id" {
							continue
						}

						if debug {
							log.Printf("[DEBUG] VALUE: %#v", option.Value)
						}

						workflowIdFound = true

						if !strings.Contains(option.Value, workflow.ID) {
							if strings.TrimSpace(option.Value) == "" {
								categoryConfig.Automations[automationIndex].Options[optionIndex].Value = workflow.ID
							} else {
								categoryConfig.Automations[automationIndex].Options[optionIndex].Value = fmt.Sprintf("%s,%s", workflow.ID, categoryConfig.Automations[automationIndex].Options[optionIndex].Value)
							}
						}

						break
					}

					if !workflowIdFound {
						log.Printf("[ERROR] Didn't find workflow ID field in datastore automation for org %s (%s) in category %#v", user.ActiveOrg.Name, user.ActiveOrg.Id, categoryCheck)
						automationOption := DatastoreAutomationOption{
							Key:   "workflow_id",
							Value: workflow.ID,
						}

						categoryConfig.Automations[automationIndex].Options = append(categoryConfig.Automations[automationIndex].Options, automationOption)
					}

					datastoreCategoryConfigEdited = true
					categoryConfig.Automations[automationIndex].Enabled = true
					break
				}
			}

			if !automationFound {
				categoryConfig.Automations = append(categoryConfig.Automations, foundRunWorkflow)
				datastoreCategoryConfigEdited = true
			}

			if datastoreCategoryConfigEdited {
				err := SetDatastoreCategoryConfig(ctx, *categoryConfig)
				if err != nil {
					log.Printf("[ERROR] Failed to update category config for dynamic routing rules enablement: %s", err)
				} else {
					log.Printf("[INFO] Configured Singul dynamic routing rules workflow %s for org %s in %s", workflow.ID, user.ActiveOrg.Id, categoryCheck)
				}
			}
		}
	} else if actionType == "notification" || actionType == "notifications" || actionType == "forward_notification" || actionType == "forward_notifications" {
		// Update the orgs' notification settings to include the workflow as a notification action
		foundOrg, err := GetOrg(ctx, user.ActiveOrg.Id)
		if err != nil || foundOrg.Id == "" {
			log.Printf("[ERROR] Failed to get org for notification workflow update: %s", err)
			return err
		}

		if foundOrg.Defaults.NotificationWorkflow != workflow.ID {
			foundOrg.Defaults.NotificationWorkflow = workflow.ID
			err = SetOrg(ctx, *foundOrg, foundOrg.Id)
			if err != nil {
				log.Printf("[ERROR] Failed to update org for notification workflow update: %s", err)
				return err
			}
		}
	}

	return nil

}

func resolveRoutingDatastoreCategory(actionType string, categoryAction CategoryAction) string {
	baselineCategories := map[string]string{
		"incidents":       "shuffle-security_incidents",
		"incident":        "shuffle-security_incidents",
		"cases":           "shuffle-security_incidents",
		"case":            "shuffle-security_incidents",
		"case_management": "shuffle-security_incidents",
		"vulns":           "shuffle-security_vulns",
		"vuln":            "shuffle-security_vulns",
		"vulnerabilities": "shuffle-security_vulns",
		"vulnerability":   "shuffle-security_vulns",
		"infrastructure":  "shuffle-security_infrastructure",
		"infra":           "shuffle-security_infrastructure",
		"assets":          "shuffle-security_assets",
		"asset":           "shuffle-security_assets",
		"hosts":           "shuffle-security_assets",
		"endpoints":       "shuffle-security_assets",
		"packages":        "shuffle-security_packages",
		"package":         "shuffle-security_packages",
		"dependencies":    "shuffle-security_packages",
		"software":        "shuffle-security_software",
		"apps":            "shuffle-security_software",
		"applications":    "shuffle-security_software",
		"users":           "shuffle-security_users",
		"user":            "shuffle-security_users",
		"identities":      "shuffle-security_users",
	}

	rawCat := strings.TrimSpace(categoryAction.Category)
	if strings.HasPrefix(rawCat, "shuffle-security_") {
		return rawCat
	}
	lowerCat := strings.ToLower(rawCat)
	if mapped, ok := baselineCategories[lowerCat]; ok {
		return mapped
	}

	lowerLabel := strings.ToLower(categoryAction.Label)
	lowerAction := strings.ToLower(actionType)
	orderedKeywords := []struct {
		key    string
		mapped string
	}{
		{"vulnerabilities", "shuffle-security_vulns"},
		{"vulnerability", "shuffle-security_vulns"},
		{"vulns", "shuffle-security_vulns"},
		{"vuln", "shuffle-security_vulns"},
		{"infrastructure", "shuffle-security_infrastructure"},
		{"assets", "shuffle-security_assets"},
		{"asset", "shuffle-security_assets"},
		{"packages", "shuffle-security_packages"},
		{"package", "shuffle-security_packages"},
		{"software", "shuffle-security_software"},
		{"users", "shuffle-security_users"},
		{"user", "shuffle-security_users"},
	}
	for _, entry := range orderedKeywords {
		if strings.Contains(lowerCat, entry.key) || strings.Contains(lowerLabel, entry.key) || strings.Contains(lowerAction, entry.key) {
			return entry.mapped
		}
	}

	if rawCat != "" && !strings.Contains(rawCat, " ") {
		return rawCat
	}

	return "shuffle-security_incidents"
}

func HandleSingulWorkflowDisablement(ctx context.Context, workflowId string, orgId string, categoryAction CategoryAction) error {
	if len(orgId) == 0 || len(workflowId) == 0 {
		return nil
	}

	categoriesToCheck := []string{
		"shuffle-security_incidents",
		"shuffle-security_vulns",
		"shuffle-security_infrastructure",
		"shuffle-security_assets",
		"shuffle-security_packages",
		"shuffle-security_software",
		"shuffle-security_users",
		"shuffle-security_routing",
	}
	if strings.TrimSpace(categoryAction.Category) != "" {
		resolved := resolveRoutingDatastoreCategory("", categoryAction)
		found := false
		for _, c := range categoriesToCheck {
			if c == resolved {
				found = true
				break
			}
		}
		if !found {
			categoriesToCheck = append(categoriesToCheck, resolved)
		}
	}

	for _, categoryCheck := range categoriesToCheck {
		categoryConfig, err := GetDatastoreCategoryConfig(ctx, orgId, categoryCheck)
		if err != nil || categoryConfig == nil {
			continue
		}

		datastoreCategoryConfigEdited := false
		for automationIndex, automation := range categoryConfig.Automations {
			if strings.ToLower(automation.Name) != "run workflow" {
				continue
			}

			for optionIndex, option := range automation.Options {
				if option.Key != "workflow_id" {
					continue
				}

				if strings.Contains(option.Value, workflowId) {
					ids := strings.Split(option.Value, ",")
					newIds := []string{}
					for _, id := range ids {
						trimmed := strings.TrimSpace(id)
						if len(trimmed) > 0 && trimmed != workflowId {
							newIds = append(newIds, trimmed)
						}
					}

					categoryConfig.Automations[automationIndex].Options[optionIndex].Value = strings.Join(newIds, ",")
					if len(newIds) == 0 {
						categoryConfig.Automations[automationIndex].Enabled = false
					}
					datastoreCategoryConfigEdited = true
				}
			}
		}

		if datastoreCategoryConfigEdited {
			err := SetDatastoreCategoryConfig(ctx, *categoryConfig)
			if err != nil {
				log.Printf("[ERROR] Failed to update category config on Singul workflow disablement for %s: %s", categoryCheck, err)
			}
		}
	}

	// Reset default notification workflow if this was the one
	foundOrg, err := GetOrg(ctx, orgId)
	if err == nil && foundOrg != nil && foundOrg.Defaults.NotificationWorkflow == workflowId {
		foundOrg.Defaults.NotificationWorkflow = ""
		err = SetOrg(ctx, *foundOrg, foundOrg.Id)
		if err != nil {
			log.Printf("[ERROR] Failed to reset notification workflow on org %s: %s", orgId, err)
		}
	}

	return nil
}

// These are just specific examples for specific cases
// FIXME: Should these be loaded from public workflows?
// I kind of think so ~
// That means each algorithm needs to be written as if-statements to
// replace a specific part of a workflow :thinking:

func getVulnerabilityCorrelationScript(orgId string) string {
	return `import json
import time
import re
import requests

DATASTORE_VULNS = "shuffle-security_vulns"
DATASTORE_PACKAGES = "shuffle-security_packages"
DATASTORE_SOFTWARE = "shuffle-security_software"
DATASTORE_INCIDENTS = "shuffle-security_incidents"

API_SHUFFLE = "https://shuffler.io/api/v1/vulnerabilities"
API_OSV = "https://api.osv.dev/v1/query"

ECOSYSTEM_MAP = {
    # Python
    "python": "PyPI", "pip": "PyPI", "pypi": "PyPI", "pipenv": "PyPI", "poetry": "PyPI",
    # JavaScript / TypeScript
    "javascript": "npm", "js": "npm", "node": "npm", "nodejs": "npm", "npm": "npm", "yarn": "npm", "pnpm": "npm", "typescript": "npm", "ts": "npm",
    # Go
    "golang": "Go", "go": "Go", "gomod": "Go",
    # Rust
    "rust": "crates.io", "cargo": "crates.io", "crates": "crates.io",
    # Ruby
    "ruby": "RubyGems", "gem": "RubyGems", "rubygems": "RubyGems", "bundler": "RubyGems",
    # Java
    "java": "Maven", "maven": "Maven", "gradle": "Maven",
    # PHP
    "php": "Packagist", "composer": "Packagist", "packagist": "Packagist",
    # .NET
    "dotnet": "NuGet", ".net": "NuGet", "nuget": "NuGet", "c#": "NuGet", "csharp": "NuGet",
    # Linux distributions
    "ubuntu": "Ubuntu", "debian": "Debian", "alpine": "Alpine", "centos": "CentOS",
    "redhat": "Red Hat", "rhel": "Red Hat", "fedora": "Red Hat", "rocky": "Rocky Linux",
    "almalinux": "AlmaLinux", "alma": "AlmaLinux", "arch": "Arch Linux", "archlinux": "Arch Linux",
    # Others
    "conan": "ConanCenter", "pub": "Pub", "hex": "Hex", "cran": "CRAN",
}

# -------------------------------------------------------------
# 1. Safe Variable Resolution
# -------------------------------------------------------------
raw_exec = r"""$exec"""
item_key = r"""$exec.shuffle_datastore.key"""
item_cat = r"""$exec.shuffle_datastore.category"""

def safe_parse_json(val, default=None):
    if val is None:
        return default
    if isinstance(val, (dict, list)):
        return val
    s = str(val).strip()
    if not s or s.startswith("$"):
        return default
    try:
        parsed = json.loads(s)
        if isinstance(parsed, str) and (parsed.startswith("{") or parsed.startswith("[")):
            try:
                parsed = json.loads(parsed)
            except Exception:
                pass
        return parsed
    except Exception:
        return default

payload = safe_parse_json(raw_exec, {})
if not isinstance(payload, dict):
    payload = {}

# Unwrap nested arguments if passed as execution_argument or data
if "execution_argument" in payload and isinstance(payload["execution_argument"], (dict, str)):
    inner = safe_parse_json(payload["execution_argument"], {})
    if isinstance(inner, dict) and inner:
        payload = inner
if "data" in payload and isinstance(payload["data"], (dict, str)):
    inner = safe_parse_json(payload["data"], {})
    if isinstance(inner, dict) and inner:
        payload = inner

# -------------------------------------------------------------
# 2. Version Helpers & Range Evaluation
# -------------------------------------------------------------
def clean_ver(v):
    if not v:
        return ""
    v = str(v).strip()
    v = re.sub(r"^[=~^><\s]+", "", v)
    return v.strip()

def parse_ver_parts(v):
    cleaned = clean_ver(v)
    parts = re.split(r"[.\-+_]", cleaned)
    res = []
    for p in parts:
        if not p:
            continue
        if p.isdigit():
            res.append((0, int(p)))
        else:
            m = re.match(r"^(\d+)(.*)$", p)
            if m:
                res.append((0, int(m.group(1))))
                if m.group(2):
                    res.append((1, m.group(2).lower()))
            else:
                res.append((1, p.lower()))
    return res

def compare_vers(a, b):
    pa = parse_ver_parts(a)
    pb = parse_ver_parts(b)
    lmax = max(len(pa), len(pb))
    for i in range(lmax):
        part_a = pa[i] if i < len(pa) else (0, 0)
        part_b = pb[i] if i < len(pb) else (0, 0)
        if part_a != part_b:
            if part_a[0] != part_b[0]:
                return -1 if part_a[0] < part_b[0] else 1
            return -1 if part_a[1] < part_b[1] else 1
    return 0

def is_version_affected(inst_ver, vuln):
    if not inst_ver or not isinstance(vuln, dict):
        return True
    cl = clean_ver(inst_ver)
    if not cl:
        return True

    affected = vuln.get("affected") or []
    if not isinstance(affected, list) or len(affected) == 0:
        return True

    matched_any_package = False
    for a in affected:
        if not isinstance(a, dict):
            continue
        matched_any_package = True
        # Exact version list check
        versions = a.get("versions") or []
        for v in versions:
            if clean_ver(v) == cl:
                return True

        # Range check with events
        ranges = a.get("ranges") or []
        for r in ranges:
            events = r.get("events") or []
            in_range = False
            for e in events:
                if not isinstance(e, dict):
                    continue
                if "introduced" in e:
                    intro = str(e["introduced"]).strip()
                    if intro == "0" or compare_vers(cl, intro) >= 0:
                        in_range = True
                if "fixed" in e:
                    fixed = str(e["fixed"]).strip()
                    if in_range and compare_vers(cl, fixed) >= 0:
                        in_range = False
                if "last_affected" in e:
                    la = str(e["last_affected"]).strip()
                    if in_range and compare_vers(cl, la) > 0:
                        in_range = False
            if in_range:
                return True

    return not matched_any_package

# -------------------------------------------------------------
# 3. Execution Logic
# -------------------------------------------------------------
is_incident = bool(
    "observables" in payload or
    "finding_uid" in payload or
    (item_cat and item_cat == DATASTORE_INCIDENTS) or
    ("rawOCSF" in payload)
)

errors = []
stored = []
now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

if not is_incident:
    # Package / Software correlation mode
    pkg_name = payload.get("name") or payload.get("package_name") or payload.get("software_name") or payload.get("package") or ""
    if not pkg_name and item_key and not item_key.startswith("$"):
        pkg_name = item_key.split("_")[0]

    raw_os = (payload.get("os") or "").strip().lower()
    ecosystem = ECOSYSTEM_MAP.get(raw_os, None)
    if not ecosystem and raw_os:
        for k, v in ECOSYSTEM_MAP.items():
            if k in raw_os:
                ecosystem = v
                break
    if not ecosystem and raw_os:
        ecosystem = payload.get("os")

    raw_versions = payload.get("versions") or []
    if isinstance(raw_versions, str):
        raw_versions = [raw_versions]
    elif not isinstance(raw_versions, list):
        raw_versions = []
    if payload.get("version") and payload.get("version") not in raw_versions:
        raw_versions.append(payload["version"])

    hostnames = payload.get("hostnames") or []
    if not isinstance(hostnames, list):
        hostnames = []

    for h in hostnames:
        if isinstance(h, dict) and h.get("version"):
            hv = str(h["version"]).strip()
            if hv and hv not in raw_versions:
                raw_versions.append(hv)

    valid_versions = []
    for v in raw_versions:
        cv = clean_ver(v)
        if cv and not any(c in cv for c in "<>*~^ ") and cv not in valid_versions:
            valid_versions.append(cv)

    found_vulns = []
    rate_limited = False

    if pkg_name:
        queries = []
        if valid_versions:
            for v in valid_versions:
                q = {"package": {"name": pkg_name}}
                if ecosystem:
                    q["package"]["ecosystem"] = ecosystem
                q["version"] = v
                queries.append(q)
        else:
            q = {"package": {"name": pkg_name}}
            if ecosystem:
                q["package"]["ecosystem"] = ecosystem
            queries.append(q)

        for q in queries:
            resp_data = None
            # Attempt 1: Shuffler.io API
            for attempt in range(3):
                try:
                    r = requests.post(API_SHUFFLE, json=q, timeout=20)
                    if r.status_code == 200:
                        resp_data = r.json()
                        break
                    elif r.status_code == 429:
                        rate_limited = True
                        time.sleep(2 * (attempt + 1))
                        continue
                except Exception:
                    pass

            # Attempt 2: Direct OSV.dev fallback
            if not resp_data or (isinstance(resp_data, dict) and resp_data.get("success") is False):
                for attempt in range(2):
                    try:
                        r = requests.post(API_OSV, json=q, timeout=20)
                        if r.status_code == 200:
                            resp_data = r.json()
                            break
                        elif r.status_code == 429:
                            rate_limited = True
                            time.sleep(2 * (attempt + 1))
                            continue
                    except Exception as e:
                        errors.append("OSV request error for %s: %s" % (pkg_name, e))
                        break

            if isinstance(resp_data, dict):
                vulns = resp_data.get("vulns") or resp_data.get("vulnerabilities") or []
                if isinstance(vulns, list):
                    found_vulns.extend(vulns)

    seen_ids = set()
    deduped_vulns = []
    for v in found_vulns:
        if isinstance(v, dict):
            vid = v.get("id")
            if vid and vid not in seen_ids:
                seen_ids.add(vid)
                deduped_vulns.append(v)

    affected_hosts_global = set()
    for v in deduped_vulns:
        vid = v.get("id")
        if not vid:
            continue

        vuln_hosts = []
        for h in hostnames:
            if not isinstance(h, dict):
                continue
            hname = h.get("hostname")
            if not hname:
                continue
            hver = h.get("version") or (valid_versions[0] if valid_versions else None)
            huser = h.get("user") or ""
            if is_version_affected(hver, v):
                affected_hosts_global.add(hname)
                hpaths = h.get("paths") or []
                paths_arr = []
                if hpaths:
                    for p in hpaths:
                        paths_arr.append({
                            "path": p,
                            "version": hver,
                            "last_seen": now_iso,
                        })
                else:
                    paths_arr.append({
                        "version": hver,
                        "last_seen": now_iso,
                    })
                host_entry = {
                    "hostname": hname,
                    "paths": paths_arr,
                }
                if huser:
                    host_entry["user"] = huser
                vuln_hosts.append(host_entry)

        existing_rec = None
        try:
            if "self" in locals() or "self" in globals():
                raw_rec = self.get_key(vid, category=DATASTORE_VULNS)
                if raw_rec:
                    if isinstance(raw_rec, dict) and "value" in raw_rec:
                        raw_rec = raw_rec["value"]
                    if isinstance(raw_rec, str):
                        try:
                            existing_rec = json.loads(raw_rec)
                        except Exception:
                            pass
                    elif isinstance(raw_rec, dict):
                        existing_rec = raw_rec
        except Exception:
            pass

        merged = dict(v)
        if isinstance(existing_rec, dict):
            for preserve_key in ["status", "resolution", "resolution_note", "resolved_at", "resolved_by", "activity"]:
                if preserve_key in existing_rec and existing_rec[preserve_key]:
                    merged[preserve_key] = existing_rec[preserve_key]

            existing_hosts = existing_rec.get("hosts") or []
            hmap = {}
            for eh in existing_hosts:
                if isinstance(eh, dict) and eh.get("hostname"):
                    hmap[eh["hostname"]] = eh

            for vh in vuln_hosts:
                hn = vh["hostname"]
                if hn in hmap:
                    existing_entry = hmap[hn]
                    if vh.get("user") and not existing_entry.get("user"):
                        existing_entry["user"] = vh["user"]
                    epaths = existing_entry.setdefault("paths", [])
                    known_paths = {p.get("path") for p in epaths if isinstance(p, dict) and p.get("path")}
                    for np in vh.get("paths", []):
                        if np.get("path") not in known_paths:
                            epaths.append(np)
                        else:
                            for ep in epaths:
                                if ep.get("path") == np.get("path"):
                                    ep["last_seen"] = now_iso
                                    if np.get("version"):
                                        ep["version"] = np.get("version")
                else:
                    hmap[hn] = vh
            merged["hosts"] = list(hmap.values())
        else:
            merged["hosts"] = vuln_hosts

        # Aggregate affected users on the vulnerability record
        affected_users = set()
        for hitem in merged.get("hosts", []):
            if isinstance(hitem, dict) and hitem.get("user"):
                affected_users.add(hitem["user"])
        if affected_users:
            merged["users"] = sorted(list(affected_users))

        try:
            if "self" in locals() or "self" in globals():
                self.set_key(vid, json.dumps(merged), category=DATASTORE_VULNS)
            stored.append(vid)
        except Exception as e:
            errors.append("Failed storing %s: %s" % (vid, e))

    # Update the package / software datastore record with correlated vulnerability summary
    try:
        if ("self" in locals() or "self" in globals()) and item_key and not item_key.startswith("$"):
            save_cat = item_cat if item_cat and not item_cat.startswith("$") else DATASTORE_PACKAGES
            raw_pkg = self.get_key(item_key, category=save_cat)
            pkg_obj = {}
            if raw_pkg:
                if isinstance(raw_pkg, dict) and "value" in raw_pkg:
                    raw_pkg = raw_pkg["value"]
                if isinstance(raw_pkg, str):
                    try:
                        pkg_obj = json.loads(raw_pkg)
                    except Exception:
                        pass
                elif isinstance(raw_pkg, dict):
                    pkg_obj = raw_pkg

            if isinstance(pkg_obj, dict) and pkg_obj:
                cve_list = [v.get("id") for v in deduped_vulns if isinstance(v, dict) and v.get("id")]
                pkg_obj["cves"] = cve_list
                pkg_obj["vulnerability_count"] = len(cve_list)
                pkg_obj["vulnerabilities"] = [
                    {
                        "id": v.get("id"),
                        "summary": v.get("summary") or v.get("details") or "",
                        "severity": v.get("database_specific", {}).get("severity") or "unknown",
                    }
                    for v in deduped_vulns[:20]
                    if isinstance(v, dict) and v.get("id")
                ]
                pkg_obj["status"] = "vulnerable" if cve_list else "clean"
                pkg_obj["last_vuln_check"] = now_iso
                self.set_key(item_key, json.dumps(pkg_obj), category=save_cat)
    except Exception as e:
        errors.append("Failed updating package/software %s: %s" % (item_key, e))

    status = "vulnerable" if deduped_vulns else "not_vulnerable"
    if rate_limited or errors:
        status = "unknown"

    result = {
        "success": True,
        "mode": "package",
        "name": pkg_name,
        "ecosystem": ecosystem,
        "status": status,
        "vuln_count": len(deduped_vulns),
        "affected_hosts": list(affected_hosts_global),
        "stored_count": len(stored),
        "stored_ids": stored,
        "rate_limited": rate_limited,
        "errors": errors,
    }
    print(json.dumps(result, indent=2))

else:
    # Incident Correlation mode
    inc_id = payload.get("finding_uid") or payload.get("id") or item_key or "unknown_incident"
    observables = payload.get("observables") or []
    if not isinstance(observables, list):
        observables = []

    hosts_in_incident = set()
    packages_in_incident = set()
    cves_in_incident = set()

    for o in observables:
        if not isinstance(o, dict):
            continue
        otype = (o.get("type") or "").strip().lower()
        oval = (o.get("value") or "").strip()
        if not oval:
            continue
        if otype in ("hostname", "host", "endpoint", "device", "asset"):
            hosts_in_incident.add(oval)
        elif otype in ("package", "software", "library"):
            packages_in_incident.add(oval)
        elif otype in ("cve", "vulnerability"):
            cves_in_incident.add(oval)

    raw_ocsf = payload.get("rawOCSF") or {}
    if isinstance(raw_ocsf, dict):
        device = raw_ocsf.get("device") or {}
        if isinstance(device, dict) and device.get("hostname"):
            hosts_in_incident.add(device["hostname"])

    # Check datastore for known CVEs on packages and software mentioned in the incident
    for pkg in packages_in_incident:
        try:
            if "self" in locals() or "self" in globals():
                pdata = self.get_key(pkg, category=DATASTORE_PACKAGES) or self.get_key(pkg, category=DATASTORE_SOFTWARE)
                if pdata:
                    if isinstance(pdata, dict) and "value" in pdata:
                        pdata = pdata["value"]
                    if isinstance(pdata, str):
                        try:
                            pdata = json.loads(pdata)
                        except Exception:
                            pass
                    if isinstance(pdata, dict):
                        for cve_id in pdata.get("cves", []):
                            if cve_id and isinstance(cve_id, str):
                                cves_in_incident.add(cve_id)
        except Exception:
            pass

    correlated_vulns = []
    for cve in cves_in_incident:
        try:
            if "self" in locals() or "self" in globals():
                vdata = self.get_key(cve, category=DATASTORE_VULNS)
                if vdata:
                    if isinstance(vdata, dict) and "value" in vdata:
                        vdata = vdata["value"]
                    if isinstance(vdata, str):
                        vdata = json.loads(vdata)
                    correlated_vulns.append(vdata)
        except Exception:
            pass

    if correlated_vulns:
        custom_attrs = payload.setdefault("metadata", {}).setdefault("extensions", {}).setdefault("custom_attributes", {})
        existing_corr = custom_attrs.get("correlated_vulnerabilities") or []
        corr_ids = {c.get("id") for c in existing_corr if isinstance(c, dict)}
        for cv in correlated_vulns:
            if cv.get("id") and cv["id"] not in corr_ids:
                existing_corr.append({
                    "id": cv["id"],
                    "summary": cv.get("summary") or cv.get("details") or "",
                    "severity": cv.get("database_specific", {}).get("severity") or "unknown",
                    "correlated_at": now_iso,
                })
        custom_attrs["correlated_vulnerabilities"] = existing_corr

        activities = payload.setdefault("activity", [])
        cve_names = ", ".join([cv.get("id", "") for cv in correlated_vulns[:5]])
        activities.append({
            "id": "vuln-corr-%s" % int(time.time() * 1000),
            "type": "comment",
            "user": "Vulnerability Correlation",
            "timestamp": int(time.time() * 1000),
            "content": "Correlated %s vulnerabilities (%s) with incident observables." % (len(correlated_vulns), cve_names),
            "details": {"source": "vulnerability_correlation", "cves": [cv.get("id") for cv in correlated_vulns]},
            "ai_handled": True,
        })

        save_cat = item_cat if item_cat and not item_cat.startswith("$") else DATASTORE_INCIDENTS
        save_key = item_key if item_key and not item_key.startswith("$") else inc_id
        try:
            if "self" in locals() or "self" in globals():
                self.set_key(save_key, json.dumps(payload), category=save_cat)
        except Exception as e:
            errors.append("Failed syncing correlated incident: %s" % e)

    result = {
        "success": True,
        "mode": "incident",
        "incident_id": inc_id,
        "hosts_checked": list(hosts_in_incident),
        "packages_checked": list(packages_in_incident),
        "cves_checked": list(cves_in_incident),
        "correlated_count": len(correlated_vulns),
        "status": "correlated" if correlated_vulns else "no_correlation",
        "errors": errors,
    }
    print(json.dumps(result, indent=2))
`
}

// Should workflows be written as YAML and be text-editable?
func GetDefaultWorkflowByType(workflow Workflow, orgId string, categoryAction CategoryAction) (Workflow, error) {
	actionType := categoryAction.Label
	appNames := categoryAction.AppName

	if len(orgId) == 0 {
		return workflow, errors.New("Organization ID is empty. Can't generate workflow.")
	}

	parsedActiontype := strings.ReplaceAll(strings.ToLower(actionType), " ", "_")
	if strings.Contains(strings.ToLower(actionType), "threat feed") && strings.Contains(strings.ToLower(actionType), "webhook") {
		parsedActiontype = "threatlist_monitor_webhook"
	} else if strings.Contains(strings.ToLower(actionType), "threat feed") {
		parsedActiontype = "threatlist_monitor"
	}

	// If-else with specific rules per workflow
	// Make sure it uses workflow -> copies data, as
	startActionId := uuid.NewV4().String()
	startTriggerId := workflow.ID
	if len(startTriggerId) == 0 {
		startTriggerId = uuid.NewV4().String()
	}

	ctx := context.Background()

	actionEnv := ""
	triggerEnv := "Cloud"
	for _, action := range workflow.Actions { 
		if len(action.Environment) > 0 { 
			actionEnv = action.Environment
		}
	}

	if len(actionEnv) == 0 {
		actionEnv = "Cloud"

		envs, err := GetEnvironments(ctx, orgId)
		if err == nil {
			for _, env := range envs {
				if env.Default {
					actionEnv = env.Name
					break
				}
			}
		} else {
			if project.Environment == "cloud" { 
				actionEnv = "Cloud"
			} else {
				actionEnv = "Shuffle"
			}
		}
	}

	//log.Printf("DEFAULT ENV: %#v", actionEnv)

	if parsedActiontype == "correlate_categories" {
		defaultWorkflow := Workflow{
			Name:        actionType,
			Description: "Correlates Datastore categories in Shuffle. The point is to graph data",
			OrgId:       orgId,
			Start:       startActionId,
			Actions: []Action{
				Action{
					ID:          startActionId,
					Name:        "repeat_back_to_me",
					AppName:     "Shuffle Tools",
					AppVersion:  "1.2.0",
					Environment: actionEnv,
					Label:       "Start",
					IsStartNode: true,
					Position: Position{
						X: 250,
						Y: 0,
					},
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "call",
							Value:     "Some code here hello",
							Multiline: true,
						},
					},
				},
			},
		}

		workflow = defaultWorkflow
		workflow.OrgId = orgId

	} else if parsedActiontype == "forward_tickets" || parsedActiontype == "forward_incidents" {
		currentAction := WorkflowAppActionParameter{
			Name:  "action",
			Value: "Create ticket",
			Options: []string{
				"List tickets",
				"Create ticket",
				"Close ticket",
				"Add comment",
			},
		}

		actionName := "Cases"
		defaultWorkflow := Workflow{
			Name:        actionType,
			Description: "Create tickets in different systems as to forward them",
			OrgId:       orgId,
			Start:       startActionId,
			UsecaseIds:  []string{"forward"},
			Tags:        []string{"forward", "automatic"},
			Actions: []Action{
				Action{
					Name:        actionName,
					AppID:       "integration",
					AppName:     "Singul",
					LargeImage:  getSingulLogo(),
					ID:          startActionId,
					AppVersion:  "1.0.0",
					Environment: actionEnv,
					Label:       currentAction.Value,
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:  "app_name",
							Value: "",
						},
						currentAction,
						WorkflowAppActionParameter{
							Name:      "fields",
							Value:     "data=$exec",
							Multiline: true,
						},
					},
				},
			},
			/*
				Triggers: []Trigger{
					Trigger{
						ID:          startTriggerId,
						Name:        "Webhook",
						TriggerType: "WEBHOOK",
						Label:       "Forwarding webhook",
						Environment: triggerEnv,
						Parameters: []WorkflowAppActionParameter{
							WorkflowAppActionParameter{
								Name:  "url",
								Value: "",
							},
							WorkflowAppActionParameter{
								Name:  "tmp",
								Value: "",
							},
							WorkflowAppActionParameter{
								Name:  "auth_header",
								Value: "",
							},
							WorkflowAppActionParameter{
								Name:  "custom_response_body",
								Value: "",
							},
							WorkflowAppActionParameter{
								Name:  "await_response",
								Value: "",
							},
						},
					},
				},
			*/
		}

		workflow = defaultWorkflow
		workflow.OrgId = orgId
	} else if parsedActiontype == "ingest_tickets" || parsedActiontype == "ingest_assets" || parsedActiontype == "ingest_users" || parsedActiontype == "ingest_vulnerabilities" {
		actionName := "Cases"
		currentAction := WorkflowAppActionParameter{
			Name:  "action",
			Value: "List tickets",
			Options: []string{
				"List tickets",
				"Create ticket",
				"Close ticket",
				"Add comment",
			},
		}

		if parsedActiontype == "ingest_assets" {
			actionName = "Assets"
			currentAction.Value = "List assets"
			currentAction.Options = []string{
				"List assets",
				"Get asset",
				"Search assets",
				"Create asset",
			}
		} else if parsedActiontype == "ingest_users" {
			actionName = "IAM"
			currentAction.Value = "List users"
			currentAction.Options = []string{
				"List users",
				"Get users",
				"Search users",
				"Create user",
			}
		} else if parsedActiontype == "ingest_vulnerabilities" {
			actionName = "Assets"
			currentAction.Value = "List vulnerabilities"
			currentAction.Options = []string{
				"List vulnerabilities",
				"Get vulnerability",
				"Create vulnerability",
			}
		}

		defaultWorkflow := Workflow{
			Name:        actionType,
			Description: fmt.Sprintf("List %s from different systems and ingest them", strings.Split(parsedActiontype, "_")[1]),
			OrgId:       orgId,
			Start:       startActionId,
			UsecaseIds:  []string{"SIEM to ticket"},
			Tags:        []string{"ingest", "automatic"},
			Actions: []Action{
				Action{
					Name:        actionName,
					AppID:       "integration",
					AppName:     "Singul",
					LargeImage:  getSingulLogo(),
					ID:          startActionId,
					AppVersion:  "1.0.0",
					Environment: actionEnv,
					Label:       currentAction.Value,
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:  "app_name",
							Value: "",
						},
						currentAction,
						WorkflowAppActionParameter{
							Name:      "fields",
							Value:     "amount=10",
							Multiline: true,
						},
					},
				},
			},
			Triggers: []Trigger{
				Trigger{
					ID:          startTriggerId,
					Name:        "Schedule",
					TriggerType: "SCHEDULE",
					Label:       "Ingest tickets",
					Environment: triggerEnv,
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:  "cron",
							Value: "*/30 * * * *",
						},
						WorkflowAppActionParameter{
							Name:  "execution_argument",
							Value: "Automatically configured by Shuffle",
						},
					},
				},
			},
		}

		workflow = defaultWorkflow
		workflow.OrgId = orgId
	} else if parsedActiontype == "ingest_tickets_webhook" {

		defaultWorkflow := Workflow{
			Name:        "Ingestion Webhook",
			Description: "Ingest tickets through a webhook",
			OrgId:       orgId,
			Start:       startActionId,
			UsecaseIds:  []string{"SIEM to ticket", "SIEM alerts", "EDR alerts"},
			Tags:        []string{"ingest", "webhook", "automatic"},
			Actions: []Action{
				Action{
					Name:        "Translate standard",
					AppID:       "integration",
					AppName:     "Singul",
					LargeImage:  getSingulLogo(),
					ID:          startActionId,
					AppVersion:  "1.0.0",
					Environment: actionEnv,
					Label:       "Ingest Ticket from Webhook",
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "source_data",
							Value:     "$exec",
							Multiline: true,
						},
						WorkflowAppActionParameter{
							Name:        "standard",
							Description: "The standard to use from https://github.com/Shuffle/standards/tree/main",
							Value:       "OCSF",
							Multiline:   false,
						},
					},
				},
			},
			Triggers: []Trigger{
				Trigger{
					ID:          startTriggerId,
					Name:        "Webhook",
					TriggerType: "WEBHOOK",
					Label:       "Ingest",
					Environment: triggerEnv,
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:  "url",
							Value: "",
						},
						WorkflowAppActionParameter{
							Name:  "tmp",
							Value: "",
						},
						WorkflowAppActionParameter{
							Name:  "auth_header",
							Value: "",
						},
						WorkflowAppActionParameter{
							Name:  "custom_response_body",
							Value: "",
						},
						WorkflowAppActionParameter{
							Name:  "await_response",
							Value: "",
						},
					},
				},
			},
		}

		workflow = defaultWorkflow
		workflow.OrgId = orgId

		baseUrl := ""
		if len(os.Getenv("BASE_URL")) > 0 {
			baseUrl = os.Getenv("BASE_URL")
		}

		if len(os.Getenv("SHUFFLE_CLOUDRUN_URL")) > 0 {
			baseUrl = os.Getenv("SHUFFLE_CLOUDRUN_URL")
		}

		// } else if parsedActiontype == "ingest_tickets_webhook" {
		// Force starting pipelines if possible as well
		environments, err := GetEnvironments(ctx, orgId)
		if err == nil && len(baseUrl) > 0 {
			foundEnv := ""
			for _, env := range environments {
				if env.Archived {
					continue
				}

				if strings.ToLower(env.Type) == "cloud" {
					continue
				}

				foundEnv = env.Name
				if env.DataLake.Enabled {
					break
				}
			}

			if len(foundEnv) > 0 {
				commands := []string{
					"load_tcp \"0.0.0.0:1514\" { read_syslog } | import",
					fmt.Sprintf("export live=true | sigma \"/tmp/sigma_rules\" | to \"%s/api/v1/hooks/webhook_%s\"", baseUrl, startTriggerId),
				}

				for _, command := range commands {
					pipeline := &Pipeline{
						ID:          uuid.NewV4().String(),
						Name:        command,
						Type:        "START",
						OrgId:       orgId,
						Command:     command,
						Environment: foundEnv,
					}

					pipeline.PipelineId = pipeline.ID
					formattedType := fmt.Sprintf("PIPELINE_START")
					execRequest := ExecutionRequest{
						Type:              formattedType,
						ExecutionId:       pipeline.ID,
						ExecutionSource:   pipeline.Name,
						ExecutionArgument: pipeline.Command,
						Priority:          11,
					}

					parsedEnv := fmt.Sprintf("%s_%s", strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(pipeline.Environment, " ", "-"), "_", "-")), orgId)
					if project.Environment != "cloud" {
						parsedEnv = strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(pipeline.Environment, " ", "-"), "_", "-"))
					}

					log.Printf("[INFO] Starting pipeline '%s' in env '%s'", command, parsedEnv)
					err = SetWorkflowQueue(ctx, execRequest, parsedEnv)
					if err != nil {
						log.Printf("[ERROR] Failed setting workflow queue for env: %s", err)
					}
				}
			}
		}
	} else if parsedActiontype == "notification" || parsedActiontype == "notifications" || parsedActiontype == "forward_notification" || parsedActiontype == "forward_notifications" {
		actionName := "communication"
		currentAction := WorkflowAppActionParameter{
			Name:  "action",
			Value: "Send message",
			Options: []string{},
		}

		defaultWorkflow := Workflow{
			Name:        "Notification Workflow",
			Description: "A workflow that forwards notifications to a specified apps",
			OrgId:       orgId,
			Start:       startActionId,
			UsecaseIds:  []string{"Notifications"},
			Tags:        []string{"forward", "notification", "automatic", "usecase"},
			Actions: []Action{
				Action{
					Name:        actionName,
					AppID:       "integration",
					AppName:     "Singul",
					LargeImage:  getSingulLogo(),
					ID:          startActionId,
					AppVersion:  "1.0.0",
					Environment: actionEnv,
					Label:       "Send Notification",
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:  "app_name",
							Value: "",
						},
						currentAction,
						WorkflowAppActionParameter{
							Name:      "fields",
							Value:     "$exec",
							Multiline: true,
						},
					},
				},
			},
			Branches: []Branch{},
		}

		// For now while testing
		workflow = defaultWorkflow
		workflow.OrgId = orgId
	} else if parsedActiontype == "vulnerabilities_webhook" {
		defaultWorkflow := Workflow{
			Name:        "Vulnerabilities Webhook",
			Description: "Ingest vulnerabilities through a webhook",
			OrgId:       orgId,
			Start:       startActionId,
			UsecaseIds:  []string{"SIEM to ticket", "SIEM alerts", "EDR alerts"},
			Tags:        []string{"vulnerabilities", "ingest",},
			Actions: []Action{
				Action{
					Name:        "Translate standard",
					AppID:       "integration",
					AppName:     "Singul",
					LargeImage:  getSingulLogo(),
					ID:          startActionId,
					AppVersion:  "1.0.0",
					Environment: actionEnv,
					Label:       "Ingest Ticket from Webhook",
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "source_data",
							Value:     "$exec",
							Multiline: true,
						},
						WorkflowAppActionParameter{
							Name:        "standard",
							Description: "The standard to use from https://github.com/Shuffle/standards/tree/main",
							Value:       "vulnerability",
							Multiline:   false,
						},
					},
				},
			},
			Triggers: []Trigger{
				Trigger{
					ID:          startTriggerId,
					Name:        "Webhook",
					TriggerType: "WEBHOOK",
					Label:       "Ingest",
					Environment: triggerEnv,
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:  "url",
							Value: "",
						},
						WorkflowAppActionParameter{
							Name:  "tmp",
							Value: "",
						},
						WorkflowAppActionParameter{
							Name:  "auth_header",
							Value: "",
						},
						WorkflowAppActionParameter{
							Name:  "custom_response_body",
							Value: "",
						},
						WorkflowAppActionParameter{
							Name:  "await_response",
							Value: "",
						},
					},
				},
			},
		}

		// For now while testing
		workflow = defaultWorkflow
		workflow.OrgId = orgId

	} else if parsedActiontype == "threatlist_monitor_webhook" {
		secondActionId := uuid.NewV4().String()

		defaultWorkflow := Workflow{
			Name:        "Realtime IOC extraction",
			Description: "Monitor threatlists and extract IOCs in real time through a webhook. This is ideal for high-volume feeds that need to be processed immediately",
			OrgId:       orgId,
			Start:       startActionId,
			UsecaseIds:  []string{"External Enrichment"},
			Tags:        []string{"ingest", "feeds", "automatic"},
			Actions: []Action{
				Action{
					Name:        "list_datastore_category",
					AppID:       "Shuffle Tools",
					AppName:     "Shuffle Tools",
					ID:          startActionId,
					AppVersion:  "1.2.0",
					Environment: actionEnv,
					Label:       "IOC listing",
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:     "category",
							Value:    "shuffle-security_ioc-config",
							Required: true,
						},
						WorkflowAppActionParameter{
							Name:  "output_type",
							Value: "values",
						},
					},
				},
				Action{
					Name:        "execute_python",
					AppID:       "Shuffle Tools",
					AppName:     "Shuffle Tools",
					ID:          secondActionId,
					AppVersion:  "1.2.0",
					Environment: actionEnv,
					Label:       "Add enrichments to entry",
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "code",
							Value:     getIocParsingScript(),
							Multiline: true,
							Required:  true,
						},
					},
				},
			},
			Branches: []Branch{
				Branch{
					SourceID:      startActionId,
					DestinationID: secondActionId,
					ID:            uuid.NewV4().String(),
				},
			},
		}

		// For now while testing
		workflow = defaultWorkflow
		workflow.OrgId = orgId
	} else if parsedActiontype == "threatlist_monitor" {
		secondActionId := uuid.NewV4().String()
		thirdActionId := uuid.NewV4().String()

		defaultWorkflow := Workflow{
			Name:        actionType,
			Description: "Monitor threatlists and ingest regularly",
			OrgId:       orgId,
			Start:       startActionId,
			UsecaseIds:  []string{"External Enrichment"},
			Tags:        []string{"ingest", "feeds", "automatic"},
			Actions: []Action{
				Action{
					Name:        "list_datastore_category",
					AppID:       "Shuffle Tools",
					AppName:     "Shuffle Tools",
					ID:          startActionId,
					AppVersion:  "1.2.0",
					Environment: actionEnv,
					Label:       "Threat feed listing",
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:  "category",
							Value: "shuffle-security_threat-feeds",
						},
						WorkflowAppActionParameter{
							Name:  "output_type",
							Value: "values",
						},
					},
				},
				Action{
					Name:        "list_datastore_category",
					AppID:       "Shuffle Tools",
					AppName:     "Shuffle Tools",
					ID:          secondActionId,
					AppVersion:  "1.2.0",
					Environment: actionEnv,
					Label:       "IOC listing",
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:     "category",
							Value:    "shuffle-security_ioc-config",
							Required: true,
						},
						WorkflowAppActionParameter{
							Name:  "output_type",
							Value: "values",
						},
					},
				},
				Action{
					Name:        "execute_python",
					AppID:       "Shuffle Tools",
					AppName:     "Shuffle Tools",
					ID:          thirdActionId,
					AppVersion:  "1.2.0",
					Environment: actionEnv,
					Label:       "Ingest IOCs",
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "code",
							Multiline: true,
							Required:  true,
							Value:     getIocIngestionScript(orgId),
						},
					},
				},
			},
			Triggers: []Trigger{
				Trigger{
					ID:          startTriggerId,
					Name:        "Schedule",
					TriggerType: "SCHEDULE",
					Label:       "Pull threatlist URLs",
					Environment: triggerEnv,
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:  "cron",
							Value: fmt.Sprintf("%d %d * * *", rand.Intn(60), rand.Intn(24)),
						},
						WorkflowAppActionParameter{
							Name:  "execution_argument",
							Value: "Automatically configured by Shuffle",
						},
					},
				},
			},
			Branches: []Branch{
				Branch{
					SourceID:      startTriggerId,
					DestinationID: startActionId,
					ID:            uuid.NewV4().String(),
				},
				Branch{
					SourceID:      startActionId,
					DestinationID: secondActionId,
					ID:            uuid.NewV4().String(),
					Conditions: []Condition{
						Condition{
							Source: WorkflowAppActionParameter{
								Name:  "source",
								Value: "{{ $$threat_feed_listing | size }}",
							},
							Condition: WorkflowAppActionParameter{
								Name:  "condition",
								Value: "larger than",
							},
							Destination: WorkflowAppActionParameter{
								Name:  "destination",
								Value: "0",
							},
						},
					},
				},
				Branch{
					SourceID:      secondActionId,
					DestinationID: thirdActionId,
					ID:            uuid.NewV4().String(),
					Conditions:    []Condition{},
				},
			},
		}

		// For now while testing
		workflow = defaultWorkflow
		workflow.OrgId = orgId

	} else if parsedActiontype == "vulnerability_correlation" {
		createCaseId := uuid.NewV4().String()
		defaultWorkflow := Workflow{
			Name:        actionType,
			Description: "For each software package + version coming from a host monitor, queries the Shuffle vulnerability API and stores any matching CVEs into the shuffle-security_vulns datastore category.",
			OrgId:       orgId,
			Start:       startActionId,
			UsecaseIds:  []string{"vulnerabilities"},
			Tags:        []string{"correlate", "vulnerability", "automatic"},
			Triggers: []Trigger{
				Trigger{
					ID:          startTriggerId,
					Name:        "Schedule",
					TriggerType: "SCHEDULE",
					Label:       "Vulnerability Correlation",
					Environment: triggerEnv,
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:  "cron",
							Value: "*/15 * * * *",
						},
						WorkflowAppActionParameter{
							Name:  "execution_argument",
							Value: "Automatically configured by Shuffle Security",
						},
					},
				},
			},
			Actions: []Action{
				{
					Name:        "execute_python",
					AppID:       "3e2bdf9d5069fe3f4746c29d68785a6a",
					AppName:     "Shuffle Tools",
					ID:          startActionId,
					AppVersion:  "1.2.0",
					Environment: actionEnv,
					Label:       "verify_package_vulnerability",
					IsStartNode: true,
					Sharing:     true,
					Parameters: []WorkflowAppActionParameter{
						{
							Name:      "code",
							Value:     getVulnerabilityCorrelationScript(orgId),
							Multiline: true,
							Required:  true,
						},
					},
				},
				{
					Name:        "Vulnerability upload",
					AppID:       "integration",
					AppName:     "Singul",
					LargeImage:  getSingulLogo(),
					ID:          createCaseId,
					AppVersion:  "1.0.0",
					Environment: actionEnv,
					Label:       "Create ticket",
					Parameters: []WorkflowAppActionParameter{
						{
							Name:  "app_name",
							Value: categoryAction.AppName,
						},
						{
							Name:  "action",
							Value: "Create vulnerability",
							Options: []string{
								"List tickets",
								"Create ticket",
								"Close ticket",
								"Add comment",
							},
						},
						{
							Name:      "fields",
							Value:     "data=$verify_package_vulnerability",
							Multiline: true,
						},
					},
				},
			},
			Branches: []Branch{
				Branch{
					SourceID:      startTriggerId,
					DestinationID: startActionId,
					ID:            uuid.NewV4().String(),
				},
				Branch{
					SourceID:      startActionId,
					DestinationID: createCaseId,
					ID:            uuid.NewV4().String(),
					Conditions: []Condition{
						Condition{
							Source: WorkflowAppActionParameter{
								Name:  "source",
								Value: "{{ $$verify_package_vulnerability.vuln_count }}",
							},
							Condition: WorkflowAppActionParameter{
								Name:  "condition",
								Value: "larger than",
							},
							Destination: WorkflowAppActionParameter{
								Name:  "destination",
								Value: "0",
							},
						},
					},
				},
			},
		}

		workflow = defaultWorkflow
		workflow.OrgId = orgId

	} else if parsedActiontype == "assign_&_escalate" || parsedActiontype == "schedules_&_phone_notifications" || parsedActiontype == "schedules_notifications" || parsedActiontype == "phone_notifications" {
		relevantPeopleId := uuid.NewV4().String()
		connectToPersonId := uuid.NewV4().String()
		escalateNextId := uuid.NewV4().String()
		prepareAgentRun := uuid.NewV4().String()
		aiAgentRun := uuid.NewV4().String()
		addAgentResponse := uuid.NewV4().String()
		assignedAppsId := uuid.NewV4().String()

		// Test-workflow used to figure it out
		// /workflows/25cd78f7-06a0-4f5e-8026-f1c25c74bf74

		defaultWorkflow := Workflow{
			Name:        actionType,
			Description: "Assigns and escalates based on team schedules and notifies responders on mobile.",
			OrgId:       orgId,
			Start:       startActionId,
			UsecaseIds:  []string{},
			Tags:        []string{"schedule", "assign", "automatic", "escalate", "phone", "notifications", "mobile", "paging"},
			Actions: []Action{
				Action{
					Name:        "get_datastore_value",
					AppID:       "Shuffle Tools",
					AppName:     "Shuffle Tools",
					ID:          startActionId,
					AppVersion:  "1.2.0",
					Environment: actionEnv,
					Label:       "Get_assignment_schedules",
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "key",
							Value:     "assignment_schedules",
							Multiline: false,
							Required:  true,
						},
						WorkflowAppActionParameter{
							Name:      "category",
							Value:     "shuffle-security_configuration",
							Multiline: false,
							Required:  false,
						},
					},
				},
				Action{
					Name:        "get_datastore_value",
					AppID:       "Shuffle Tools",
					AppName:     "Shuffle Tools",
					ID:          assignedAppsId,
					AppVersion:  "1.2.0",
					Environment: actionEnv,
					Label:       "Get_assigned_apps",
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "key",
							Value:     "config",
							Multiline: false,
							Required:  true,
						},
						WorkflowAppActionParameter{
							Name:      "category",
							Value:     "shuffle-security_agent_tools",
							Multiline: false,
							Required:  false,
						},
					},
				},
				Action{
					Name:        "execute_python",
					AppID:       "Shuffle Tools",
					AppName:     "Shuffle Tools",
					ID:          relevantPeopleId,
					AppVersion:  "1.2.0",
					Environment: actionEnv,
					Label:       "Find_relevant_people",
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "code",
							Multiline: true,
							Required:  true,
							Value:     getRelevantPeopleCode(),
						},
					},
				},
				Action{
					Name:        "execute_python",
					AppID:       "Shuffle Tools",
					AppName:     "Shuffle Tools",
					ID:          prepareAgentRun,
					AppVersion:  "1.2.0",
					Environment: actionEnv,
					Label:       "Handle_AI_Agent_run",
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "code",
							Multiline: true,
							Required:  true,
							Value:     handleRelevantPeopleAgentPrepareCode(),
						},
					},
				},
				Action{
					AppID:       "shuffle_agent",
					Name:        "Run LLM",
					AppName:     "AI Agent",
					ID:          aiAgentRun,
					AppVersion:  "1.0.0",
					Environment: actionEnv,
					Label:       "Run_questions",
					LargeImage: "/icons/workflow-page/shuffle_agent.png",
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "app_name",
							Multiline: false,
							Required:  true,
							Value:     "$handle_ai_agent_run.message.assigned_apps",
						},
						WorkflowAppActionParameter{
							Name:      "input",
							Multiline: true,
							Required:  true,
							Value: `**Answer this question:** $handle_ai_agent_run.message.agent.content

**IMPORTANT:** JUST answer in the same language as the question. Do not ask questions. Do NOT lie. Keep the answer concise - no need to overexplain, nor underexplain. Escape any link in case it is malicious.

**Full context:**
$exec`,
						},

						/*
						WorkflowAppActionParameter{
							Name:      "action",
							Multiline: false,
							Required:  false,
							Value:     "",
						},
						WorkflowAppActionParameter{
							Name:      "memory",
							Multiline: false,
							Required:  false,
							Value:     "",
						},
						WorkflowAppActionParameter{
							Name:      "knowledge",
							Multiline: false,
							Required:  false,
							Value:     "",
						},
						*/
					},
				},
				Action{
					Name:        "execute_python",
					AppID:       "Shuffle Tools",
					AppName:     "Shuffle Tools",
					ID:          addAgentResponse,
					AppVersion:  "1.2.0",
					Environment: addAgentResponse,
					Label:       "Add_AI_response",
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "code",
							Multiline: true,
							Required:  true,
							Value:     handleRelevantPeopleAgentResponseCode(),
						},
					},
				},
				Action{
					Name:        "execute_python",
					AppID:       "Shuffle Tools",
					AppName:     "Shuffle Tools",
					ID:          connectToPersonId,
					AppVersion:  "1.2.0",
					Environment: actionEnv,
					Label:       "Connect_to_responder",
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "code",
							Multiline: true,
							Required:  true,
							Value:     getConnectToResponderCode(),
						},
					},
				},
				Action{
					Name:           "execute_python",
					AppID:          "Shuffle Tools",
					AppName:        "Shuffle Tools",
					ID:             escalateNextId,
					AppVersion:     "1.2.0",
					Environment:    actionEnv,
					Label:          "Escalate_next",
					ExecutionDelay: 60,
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "code",
							Multiline: true,
							Required:  true,
							Value:     getDynamicEscalateCode(escalateNextId),
						},
					},
				},
			},
			Branches: []Branch{
				Branch{
					SourceID:      relevantPeopleId,
					DestinationID: connectToPersonId,
					ID:            uuid.NewV4().String(),
					Conditions:    []Condition{},
				},
				Branch{
					SourceID:      connectToPersonId,
					DestinationID: escalateNextId,
					ID:            uuid.NewV4().String(),
					Conditions:    []Condition{},
				},
				Branch{
					SourceID:      startActionId,
					DestinationID: relevantPeopleId,
					ID:            uuid.NewV4().String(),
					Conditions: []Condition{
						Condition{
							Source: WorkflowAppActionParameter{
								Name:  "source",
								Value: "{{ $get_assignment_schedules.value.userSchedules | size }}",
							},
							Condition: WorkflowAppActionParameter{
								Name:  "condition",
								Value: "larger than",
							},
							Destination: WorkflowAppActionParameter{
								Name:  "destination",
								Value: "0",
							},
						},
					},
				},
				Branch{
					SourceID:      startActionId,
					DestinationID: assignedAppsId,
					ID:            uuid.NewV4().String(),
					Conditions:    []Condition{},
				},
				Branch{
					SourceID:      startActionId,
					DestinationID: prepareAgentRun,
					ID:            uuid.NewV4().String(),
					Conditions:    []Condition{},
				},
				Branch{
					SourceID: assignedAppsId,
					DestinationID: prepareAgentRun,
					ID:            uuid.NewV4().String(),
					Conditions:    []Condition{},
				},
				Branch{
					SourceID:      relevantPeopleId,
					DestinationID: prepareAgentRun,
					ID:            uuid.NewV4().String(),
					Conditions: []Condition{},
				},
				Branch{
					SourceID:      prepareAgentRun,
					DestinationID: aiAgentRun,
					ID:            uuid.NewV4().String(),
					Conditions: []Condition{
						Condition{
							Source: WorkflowAppActionParameter{
								Name:  "source",
								Value: "$handle_ai_agent_run.message.updated",
							},
							Condition: WorkflowAppActionParameter{
								Name:  "condition",
								Value: "equals",
							},
							Destination: WorkflowAppActionParameter{
								Name:  "destination",
								Value: "true",
							},
						},
						Condition{
							Source: WorkflowAppActionParameter{
								Name:  "source",
								Value: "$handle_ai_agent_run.message.agent",
							},
							Condition: WorkflowAppActionParameter{
								Name:  "condition",
								Value: "is empty",
								Configuration: true, // Opposite
							},
							Destination: WorkflowAppActionParameter{
								Name:  "destination",
								Value: "",
							},
						},
						//Condition{
						//	Source: WorkflowAppActionParameter{
						//		Name:  "source",
						//		Value: "$handle_ai_agent_run.success",
						//	},
						//	Condition: WorkflowAppActionParameter{
						//		Name:  "condition",
						//		Value: "does not equal",
						//		Configuration: true, // Opposite
						//	},
						//	Destination: WorkflowAppActionParameter{
						//		Name:  "destination",
						//		Value: "false",
						//	},
						//},
					},
				},
				Branch{
					SourceID:      aiAgentRun,
					DestinationID: addAgentResponse,
					ID:            uuid.NewV4().String(),
					Conditions: []Condition{
						Condition{
							Source: WorkflowAppActionParameter{
								Name:  "source",
								Value: "$run_questions.output",
							},
							Condition: WorkflowAppActionParameter{
								Name:  "condition",
								Value: "larger than",
							},
							Destination: WorkflowAppActionParameter{
								Name:  "destination",
								Value: "0",
							},
						},
						Condition{
							Source: WorkflowAppActionParameter{
								Name:  "source",
								Value: "$run_questions.status",
							},
							Condition: WorkflowAppActionParameter{
								Name:  "condition",
								Value: "equals",
							},
							Destination: WorkflowAppActionParameter{
								Name:  "destination",
								Value: "FINISHED",
							},
						},
					},
				},
			},
		}

		//startActionId := uuid.NewV4().String()
		//relevantPeopleId := uuid.NewV4().String()
		//prepareAgentRun := uuid.NewV4().String()
		//aiAgentRun := uuid.NewV4().String()
		//addAgentResponse := uuid.NewV4().String()

		workflow = defaultWorkflow
		workflow.OrgId = orgId
	} else if parsedActiontype == "incident_routing" || parsedActiontype == "incident_routing_rules" || parsedActiontype == "automated_routing" || parsedActiontype == "automated_routing_rules" || strings.HasSuffix(parsedActiontype, "_routing") || strings.HasSuffix(parsedActiontype, "_routing_rules") {
		getRoutingRulesId := startActionId
		validateRulesId := uuid.NewV4().String()
		executeRulesId := uuid.NewV4().String()
		updateStatsId := uuid.NewV4().String()
		setCrossTenantCacheId := uuid.NewV4().String()

		targetCategory := resolveRoutingDatastoreCategory(parsedActiontype, categoryAction)
		workflowDescription := "Evaluates items against routing rules based on $exec.shuffle_datastore.category to suggest moves, assignees, severities, or automate containment."
		workflowTags := []string{"routing", "incident", "vulnerability", "asset", "automatic", "automated routing", "automated routing rules", "automated_routing_rules", "incident routing", "incident routing rules", "incident_routing_rules", "incident_routing"}

		if targetCategory == "shuffle-security_vulns" {
			workflowDescription = "Evaluates vulnerabilities against routing rules to suggest priorities, severities, or automate remediation."
			workflowTags = []string{"routing", "vulnerability", "automatic", "automated routing", "automated routing rules", "automated_routing_rules", "vulnerabilities routing", "vulnerabilities routing rules", "vulnerability_routing_rules", "vulnerability_routing"}
		}

		openapiAuthId := ""
		allAuths, authErr := GetAllWorkflowAppAuth(ctx, orgId)
		if authErr == nil {
			for _, auth := range allAuths {
				if !auth.Defined {
					continue
				}
				normalizedAppName := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(auth.App.Name), " ", "_"))
				if auth.App.ID == "fc92c1d806df0c96f0c152a7b43b2878" || normalizedAppName == "shuffle_openapi" {
					openapiAuthId = auth.Id
					if auth.Active {
						break
					}
				}
			}
			if openapiAuthId == "" {
				for _, auth := range allAuths {
					normalizedAppName := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(auth.App.Name), " ", "_"))
					if auth.App.ID == "fc92c1d806df0c96f0c152a7b43b2878" || normalizedAppName == "shuffle_openapi" {
						openapiAuthId = auth.Id
						break
					}
				}
			}
		}

		crossTenantParams := []WorkflowAppActionParameter{
			WorkflowAppActionParameter{
				Name:      "headers",
				Multiline: true,
				Required:  false,
				Value:     "Org-Id: $execute_rule_automation_for_found_rules.message.target_org_id",
			},
			WorkflowAppActionParameter{
				Name:      "body",
				Multiline: true,
				Required:  true,
				Value:     `{"key": "$execute_rule_automation_for_found_rules.message.key", "category": "$execute_rule_automation_for_found_rules.message.category", "value": $execute_rule_automation_for_found_rules.message.updated_value}`,
			},
			WorkflowAppActionParameter{
				Name:     "queries",
				Value:    "",
				Required: false,
			},
			WorkflowAppActionParameter{
				Name:     "org_id",
				Value:    "",
				Required: false,
			},
			WorkflowAppActionParameter{
				Name:     "ssl_verify",
				Value:    "",
				Required: false,
			},
			WorkflowAppActionParameter{
				Name:     "to_file",
				Value:    "",
				Required: false,
			},
		}
		if project.Environment == "cloud" {
			crossTenantParams = append([]WorkflowAppActionParameter{
				WorkflowAppActionParameter{
					Name:          "url",
					Value:         "$execute_rule_automation_for_found_rules.message.target_region_url",
					Required:      true,
					Configuration: true,
				},
			}, crossTenantParams...)
		}

		defaultWorkflow := Workflow{
			Name:        "Automated Routing Rules",
			Description: workflowDescription,
			OrgId:       orgId,
			Start:       getRoutingRulesId,
			UsecaseIds:  []string{},
			Tags:        workflowTags,
			Triggers:    []Trigger{},
			Actions: []Action{
				Action{
					Name:        "list_datastore_category",
					AppID:       "Shuffle Tools",
					AppName:     "Shuffle Tools",
					ID:          getRoutingRulesId,
					AppVersion:  "1.2.0",
					Environment: actionEnv,
					Label:       "Get_all_rules_from_the_system",
					Position: Position{
						X: 100,
						Y: 200,
					},
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:     "category",
							Value:    "shuffle-security_routing",
							Required: true,
						},
						WorkflowAppActionParameter{
							Name:  "output_type",
							Value: "values",
						},
					},
				},
				Action{
					Name:        "execute_python",
					AppID:       "Shuffle Tools",
					AppName:     "Shuffle Tools",
					ID:          validateRulesId,
					AppVersion:  "1.2.0",
					Environment: actionEnv,
					Label:       "Find_relevant_rules_for_category",
					Position: Position{
						X: 400,
						Y: 200,
					},
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "code",
							Multiline: true,
							Required:  true,
							Value:     getRoutingValidationScript(targetCategory),
						},
					},
				},
				Action{
					Name:        "execute_python",
					AppID:       "Shuffle Tools",
					AppName:     "Shuffle Tools",
					ID:          executeRulesId,
					AppVersion:  "1.2.0",
					Environment: actionEnv,
					Label:       "Execute_rule_automation_for_found_rules",
					Position: Position{
						X: 700,
						Y: 200,
					},
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "code",
							Multiline: true,
							Required:  true,
							Value:     getRoutingExecutionScript(targetCategory),
						},
					},
				},
				Action{
					Name:             "post_count_custom_stats",
					AppID:            "fc92c1d806df0c96f0c152a7b43b2878",
					AppName:          "shuffle_openapi",
					ID:               updateStatsId,
					AppVersion:       "1.0.0",
					Environment:      actionEnv,
					AuthenticationId: openapiAuthId,
					Label:            "Update_rule_statistics",
					Position: Position{
						X: 1050,
						Y: 80,
					},
					Parameters: []WorkflowAppActionParameter{
						WorkflowAppActionParameter{
							Name:      "body",
							Multiline: true,
							Required:  true,
							Value:     `{"key": "$execute_rule_automation_for_found_rules.message.stats_key", "value": $execute_rule_automation_for_found_rules.message.stats_value}`,
						},
						WorkflowAppActionParameter{
							Name:     "queries",
							Value:    "",
							Required: false,
						},
						WorkflowAppActionParameter{
							Name:     "org_id",
							Value:    "",
							Required: false,
						},
						WorkflowAppActionParameter{
							Name:     "ssl_verify",
							Value:    "",
							Required: false,
						},
						WorkflowAppActionParameter{
							Name:     "to_file",
							Value:    "",
							Required: false,
						},
					},
				},
				Action{
					Name:             "post_add_a_key",
					AppID:            "fc92c1d806df0c96f0c152a7b43b2878",
					AppName:          "shuffle_openapi",
					ID:               setCrossTenantCacheId,
					AppVersion:       "1.0.0",
					Environment:      actionEnv,
					AuthenticationId: openapiAuthId,
					Label:            "Set_key_in_target_tenant",
					Position: Position{
						X: 1050,
						Y: 320,
					},
					Parameters: crossTenantParams,
				},
			},
			Branches: []Branch{
				Branch{
					SourceID:      getRoutingRulesId,
					DestinationID: validateRulesId,
					ID:            uuid.NewV4().String(),
					Conditions: []Condition{
						Condition{
							Source: WorkflowAppActionParameter{
								Name:  "source",
								Value: "{{ $$get_all_rules_from_the_system | size }}",
							},
							Condition: WorkflowAppActionParameter{
								Name:  "condition",
								Value: "larger than",
							},
							Destination: WorkflowAppActionParameter{
								Name:  "destination",
								Value: "0",
							},
						},
					},
				},
				Branch{
					SourceID:      validateRulesId,
					DestinationID: executeRulesId,
					ID:            uuid.NewV4().String(),
					Conditions: []Condition{
						Condition{
							Source: WorkflowAppActionParameter{
								Name:  "source",
								Value: "$find_relevant_rules_for_category.message.matched",
							},
							Condition: WorkflowAppActionParameter{
								Name:  "condition",
								Value: "equals",
							},
							Destination: WorkflowAppActionParameter{
								Name:  "destination",
								Value: "true",
							},
						},
					},
				},
				Branch{
					SourceID:      executeRulesId,
					DestinationID: updateStatsId,
					ID:            uuid.NewV4().String(),
					Conditions: []Condition{
						Condition{
							Source: WorkflowAppActionParameter{
								Name:  "source",
								Value: "$execute_rule_automation_for_found_rules.message.matched",
							},
							Condition: WorkflowAppActionParameter{
								Name:  "condition",
								Value: "equals",
							},
							Destination: WorkflowAppActionParameter{
								Name:  "destination",
								Value: "true",
							},
						},
					},
				},
				Branch{
					SourceID:      executeRulesId,
					DestinationID: setCrossTenantCacheId,
					ID:            uuid.NewV4().String(),
					Conditions: []Condition{
						Condition{
							Source: WorkflowAppActionParameter{
								Name:  "source",
								Value: "$execute_rule_automation_for_found_rules.message.move_to_org",
							},
							Condition: WorkflowAppActionParameter{
								Name:  "condition",
								Value: "equals",
							},
							Destination: WorkflowAppActionParameter{
								Name:  "destination",
								Value: "true",
							},
						},
					},
				},
			},
		}

		workflow = defaultWorkflow
		workflow.OrgId = orgId
	}

	if len(workflow.Name) == 0 || len(workflow.Actions) == 0 {
		return workflow, errors.New("Workflow name or ID is empty")
	}

	// Appends actions in the workflow
	// This is done specifically for Singul ingests
	positionAddition := float64(300)

	if len(workflow.Actions) == 1 && (workflow.Actions[0].AppName == "Singul" || workflow.Actions[0].AppID == "integration") && workflow.Actions[0].Name != "Translate standard" {
		actionTemplate := workflow.Actions[0]

		// Pre-defining it with a startnode that does nothing
		workflow.Actions = []Action{
			Action{
				ID:          startActionId,
				Name:        "repeat_back_to_me",
				AppName:     "Shuffle Tools",
				AppVersion:  "1.2.0",
				Environment: actionEnv,
				Label:       "Start",
				IsStartNode: true,
				Position: Position{
					X: 250,
					Y: 0,
				},
				Parameters: []WorkflowAppActionParameter{
					WorkflowAppActionParameter{
						Name:      "call",
						Value:     "",
						Multiline: true,
					},
				},
			},
		}

		// Point from trigger(s) to startnode (repeater)
		for _, trigger := range workflow.Triggers {
			newBranch := Branch{
				SourceID:      trigger.ID,
				DestinationID: workflow.Start,
				ID:            uuid.NewV4().String(),
			}

			workflow.Branches = append(workflow.Branches, newBranch)
		}

		// Replicator
		appNameSplit := strings.Split(appNames, ",")
		for appIndex, appName := range appNameSplit {
			if len(appName) == 0 {
				continue
			}

			newAction := actionTemplate
			newAction.ID = uuid.NewV4().String()
			newAction.Parameters = append([]WorkflowAppActionParameter(nil), actionTemplate.Parameters...)

			// Positioning
			newAction.Position.X = positionAddition * float64(appIndex)
			newAction.Position.Y = positionAddition

			// Point from startnode to current one
			newBranch := Branch{
				SourceID:      workflow.Start,
				DestinationID: newAction.ID,
				ID:            uuid.NewV4().String(),
			}

			workflow.Branches = append(workflow.Branches, newBranch)

			appNameIndex := -1
			for paramIndex, param := range actionTemplate.Parameters {
				if param.Name == "app_name" || param.Name == "appName" {
					appNameIndex = paramIndex
					break
				}
			}

			//newAction.Label += " " + appName
			newAction.Label = appName
			if appNameIndex >= 0 {
				newAction.Parameters[appNameIndex].Value = appName
			} else {
				newAction.Parameters = append(newAction.Parameters, WorkflowAppActionParameter{
					Name:  "app_name",
					Value: appName,
				})

				appNameIndex = len(newAction.Parameters) - 1
			}

			workflow.Actions = append(workflow.Actions, newAction)
		}
	}

	if workflow.Actions[0].Position.X == 0 && workflow.Actions[0].Position.Y == 0 {
		startXPosition := float64(0)
		startYPosition := float64(0)
		for triggerIndex, _ := range workflow.Triggers {
			workflow.Triggers[triggerIndex].Position = Position{
				X: startXPosition,
				Y: startYPosition,
			}

			startXPosition += positionAddition
		}

		for actionIndex, _ := range workflow.Actions {
			workflow.Actions[actionIndex].Position = Position{
				X: startXPosition,
				Y: startYPosition,
			}

			startXPosition += positionAddition
		}
	}

	if len(workflow.Actions) > 0 {
		for _, action := range workflow.Actions {
			if action.Name != "Translate standard" && (action.AppID == "integration" || action.AppName == "Singul") {
				for _, param := range action.Parameters {
					if (param.Name == "app_name" || param.Name == "appName") && len(param.Value) == 0 {
						log.Printf("[DEBUG] Should verify if an app of type '%s' exists", action.Name)
					}
				}
			}
		}
	}

	if len(workflow.Actions)+len(workflow.Triggers) > 1 {
		if len(workflow.Branches) == 0 {
			// Connect from trigger -> action

			sourceId := ""
			destId := ""
			if len(workflow.Triggers) == 1 {
				sourceId = workflow.Triggers[0].ID
				destId = workflow.Start
			}

			newBranch := Branch{
				SourceID:      sourceId,
				DestinationID: destId,
				ID:            uuid.NewV4().String(),
			}

			workflow.Branches = append(workflow.Branches, newBranch)
		}
	}

	// Check if the action has branches at all
	// This is not efficientm but ensures they all at least run
	for actionIndex, action := range workflow.Actions {
		if actionIndex == 0 {
			continue
		}

		found := false
		for _, branch := range workflow.Branches {
			if branch.SourceID == action.ID || branch.DestinationID == action.ID {
				found = true
				break
			}
		}

		if !found {
			log.Printf("Missing branch: %s", action.ID)
			// Create a branch from the previous action to this one
			workflow.Branches = append(workflow.Branches, Branch{
				SourceID:      workflow.Actions[actionIndex-1].ID,
				DestinationID: action.ID,
				ID:            uuid.NewV4().String(),
			})
		}
	}

	// API-available, but not UI visible by default
	//workflow.Hidden = true

	return workflow, nil
}

func getSingulLogo() string {
	return "/images/singul_green.png"
}

func GetPublicDetections() []DetectionResponse {
	return []DetectionResponse{
		DetectionResponse{
			Title:             "Sigma SIEM Detections",
			DetectionName:     "Sigma",
			Category:          "SIEM",
			DetectionInfo:     []DetectionFileInfo{},
			FolderDisabled:    false,
			IsConnectorActive: false,
			DownloadRepo:      "https://github.com/shuffle/security-rules",
		},
		DetectionResponse{
			Title:             "Sublime Email Detection",
			DetectionName:     "Sublime",
			Category:          "Email",
			DetectionInfo:     []DetectionFileInfo{},
			FolderDisabled:    false,
			IsConnectorActive: false,
			DownloadRepo:      "https://github.com/shuffle/security-rules",
		},
		DetectionResponse{
			Title:             "File Detection",
			DetectionName:     "Yara",
			Category:          "Files",
			DetectionInfo:     []DetectionFileInfo{},
			FolderDisabled:    false,
			IsConnectorActive: false,
			DownloadRepo:      "https://github.com/shuffle/security-rules",
		},
	}
}

func GetBaseDockerfile() []byte {
	appSdkImage := os.Getenv("SHUFFLE_APP_SDK_IMAGE")
	if appSdkImage == "" {
		appSdkImage = "frikky/shuffle:app_sdk"

		registry := os.Getenv("SHUFFLE_BASE_IMAGE_REGISTRY")
		name := os.Getenv("SHUFFLE_BASE_IMAGE_NAME")
		if name != "" {
			if registry != "" {
				appSdkImage = fmt.Sprintf("%s/%s:app_sdk", registry, name)
			} else {
				appSdkImage = fmt.Sprintf("%s:app_sdk", name)
			}
		} else if registry != "" {
			appSdkImage = fmt.Sprintf("%s/frikky/shuffle:app_sdk", registry)
		}
	}

	if os.Getenv("SHUFFLE_APP_BUILD_AIRGAPPED") == "true" {
		return []byte(fmt.Sprintf(`FROM %s
COPY src /app
WORKDIR /app
CMD ["python", "app.py", "--log-level", "DEBUG"]`, appSdkImage))
	}

	return []byte(fmt.Sprintf(`FROM %s as base`, appSdkImage) + `

# We're going to stage away all of the bloat from the build tools so lets create a builder stage
FROM base as builder

# Install all alpine build tools needed for our pip installs
RUN apk --no-cache add --update alpine-sdk libffi libffi-dev musl-dev openssl-dev git

# Install all of our pip packages in a single directory that we can copy to our base image later
RUN mkdir /install
WORKDIR /install
COPY requirements.txt /requirements.txt
RUN pip install --no-cache-dir --upgrade --prefix="/install" -r /requirements.txt

# Switch back to our base image and copy in all of our built packages and source code
FROM base
COPY --from=builder /install /usr/local
COPY src /app

# Install any binary dependencies needed in our final image
# RUN apk --no-cache add --update my_binary_dependency
RUN apk --no-cache add jq git curl

# Finally, lets run our app!
WORKDIR /app
CMD ["python", "app.py", "--log-level", "DEBUG"]`)
}

// For now, just keeping it as a blob.
func GetAppCategories() []AppCategory {
	return []AppCategory{
		AppCategory{
			Name:         "Communication",
			Color:        "#FFC107",
			Icon:         "communication",
			ActionLabels: []string{"List Messages", "Send Message", "Get Message", "Search messages", "List Attachments", "Get Attachment", "Get Contact"},
		},
		AppCategory{
			Name:         "SIEM",
			Color:        "#FFC107",
			Icon:         "siem",
			ActionLabels: []string{"Search", "List Alerts", "Close Alert", "Get Alert", "Create detection", "Add to lookup list", "Isolate endpoint"},
		},
		AppCategory{
			Name:         "Eradication",
			Color:        "#FFC107",
			Icon:         "eradication",
			ActionLabels: []string{"List Alerts", "Close Alert", "Get Alert", "Create detection", "Block hash", "Search Hosts", "Isolate host", "Unisolate host", "Trigger host scan"},
		},
		AppCategory{
			Name:         "Cases",
			Color:        "#FFC107",
			Icon:         "cases",
			ActionLabels: []string{"List tickets", "Get ticket", "Create ticket", "Close ticket", "Add comment", "Update ticket", "Search tickets"},
		},
		AppCategory{
			Name:         "Assets",
			Color:        "#FFC107",
			Icon:         "assets",
			ActionLabels: []string{"List Assets", "Get Asset", "Search Assets", "Search Users", "Search endpoints", "Search vulnerabilities"},
		},
		AppCategory{
			Name:         "Intel",
			Color:        "#FFC107",
			Icon:         "intel",
			ActionLabels: []string{"Get IOC", "Search IOC", "Create IOC", "Update IOC", "Delete IOC"},
		},
		AppCategory{
			Name:         "IAM",
			Color:        "#FFC107",
			Icon:         "iam",
			ActionLabels: []string{"Reset Password", "Enable user", "Disable user", "Get Identity", "Get Asset", "Search Identity", "Get KMS Key"},
		},
		AppCategory{
			Name:         "Network",
			Color:        "#FFC107",
			Icon:         "network",
			ActionLabels: []string{"Get Rules", "Allow IP", "Block IP"},
		},
		AppCategory{
			Name:         "Storage",
			Color:        "#FFC107",
			Icon:         "network",
			ActionLabels: []string{"Get Value", "Set Value", "Delete Value", "List Keys"},
		},
		AppCategory{
			Name:         "AI",
			Color:        "#FFC107",
			Icon:         "AI",
			ActionLabels: []string{"Answer Question", "Run Action", "Run LLM"},
		},
		AppCategory{
			Name:         "Internal",
			Color:        "#FFC107",
			Icon:         "other",
			ActionLabels: []string{"Get Workflow", "List Workflows", "Create Workflow", "Update Workflow", "Delete Workflow", "Run Workflow", "Get Run", "List Runs", "Create Run", "Update Run", "Delete Run"},
		},
		AppCategory{
			Name:         "Other",
			Color:        "#FFC107",
			Icon:         "other",
			ActionLabels: []string{"Update Info", "Get Info", "Get Status", "Get Version", "Get Health", "Get Config", "Get Configs", "Get Configs by type", "Get Configs by name", "Run script"},
		},
	}
}

// FIXME: why are there two?
func GetAllAppCategories() []AppCategory {
	if os.Getenv("STANDALONE") == "true" {
		standalone = true
	}

	categories := []AppCategory{
		AppCategory{
			Name:         "Cases",
			Color:        "",
			Icon:         "cases",
			ActionLabels: []string{"Create ticket", "List tickets", "Get ticket", "Create ticket", "Close ticket", "Add comment", "Update ticket"},
			RequiredFields: map[string][]string{
				"Create ticket": []string{"title"},
				"Add comment":   []string{"comment"},
				"Lis tickets":   []string{"time_range"},
			},
			OptionalFields: map[string][]string{
				"Create ticket": []string{"description"},
			},
		},
		AppCategory{
			Name:           "Communication",
			Color:          "",
			Icon:           "communication",
			ActionLabels:   []string{"List Messages", "Send Message", "Get Message", "Search messages"},
			RequiredFields: map[string][]string{},
			OptionalFields: map[string][]string{},
		},
		AppCategory{
			Name:           "SIEM",
			Color:          "",
			Icon:           "siem",
			ActionLabels:   []string{"Search", "List Alerts", "Close Alert", "Create detection", "Add to lookup list"},
			RequiredFields: map[string][]string{},
			OptionalFields: map[string][]string{},
		},
		AppCategory{
			Name:           "Eradication",
			Color:          "",
			Icon:           "eradication",
			ActionLabels:   []string{"List Alerts", "Close Alert", "Create detection", "Block hash", "Search Hosts", "Isolate host", "Unisolate host"},
			RequiredFields: map[string][]string{},
			OptionalFields: map[string][]string{},
		},
		AppCategory{
			Name:           "Assets",
			Color:          "",
			Icon:           "assets",
			ActionLabels:   []string{"List Assets", "Get Asset", "Search Assets", "Search Users", "Search endpoints", "Search vulnerabilities"},
			RequiredFields: map[string][]string{},
			OptionalFields: map[string][]string{},
		},
		AppCategory{
			Name:           "Intel",
			Color:          "",
			Icon:           "intel",
			ActionLabels:   []string{"Get IOC", "Search IOC", "Create IOC", "Update IOC", "Delete IOC"},
			RequiredFields: map[string][]string{},
			OptionalFields: map[string][]string{},
		},
		AppCategory{
			Name:           "IAM",
			Color:          "",
			Icon:           "iam",
			ActionLabels:   []string{"Reset Password", "Enable user", "Disable user", "Get Identity", "Get Asset", "Search Identity"},
			RequiredFields: map[string][]string{},
			OptionalFields: map[string][]string{},
		},
		AppCategory{
			Name:           "Network",
			Color:          "",
			Icon:           "network",
			ActionLabels:   []string{"Get Rules", "Allow IP", "Block IP"},
			RequiredFields: map[string][]string{},
			OptionalFields: map[string][]string{},
		},
		AppCategory{
			Name:           "Other",
			Color:          "",
			Icon:           "other",
			ActionLabels:   []string{"Update Info", "Get Info", "Get Status", "Get Version", "Get Health", "Get Config", "Get Configs", "Get Configs by type", "Get Configs by name", "Run script"},
			RequiredFields: map[string][]string{},
			OptionalFields: map[string][]string{},
		},
	}

	return categories
}

// Simple check
func AllowedImportPath() string {
	return strings.Join([]string{"github.com", "shuffle", "shuffle-shared"}, "/")
}

func GetWorkflowTest() []byte {
	return []byte(`{"workflow_as_code":false,"actions":[{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Repeats the call parameter","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"969da5d9-4f3c-4ae0-989d-810fbae8b329","is_valid":true,"isStartNode":true,"sharing":true,"label":"Repeat_back_to_me","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M19%208l-4%204h3c0%203.31-2.69%206-6%206-1.01%200-1.97-.25-2.8-.7l-1.46%201.46C8.97%2019.54%2010.43%2020%2012%2020c4.42%200%208-3.58%208-8h3l-4-4zM6%2012c0-3.31%202.69-6%206-6%201.01%200%201.97.25%202.8.7l1.46-1.46C15.03%204.46%2013.57%204%2012%204c-4.42%200-8%203.58-8%208H1l4%204%204-4H6z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"repeat_back_to_me","parameters":[{"description":"The message to repeat","id":"","name":"call","example":"REPEATING: Hello world","value":"[{\"hello\": \"what\"}]","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":194.776307170967,"y":360.99437618423},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Repeats the call parameter","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","is_valid":true,"sharing":true,"label":"Router","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M19%208l-4%204h3c0%203.31-2.69%206-6%206-1.01%200-1.97-.25-2.8-.7l-1.46%201.46C8.97%2019.54%2010.43%2020%2012%2020c4.42%200%208-3.58%208-8h3l-4-4zM6%2012c0-3.31%202.69-6%206-6%201.01%200%201.97.25%202.8.7l1.46-1.46C15.03%204.46%2013.57%204%2012%204c-4.42%200-8%203.58-8%208H1l4%204%204-4H6z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"repeat_back_to_me","parameters":[{"description":"The message to repeat","id":"","name":"call","example":"REPEATING: Hello world","value":"","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":1498.36437395801,"y":348.852912467049},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Checks Shuffle cache whether a user-provided key contains a value. Returns ALL the values previously appended.","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"3369c754-f535-4f49-93cf-dbe5af77bde4","is_valid":true,"sharing":true,"label":"Check_cache","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M15.5%2014h-.79l-.28-.27C15.41%2012.59%2016%2011.11%2016%209.5%2016%205.91%2013.09%203%209.5%203S3%205.91%203%209.5%205.91%2016%209.5%2016c1.61%200%203.09-.59%204.23-1.57l.27.28v.79l5%204.99L20.49%2019l-4.99-5zm-6%200C7.01%2014%205%2011.99%205%209.5S7.01%205%209.5%205%2014%207.01%2014%209.5%2011.99%2014%209.5%2014z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"check_cache_contains","parameters":[{"description":"The key to get","id":"","name":"key","example":"alert_ids","value":"cachekey","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The value to check for and append if applicable","id":"","name":"value","example":"1208301599081","value":"1234","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Whether to auto-append the value if it doesn't exist in the cache","id":"","name":"append","example":"timestamp","value":"true","multiline":false,"multiselect":false,"options":["true","false"],"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":473.731301690609,"y":493.192692855461},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Get a value saved to your organization in Shuffle","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"f63dd458-2ed4-49df-87b2-2c7b3ac99075","is_valid":true,"sharing":true,"label":"Get_cache","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M12%202C7.58%202%204%203.79%204%206C4%208.06%207.13%209.74%2011.15%209.96C12.45%208.7%2014.19%208%2016%208C16.8%208%2017.59%208.14%2018.34%208.41C19.37%207.74%2020%206.91%2020%206C20%203.79%2016.42%202%2012%202ZM4%208V11C4%2012.68%206.08%2014.11%209%2014.71C9.06%2013.7%209.32%2012.72%209.77%2011.82C6.44%2011.34%204%209.82%204%208ZM15.93%209.94C14.75%209.95%2013.53%2010.4%2012.46%2011.46C8.21%2015.71%2013.71%2022.5%2018.75%2019.17L23.29%2023.71L24.71%2022.29L20.17%2017.75C22.66%2013.97%2019.47%209.93%2015.93%209.94ZM15.9%2012C17.47%2011.95%2019%2013.16%2019%2015C19%2015.7956%2018.6839%2016.5587%2018.1213%2017.1213C17.5587%2017.6839%2016.7956%2018%2016%2018C13.33%2018%2012%2014.77%2013.88%2012.88C14.47%2012.29%2015.19%2012%2015.9%2012ZM4%2013V16C4%2018.05%207.09%2019.72%2011.06%2019.95C10.17%2019.07%209.54%2017.95%209.22%2016.74C6.18%2016.17%204%2014.72%204%2013Z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"get_cache_value","parameters":[{"description":"The key to get","id":"","name":"key","example":"timestamp","value":"cachekey","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":423.960345089251,"y":638.555806820559},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Set a value to be saved to your organization in Shuffle.","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"3d760e52-214b-4c6d-bfad-a043d11d700e","is_valid":true,"sharing":true,"label":"Set_cache","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M11%203C6.58%203%203%204.79%203%207C3%209.21%206.58%2011%2011%2011C15.42%2011%2019%209.21%2019%207C19%204.79%2015.42%203%2011%203ZM3%209V12C3%2014.21%206.58%2016%2011%2016C15.42%2016%2019%2014.21%2019%2012V9C19%2011.21%2015.42%2013%2011%2013C6.58%2013%203%2011.21%203%209ZM3%2014V17C3%2019.21%206.58%2021%2011%2021C12.41%2021%2013.79%2020.81%2015%2020.46V17.46C13.79%2017.81%2012.41%2018%2011%2018C6.58%2018%203%2016.21%203%2014ZM20%2014V17H17V19H20V22H22V19H25V17H22V14%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"set_cache_value","parameters":[{"description":"The key to set the value for","id":"","name":"key","example":"timestamp","value":"cachekey","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The value to set","id":"","name":"value","example":"1621959545","value":"what","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":353.068567601435,"y":742.248880347109},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Takes a list and filters based on your data","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"02f87429-a7d2-47ba-9fc4-08a7fce90662","is_valid":true,"sharing":true,"label":"Filter_list","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M4.25%205.61C6.27%208.2%2010%2013%2010%2013v6c0%20.55.45%201%201%201h2c.55%200%201-.45%201-1v-6s3.72-4.8%205.74-7.39c.51-.66.04-1.61-.79-1.61H5.04c-.83%200-1.3.95-.79%201.61z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"filter_list","parameters":[{"description":"The list to check","id":"","name":"input_list","example":"[{\"data\": \"1.2.3.4\"}, {\"data\": \"1.2.3.5\"}]","value":"[{\"test\": 1}, {\"test\": 2}]","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The field to check","id":"","name":"field","example":"data","value":"test","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Type of check","id":"","name":"check","example":"equals","value":"equals","multiline":false,"multiselect":false,"options":["equals","larger than","less than","is empty","contains","contains any of","starts with","ends with","field is unique","files by extension"],"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The value to check with","id":"","name":"value","example":"1.2.3.4","value":"1","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Whether to add or to NOT add","id":"","name":"opposite","example":"false","value":"false","multiline":false,"multiselect":false,"options":["false","true"],"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":1703.87481902106,"y":927.320007155152},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Parse IOC's based on https://github.com/fhightower/ioc-finder","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"a902d3ba-8732-4229-8c0d-fbe744a330a4","is_valid":true,"sharing":true,"label":"Parse_indicators","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M10%203H5c-1.1%200-2%20.9-2%202v14c0%201.1.9%202%202%202h5v2h2V1h-2v2zm0%2015H5l5-6v6zm9-15h-5v2h5v13l-5-6v9h5c1.1%200%202-.9%202-2V5c0-1.1-.9-2-2-2z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"parse_ioc","parameters":[{"description":"The string to check","id":"","name":"input_string","example":"123ijq192.168.3.6kljqwiejs8 https://shuffler.io","value":"$iocdata","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The string to check","id":"","name":"input_type","example":"md5s","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":781.138761913161,"y":-46.6098348080033},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Returns uploaded file data","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"6716f76f-c115-486f-9388-daecd7e66116","is_valid":true,"sharing":true,"label":"create_ioc_file","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%2017.25V21h3.75L17.81%209.94l-3.75-3.75L3%2017.25zM20.71%207.04c.39-.39.39-1.02%200-1.41l-2.34-2.34a.9959.9959%200%2000-1.41%200l-1.83%201.83%203.75%203.75%201.83-1.83z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"create_file","parameters":[{"description":"","id":"","name":"filename","example":"test.csv","value":"iocs.txt","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"","id":"","name":"data","example":"EventID,username\n4137,frikky","value":"$iocdata","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":858.038044443336,"y":245.133374745112},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Parse IOC's based on https://github.com/fhightower/ioc-finder","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"08276697-4048-4219-87ec-a7079b5cc782","is_valid":true,"sharing":true,"label":"Parse_indicators_file","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M10%203H5c-1.1%200-2%20.9-2%202v14c0%201.1.9%202%202%202h5v2h2V1h-2v2zm0%2015H5l5-6v6zm9-15h-5v2h5v13l-5-6v9h5c1.1%200%202-.9%202-2V5c0-1.1-.9-2-2-2z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"parse_file_ioc","parameters":[{"description":"The shuffle file to check","id":"","name":"file_ids","example":"","value":"$create_ioc_file.file_id","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The string to check","id":"","name":"input_type","example":"md5s","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":869.485371818295,"y":-154.531325136201},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Takes a mapping dictionary and translates the input data. This is a search and replace for multiple fields.","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"a26deed8-fc1a-42a0-aeaa-e11c09486238","is_valid":true,"sharing":true,"label":"Replace_value_in_string","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%2017.25V21h3.75L17.81%209.94l-3.75-3.75L3%2017.25zM20.71%207.04c.39-.39.39-1.02%200-1.41l-2.34-2.34a.9959.9959%200%2000-1.41%200l-1.83%201.83%203.75%203.75%201.83-1.83z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"replace_value_from_dictionary","parameters":[{"description":"The input data to use","id":"","name":"input_data","example":"$exec.field1","value":"This should turn the item Low into ","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The mapping dictionary","id":"","name":"mapping","example":"{\n  \"Low\": 1,\n  \"Medium\": 2,\n  \"High\": 3,\n}\n","value":"{\"Low\": 1, \"Medium\": 2, \"High\": 3}","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":-269.786601438428,"y":363.732912511964},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Takes a list of values and translates it in your input data","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"0d217720-71d3-49bf-905d-cee972a8c666","is_valid":true,"sharing":true,"label":"Map_string_value","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%2017.25V21h3.75L17.81%209.94l-3.75-3.75L3%2017.25zM20.71%207.04c.39-.39.39-1.02%200-1.41l-2.34-2.34a.9959.9959%200%2000-1.41%200l-1.83%201.83%203.75%203.75%201.83-1.83z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"replace_value","parameters":[{"description":"The input data to use","id":"","name":"input_data","example":"Hello this is an md5","value":"Hello this is an md5 and not a sha256. They should both become a hash","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The source items to look for","id":"","name":"translate_from","example":"sha256,md5,sha1","value":"sha256,md5,sha1","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The destination data to change to","id":"","name":"translate_to","example":"hash","value":"hash","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The value to set if it DOESNT match. Default to nothing.","id":"","name":"else_value","example":"","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":-237.714340225807,"y":228.367845228055},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Returns objects matching the capture group(s)","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"984d978c-f479-4807-8285-308e85285c54","is_valid":true,"sharing":true,"label":"Capture_regex","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M19%209h-4V3H9v6H5l7%207%207-7zM5%2018v2h14v-2H5z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"regex_capture_group","parameters":[{"description":"The input data to use","id":"","name":"input_data","example":"This is some text \u003Cwith.com\u003E a domain that is with.com","value":"This is some text to capture","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Your regular expression","id":"","name":"regex","example":"some text \u003C[a-zA-Z0-9.]+\u003E a domain","value":"This is some text (.*?) capture","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":-127.127697587993,"y":-44.8436042632348},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Replace all instances matching a regular expression","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"6a01def8-4ebb-4a1b-81a4-7e804d974d5b","is_valid":true,"sharing":true,"label":"Regex_replace","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%2017.25V21h3.75L17.81%209.94l-3.75-3.75L3%2017.25zM20.71%207.04c.39-.39.39-1.02%200-1.41l-2.34-2.34a.9959.9959%200%2000-1.41%200l-1.83%201.83%203.75%203.75%201.83-1.83z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"regex_replace","parameters":[{"description":"The input data to use","id":"","name":"input_data","example":"This is some text \u003Cwith.com\u003E a domain that is with.com","value":"This is some text to capture","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Your regular expression","id":"","name":"regex","example":"some text \u003C[a-zA-Z0-9.]+\u003E a domain","value":"This is some text (.*?) capture","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Replacement string (capture groups with \\1 \\2)","id":"","name":"replace_string","example":"some text \u003Cdomain was here\u003E a domain","value":"","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Make regex case insensitive (Default: False)","id":"","name":"ignore_case","example":"False","value":"true","multiline":false,"multiselect":false,"options":["false","true"],"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":8.69808888205262,"y":-82.0051867485513},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Parses a list and returns it as a json object","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"5fdcb4df-b8bf-4395-9c6e-3156db4aa083","is_valid":true,"sharing":true,"label":"Parse_list","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%209h14V7H3v2zm0%204h14v-2H3v2zm0%204h14v-2H3v2zm16%200h2v-2h-2v2zm0-10v2h2V7h-2zm0%206h2v-2h-2v2z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"parse_list","parameters":[{"description":"List of items","id":"","name":"items","example":"shuffler.io,test.com,test.no","value":"shuffler.io,test.com,test.no","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The splitter to use","id":"","name":"splitter","example":",","value":",","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":1815.28565529996,"y":863.014219471332},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Runs bash with the data input","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"366ea056-4c5c-4242-af9b-708190555684","is_valid":true,"sharing":true,"label":"Run_bash","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M9.4%2016.6%204.8%2012l4.6-4.6L8%206l-6%206%206%206zm5.2%200%204.6-4.6-4.6-4.6L16%206l6%206-6%206z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"execute_bash","parameters":[{"description":"The code to run","id":"","name":"code","example":"echo \"Hello\"","value":"echo \"Hello this is a test\"","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Alternative data to add","id":"","name":"shuffle_input","example":"{\"data\": \"Hello world\"}","value":"","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":244.124685685208,"y":-32.5533278561199},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Runs python with the data input. Any prints will be returned.","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"4e6bf5aa-85a0-4406-b327-97881fb4f789","is_valid":true,"sharing":true,"label":"Run_python","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M9.4%2016.6%204.8%2012l4.6-4.6L8%206l-6%206%206%206zm5.2%200%204.6-4.6-4.6-4.6L16%206l6%206-6%206z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"execute_python","parameters":[{"description":"The code to run. Can be a file ID from within Shuffle.","id":"","name":"code","example":"print(\"hello world\")","value":"print(\"Hello, this is a test\")","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":375.553257113779,"y":-41.1247564275485},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"This function is made for reading file(s), printing their data","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"bb1035a9-ff93-499e-aa54-726fbd63adae","is_valid":true,"sharing":true,"label":"Get_file_value","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M19%209h-4V3H9v6H5l7%207%207-7zM5%2018v2h14v-2H5z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"get_file_value","parameters":[{"description":"The files","id":"","name":"filedata","example":"a2f89576-a9ec-479e-8c83-da69f468c90a","value":"$create_ioc_file.file_id","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":1267.22276254998,"y":-176.850129200953},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Downloads a file from a URL","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"5e6911ff-a527-44a7-b0b7-87ba9f3953d4","is_valid":true,"sharing":true,"label":"Download_eicar_zip","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M19%209h-4V3H9v6H5l7%207%207-7zM5%2018v2h14v-2H5z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"download_remote_file","parameters":[{"description":"","id":"","name":"url","example":"https://secure.eicar.org/eicar.com.txt","value":"https://secure.eicar.org/eicar_com.zip","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"","id":"","name":"custom_filename","example":"newfile.txt","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":1528.80969190415,"y":-197.178380975223},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Gets the file meta","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"0de860a7-3f31-4956-bc2c-d77a77ad3fb4","is_valid":true,"sharing":true,"label":"Get_file_meta","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M19%209h-4V3H9v6H5l7%207%207-7zM5%2018v2h14v-2H5z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"get_file_meta","parameters":[{"description":"","id":"","name":"file_id","example":"","value":"$create_ioc_file.file_id","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":1395.590208479,"y":-206.129993478015},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Deletes a file based on ID","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"4a44956f-70e5-4cfa-8a36-31237f6affca","is_valid":true,"sharing":true,"label":"Delete_file","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M6%2019c0%201.1.9%202%202%202h8c1.1%200%202-.9%202-2V7H6v12zM19%204h-3.5l-1-1h-5l-1%201H5v2h14V4z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"delete_file","parameters":[{"description":"","id":"","name":"file_id","example":"Some data to put in the file","value":"$create_ioc_file.file_id","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":1239.66405043243,"y":-73.4135320926755},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Compress files in archive, return archive's file id","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"ff21084c-23ca-488d-826e-e46ba67383d5","is_valid":true,"sharing":true,"label":"Recreate_archive","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%2017.25V21h3.75L17.81%209.94l-3.75-3.75L3%2017.25zM20.71%207.04c.39-.39.39-1.02%200-1.41l-2.34-2.34a.9959.9959%200%2000-1.41%200l-1.83%201.83%203.75%203.75%201.83-1.83z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"create_archive","parameters":[{"description":"","id":"","name":"file_ids","example":"","value":"[\"$extract_archive.files.#0.file_id\"]","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"","id":"","name":"fileformat","example":"","value":"zip","multiline":false,"multiselect":false,"options":["zip","7zip"],"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"","id":"","name":"name","example":"","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"","id":"","name":"password","example":"","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":1546.38752398622,"y":-702.909963802793},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Extract compressed files, return file ids","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"e9bf1912-3351-481e-9656-28089a0436fa","is_valid":true,"sharing":true,"label":"Extract_archive","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%203h18v2H3z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"extract_archive","parameters":[{"description":"","id":"","name":"file_id","example":"","value":"$download_eicar_zip.file_id","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"","id":"","name":"fileformat","example":"","value":"zip","multiline":false,"multiselect":false,"options":["zip","rar","7zip","tar","tar.gz"],"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"","id":"","name":"password","example":"","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":1537.05673398774,"y":-443.708402571227},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Converts xml to json and vice versa","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"377f2050-25b8-42f5-bd77-5621734d5d1e","is_valid":true,"sharing":true,"label":"json_to_xml","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%2017.25V21h3.75L17.81%209.94l-3.75-3.75L3%2017.25zM20.71%207.04c.39-.39.39-1.02%200-1.41l-2.34-2.34a.9959.9959%200%2000-1.41%200l-1.83%201.83%203.75%203.75%201.83-1.83z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"xml_json_convertor","parameters":[{"description":"","id":"","name":"convertto","example":"","value":"xml","multiline":false,"multiselect":false,"options":["json","xml"],"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"","id":"","name":"data","example":"xml data / json data","value":"{\"this\":\"is\",\"a\":\"key\",\"which\":1,\"can\":false,\"become\":\"xml\"}","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":1957.88537287608,"y":-247.444022798138},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Converts xml to json and vice versa","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"3bfa97f0-fbcd-4c4f-b4cd-912c0ba8b079","is_valid":true,"sharing":true,"label":"xml_to_json","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%2017.25V21h3.75L17.81%209.94l-3.75-3.75L3%2017.25zM20.71%207.04c.39-.39.39-1.02%200-1.41l-2.34-2.34a.9959.9959%200%2000-1.41%200l-1.83%201.83%203.75%203.75%201.83-1.83z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"xml_json_convertor","parameters":[{"description":"","id":"","name":"convertto","example":"","value":"json","multiline":false,"multiselect":false,"options":["json","xml"],"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"","id":"","name":"data","example":"xml data / json data","value":"$json_to_xml","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":2296.48701677988,"y":-293.613113812886},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Converts a date field with a given format to an epoch time","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"5060fc6a-6469-4749-9b0e-ba13947aa9ee","is_valid":true,"sharing":true,"label":"Date_to_epoch","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M10%203H5c-1.1%200-2%20.9-2%202v14c0%201.1.9%202%202%202h5v2h2V1h-2v2zm0%2015H5l5-6v6zm9-15h-5v2h5v13l-5-6v9h5c1.1%200%202-.9%202-2V5c0-1.1-.9-2-2-2z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"date_to_epoch","parameters":[{"description":"The input data to use","id":"","name":"input_data","example":"2010-11-04T04:15:22.123Z","value":"{\"currentDateTime\": \"2010-11-04T04:15:22.123Z\"}","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"dict"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The field containing the date to parse","id":"","name":"date_field","example":"currentDateTime","value":"currentDateTime","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The datetime format of the field to parse (strftime format).","id":"","name":"date_format","example":"%Y-%m-%dT%H:%M:%s.%f%Z","value":"%Y-%m-%dT%H:%M:%S.%f%z","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":2049.50346028266,"y":258.022409888629},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Compares an input date to a relative date and returns a True/False result","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"ab444854-fa7e-48b3-ba72-e8c03ab833e6","is_valid":true,"sharing":true,"label":"Compare_timestamps","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M10%203H5c-1.1%200-2%20.9-2%202v14c0%201.1.9%202%202%202h5v2h2V1h-2v2zm0%2015H5l5-6v6zm9-15h-5v2h5v13l-5-6v9h5c1.1%200%202-.9%202-2V5c0-1.1-.9-2-2-2z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"compare_relative_date","parameters":[{"description":"The input data to use","id":"","name":"timestamp","example":"2010-11-04T04:15:22.123Z","value":"2010-11-04T04:15:22.123Z","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The format of the input date field  (strftime format)","id":"","name":"date_format","example":"%Y-%m-%dT%H:%M:%S.%f%Z","value":"%Y-%m-%dT%H:%M:%S.%f%z","multiline":false,"multiselect":false,"options":["%Y-%m-%dT%H:%M%z","%Y-%m-%dT%H:%M:%SZ","%Y-%m-%dT%H:%M:%S%Z","%Y-%m-%dT%H:%M:%S%z","%Y-%m-%dT%H:%M:%S.%f%z","%Y-%m-%d","%H:%M:%S","%s"],"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"How to compare the input date and offset date","id":"","name":"equality_test","example":"\u003E","value":"\u003E","multiline":false,"multiselect":false,"options":["\u003E","\u003C","=","!=","\u003E=","\u003C="],"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Numeric offset from current time","id":"","name":"offset","example":"60","value":"60","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The units of the provided value","id":"","name":"units","example":"seconds","value":"seconds","multiline":false,"multiselect":false,"options":["seconds","minutes","hours","days"],"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Whether the comparison should be in the past or future","id":"","name":"direction","example":"ago","value":"ago","multiline":false,"multiselect":false,"options":["ago","ahead"],"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":2073.10535495745,"y":364.921937542688},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Adds items of second list (list_two) to the first one (list_one). Can also append a single item (dict) to a list.","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"a48e4bab-009b-4aa0-9e5a-413333d1d261","is_valid":true,"sharing":true,"label":"Add_list_to_list","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%209h14V7H3v2zm0%204h14v-2H3v2zm0%204h14v-2H3v2zm16%200h2v-2h-2v2zm0-10v2h2V7h-2zm0%206h2v-2h-2v2z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"add_list_to_list","parameters":[{"description":"The first list","id":"","name":"list_one","example":"{'key': 'value'}","value":"[{\"list1\": \"item1\"}]","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The second list to use","id":"","name":"list_two","example":"{'key2': 'value2'}","value":"[{\"list2\": \"item2\"}]","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":1567.30488108249,"y":973.568815381571},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Merges two lists of same type AND length.","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"a3154c2c-8818-492d-897b-fdab09124055","is_valid":true,"sharing":true,"label":"Merge_lists","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M17%2020.41%2018.41%2019%2015%2015.59%2013.59%2017%2017%2020.41zM7.5%208H11v5.59L5.59%2019%207%2020.41l6-6V8h3.5L12%203.5%207.5%208z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"merge_lists","parameters":[{"description":"The first list","id":"","name":"list_one","example":"{'key': 'value'}","value":"[{\"list1\": \"item1\"}]","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The second list to use","id":"","name":"list_two","example":"{'key2': 'value2'}","value":"[{\"list2\": \"item2\"}]","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"If items in list 2 are strings, but first is JSON, sets the values to the specified key. Defaults to key \"new_shuffle_key\"","id":"","name":"set_field","example":"json_key","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Sort by this key before using list one for merging","id":"","name":"sort_key_list_one","example":"json_key","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Sort by this key before using list two for merging","id":"","name":"sort_key_list_two","example":"json_key","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":1886.16995822611,"y":758.006341015831},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Diffs two lists of strings or integers and finds what's missing","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"829bc77a-255c-4f52-a3d4-3c25991b15a2","is_valid":true,"sharing":true,"label":"Find_diff_in_lists","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%209h14V7H3v2zm0%204h14v-2H3v2zm0%204h14v-2H3v2zm16%200h2v-2h-2v2zm0-10v2h2V7h-2zm0%206h2v-2h-2v2z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"diff_lists","parameters":[{"description":"The first list","id":"","name":"list_one","example":"{'key': 'value'}","value":"[{\"list1\": \"item1\"}]","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The second list to use","id":"","name":"list_two","example":"{'key2': 'value2'}","value":"[{\"list2\": \"item2\"}]","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":2013.1438146784,"y":651.235295999877},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Adds a JSON key to an existing object","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"aff918a7-6b8a-4dd0-8a35-62e528c5a5ba","is_valid":true,"sharing":true,"label":"Add_JSON_key","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M2.01%2021L23%2012%202.01%203%202%2010l15%202-15%202z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"set_json_key","parameters":[{"description":"The object to edit","id":"","name":"json_object","example":"recipients","value":"{\"sender\": \"test@test.com\"}","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The object to add","id":"","name":"key","example":"recipients","value":"test","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The value to set it to in the JSON object","id":"","name":"value","example":"frikky@shuffler.io","value":"frikky@shuffler.io","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":1192.00463876683,"y":756.010841588042},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Deletes keys in a json object","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"e2c6bb39-7530-453d-8323-5e4dd7e455a8","is_valid":true,"sharing":true,"label":"Delete_JSON_key","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M6%2019c0%201.1.9%202%202%202h8c1.1%200%202-.9%202-2V7H6v12zM19%204h-3.5l-1-1h-5l-1%201H5v2h14V4z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"delete_json_keys","parameters":[{"description":"The object to edit","id":"","name":"json_object","example":"{'key': 'value', 'key2': 'value2', 'key3': 'value3'}","value":"$add_json_key","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The key(s) to remove","id":"","name":"keys","example":"key, key3","value":"test","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":1112.32110322415,"y":951.491460201029},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Creates key:value pairs and","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"1741d27e-cf0b-4603-b6e3-80d2c205f49c","is_valid":true,"sharing":true,"label":"JSON_keys_to_tags","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%2017.25V21h3.75L17.81%209.94l-3.75-3.75L3%2017.25zM20.71%207.04c.39-.39.39-1.02%200-1.41l-2.34-2.34a.9959.9959%200%2000-1.41%200l-1.83%201.83%203.75%203.75%201.83-1.83z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"convert_json_to_tags","parameters":[{"description":"The object to make into a key:value pair","id":"","name":"json_object","example":"{'key': 'value', 'key2': 'value2', 'key3': 'value3'}","value":"$add_json_key","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The way to split the values. Defaults to comma.","id":"","name":"split_value","example":",","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Whether it should include the key or not","id":"","name":"include_key","example":"","value":"true","multiline":false,"multiselect":false,"options":["true","false"],"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Whether it should be lowercase or not","id":"","name":"lowercase","example":"","value":"true","multiline":false,"multiselect":false,"options":["true","false"],"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":998.466920827055,"y":796.43955479876},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Takes a math input and gives you the result","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"a925e137-f07a-47e5-9262-eb1873a27257","is_valid":true,"sharing":true,"label":"Run_math_operation","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M8%205v14l11-7z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"run_math_operation","parameters":[{"description":"The operation to perform","id":"","name":"operation","example":"5+10","value":"5+10/2","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":425.481781272697,"y":73.8410909654048},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Encode or decode a Base64 string","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"676f4519-abe6-4325-a666-aeaebca72593","is_valid":true,"sharing":true,"label":"base64_encode","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%2017.25V21h3.75L17.81%209.94l-3.75-3.75L3%2017.25zM20.71%207.04c.39-.39.39-1.02%200-1.41l-2.34-2.34a.9959.9959%200%2000-1.41%200l-1.83%201.83%203.75%203.75%201.83-1.83z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"base64_conversion","parameters":[{"description":"string to process","id":"","name":"string","example":"This is a string to be encoded","value":"This is a complicated test no?","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Choose to encode or decode the string","id":"","name":"operation","example":"encode","value":"encode","multiline":false,"multiselect":false,"options":["encode","decode"],"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":1981.85195342792,"y":-166.42214654598},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Encode or decode a Base64 string","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"f2cb80aa-2e2d-42fd-af6e-b0232145a328","is_valid":true,"sharing":true,"label":"base64_decode","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%2017.25V21h3.75L17.81%209.94l-3.75-3.75L3%2017.25zM20.71%207.04c.39-.39.39-1.02%200-1.41l-2.34-2.34a.9959.9959%200%2000-1.41%200l-1.83%201.83%203.75%203.75%201.83-1.83z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"base64_conversion","parameters":[{"description":"string to process","id":"","name":"string","example":"This is a string to be encoded","value":"$base64_encode","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Choose to encode or decode the string","id":"","name":"operation","example":"encode","value":"decode","multiline":false,"multiselect":false,"options":["encode","decode"],"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":2295.1974379079,"y":-201.395820400663},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Gets a timestamp for right now. Default returns an epoch timestamp","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"156d47df-e9d4-4214-a7e5-13a479d4e3b1","is_valid":true,"sharing":true,"label":"Get_current_timestamp","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M19%209h-4V3H9v6H5l7%207%207-7zM5%2018v2h14v-2H5z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"get_timestamp","parameters":[{"description":"The format to use","id":"","name":"time_format","example":"","value":"epoch","multiline":false,"multiselect":false,"options":["epoch","unix"],"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":2064.31246420994,"y":440.279237682541},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Returns multiple formats of hashes based on the input value","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"f5f96293-8e61-45f8-87f3-8bfed99c0a69","is_valid":true,"sharing":true,"label":"Get_hashes_for_string","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M19%209h-4V3H9v6H5l7%207%207-7zM5%2018v2h14v-2H5z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"get_hash_sum","parameters":[{"description":"The value to hash","id":"","name":"value","example":"1.1.1.1","value":"1.2.3.4","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":2010.29464306382,"y":-63.9616357639554},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Check if an IP is contained in a CIDR defined network","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"e427b5d3-2199-429d-aa10-dd0f991a5bfb","is_valid":true,"sharing":true,"label":"Find_value_in_IP","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M15.5%2014h-.79l-.28-.27C15.41%2012.59%2016%2011.11%2016%209.5%2016%205.91%2013.09%203%209.5%203S3%205.91%203%209.5%205.91%2016%209.5%2016c1.61%200%203.09-.59%204.23-1.57l.27.28v.79l5%204.99L20.49%2019l-4.99-5zm-6%200C7.01%2014%205%2011.99%205%209.5S7.01%205%209.5%205%2014%207.01%2014%209.5%2011.99%2014%209.5%2014z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"cidr_ip_match","parameters":[{"description":"IP to check","id":"","name":"ip","example":"1.1.1.1","value":"1.2.3.4","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"List of network in CIDR format","id":"","name":"networks","example":"['10.0.0.0/8', '192.168.10.0/24']","value":"[\"1.0.0.0/24\"]","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":933.467344284921,"y":-4.36198823064659},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Adds items of second list (list_two) to the first one (list_one). Can also append a single item (dict) to a list.","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"93cb8cd9-60fb-4ac5-ad71-ec8b362321d3","is_valid":true,"sharing":true,"label":"Pure_ints","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%209h14V7H3v2zm0%204h14v-2H3v2zm0%204h14v-2H3v2zm16%200h2v-2h-2v2zm0-10v2h2V7h-2zm0%206h2v-2h-2v2z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"add_list_to_list","parameters":[{"description":"The first list","id":"","name":"list_one","example":"{'key': 'value'}","value":"[1,2,3]","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The second list to use","id":"","name":"list_two","example":"{'key2': 'value2'}","value":"[4,5,6]","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":2068.34463670886,"y":906.502872579423},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Merges two lists of same type AND length.","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"1c3b912b-4e8d-40f4-bfec-8e92b8379de9","is_valid":true,"sharing":true,"label":"Slightly_more_complex","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M17%2020.41%2018.41%2019%2015%2015.59%2013.59%2017%2017%2020.41zM7.5%208H11v5.59L5.59%2019%207%2020.41l6-6V8h3.5L12%203.5%207.5%208z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"merge_lists","parameters":[{"description":"The first list","id":"","name":"list_one","example":"{'key': 'value'}","value":"[ { \"thing\": \"object1\" }, { \"thing\": \"object2\" }, { \"thing\": \"object3\" } ]","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The second list to use","id":"","name":"list_two","example":"{'key2': 'value2'}","value":"[ { \"thing2\": \"true\" }, { \"thing2\": \"True\" }, { \"thing\": \"true\" } ]","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"If items in list 2 are strings, but first is JSON, sets the values to the specified key. Defaults to key \"new_shuffle_key\"","id":"","name":"set_field","example":"json_key","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Sort by this key before using list one for merging","id":"","name":"sort_key_list_one","example":"json_key","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"Sort by this key before using list two for merging","id":"","name":"sort_key_list_two","example":"json_key","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":false,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":2237.04805642395,"y":1036.13964186828},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Adds items of second list (list_two) to the first one (list_one). Can also append a single item (dict) to a list.","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"9ccd153e-a4ce-4e8d-9409-f4ff9101a8cc","is_valid":true,"sharing":true,"label":"Different_lengths","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M3%209h14V7H3v2zm0%204h14v-2H3v2zm0%204h14v-2H3v2zm16%200h2v-2h-2v2zm0-10v2h2V7h-2zm0%206h2v-2h-2v2z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"add_list_to_list","parameters":[{"description":"The first list","id":"","name":"list_one","example":"{'key': 'value'}","value":"[ { \"thing\": \"object1\" }, { \"thing\": \"object2\" }, { \"thing\": \"object3\" } ]","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The second list to use","id":"","name":"list_two","example":"{'key2': 'value2'}","value":"[ { \"thing2\": \"true\" }, { \"thing2\": \"True\" } ]","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":2416.52848315317,"y":1171.16491466421},"authentication_id":"","category":"Testing","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"email","app_version":"1.3.0","description":"Send an email from Shuffle","app_id":"f33aa6a9c04e64cbf5d89d927ff0cd38","errors":null,"id":"06523385-62e6-4d0a-a5cf-13766f045abf","is_valid":true,"sharing":true,"label":"email_1","public":true,"generated":false,"large_image":"data:image/png;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/4QAYRXhpZgAASUkqAAgAAAAAAAAAAAAAAP/hAytodHRwOi8vbnMuYWRvYmUuY29tL3hhcC8xLjAvADw/eHBhY2tldCBiZWdpbj0i77u/IiBpZD0iVzVNME1wQ2VoaUh6cmVTek5UY3prYzlkIj8+IDx4OnhtcG1ldGEgeG1sbnM6eD0iYWRvYmU6bnM6bWV0YS8iIHg6eG1wdGs9IkFkb2JlIFhNUCBDb3JlIDUuMy1jMDExIDY2LjE0NTY2MSwgMjAxMi8wMi8wNi0xNDo1NjoyNyAgICAgICAgIj4gPHJkZjpSREYgeG1sbnM6cmRmPSJodHRwOi8vd3d3LnczLm9yZy8xOTk5LzAyLzIyLXJkZi1zeW50YXgtbnMjIj4gPHJkZjpEZXNjcmlwdGlvbiByZGY6YWJvdXQ9IiIgeG1sbnM6eG1wPSJodHRwOi8vbnMuYWRvYmUuY29tL3hhcC8xLjAvIiB4bWxuczp4bXBNTT0iaHR0cDovL25zLmFkb2JlLmNvbS94YXAvMS4wL21tLyIgeG1sbnM6c3RSZWY9Imh0dHA6Ly9ucy5hZG9iZS5jb20veGFwLzEuMC9zVHlwZS9SZXNvdXJjZVJlZiMiIHhtcDpDcmVhdG9yVG9vbD0iQWRvYmUgUGhvdG9zaG9wIENTNiAoV2luZG93cykiIHhtcE1NOkluc3RhbmNlSUQ9InhtcC5paWQ6Nzg4QTJBMjVEMDI1MTFFN0EwQUVDODc5QjYyQkFCMUQiIHhtcE1NOkRvY3VtZW50SUQ9InhtcC5kaWQ6Nzg4QTJBMjZEMDI1MTFFN0EwQUVDODc5QjYyQkFCMUQiPiA8eG1wTU06RGVyaXZlZEZyb20gc3RSZWY6aW5zdGFuY2VJRD0ieG1wLmlpZDo3ODhBMkEyM0QwMjUxMUU3QTBBRUM4NzlCNjJCQUIxRCIgc3RSZWY6ZG9jdW1lbnRJRD0ieG1wLmRpZDo3ODhBMkEyNEQwMjUxMUU3QTBBRUM4NzlCNjJCQUIxRCIvPiA8L3JkZjpEZXNjcmlwdGlvbj4gPC9yZGY6UkRGPiA8L3g6eG1wbWV0YT4gPD94cGFja2V0IGVuZD0iciI/Pv/bAEMAAwICAgICAwICAgMDAwMEBgQEBAQECAYGBQYJCAoKCQgJCQoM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","environment":"Cloud","name":"send_email_shuffle","parameters":[{"description":"Your https://shuffler.io apikey","id":"2c43e08a-a525-4c7f-82dd-2ac69c6f1e30","name":"apikey","example":"https://shuffler.io apikey","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The recipients of the email","id":"6639f6e5-81fc-4279-aa9c-5efdd84410f8","name":"recipients","example":"test@example.com,frikky@shuffler.io","value":"validemail@email.com","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The subject to use","id":"46787bde-6479-45b0-a0fa-9c2e581cc615","name":"subject","example":"SOS this is an alert :o","value":"some subject","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The body to add to the email","id":"78cac761-4522-4e4a-8f42-abc6f5b32a83","name":"body","example":"This is an email alert from Shuffler.io :)","value":"some subject","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":-105.375517386646,"y":620.145477515949},"authentication_id":"","category":"communication","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Repeats the call parameter","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"5e1b4107-3a80-4b84-8750-ddf967d661c7","is_valid":true,"sharing":true,"label":"call_subflow","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M19%208l-4%204h3c0%203.31-2.69%206-6%206-1.01%200-1.97-.25-2.8-.7l-1.46%201.46C8.97%2019.54%2010.43%2020%2012%2020c4.42%200%208-3.58%208-8h3l-4-4zM6%2012c0-3.31%202.69-6%206-6%201.01%200%201.97.25%202.8.7l1.46-1.46C15.03%204.46%2013.57%204%2012%204c-4.42%200-8%203.58-8%208H1l4%204%204-4H6z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"repeat_back_to_me","parameters":[{"description":"The message to repeat","id":"","name":"call","example":"REPEATING: Hello world","value":"","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"STATIC_VALUE","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":139.821479641082,"y":1233.9480114332},"authentication_id":"","category":"Other","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false},{"app_name":"Shuffle Tools","app_version":"1.2.0","description":"Send an SMS from Shuffle","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","errors":null,"id":"e77bb081-c28c-4b15-8593-86ff48f33ee3","is_valid":true,"sharing":true,"label":"Shuffle_Tools_1","public":true,"generated":false,"large_image":"data:image/svg+xml;utf-8,%3Csvg%20width=%2224%22%20height=%2224%22%20viewBox=%220%200%2024%2024%22%20version=%221.1%22%20xmlns=%22http://www.w3.org/2000/svg%22%3E%3Cpath%20d=%22M2.01%2021L23%2012%202.01%203%202%2010l15%202-15%202z%22%20fill=%22white%22%3E%3C/path%3E%3C/svg%3E","environment":"Cloud","name":"send_sms_shuffle","parameters":[{"description":"Your https://shuffler.io organization apikey","id":"","name":"apikey","example":"https://shuffler.io apikey","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The receivers of the SMS","id":"","name":"phone_numbers","example":"+4741323535,+8151023022","value":"+123456789","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"The SMS to add to the numbers","id":"","name":"body","example":"This is an alert from Shuffle :)","value":"This is an alert from Shuffle :)","multiline":true,"multiselect":false,"options":null,"action_field":"","variant":"","required":true,"configuration":false,"tags":null,"schema":{"type":"string"},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"execution_variable":{"description":"","id":"","name":"","value":""},"position":{"x":-6.52147270912914,"y":722.661880958063},"authentication_id":"","category":"Other","reference_url":"","sub_action":false,"source_workflow":"","run_magic_output":false,"run_magic_input":false,"execution_delay":0,"category_label":null,"suggestion":false,"parent_controlled":false}],"branches":[{"destination_id":"f63dd458-2ed4-49df-87b2-2c7b3ac99075","id":"3eaf433d-d4fd-46f5-9a76-ccc86977b1f6","source_id":"3d760e52-214b-4c6d-bfad-a043d11d700e","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"f5f96293-8e61-45f8-87f3-8bfed99c0a69","id":"412d3973-2826-4e49-a268-5f8af090111f","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"93cb8cd9-60fb-4ac5-ad71-ec8b362321d3","id":"55d18636-290b-472a-9c05-16536256affc","source_id":"a3154c2c-8818-492d-897b-fdab09124055","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"e427b5d3-2199-429d-aa10-dd0f991a5bfb","id":"99a9fc1c-dffb-46c7-84e2-d3fbe5245401","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"ff21084c-23ca-488d-826e-e46ba67383d5","id":"67fabdcf-29d8-46be-9dff-8337598eca14","source_id":"e9bf1912-3351-481e-9656-28089a0436fa","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","id":"c7c3208a-d457-4127-a63e-dcad450a6f57","source_id":"969da5d9-4f3c-4ae0-989d-810fbae8b329","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"3369c754-f535-4f49-93cf-dbe5af77bde4","id":"2b0b7788-c9bb-4456-990a-fd695a5672a8","source_id":"f63dd458-2ed4-49df-87b2-2c7b3ac99075","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"06523385-62e6-4d0a-a5cf-13766f045abf","id":"1ebd119f-99a3-47a0-bd5a-74bcf1d175a0","source_id":"969da5d9-4f3c-4ae0-989d-810fbae8b329","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"3d760e52-214b-4c6d-bfad-a043d11d700e","id":"6469f4b3-bc05-41bc-b0f7-79b1f9cb78eb","source_id":"969da5d9-4f3c-4ae0-989d-810fbae8b329","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"2d88173c-f61c-56a0-84b0-1542a30153b2","id":"04ec6e54-5e23-455f-b3a5-8ffb2a42d504","source_id":"969da5d9-4f3c-4ae0-989d-810fbae8b329","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"1c3b912b-4e8d-40f4-bfec-8e92b8379de9","id":"a994bef6-7a67-4017-86d7-0ca7ad304ce8","source_id":"93cb8cd9-60fb-4ac5-ad71-ec8b362321d3","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"a902d3ba-8732-4229-8c0d-fbe744a330a4","id":"bba9737f-cc55-466d-86c0-d2c63d517299","source_id":"969da5d9-4f3c-4ae0-989d-810fbae8b329","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"6716f76f-c115-486f-9388-daecd7e66116","id":"1468ed78-f3e1-4c24-81de-737c3b9a7175","source_id":"969da5d9-4f3c-4ae0-989d-810fbae8b329","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"08276697-4048-4219-87ec-a7079b5cc782","id":"29c6e734-30ee-49f0-a3a3-7dda087295c4","source_id":"6716f76f-c115-486f-9388-daecd7e66116","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"a26deed8-fc1a-42a0-aeaa-e11c09486238","id":"bce031c7-c230-4256-8995-f33c2b87984e","source_id":"969da5d9-4f3c-4ae0-989d-810fbae8b329","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"0d217720-71d3-49bf-905d-cee972a8c666","id":"13d99859-4ff1-4f27-aa09-c385a6cf66f3","source_id":"969da5d9-4f3c-4ae0-989d-810fbae8b329","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"984d978c-f479-4807-8285-308e85285c54","id":"a5108283-8e52-4624-9594-49d996e06201","source_id":"969da5d9-4f3c-4ae0-989d-810fbae8b329","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"6a01def8-4ebb-4a1b-81a4-7e804d974d5b","id":"df6c8f29-51f1-401d-a18e-a904830d7d7e","source_id":"969da5d9-4f3c-4ae0-989d-810fbae8b329","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"366ea056-4c5c-4242-af9b-708190555684","id":"d8778f0c-b8fb-4078-b0a9-d80c79e1025f","source_id":"969da5d9-4f3c-4ae0-989d-810fbae8b329","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"4e6bf5aa-85a0-4406-b327-97881fb4f789","id":"4469fc16-e831-4b0a-8c2d-5802e7346b61","source_id":"969da5d9-4f3c-4ae0-989d-810fbae8b329","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"bb1035a9-ff93-499e-aa54-726fbd63adae","id":"47b820da-ad41-4d36-85ec-fe18f0e8801f","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"5e6911ff-a527-44a7-b0b7-87ba9f3953d4","id":"3730d421-6968-4fe3-aaba-fb83a4a34a8f","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","id":"682d6152-5f9b-42a2-8d4c-4240d8044a04","source_id":"6716f76f-c115-486f-9388-daecd7e66116","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"0de860a7-3f31-4956-bc2c-d77a77ad3fb4","id":"973bddcf-765e-4836-b3eb-9f34aa8087c7","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"4a44956f-70e5-4cfa-8a36-31237f6affca","id":"b8fc558d-bcc9-4e8d-bf4a-bddcbc78dcd3","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"4a44956f-70e5-4cfa-8a36-31237f6affca","id":"0d057d92-8a09-4ba5-95bb-6f58369d0b88","source_id":"08276697-4048-4219-87ec-a7079b5cc782","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"e9bf1912-3351-481e-9656-28089a0436fa","id":"7268530a-744f-495e-a290-cb96ebb0439d","source_id":"5e6911ff-a527-44a7-b0b7-87ba9f3953d4","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"377f2050-25b8-42f5-bd77-5621734d5d1e","id":"22761013-ade7-412a-8793-2c8d04cd4565","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"3bfa97f0-fbcd-4c4f-b4cd-912c0ba8b079","id":"054f9b4a-8509-49b1-995b-6bf7461bfe33","source_id":"377f2050-25b8-42f5-bd77-5621734d5d1e","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"5060fc6a-6469-4749-9b0e-ba13947aa9ee","id":"ed023416-f9f9-4c45-9235-bf1c7d0a3764","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"ab444854-fa7e-48b3-ba72-e8c03ab833e6","id":"906ce0ee-033a-4114-a2af-db6ad505e55b","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"a48e4bab-009b-4aa0-9e5a-413333d1d261","id":"a9cf0360-2e6c-41a0-bfa7-15f9626a93b3","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"a3154c2c-8818-492d-897b-fdab09124055","id":"ceb92305-cbe7-4ff5-b01b-be59fb3e5603","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"829bc77a-255c-4f52-a3d4-3c25991b15a2","id":"052ef258-589f-4da4-b23e-76f26b0e5d07","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"5fdcb4df-b8bf-4395-9c6e-3156db4aa083","id":"e3e039f3-5c09-4b75-97a1-c190af12517f","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"02f87429-a7d2-47ba-9fc4-08a7fce90662","id":"92f0d700-2bc4-4b36-85c0-166fc8cb6d14","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"aff918a7-6b8a-4dd0-8a35-62e528c5a5ba","id":"bbaefe76-4427-4f8d-af43-2ff32bbf6f09","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"1741d27e-cf0b-4603-b6e3-80d2c205f49c","id":"35b8bc62-f5ff-41f4-bbaa-ace151d16a96","source_id":"aff918a7-6b8a-4dd0-8a35-62e528c5a5ba","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"e2c6bb39-7530-453d-8323-5e4dd7e455a8","id":"b9f7fcd5-158e-4a66-aad7-11e591dcac4b","source_id":"aff918a7-6b8a-4dd0-8a35-62e528c5a5ba","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"156d47df-e9d4-4214-a7e5-13a479d4e3b1","id":"2f79874d-e943-474b-ae0c-8a925c47281d","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"a925e137-f07a-47e5-9262-eb1873a27257","id":"115c48e5-70cd-4103-b69c-d503b92de794","source_id":"969da5d9-4f3c-4ae0-989d-810fbae8b329","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"9ccd153e-a4ce-4e8d-9409-f4ff9101a8cc","id":"6e30c254-d5d6-4a3f-ba17-9e089088ef94","source_id":"1c3b912b-4e8d-40f4-bfec-8e92b8379de9","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"676f4519-abe6-4325-a666-aeaebca72593","id":"e4b19255-6af3-45a3-a80e-7d656fa7adfd","source_id":"5a06657d-cb9a-4d6f-bf77-74f00c0d3ac6","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"f2cb80aa-2e2d-42fd-af6e-b0232145a328","id":"3680e048-53b1-4ea3-abe4-ccda5538ffbe","source_id":"676f4519-abe6-4325-a666-aeaebca72593","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""},{"destination_id":"e77bb081-c28c-4b15-8593-86ff48f33ee3","id":"c5fd81d4-8fc9-4154-a1a4-2feef51e9725","source_id":"969da5d9-4f3c-4ae0-989d-810fbae8b329","label":"","has_errors":false,"conditions":null,"decorator":false,"parent_controlled":false,"source_parent":""}],"visual_branches":null,"triggers":[{"app_name":"Shuffle Workflow","description":"Run a Subflow trigger","long_description":"Execute another workflow from this workflow","status":"stopped","app_version":"1.0.0","errors":null,"id":"2d88173c-f61c-56a0-84b0-1542a30153b2","is_valid":true,"isStartNode":false,"label":"Shuffle_Workflow_1","small_image":"","large_image":"data:image/png;base64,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","environment":"cloud","trigger_type":"SUBFLOW","name":"Shuffle Workflow","tags":null,"parameters":[{"description":"","id":"","name":"workflow","example":"","value":"c570ae8a-8e2d-4e76-92ca-6f8cf33183a5","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"","required":false,"configuration":false,"tags":null,"schema":{"type":""},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"","id":"","name":"argument","example":"","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"","required":false,"configuration":false,"tags":null,"schema":{"type":""},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"","id":"","name":"user_apikey","example":"","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"","required":false,"configuration":false,"tags":null,"schema":{"type":""},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"","id":"","name":"startnode","example":"","value":"c4d8de6b-75f4-42c8-bca4-be47732818b0","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"","required":false,"configuration":false,"tags":null,"schema":{"type":""},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"","id":"","name":"check_result","example":"","value":"false","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"","required":false,"configuration":false,"tags":null,"schema":{"type":""},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false},{"description":"","id":"","name":"auth_override","example":"","value":"","multiline":false,"multiselect":false,"options":null,"action_field":"","variant":"","required":false,"configuration":false,"tags":null,"schema":{"type":""},"skip_multicheck":false,"value_replace":null,"unique_toggled":false,"error":"","hidden":false}],"position":{"x":182.285705850772,"y":1066.92205500842},"priority":0,"source_workflow":"","execution_delay":0,"app_association":{"name":"","app_version":"","id":"","link":"","is_valid":false,"generated":false,"downloaded":false,"sharing":false,"verified":false,"invalid":false,"activated":false,"tested":false,"hash":"","private_id":"","environment":"","small_image":"","large_image":"","contact_info":{"name":"","url":""},"folder_mount":{"folder_mount":false,"source_folder":"","destination_folder":""},"authentication":{"type":"","required":false,"parameters":null,"redirect_uri":"","token_uri":"","refresh_uri":"","scope":null,"client_id":"","client_secret":"","grant_type":""},"actions":null,"tags":null,"categories":null,"created":0,"edited":0,"last_runtime":0,"versions":null,"loop_versions":null,"owner":"","sharing_config":"","public":false,"published_id":"","child_ids":null,"reference_org":"","reference_url":"","action_file_path":"","template":false,"documentation":"","description":"","documentation_download_url":"","primary_usecases":null,"skipped_build":false,"reference_info":{"is_partner":false,"partner_contacts":"","documentation_url":"","github_url":"","triggers":null},"blogpost":"","video":"","company_url":"","contributors":null,"revision_id":"","collection":""},"parent_controlled":false,"replacement_for_trigger":""}],"comments":[{"id":"d71ffda1-71ab-47e9-bed3-b3341019d7c9","label":"String replacement","type":"COMMENT","is_valid":true,"decorator":true,"width":250,"height":150,"color":"#ffffff","backgroundcolor":"#1f2023","position":{"x":-454.285714285714,"y":225.714285714286}},{"id":"1b870588-8c9d-478f-8287-051944355798","label":"Execute commands","type":"COMMENT","is_valid":true,"decorator":true,"width":250,"height":150,"color":"#ffffff","backgroundcolor":"#1f2023","position":{"x":360.900132429672,"y":-197.190767925879}},{"id":"e65f31d5-ebcb-43cd-bd3f-b3955880f820","label":"Handle lists","type":"COMMENT","is_valid":true,"decorator":true,"width":250,"height":150,"color":"#ffffff","backgroundcolor":"#1f2023","position":{"x":1861.35073820887,"y":1070.67356100778}},{"id":"766a592a-134d-42f6-9690-acaf8dbc712f","label":"Regex","type":"COMMENT","is_valid":true,"decorator":true,"width":250,"height":150,"color":"#ffffff","backgroundcolor":"#1f2023","position":{"x":-74.2857142857143,"y":-197.142857142857}},{"id":"a39d5a87-e4ec-4733-af5b-5c3b34c3d756","label":"Key:value store (cache)","type":"COMMENT","is_valid":true,"decorator":true,"width":350,"height":150,"color":"#ffffff","backgroundcolor":"#1f2023","position":{"x":597.142857142857,"y":797.142857142857}},{"id":"a2bf1e27-6325-4bd7-8181-e6d526991483","label":"Parse indicators","type":"COMMENT","is_valid":true,"decorator":true,"width":250,"height":150,"color":"#ffffff","backgroundcolor":"#1f2023","position":{"x":720.001,"y":-171.428571428571}},{"id":"d1a512ed-1aeb-4f47-90ee-475b8a5d27fd","label":"SMS & Email","type":"COMMENT","is_valid":true,"decorator":true,"width":250,"height":150,"color":"#ffffff","backgroundcolor":"#1f2023","position":{"x":-185.714285714286,"y":808.571428571429}},{"id":"16294999-ce78-43ef-9d50-d2b5821d3e57","label":"Files & archives","type":"COMMENT","is_valid":true,"decorator":true,"width":250,"height":150,"color":"#ffffff","backgroundcolor":"#1f2023","position":{"x":1328.57142857143,"y":-345.714285714286}},{"id":"e766e207-5943-4d0e-9a26-40830180c88e","label":"Date parsing","type":"COMMENT","is_valid":true,"decorator":true,"width":250,"height":150,"color":"#ffffff","backgroundcolor":"#1f2023","position":{"x":2300.54359773061,"y":361.100214546921}},{"id":"0c098079-cd4f-41d1-8132-2cf8b6056871","label":"Data conversion (base64, xml..)","type":"COMMENT","is_valid":true,"decorator":true,"width":350,"height":150,"color":"#ffffff","backgroundcolor":"#1f2023","position":{"x":2159.28571428571,"y":-438.142857142857}},{"id":"9f0f8be6-6ce9-4f37-9d1e-a182dfbc5281","label":"Modify JSON","type":"COMMENT","is_valid":true,"decorator":true,"width":250,"height":150,"color":"#ffffff","backgroundcolor":"#1f2023","position":{"x":1025.001,"y":628.001}}],"configuration":{"exit_on_error":false,"start_from_top":false,"skip_notifications":false},"created":1648035878,"edited":1740481223,"last_runtime":0,"due_date":1737916200,"errors":["Variable shuffle_apikey is empty!","Variable cachekey is empty!"],"tags":["example","tools","testing"],"id":"ae89a788-a26b-4866-8a0b-ce0b31d354ea","is_valid":true,"name":"Shuffle Tools health API Subflow","description":"Sample workflow to show how to use different parts of the Shuffle Tools app. Built into sections, and used to make sure the app works at different stages.\n\nBased on Shuffle Tools version \u003E=1.2.0 ","start":"969da5d9-4f3c-4ae0-989d-810fbae8b329","owner":"","sharing":"public","image":"data:image/png;base64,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","execution_org":{"name":"","id":"","users":null,"role":"","creator_org":"","image":"","child_orgs":null,"region_url":""},"workflow_variables":[{"description":"","id":"eadfd5f2-e2b4-450b-a582-ce79f9e6aaea","name":"shuffle_apikey","value":""},{"description":"","id":"68098014-28e3-4ee0-a75a-0d31853f96df","name":"cachekey","value":""},{"description":"","id":"14376e70-7c66-4065-9aa5-61aef6a86efb","name":"iocdata","value":"1234,google.com,1.2.3.5"}],"execution_environment":"","previously_saved":true,"categories":{"siem":{"name":"","count":0,"id":"","description":"","large_image":""},"communication":{"name":"","count":3,"id":"","description":"","large_image":""},"assets":{"name":"","count":0,"id":"","description":"","large_image":""},"cases":{"name":"","count":0,"id":"","description":"","large_image":""},"network":{"name":"","count":0,"id":"","description":"","large_image":""},"intel":{"name":"","count":123,"id":"","description":"","large_image":""},"edr":{"name":"","count":0,"id":"","description":"","large_image":""},"iam":{"name":"","count":0,"id":"","description":"","large_image":""},"ai":{"name":"","count":0,"id":"","description":"","large_image":""},"email":{"name":"","count":0,"id":"","description":"","large_image":""},"other":{"name":"","count":6,"id":"","description":"","large_image":""}},"example_argument":"","public":true,"default_return_value":"","contact_info":{"name":"","url":""},"published_id":"2f95122d-cbdc-4f6f-907b-9cd196d1016c","revision_id":"","usecase_ids":null,"input_questions":null,"form_control":{"input_markdown":"","output_yields":null,"cleanup_actions":null,"form_width":500},"blogpost":"","video":"","status":"test","workflow_type":"","generated":false,"hidden":false,"updated_by":"yash@shuffler.io","validated":true,"validation":{"valid":false,"changed_at":1737991560000,"last_valid":0,"validation_ran":true,"notifications_created":0,"workflow_id":"","execution_id":"09f1da61-0cbf-4b79-bbb2-1bfade4a42c2","node_id":"","total_problems":3,"errors":[{"order":0,"action_id":"aa5d422f-1625-4bcf-b504-e27a2b32efb0","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","app_name":"Shuffle Tools","error":"Success is false: Check node for more failure details","type":"configuration","waiting":false},{"order":0,"action_id":"d7e461a8-3900-43be-9aa2-8feec3dc3f31","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","app_name":"Shuffle Tools","error":"Action 'Pure ints' failed: 'An error occurred while merging the lists. PS: List one can NOT be a list of integers. If this persists, contact us at support@shuffler.io'","type":"configuration","waiting":false},{"order":0,"action_id":"2534025d-37d0-4067-95a9-e6f1bef18ffa","app_id":"3e2bdf9d5069fe3f4746c29d68785a6a","app_name":"Shuffle Tools","error":"Success is false: Check node for more failure details","type":"configuration","waiting":false}],"subflow_apps":[]},"parentorg_workflow":"","childorg_workflow_ids":null,"suborg_distribution":null,"backup_config":{"upload_repo":"","upload_branch":"","upload_username":"","upload_token":"","tokens_encrypted":false},"auth_groups":null}`)
}

func GetOnpremPaidEula() string {
	return (`Shuffle AS - EULA
The Shuffle End User License Agreement is a legally binding contract between Shuffle and the user of Shuffle's services. By accepting this, you agree to the terms and conditions of this agreement. The Agreement is meant for those intending to buy Shuffle's services, and not when using the Free Open Source or Freemium versions of Shuffle. If you do not agree to these terms, please reach out to support@shuffler.io so we can discuss and create a custom contract.

Any quotation is monthly, and does not reflect any applicable sales tax unless otherwise specified. If you want this contract in PDF form, please contact support@shuffler.io

Shuffle Services
This section describes each part of the previously mentioned services in detail.
About the Shuffle Scale and Support plan
The Shuffle Scale and Support plan is made for anyone that wants to operate Shuffle within their own environment, with the option to scale out easily. It includes an upgraded license for the “Orborus” and “Worker” system, and includes regular, continuous support to help with uptime and maintenance of your Shuffle systems. The Shuffle team will spend time with you at the start of our contract to get your supported instance up and running, and provide a point of contact within Shuffle AS. Also included in the plan is assistance building your first workflows, as well as as many integrations as you want based on OpenAPI. This plan is aimed at growing together, and uses scalable pricing, starting at $75/core. As we grow together, this will be extended as seen below. 

Cost breakdown - Onprem:
- $75/core/month for the first 32 cores
- $60/core/month for the next 32 cores
- After $60/month, custom pricing is advised.		


If the customer has more throughput than what their paid infrastructure can handle, Shuffle can not and will not guarantee high availability of Shuffle and its services, unless more computational resources are made available. In the case Shuffle has helped scope and decide the amount of computational resources necessary to handle the amount of throughput, but these are underestimated or further scale is required because of the underestimation, this does not lead to further costs on the side of the customer until contract renegotiations.

About the Shuffle Cloud plan
The Shuffle Cloud plan is made for anyone that wants to use Shuffle as a Service (SaaS), without worrying about infrastructure or scalability. The Cloud plan includes, but is not limited to access to Multi-Tenancy, Multi-Region and an unlimited amount of Workflows, Users, Apps and Organizations, Workflows as Functions and more. Features such as Multi-Environments and running Workflows and their Actions on-premises are also available. Additional features added over time, will be made immediately available to the customer as it is released to their specific region. The pricing structure is based on the amount of App Runs completed per month. The Shuffle team will spend time with you at the start of the contract to make sure we can fully support your Apps and API’s, and will be available for followup sessions to help with your automation needs, and provide a point of contact within Shuffle AS. 

Cost possibilities - Cloud:	
- Pay As you Go - $0.0042/App Run
- Bulk Pricing  - $180/100k App Runs/month
- After 1m App Runs/month, custom pricing is advised

Support
Support will be provided by our experienced team of customer engineers. We will provide expert guidance and / or support with upgrades, solution configuration, deployment and bug fixes. Support further includes help with deployment, and additionally periodic health checks twice a year. This includes a maximum of 16 hours of support the first month, and 8 hours of support per month the following months. Hours above these times incurs hourly on the consultancy rate. Our initial response time for critical issues like service downtime is 2 hours, with normal inquiries having a response time of 24 hours. 

Hybrid Cloud Access
Shuffle Cloud access is a part of Shuffle Open Source, and gives the customer access to features which aren’t feasible without the cloud integrations. This includes such features as Cloud Triggers, Configuration backups, workflow recommendations, a search engine. It will further be extended by new features as they become available, such as notifications and platform recommendations, New Triggers, App, playbook downloads, a cloud search engine and more. Hybrid Cloud can be enabled by following the Organization management documentation found here: https://shuffler.io/docs/organizations. All future features that are made for our Software-As-A-Service offering will be made accessible from the day they are implemented. All limits are soft limits which can be seen for each individual Organization in their Admin dashboard. Default limits include 10.000 app executions, 1000 emails and 300 SMS for free each month, with the addition of multi-tenant cloud environments to enable hybrid for each on-premises organization. If the limits are exceeded over multiple periods (>=2 months), Shuffle may stop access to either of these features after notifying the customer. 

Training
Training is not included by default. Training for Shuffle happens at a time agreed upon by Shuffle and Customer, and is accessible for up to 5 people. It is a two-day online course with a trainer from Shuffle (2x4 hours), and includes but is not limited to: Workflow Development, App Development and Debugging, Organizational Control, Execution exploration and Information searching. 

The normal cost for this training is $4999.

Consultancy
Consultancy gives you access to Non-recurring engineering (NRE), advice and process improvement by the experienced Shuffle team. NRE is any special development required that is not Integration or Workflow development, but special development of the Shuffle platform itself. Advice and process improvements are part of our goal to help operations teams work more effectively, and in a more standardized manner. 

Custom Shuffle App Development
Custom App Development in Shuffle incurs when the customer requires an integration or extension which Shuffle doesn’t already have a developed version of. We will develop the necessary functions of the App, as well as any Action the Customer sees necessary for future use-cases. This process is typically started based on a use-case, where Shuffle will help identify the needs of the customer. If this is not proprietary software, Shuffle will share the use-cases with the community to further support the community, and if agreed upon, Shuffle will add information about the Customer as the sponsor and/or creator of the App. 

Custom Workflow Development
Custom Workflow Development in Shuffle incurs when the customer requires a process to be automated with the help of Shuffle automation experts. If the workflow requires custom App Creation to fulfill the request, this does not incur extra hours of app development. Workflow development will start with a conversation between Shuffle and Customer to define our goals, before Customer gives access to a demo environment of the required tools if applicable. If this is not proprietary software or processes, Shuffle will share the use-cases with the community to further support the community, and if agreed upon, Shuffle will add information about the Customer as the sponsor and/or creator of the Workflow.

The goals of the Proof of Value are as follows:

Support plan
Roles
The Account Executive (AE)
The Account Executive (AE) at Shuffle is the one who is responsible for prospecting customers and finding out whether or not the customer is a good fit for Shuffles’ services in the first place. Along with prospecting, The Account Executive works with the inside sales team to follow up with meetings for generated leads. The AE also works with the Pre-Sales Engineer to not only uncover pain points, but also strategize to translate current problems to solutions that the Shuffle Console solves.

The Account Executive is further tasked with telling the Shuffle story and explaining to the customer the vision that Shuffle has for our services. The big message that the Account Executive should get across is the economics behind Shuffle’s services. It is a lot cheaper for Shuffle to manage the customers’ Shuffle instance and provide the customer with additional add-ons, rather than trying to get internal staff fully up to speed on the product without training. Additionally, the account executive is the one who must submit the necessary documents such as the Deal Reg, NDA, MSA, SOW, RFP, and any other formal proposal documents to the customer for signature.

Automation Specialist (AS)
The Automation Specialist is the engineer assigned to ensure the customer’s automation needs are fulfilled as per the SLA. They will work with the TAM during the initialization and onboarding phase for default use-case implementations, and be the consultant for any extra service the customer may need. They may further work with the AE, TAM and developers to provide custom resources and training to the customer to ensure they understand the environment they are working with.

The Technical Account Manager (TAM)
The Technical Account Manager (TAM) is essentially the Tier III support engineer for a Shuffle customer. A TAM is assigned to a Shuffle customer as soon as the deal has been executed by the Account Executive, and becomes the primary point of contact for the customer. The Technical Account Manager oversees the initial Shuffle implementation and ongoing management phase after the initial deployment is complete. The Technical Account Manager is the one who will conduct the more difficult work of configuring SAML/OIDC, custom scaling configurations, Integration Management, Security Policy and Network Zone Setup and applicable Lifecycle Management configurations. Additionally, the Technical Account Manager may work with the Helpdesk support and Automation Specialists to not only get them up to speed on some more difficult tasks, but also assist them in some of the easier tasks during the initial Shuffle implementation.

After the implementation is complete, the TAM will be held accountable for the management of the customer. The TAM will oversee maintenance of the Shuffle customer, add/remove applications and other technologies to/from the Instance, work with the Shuffle development team for necessary features for the customer, and answer any highly technical questions the customer may have. For SLA purposes, the TAM will handle any major outages the Shuffle customer may experience or any support issue that the Helpdesk support or ATAM is unable to answer on their own. 
The Associate Technical Account Manager (ATAM)
Similarly, to the TAM, the Associate Technical Account Manager (ATAM) is best compared to the Tier II support engineer in any other scenario. During the implementation phase, the ATAM may take over the more remedial tasks such as Integrating customer applications and building out Shuffle workflows according to what the customer needs, together with our Automation specialists. The ATAM further observes the TAM during the more difficult tasks in hopes that one day the ATAM becomes a TAM. 

During the Management phase of the Shuffle implementation, the ATAM handles the day-to-day operations on behalf of the customer as per the defined SLA. These tasks include updating the instance, providing guidance for the customer, working with Helpdesk support etc. The ATAM also takes points on the Helpdesk during work hours. If any request comes through the helpdesk from the ATAM’s customer, then the ATAM is expected to handle and respond to the request as soon as possible. If a request comes through such as a major outage or another request that the ATAM is not capable of handling on his/her own, it is the ATAM’s responsibility to escalate the request to the TAM for remediation. Along with the helpdesk, it is the ATAM’s duty to work with the AE for any required reporting. The ATAM is responsible for pulling the necessary data from the customer’s systems, and preparing it for analysis in the case of custom updates.

The ATAM may be working as a partner of Shuffle to be able to cover business hours in certain geographical areas. Introduction and building will be discussed with the customer and partner, and be a part of the onboarding phase.
Tier I Helpdesk Support
The General Tier I Helpdesk Support role will serve as the helpdesk Point of Contact during the limited after-hours time window as spelled out in the Shuffle SLA. If any request comes up during this off-hours time, it is the Tier I Helpdesk support’s duty to respond to the customer to meet the SLA and then route the request to the TAM or ATAM support for a proper follow-up response to the customer. If the request is not urgent, the Tier I will pass along the ticket to the TAM or ATAM support so that they may begin work on the request the following morning. If the request is super urgent, it is the Tier I’s duty to get a hold of the TAM for immediate action and remediation.

The ATAM may be working as a partner of Shuffle to be able to cover business hours in certain geographical areas. Introduction and building will be discussed with the customer and partner, and be a part of the onboarding phase.
Support priorities

Shuffle’s support team will provide support via remote assistance. All requests will be performed via email or our support portal. Critical events can be performed by phone, and we will provide you with an alert email to reach us at any time after you have accepted this EULA and paid for Shuffle's services.

Priority
Business Impact


Critical
Trouble conditions where Shuffle is completely out of service, and is causing business impact to the customer.

High
Trouble conditions where Shuffle is not fully functional, and is causing business impact to the customer.

Medium
Trouble conditions where Shuffle is not fully functional, but is not causing business impact to the customer.

Low
Any condition or request that is not causing business impact to the customer. Further used for information exchange.

Standard maintenance and support
We provide technical support Monday through Friday, between 9:00AM - 3:00PM excluding holidays*.

Our team will make commercially reasonable efforts to respond within 8 business hours from the receipt of a trouble notification. Response times will vary depending on the severity of the notification.

Our team will make reasonable efforts to respond within 4 hours to emergency priority one (P1) and priority two (P2) issues.


Offboarding
If the customer stops using Shuffle’s services, all the information provided during onboarding and maintenance will still be available to the customer. The customer will lose access to the extra resources provided by the chosen subscription, but retain access to their organization, users, workflows, apps etc. Shuffle will further want to have a conversation with the customer to ensure Shuffle’s services will improve in all steps.

Disaster recovery & Business continuity
Shuffle’s cloud services run completely on GCP and use GCP serverless functionality all around the world as redundant systems to ensure that customers can reliably access their active utilities. 

In the case of problems with a self-hosted version of Shuffle, the TAM will work with the customer to provide the services necessary to get their instance up and running at full capacity.

In the case of complete failures with GCP, it is likely to be resolved in a number of hours, but the service failure also translates to a complete failure of GCP. This would mean that other services running on GCP have also failed too. If a customer strongly desires to get access to certain information during the outage, the TAM or ATAM will work with the customer’s IT team to access the required information. This may require extra verification of the person asking, as to verify whether they work with the customer or not.

Once GCP and Shuffle come back online, Shuffle will work with the customer to ensure any and all use-cases affected by the outage will be running again at full capacity.

If Shuffle on GCP is completely offline for an extended period of time (2+ days), Shuffle will work with the customer to figure out a contingency plan to ensure the environment works as expected.

In the case of circumstances outside of Shuffle’s control such as sickness or deaths, preventing the contract to be fulfilled by Shuffle directly, Shuffle’s partner Infopercept will take over all operations for the customer. Infopercept has certain access rights, allowing them to take over and host the Shuffle cloud platform by themselves under these circumstances, and have certain extra access due to support fulfillment.



Non-disclosure 
Shuffle will not disclose any information about the customer to any third party, unless the customer has given explicit permission to do so. This includes, but is not limited to, the customer’s name, address, contact information, and any other information that may be considered sensitive.

When information is shared between our entities, the receiving Party acknowledges that the disclosing Party retains proprietary rights and intellectual property rights in the Confidential Information disclosed to the receiving Party, and that the disclosure of such Confidential Information shall not be deemed to confer upon the receiving Party any rights or intellectual property rights whatsoever in respect of any part thereof.



Payment options
The default payment option is by paying through the Shuffle website https://shuffler.io/pricing. We further accept bank transfer if necessary.


Trial or Proof of Value (POV) 
If you have started a Proof-of-Value or Trial with Shuffle, and you want to end the trial, you can do so at any time. When the Trial or POV ends, the customer needs to decide whether to continue by paying Shuffle, or stop the Trial, losing access to any software and support, previously supplied by Shuffle. POV can be extended if needed, but will be discussed with the customer and Shuffle. The maximum length of a Trial or POV is 3 months.

Any payments made will not be refunded. If your license includes special software, the customer will lose access to this software, and has a maximum 30 day limit to remove the software from the time of contract end. The customer will still have access to their organization, users, workflows, apps etc. Shuffle will further want to have a conversation with the customer to ensure Shuffle’s services will improve in all steps.


End of Contract
If the customer wants to end the contract, the customer can do so at any time. The customer will still have access to their data, but will lose access to the extra resources provided by the chosen subscription. Any payments made will not be refunded. If your license includes special software, the customer will lose access to this software, and has a maximum 30 day limit to remove the software from the time of contract end. The customer will still have access to their organization, users, workflows, apps etc. Shuffle will further want to have a conversation with the customer to ensure Shuffle’s services will improve in all steps.


License Auditing
Shuffle may at any time, without warning, audit whether your are overutilizing your license in Shuffle. There are no hard limits when a license is bought, and any overutilization will be discussed with the customer. If the customer is overutilizing their license, the customer will be given a warning and a chance to fix the issue. If the issue is not fixed, Shuffle reserves the right to terminate the contract with the customer.


Misuse
Shuffle may temporarily suspend or limit access to the Platform if usage: (i) exceeds the scope of the license specified in this Agreement, (ii) unduly burdens the Platform, or, (iii) is otherwise inconsistent with normal usage. In any such event, Shuffle will get in contact to review and attempt to resolve the matter. Shuffle may charge, and the Customer will pay any costs associated with any such misuse if Customer fails to respond to and address the matter in a timely manner, not to exceed three (3) business day after Shuffle’s initial contact.

If you want this contract in PDF format to sign instead of as a digital End User License Agreement, please contact us at support@shuffler.io`)
}

func GetWorkflowRunAmount(key string) int {
	if len(key) != 64 {
		return 10000
	}

	amounts := map[string]int{
		"9e1c2cbeb6dec36cadb8a2143e1d120ce26af8baa38dcbd6900c2772cfa09314": 20000,
		"8d3cfee6e227dfa78895c1aaa752c43eed5cb964e68b0f03f198d8debab2f34d": 30000,
		"797dcc02455ec959f777987ae3cbd90f9c6ff289d1a20a363b7be83f0e66a72b": 40000,
		"f720fca80e4ae47f0586a1fd25ffc05efc153accde1da85f5c2254c688d1e87a": 50000,
		"2536ddc802ce541ed8168df34df29c064a306cd720ab46524523c321bcf6b986": 60000,
		"73d7d74353dc59c37c0508a4296eccd92ffc3fd94aa22004a6285134ccfb9f9d": 70000,
		"d86b37fe82bde1881a96429bad8e037320ceca0732f6a81234bcd730be428cc3": 80000,
		"55db37942745f680600da40bed190dd89622dde8762ec0047f41ef623471f461": 90000,
		"f3757f801570144e4f13937b3204e5534e57ce0c6538c004dfd81bfbb8166bbc": 100000,
		"590d92b63a356b7e4b967cfc1dda403eebac80191d988e6452121be94dc8d7d4": 200000,
		"73845e6b49eae95966e37ae1ed3c45aad8ec0a4f3f8b670d44087e3517355245": 300000,
		"463f94d075c3caafe5fb73fadce51217d26015d7ff4e1fc061730f1c4af826ee": 400000,
		"047b562adc9d47fdaaa3468975e26569935b7528299e90adcc510b5926a568d3": 500000,
		"9796f168524ada7dab32e0022d4c4fd527ff1c770d67acf0a38f370c1a37551a": 600000,
		"835ac1cb4a87e53fd97ce7da0d14d44750216b0a9ca5478f10a435c7d2b01cb2": 700000,
		"1f9bdd309b24f396485b298bf2f9511a6a7dc9af4098e718bf81ca50f633faec": 800000,
		"8d0e3786b8d450ede8a76505d5470026a79631616c4d262fc42c9b1bc57c4cc9": 900000,
		"6e2614552d4f8f582c22e018253f66cf430f82a4af026d1c327410c23a525485": 1000000,
		"92a6205aedefcc20342ee36036726e521aa58bf9077f8cffe19266475a880217": 2000000,
		"2e2e67da59ff25da2a4010aba24a9343599c2a14ef9b9fd574de6c83239fda0c": 3000000,
		"08e7b5b0c6f5a165ce5533f6567f209652b70bc66096151ce6e3803a6e526abe": 4000000,
		"8cd2df858c03e3667e7336e182c8d5f93f7cdd3e89a6c41140ebf14de6361e7b": 5000000,
		"d5858cec9b108bb9a576dffe5b9a9b7fef6d05e6f69a519ca749d73353e7b671": 6000000,
		"b143e797434d69516e5f1b4e64cc9a0c37294c9b19d24c455faa1b901d496942": 7000000,
		"2721fee4ca3361ce809f6728d3709cb8bb232d661b0baac8c6eba332d040a5e6": 8000000,
		"549d5a3ac457706409f3e29cc5fb4cb5fd35c5b83adfb0f0d2407dd98b5f215d": 9000000,
		"d88c4d2e73b0dfdd45fecf06dda99b1f16d31bc36605daea0879c53844a18de4": 10000000,
		"ffb8871be9d266fe5f30aa2db874c0b9b1504b777d9d3de58034fff8d45ccee8": 150000,
		"d9d855017acab8b37f370e53890141f5a44daa7e372f7bcb5566286c62f1b907": 250000,
		"c7032bde9d6acd433a4fb352e231b2b57b2a9cf7f437140f453aea9c7025545d": 350000,
		"0469ad598acff9e49fa23fee7d2db072a50f03417eb004c69a4d78008432aa29": 450000,
		"69e12df982835c62c5d5c6ac8a56014fc55bdcb1f42e24fb5e0244fa86a7af3a": 550000,
		"7681ff8cac658a475e0e3ddbf464779a1bb865b342dd8b0a32c1744d41f8c97d": 650000,
		"1fffcb50755d696d9df8fb761b56df6ac2d1fa4a005d3a31c0fc0d3b55aa77d8": 750000,
		"b63cef9fa2b6861e45a15df454c51b776334524743330709f584630c138d1c26": 850000,
		"35ffa25f8cc5dc949d8d1bb7341f89087d81aed81a96aa62fc46b30ba3994068": 950000,
		"0959eaec406300af0c2b4c0fd7b78588fab6f48f84b000b9bee693a2a9d220d0": 1050000,
		"dcfb4f5fdadb94f97f76731ddff9a06d15fc966d594191b395cf7440cc29e48d": 1100000,
		"a48f7210ed9e98ea968e0a500f4033ba54e62c04aae11d868d0a9f24423dc51d": 1150000,
		"5d849e659e08fe134334edc3a42e4161565c65eac52280cf236c4703e0d2680b": 1200000,
		"25b05eed2039db334bd9095efc40b7295fbffab0b6d1a2afbd0147df05075054": 1250000,
		"c8910308b4e6febaa3e535efc31e298c2c4aa614ed6343bf053c12d30ae54dbc": 1300000,
		"f4eb914d19fc974b5c65c04f52427cfd7b527d112e89d40ef2fd234ad2958c5c": 1350000,
		"98e3939514d46c49b962b832cb30182a0577daaa6b563cc85505a95fcb0289ca": 1400000,
		"069785e4124549ca980001b89e55fa48dbdc075d555e1ad176d1c3462be34c6e": 1450000,
		"d9e6da79c229b1aead52588131a5392afc6daba85941064cf421bf48ecfd1ae6": 1500000,
		"c65a9d9243669627f5d3ff82917fecb3b954b8c958dcf68492378b7d35f6ebe8": 1550000,
		"70c05a571be549843dcff9fc088c36ce6a55a79c8dd449a1c67c1ec91a1ad2b0": 1600000,
		"aa928d25cb76000660427c567ea36b21d873a2585eedd650f0e7eed9cacd00b8": 1650000,
		"1334eb7de1d4cebfefd675fea5e438c9c29dcf06220142a95a92b224426031a3": 1700000,
		"04751c0730257749051e3dc0a569b22a0f45466bb4dab383e8ea77bb63bd75ac": 1750000,
		"814a691fdd0461911dc5ed3475ad568817f7ebb5a6fcbc3ada4c7c9c43dacf5a": 1800000,
		"26fed530459175e47752a569fbc1631a5794a5bb82481d11838a11797e8b6d1a": 1850000,
		"aeb065a27c2701380da11f31c83ae428722531e76ff5e31784f46ac497e7ecf7": 1900000,
		"bb3c49ce839d5e5ba3e03046a4dada639eb8cef2b5ec6887d8048f41d01745a0": 1950000,
		"a7c8f7a9c8502cd2143b7c5b08e64eb917890a888f89de7b2d64e178390a31d3": 2050000,
		"e2ad238dca34d1655727ccb99469e73c9c0b687b02a6c7b9a3b7e3ee08576975": 2100000,
		"d67bd6efc1ad1d81657c7496670ec52d9f134ee1aa0e8ffc10a7675c9cc6b576": 2150000,
		"e4ebc35a987b0a286ebab5ddba71d638d5af3b1d1de3b31fe9204e23a1b77672": 2200000,
		"7685408d3315881927067e40c7cb723577e73fe3809f1b8e0a50db59e41a22e9": 2250000,
		"72bc10400f80649735d598b08600c6f6e2221c19d7c0bf68b94c19d024b980fa": 2300000,
		"1d8064b61cbf76601997f2fc1457c9238da7df814b6a09353ff0c49c31f5ec4f": 2350000,
		"1a77c707e71525ba2795812fe95a1a409274713651707cab7af2bd6fe9a74a66": 2400000,
		"afc295d50fbeb84f132678cf40bbb4812dbf4575922dc79a91c220ec7ef6b415": 2450000,
		"d1603fd0c617fd0be64890541b4c29a94ba57b18e47c11898b2e3b75322f78f0": 2500000,
		"bcfdc00a11981372502bcce121b1e018d920490df419ec0b339a4a0a71d928a0": 2550000,
		"92ff0e98e77c474fb1bbea34b7ff88acd4cbba657e5adc43a041948a31866dfe": 2600000,
		"48009c76fb4cad4218fb8ec78a52bf90c136e9491bd06d08ac34ac7ea1539523": 2650000,
		"a1fb382148042aefb7c9c110f2fa14ac676c4e958c5f326c043326b16b8e838b": 2700000,
		"7aa8748efa051934d1689236d9d2f4b533ff03f9ff4bff38206bfeca89ce0791": 2750000,
		"3fc52e1a8f7d0248565191bb763723ece6bf33dd67858741a715b29570161524": 2800000,
		"1adeb8bc7ff109e83b8711327e73c5d65580735a1c393c8997cdeea6e70c431d": 2850000,
		"002af684847c558ad9540a0e0af5dff11b860a7c6e170a3f33667083b5de04b9": 2900000,
		"75c92e5f33a05f5cfadb5151d0fc6424bbbca0abad85aee4f6cf167c6e3a3f91": 2950000,
		"8986145f7fa53b94a13f2533669311ebf47ee92377c2e83f2df19721cc70971e": 3050000,
		"a131d2c4f35c3495d9144987e2b9e02c7966807dd6ace5824c9610c0b7d2232a": 3100000,
		"a3751b650c2727d2f6e9e7fb101dec390349f51831dbfc62ac67d343597f8b40": 3150000,
		"00c61b508c1822470433f08ef3a2dc781d7194e8a956ba46e00e17b3c13354e7": 3200000,
		"3f133de864ad4f778a670e39a30884e11876c7dd9ed51dbc18d161d677f9b0bf": 3250000,
		"f3c24510e4162f03bdbfff175cae6332d7ab14c1d0097c669685a657cdb75314": 3300000,
		"e3eabccf56445cdde73194b8d3554e1d89b315f195c558b25319772d5a896d12": 3350000,
		"8c0f44e54445a77a48e16deafc23a53cfcd5c21ff83d8ec9c93d1e5d7885270e": 3400000,
		"c45ed99b6bf85deaee26726b448e5a3c4e3e90e29697b8f9df9fb8c74f054947": 3450000,
		"2de087ae016ce0677a959604cd4c2cf94462a4cd9ba6b60bbc8e18ee214ee8d1": 3500000,
		"0e70bc68312ffb76dfd2aa3ab0837f066dbcc7fbdb162fed5aecf6292e9f4264": 3550000,
		"ee99da5e7efb12e473eeb05dc379fa0bc2f19c0c56297cbc03e5de924166ff89": 3600000,
		"3d0cdf0daed1a08fd8fc54687ac6f2f0e654b6c3950e4cf62b2695b5080da45c": 3650000,
		"48a7616cf76287f2a3fdbca0323ccdec1f4e6228701716a01c9429b833eb0b48": 3700000,
		"fd8fd539c9e23486d6a5ed3c41dff25467d2eb2b729b8f329610adf4489d85cb": 3750000,
		"64ba205b411ecff957cfa25e427e6467951671251baae908b8aae06aaf4c4ccc": 3800000,
		"37a39c4879e32fbfdc12c60bf5a4cc84192dc72c6bbc8235b2d0620ed8a69054": 3850000,
		"af6fdea4a4d91cc495465cc8720e84e78ce6629148cb146dc2f37f994f020b2a": 3900000,
		"cdbd5411a79054c9cfb3d79d4ef375b8f247aef337b2182ee7896c112dc40499": 3950000,
		"c1d74ecc3a34ea5305da6a1010ea06dfbed2beffe4128e2fe6dc658d89e521f5": 4050000,
		"c205b0243fa9be49ea66facbb7444a2f9f4d4ee1c3c2fa754d1258c7e2d154cc": 4100000,
		"ced51ef249a5bced2863f202677dba13aed63fe6c0e31039f6e80eb55c438fd5": 4150000,
		"30cabe5cb1fa5a379ea80bb1d8e0a3d68ef3697d2196a8d30fee4764ad81cef3": 4200000,
		"742d06bf1f169ee83896a63115ace64d8e9c20d209ec7791cb20c5b1df0d2bed": 4250000,
		"7924d6888a0b99693a1ac230382c6f28778ceea6a4559e34dbbd638f314f8895": 4300000,
		"735fa6045f4a92c57113f3e21d9ff5353aa628ce1d16cad4791fc9ec1b6320b0": 4350000,
		"11ebaff5d7033bcf2621437644f23fe873038aec6ecf6046654ad1a304d766c9": 4400000,
		"ff1d068bc0ca3d8e7109e04e31d87e085cc9f43ef83b6db03c1db26a822f22eb": 4450000,
		"043b8c284000bf32e349f35d926eefe74ffd369b56cb8025bc86db76363b3203": 4500000,
		"221f34a3beafd9008512544928592c3ac1ab4681cda731b8362048914c242a4f": 4550000,
		"7feafbb633e45d9ea45ac6d6be18916bd43d0eef923cb405b001a21ecc7fe19d": 4600000,
		"5ae4714133f4564b2a32e88428f5cba1f9b97e105915baae96656665ddb76978": 4650000,
		"b0d895c56f7064f8d14eda03faf19ac665c85e406a8e0e886add9a34cfb6fa05": 4700000,
		"5f1df07ff233b4173cf4042e994281f3dc5a6edf0739483605d3109ee085a8b5": 4750000,
		"3c5ad974d83eacd34a765eb4cf8ea37a4b35988018e108428b94d619ffacb528": 4800000,
		"0e72e3a219f3642169877597ef95fca20d9416d867894ed0704d566da2d8d11f": 4850000,
		"6c17a4222990959ead2b538e78750a06b81f68752a92d6e39721c753d36bc40e": 4900000,
		"23ac4ba07e31d6b8d40ae91ed99a268265c18a4e3eede40475170e83b51a5df2": 4950000,
	}

	if val, ok := amounts[key]; ok {
		return val
	}

	return 10000
}

func GetTenantAmount(key string) int {
	if len(key) != 64 {
		return 3
	}

	amounts := map[string]int{
		"031136bfef6e6a06b587b773352c3f958179520a1eb987dff409fe52028df4b9": 4,
		"77a628d706d8b21f12a152cd598fe342882d74eaaa61ce221875f446a2b90474": 5,
		"1078219a308c7ea51326679b7296ea52b014af7965f03a45b5ca8201f06c56e5": 6,
		"86783309bd5f96f6440e69b88f31170069c32d058f7635a440cbcc4c91deba0c": 7,
		"98f3af2d5f49e545e862d853ed99bf4b9e971cad1fbc1688144eb5f625b593c2": 8,
		"4e6af295e419231c7b4b96329da8f0b07073cf0bf4d7a801ac452ab0f5587c24": 9,
		"0c1d853ff6d8f4cc76678d430fbb838994481af1883258b36e0aaa356fa5a860": 10,
		"5750f4e9e95846768c39415965220a18b60377460314087bdf849fa15bd567fe": 11,
		"39b4213ce6f44fd59fdd0d5a8b0089265ad898c7449f18b666bc5dc1e5744e68": 12,
		"bcf03e87613b73bb4b5e8ce624a9ef7299c2db94592cff6689d52d1cbcf6220b": 13,
		"c14f2842ca8e1d30d78064a2db9bb796a4a8d467f5f3eef6cfffc5e4ca4ee33f": 14,
		"45de39cdd40d94e94405a7994b37c5ac7e2216a6db8958e661834c3de4970228": 15,
		"c97f474acfb799c90a8b90c03abf484f2661c4c30db35f87f4f7adebc9fcb892": 20,
		"e675e829bbbe6eaccec7ea51d8a7493a386841124e3724abebbc1a042fda01e3": 25,
		"548b1d3750f6e60476a3db1bffbbe17045552c753a422ddb5ef2d3efec86faae": 30,
		"dbba7796c018bbd572c1e55ad5beebc6a83a97d38fa6e4f40fae7ebf2558e966": 35,
		"3d94bddd82aa8e85b8f88e754d0117170d7b5cc61813122bd58c700d8a090e2d": 40,
		"31fed5ce5cbe6e2881b9923df15e90d57170990ae39a759f9b17eb6100664c66": 45,
		"6320379b4ef356def8f29ebe477e0582b841621aca1666b77b4392077ae30f5a": 50,
		"29bf53f6c6329a21b53e628162cfda2e251f92c010d807dd9aa6b1e0d6e34ccc": 55,
		"64a9941549f54a65d0d5481af68e122ed265fbc85b50fb6a0f99761a46e6b226": 60,
		"046d2d4565323e4dc55a5b3b5146bd911d0fe0260a10456bed623ef396132684": 65,
		"4db5bc20ad6680338f5d0ab9e2de4510a38a6984d8791abba352f1d3d7dd7895": 70,
		"a0ca645a3d111554283e3b8254966d51a0a3b196894f93e4d76597169d2f5d22": 75,
		"a83e7041f919074e567c54cdd37ffbc7075aaebb1d80cd6e19d9094defc6a4a3": 80,
		"2beb85aad72981ffee1113011ee63bb2f1fb4669ab84fdda3132491a3791a181": 85,
		"4eec50f7b17df1e6a3841763c893cd279caae19de5383f2b414b96bd27cb2593": 90,
		"14b702cc15c74ce1bde54cebd6ec3aeb59c010457a59aec1c6da7e9d143a9b92": 95,
		"52c23330f2cdabd89baf1774be96607ac038a6b276352ebad47abb316970fb7b": 100,
		"c410257934910529e203d57593c461dbf8e0990c6535cd95e4fb054c5a9c174c": 150,
		"5ae94d483196be5ce64b53bd08e2500fa909eaa927e50a421f45a4dcb55bccb3": 200,
		"1d6d050ff2e8b8d9c1dd8e4a5da036b3d6594e8158467d9563d098eded7198cd": 250,
		"e0e0e7a3d52bc9996d3a039e2d2550808bb7d37eecb7914a8cc0d6fc7b6dc847": 300,
		"742c4fbc1b1de71cb07342af0a3cc2d4752a098c26744037c8dae4caab5e77a8": 350,
		"e9d65fc770ca3dd7ea4bcd3ef6a88c633032215b274cab9613b7f9c91d26ec2b": 400,
		"bdd45a343949965160a3d6861cdc8c65357a9b59b9cb7b14c5d5e662bac79efb": 450,
		"ff94240462a072ee7383d22c89051b055d6d86efd4da0502735f0e6466ccb403": 500,
		"c562533763979a14f52dc35158c99695fd8414be40474938cfdad801c2d0c6e6": 550,
		"1033e0ac33c13976b0c7f33302d1ee90a7f0be22adf4274566e4de7ce4219a2b": 600,
		"72338afef546c75ecf6ea5f2360edaac40fd3976a084fc1ab8d7f5a30e01145f": 650,
		"fe7afe8113fb59ba135dcabac325f2727ed81a7a18be032017bce4f3ed9dd4cd": 700,
		"b2ef71ced8b0194b151c52572eb44a961eb02f2cbeca9f5155dda81bfbe1c81a": 750,
		"4cfd713c95832cec6fc535681f44619348d7e8ebf5887ed18b02b0f3d3fe4990": 800,
		"204b190f51dce07ab8acfa0500f2d412e214e0ca7a830c96b018fdc575dfecac": 850,
		"7f5b8de46be04753736a7da959d56b1efc6e2150e4b40d8b52f668100a6a518d": 900,
		"83e6109985e8546c47e6755f562fc9192382682460a1a91df63fbac8168673a9": 950,
		"68366c27fe1dcec1723d3225fdae799a74f3bf4e3a6fb19f7e3c6e72737d3bfd": 1000,
		"affbf7baf4f8ccb31205ab13f838d02f18756d2b1e934092722f5ccb9aa6fb9d": 1500,
		"0b3d54caba896344bc2aff8065d4ed8ffe680c1b213be6df035c9de2bfc6cd02": 2000,
		"0fb1d00c6fee3bb3004d276ff600b4d8b6ffa2cc42e281a2d36760e28959d44f": 2500,
		"24639aadabe0e06a9d727e7fa284db2ba920aa26498b1cb640af4b03f4f5b701": 3000,
		"dbc1a4eac7cda6aa07e1b052064c6e704dfff356a208066d0911d30fd7f590af": 3500,
		"b6ecee1e2eb070422ba993722b258dc57597a03ed2d10df33c5a7cdd2634719b": 4000,
		"5564cbc612d1ac95fce73b0a0344137fb111b573faa4733a30457c280f1e437f": 4500,
		"a1c64aeeeed92f65747fb4182932a95754dde4adc782f496e42765cab2a402e7": 5000,
		"8329071eb6fd214954dc31cf478c57d26aea6b0d5f4c3d982a9b7ba197b59161": 5500,
		"e7109e615d8a8351000f91fa7abcbaa6e64082d0a48aee4c2d1041de03cac046": 6000,
		"bdb113e176d7553126861f2fa549eea82f90fc34be19fc158ce93eeb4d5e9980": 6500,
		"b6504da9a1767f8b14bb10d12beebbe11edf5703732ba18a631d96352787330b": 7000,
		"637da227121e8ab03027c906e0922f1851777602988d69a87928ed8d47b36580": 7500,
		"5b87976037875ca94d1ac3da44adb2ba8ba4c66a449e54562bea001fd9147d7c": 8000,
		"6a316cafa1e8e1969fbf605e04a04152d10050d4cd48c381f49a82a4c9717106": 8500,
		"cecc820727e17420e01aadcc7e4e4ec3f11ddd606c14e3895105805f86765a09": 9000,
		"81f711f82858287636f7e1b8772d39cb6e8933af91c0147181741141a5fe0703": 9500,
		"55df5be4d7922fcfd563e4ff9326a3408f3c2b136e26245ece8c2f68d2860ffc": 10000,
	}

	if val, ok := amounts[key]; ok {
		return val
	}

	return 3
}

func GetRuntimeLocationAmount(key string) int {
	if len(key) != 64 {
		return 1
	}

	amounts := map[string]int{
		"652d8dc678c49182bf761aa32247e7d7419e74af2cfbf4d6362c3d17c3eee51b": 2,
		"9d6cdc8ac0308c5071f17a9ec79117fc0e676664e401bb6522ad7cfaec129317": 3,
		"dd8f9cd1a9aa8f8d131b7b31fda20c1cc428daf8093d21df7f85feaa184f1292": 4,
		"13540a27c3cde897ae1f39dc02109729a687dbdbc8d0d61e9480a5cc568bc61c": 5,
		"9eb5747a2e9f8d0016b78bfe3b82b562aba9088fdc9a15a15f31230106eef5e7": 6,
		"fecfdd7e32d19ee59d5cd653663d89dbd075cafd38f2eedc20aec2ad25677fba": 7,
		"1b44921e3324d281d6382231b56f6d7c4e943e09ff127768ff49952b75f465da": 8,
		"b8771e19c132de5af598d141de38808932ef237a28817e5f1f9db938d00f71df": 9,
		"302de271a6801fa822c3e69a41cf001ffb6b8712fa68e4e70051d3839f955ee2": 10,
		"9f2c1c4e9e10854aef05b2fe5e051385fafebddc6f95912a5764d1f2014a7317": 11,
		"6b7e397bba55e47b1f30839cff052f35587f1e4a7dcd78fa50a115511c2976f7": 12,
		"8752f458b5e3d427194203c60b18db47c2ac9d35c22b6cbdb849aba24b98b1ad": 13,
		"85228650a928a76fc1907603a28d2b92df230051e7c468af4baa45d3276005ea": 14,
		"6e11755b30406465978f1f264d916c90afdd55b037f5db0ae759dd73c327d2c8": 15,
		"68419b4d5ae469406b4e92454f54ee75c5edd4eaf8709168268986b6dc357904": 20,
		"e8e196bb73aec9f738e2c1e42b334d20eccd2f775c9549dfce6385ebb86cecec": 25,
		"2e4254e2c03fc1d3ab264caac05ba81dba3fe717652d55c248d3c6494d9d1ce6": 30,
		"facb0969c2bfd1e185b251e8c4e932ba58298b28591eb51ff112e05e54bcd4ce": 35,
		"37552cc6f3058ef636554eabe62932e4a4ee71681fe27817f204a8a247025ca0": 40,
		"0bec3c740bd67a601bd07b99bc68818d9b233f87499505067cd1c815d7433fa0": 45,
		"d4c05d6adb27d83d0eacc5d8d08e4396a28c7b23b017ee3ce703d2d80e8eb0eb": 50,
		"6b7e5094c8946570d0179b3c8d98b241cbd5d9c8b75cb0545b1010811e1bed9b": 55,
		"ab0e1eace71869cabcbfe321e38c6b4d3e533879aca0a97825ade251f118088c": 60,
		"2cb7e600ba2f370d596b8d96f067497e1101df65245bc3ca1b9714f4eda0e735": 65,
		"0e6af407538de6a1f1bff6c5574f49b5d043bae1dfac843c9256450acbc0ac37": 70,
		"b093083d27e1b5b0652980872492e577481a3f71f058c887e5ea5112f9c6babd": 75,
		"79edfb382a40b0914748aa230653bfed08b840e11432c732b2b63ecb010eb004": 80,
		"f10c61baaedeaffc7306af3c09e7e364eba6c3235e5c4ef616baad1218618c85": 85,
		"025550c0e9078327a8f820f5823ea7196c78c9e84b69396dc4b01f68daf9e84c": 90,
		"13d63a60a8d00bd8c35b74d436b6702c8029dd21038e9ea71f16ff2a5485ac6c": 95,
		"9d189c03124e24077407dd595bfdf76bcef9f5c6839773f24dbc2714b944e0c1": 100,
		"8e1da00c40e450fbc17ab3a876ac17b90cb775b7fdcdc37eebf82e29d37c316e": 150,
		"446ab186bb568a74d33b5fc237351123283a58f66c2b77794c1e221f416cbb1c": 200,
		"7bef7ca0c44f28cd35c8cadfa4868dba1f0f7f0aa5393ca888bb829645681a8f": 250,
		"2dce0243d1012e6b723a3f952a712a313fadcdc21e333b86449d62f8f0004107": 300,
		"b876a05f45670a10716bcc09aea0b6799d44a12931321cb48698d3f54670994c": 350,
		"db423e649145fef87b0944ffba702f2e34f9bc4ed3b0001f2d25ce61977c98df": 400,
		"00205ec511448e7f88dd64ee5d7fad45de2224ab098cc3ccd1c7816da273c875": 450,
		"7705945e8906e4ca53f5dba3b26e1885848c040a5ac93aa42c881beaf54ecd06": 500,
		"987f136cadf16521919474d3d7c82870a9569a789a9ecf26261956658fdf33d7": 550,
		"217dcf1c8779815ac142e4a8f3e7b77d647ab3b1404b2dac44d6a5aecabf1d6a": 600,
		"46010e0ea8706a188d9bf58f5bb03126cfb4b427c66db8cbb152174b793f260b": 650,
		"f7512db24d064e388c1f3bea21c4e13995790b9ed394bbc91d601434a0db1f90": 700,
		"e6492029874dfbef3ad182cc6c8dbbc78e5789a3f5109d9f61ab50827e8163eb": 750,
		"01895531b661a96b0eec1daa8434d55d71c93ec6efa136600d6dcadddf816a6e": 800,
		"96b898aeaa29ac33e7dbed8813a597b2fbc51735c709006092bfb986aa504eeb": 850,
		"224ace34cf9451640d42938e4645d97a66d85a73354e7b6af61d51acc2415cfc": 900,
		"4c94beedf333241fe50f285f886a517ad0eb66b2fd85dfbd5aefcf99c4899239": 950,
		"6b56d6f7390ba34b616b154655f3dff0377345ac317c145303c40326efb3d6b6": 1000,
		"9e440b3547b8a676443644ff3a61f4272a26e6642b8174e579d48cc5f5890827": 1500,
		"512134ca2e917c86dea50a68460568b125cc68848dc06586a39b3476d12cde40": 2000,
		"992a04f3c0cacb61309d7e0ae1e02e6dc9c0867f1486a050c1745114ec073dfe": 2500,
		"3753dce6545a0e2aaf79543a17ecda4c1e3cdba8ed750511e694c85a013b9fc8": 3000,
		"7a65e9a2b5f0970ebaba42ec2a341c8feadc1bace88fe3f54155d309c910c9dd": 3500,
		"3e86fbbac6927d9f1881f2eb0349f264de43abf0e1faf8519a2962edaac78141": 4000,
		"cbca0ef29ac7b4af79a32d4730d49992178798ffe43118729ce151498739f3c7": 4500,
		"fc797eee6f2da9faa60ed3dd4856d47c2f653c7d720a1623dd5a40d9ea240b48": 5000,
		"eb09e93477261743ff060d7ad3c70bb77193c03ae8aff30477dead1cfcd4edf0": 5500,
		"3b7fa1c595a577bad1c74f904908ee8353c04722905537bb0385003710e280db": 6000,
		"c7f07adb61a50f9a377cf1a9795f70a1ef65696cab692825829f36f12155ba85": 6500,
		"a10795edfb49d20bb44664911af0dba9055e86f4904f526d3859adc57a04a051": 7000,
		"12713d132c374ecae44b5b707a16e528d644b6a87874b4358dce0d6f762ed162": 7500,
		"348f7a1fbd3d863ad18f4a543cd797ed792335639d1ecc03a65b623e09244824": 8000,
		"7303ea699ab73f88cf7d8e15d2b733e57ad37c842ef5dc5101c4f5f46f828ed3": 8500,
		"37560f9e37c5080e62509e7fb585c3f1398b5bef9177157168b3d394e107e648": 9000,
		"dc5c0f81118c4728bb3dca0cd74c569645fe9cee291e66c8b9047c5383a9c708": 9500,
		"959c09790d39c1663d403efc7228d1eda2a5f74a8d4f3ea7ce11491898b1473f": 10000,
	}

	if val, ok := amounts[key]; ok {
		return val
	}

	return 1
}

func GetBrandingAvailable(key string) bool {
	if key == "f2a3b6d37929a8de75b753f68043f20aeca54b090eb6bb3c0eeedb6ddd10ae1b" {
		return true
	}

	return false
}

func GetAppRunsGrouping(key string) bool {
	if key == "1e1bf9b426033f9f15e8070e007f9414d11d7fdd6a07402a9290e1a0d7965f8f" {
		return true
	}

	return false
}

func GetOnpremKeys() map[string]string {
	// key: expiry
	// Format: DD-MM-YYYY
	return map[string]string{
		"3e7b9505bdd7d7180b037346f08642452453ea2ce361d99aa23a28c96c82de8b": "01-06-2024",
		"801614730846f4fc089813a24da97b3b1716dd868e370736bab0e18e3ba658b3": "01-07-2024",
		"bc5cf7474ecb20d48853627ed65fcf64755416ee4e0a11ae870097e2d2f4c21a": "01-08-2024",
		"b09441f941897d379a839403a576add24ff85d6fb54c0413f88fd267bcafc458": "01-09-2024",
		"2e672cfa50c0fd9ad6d120bd6e030944fa6e4795fb6f7386fb5381c606f505a4": "01-10-2024",
		"961dde1b65af2f2b24caaf3b81a9c19dedf33008f8428c469028847e9c507a25": "01-11-2024",
		"142694086a99586bba98502e7605a5db8534ece67ab6f85213d7c49745b98e00": "01-12-2024",
		"6894490e4123e6eb1395fba03ace07cb47140a39ca4ef0f9247d4d9d694386ba": "01-01-2025",
		"06584d636f412001e84e7e4162ebcfd143186b090311138cb5c3a36c55ead035": "01-02-2025",
		"a7e16348a208e53f84923103d1511f35d58f6ffcec9f3e88ea352ed90fe8fd30": "01-03-2025",
		"43d4d81a1e8f3acd70004f135de2a6f8a356fb7b15ba07bfcd80d1b08364fde8": "01-04-2025",
		"092495449ab9b092910bfccd7fa71454f23eb9db4948c6b05cf6baa9a422bebe": "01-05-2025",
		"5d6a17d5bba2d165cc3b0e30546d48b1e00f1941d04a426f65dff7455202fd7b": "01-06-2025",
		"c6501b4041c38945ae9d43ca2384822b3535b7c2338a4c2361cc70c1d3a54f94": "01-07-2025",
		"68848b73dd6139a70aa0fdc08976f5401fd58b61dc7ff585fd21e1696b709bba": "01-08-2025",
		"0bc73027c1730c696787e1855d41f9f0c519a9256c9cca64104ce32fb9cc2aec": "01-09-2025",
		"03248fb8b769cae73e9017f119d6f765a265cbba28d84be4fdc85c354c9c58fb": "01-10-2025",
		"c926dda36435c5a0d2d035cf0232889af8b25ca5c139760074d36d6cd0da1395": "01-11-2025",
		"cc917c252e8545e48aed4600981c4cd52eb49d8659318b3ab73b10820815c022": "01-12-2025",
		"231a498b439447002c559eb9c832184d13355f3732d2b9933c09a0399e03f424": "01-01-2026",
		"1d6e61e5884fc5f1573651867c38b23cf45d3e9298125e47904cf549d3673b5c": "01-02-2026",
		"e56ab780af99686f1f871af48f0e15a2d0383533454bf9e32c1b119ea4ec7046": "01-03-2026",
		"62e465d2de43ee94de2f6f88b35849232dc9079681d878ef5d79b72ec27c89b1": "01-04-2026",
		"2ee370be9db9c488bd98e114ea468b4a6cff25c3058c221773db6b1141230d15": "01-05-2026",
		"4c10a5edb0a70731145c3ceb92dbf1fb50cfa1e55715683e9a6990bdcda0caa7": "01-06-2026",
		"4f4521dbc1a1611a4e2d8d1380c91ac2c761091bad246ffa647ddc5f3302f4ad": "01-07-2026",
		"ed4ee2bccc0645febff32477b6aa8d8660611869082163c14281e9e2f959c955": "01-08-2026",
		"c6babe990d8d7784fd8b6ea3c049847e57e52d9ad2f2941af9e0bb626914de64": "01-09-2026",
		"59d02d3ecb38795bce88e558d69bb7b54e7280d4b859c0366fc111af51713d35": "01-10-2026",
		"53c4dd93924b6a525e3e245f1efe1c51d2e9523dc7bc93774b4cc271524b61f4": "01-11-2026",
		"defaaab6db5a198fbbd0a5a147f327c95585892fae46ade91e6b33862a0793cb": "01-12-2026",
		"6d14d869a4bd42b93240fd78b55851854224075aef4725c49667ad58abcb03e9": "01-01-2027",
		"5fb73cbf1efd8cf0633e3782c47d51a572d8dee367d61484daeaf0b47379e393": "01-02-2027",
		"a88ec0eb2ffb07ec70388ccb43a2b9d341f48dbcbfeb3d3d361c68c3e985c943": "01-03-2027",
		"52419fe81454ade8540b483ca7ae72ef3ead8ee338389a04ffe5e0135608a53c": "01-04-2027",
		"016f461195e8bf0964d6a9d9fcf18fbaa3a2e250ef20bab3ad2abc45b7fb7d8d": "01-05-2027",
		"86d9da2b17a3ed441e477ab482ce116f74e0969f42a5c318ce9836de0c42db56": "01-06-2027",
		"4137629114c2e1951e17d0fb51e35cc8035f8c11f7f9c365372a2076290238cb": "01-07-2027",
		"0544331096c2a9a75054b9f8a82b48d5b176b35efb96f89436cc48e4f30c6522": "01-08-2027",
		"7a7a6657196d8d2cfd72c12f904f90ddeaab0de51c510b706924e8635107aae1": "01-09-2027",
		"70c6cc251eccf90ab416fc1970292621057626ea12c19509405d2e29c6c66840": "01-10-2027",
		"f82a413f46875e2160506d062c4762132f51a5748130ef5a08a6461ebdb4dec9": "01-11-2027",
		"c00c0a6e7175dae5a1ab5caf3adf7a1d53072eceaff10ed76dfed842553dee38": "01-12-2027",
		"ef99adb66a14f1d4aee5f50ce94dfa414440d92cab2902197010bccde79adebe": "01-01-2028",
		"a89f1f85b2c57db7d375b6ffc68a8d419d1c0c73849a832f1685836c2358c57c": "01-02-2028",
		"608ab075a6699f56d66b82e5b85559cf2de73647eed78bef166c37c84bffb6aa": "01-03-2028",
		"88adfcd6197f6007c34cca8e3f1ae40fa8c1f50e049936beb57afa49faa8c00f": "01-04-2028",
		"b4ec20af4fbfabb416dbe029a372c54c1ea2b94d69be2a1e82e4e857b39c39a5": "01-05-2028",
		"e74e954cc6a9ce63c1f395d3997145980e193cb26db1928b764436f53a6d6708": "01-06-2028",
		"65dc8c6a90c7a974e6013ad74737fc5b2b5776a2cd93fc215d8e69b4a463cfd6": "01-07-2028",
		"3836caf344eedfe56c338d8225ffc75a786759a68bd3bfce98df2c03ecb5ecdb": "01-08-2028",
		"89a2b3f8934729f5c6652be23963662b14fac2eae9523872a9bc06df515a6c67": "01-09-2028",
		"2951242f23807bd9b9898a2c659db802122bc04c3793ac09c7beb5129fb8c38a": "01-10-2028",
		"08a89495a01aa4de9919ffb06302d752919b37e5346c3e412865474ca9d940cf": "01-11-2028",
		"17b63c14ebfe3dba76c3f771b3d9d0a35c238fd5af736955987650020458e9e7": "01-12-2028",
		"9a87093f4f8c93dd5b4bd1f2328ad60bb2033b47968b250b77c234a4f7802810": "01-01-2029",
		"de95a31ffd1a04012fb60b747a2ae2f275195c2ef8c54c74ebab6be8e86da09c": "01-02-2029",
		"c3e15a3ae70b18b9530bdbc564d9851d52437c0b5f3c24304ebe07b320e436ef": "01-03-2029",
		"400baddfa26c2031b689f8c8ed97396ece7c57e193bb9aac58f1a1ce1fa2b0a9": "01-04-2029",
		"bddeecd2862013341b7f16b86ce4712c4a2d1e635798b5de862d565d9a99eef9": "01-05-2029",
		"bc7b310f224ad64d8c46e4dd1b8a4b406a095ab72b12b5cf0e2c0e2041b3c277": "01-06-2029",
		"86d1024793821a1a64af8acd9dd7797fbc30ac61f0e2a4bc83231a1d3042cbac": "01-07-2029",
		"52b910202a019080326bcee41c891d750ff230c4021075e7f4426c5ae5171baa": "01-08-2029",
		"7890c20a1d23feedfa62714a1d4c120723722f0f70dd6a3a78d68a20a86d9321": "01-09-2029",
		"d2c5d97624f454de4886defc3401fe60a40bf389936e34dcfc2240569a6b25cf": "01-10-2029",
		"ff1885fc58a3c43e44705c1bc8b5f685926e78c5b0b993edfaa38f05a783ea13": "01-11-2029",
		"2344bc8abf96faf946794eba98883b2e959ecf2db55d16ba23b578e52b3e74cc": "01-12-2029",
		"7d5cf660e30f935a8186c2e376a9cf77b84000116f0d12d38090a74bc78b955a": "01-01-2030",
		"a94d6166cf55e10d529a581aee36dfff32b38d9721478782e1d455d14d627559": "01-02-2030",
		"f7401d6ebe32ed058ee7f7599917438a75a6898277d831b20a7ee0beaaafec91": "01-03-2030",
		"bafe4db8573efbb69fde929c5bbb1e325f2ecc23c56d49f1bc578ec353eeec4e": "01-04-2030",
		"ebb735f9ced6deb731c8d3193dde98fc0a2f664711ced9d71f5f082c48134205": "01-05-2030",
		"2e716f21a14196461accbf875653825a4d6d97b87e39af95ac0109ac36222893": "01-06-2030",
		"d76a0dd0df59e1910f9074f2d00352556e760062454c4ccda30c12a5830bd056": "01-07-2030",
		"11b83c6527fd363c44bf69e18a5b2b6783ca81527dead5d33bff8854e4eb9be1": "01-08-2030",
		"dee375732e34f93ef9e2773c66c15dba4a80794740a9b8aecf2707c3d30e2338": "01-09-2030",
		"52c446bcb0de33277b954a7d7c26cdc412af40200dbef2a4868f2adb3040aed7": "01-10-2030",
		"4d4c7350f416217ce86effc90f574175a3d80efe1d7ffdc1964b5ace2ef61a23": "01-11-2030",
		"1aa5bf2b8fed92f01af28cb49dd115973a387f37703630c27684a5738c81664f": "01-12-2030",
		"6f6044d8c0cb70e28d5b6ec37cd676121e1874533d88992c4499c05511c848cd": "01-01-2031",
		"9372eccaffd15995239a4812046824b10040f8047f56139c36678d755220722e": "01-02-2031",
		"63bcd7f211f30324140601b4bb282bc2ce1d8ffe9717f4e8b8ec955a6e27dc8e": "01-03-2031",
		"b06d69c3c404aa942953a5c1a8a83e7d96d8fb476ccc4ced54d05d66b1d7f611": "01-04-2031",
		"bcc44cbaa05c489742b5f0c1648d4e1143ec9fe887df5fa3861236a67a029126": "01-05-2031",
		"24eaf701c6876980eab5359b4a0f5443629d96fd641145f45c43f9bdf11da6e7": "01-06-2031",
		"0cfe44dfd856903da6362f6c714bc9edcabffcc4c9ec6b22093527fd8e02ecfd": "01-07-2031",
		"6824707cb75433090d9817ee805d64878f3658b0d6b952c6c9c5e73b80580765": "01-08-2031",
		"364387f9fae1b819871b6eaa68a2f11d458bf12e30d67ea9200f5a4c297ee788": "01-09-2031",
		"0e474a8cda961b4ff4d71cce77af5830fdba3b5cbb5bd07ef510652468d0e797": "01-10-2031",
		"640ef9f9221a84748ef9221eb46dc17623e967b77022926f385f05cd75abda89": "01-11-2031",
		"288071386be2192afdb4ac5c310ca990e37d6c227af44115aa4baf1ce77e66e4": "01-12-2031",
		"b1b087bb2e0158b21afa701a6be58b4102e467c1a8fbb11b73488a72019723d4": "01-01-2032",
		"f6574f8f5835db86d5b1fe8d7d7aa8c92c28826419c68d8feb295aa14368b3e4": "01-02-2032",
		"b2b9c0734c4865a40b3e37619c3d8ad4922967c288ed838b0a912e82db082192": "01-03-2032",
		"c02e859e1e63f2b12392aeaed33e93db73d3b2bae0be2a31e939ce802788c299": "01-04-2032",
		"311ad35a7250edb06933f09d96656dd1039344d515f678e9f4229fb526dea23e": "01-05-2032",
		"9f30164ff1d4c6cde4655bc9bc8d5c85357eb8a8320cf00a758f666685ddd3ca": "01-06-2032",
		"5195ec1871e9b8fe3abd36fd7bc2c045edda6c96d7782ce3b09cbfff1da9cc1c": "01-07-2032",
		"852022e6438941cddd3e18b835d092182f2c81ad2a34bb5958d2348fafbfd153": "01-08-2032",
		"5280952f43b57f2fb66802f2fddf3342dddb59b757778213262494fb1d6304c9": "01-09-2032",
		"127f4c0ebefe0e9f4e6853775256a19ac5e6121d587908247611c1aeab0f0284": "01-10-2032",
		"abcf2f55ec2be8d9469b659f100d575d85399fc75aed497155772581c4b9a944": "01-11-2032",
		"a37d5eae1a2faadbfc459956fd962e4b155af294c4bdd0d4dd4c02112d6e41fe": "01-12-2032",
		"d5502b158cc8041fda0fdecb593c38674f539c2bc291feed43a9feb8a0cef590": "01-01-2033",
		"8401fc10ef8ced49960c556e1014ed48219ddbfb3b7d6c7846e563725be01b3b": "01-02-2033",
		"e12b35c2102f53a0fff0ba15cc7ee88a6863a0b7b7f78d605c15735a72894a40": "01-03-2033",
		"eed9e8a4d97cc7d9a58b0bd8ad7972772d4c83b3bd084255ae8407e518dc420a": "01-04-2033",
		"5f57deca3807adc1651645d9ae74c56fb37a196218a215e609e93ed7a8faef4b": "01-05-2033",
		"20071934b973f84483d9963fa27a5dea879da929dddd405a95e4a2d21833b613": "01-06-2033",
		"09d44f5f3a1839482461a95f658ed73314d536269914ce060eb0dcbdf2ff863a": "01-07-2033",
		"6ec019c865c97a4067536bfcc13a4be48175e29bb1db958416a12140be3f3563": "01-08-2033",
		"f32a7353c300caeedcefa04ff9fe50ab07d8830fec5ed97b85264791ec870969": "01-09-2033",
		"c928dc4c9b4fe0d6154fc7dcba5cfba78fe2e0c8c6dd57d39d0fc186b4cea9b5": "01-10-2033",
		"5f0fe25c01b2d377d1a99c16d55a14d31763987609ff473060ba557810ada73a": "01-11-2033",
		"29860583ec8fb8607fe2a94f8b72c604cac0d554d2bc5a62adafb9bb4a532198": "01-12-2033",
		"108497b917f27072368a824fe8e194d04e23076d3d8ada7942e3248f01be57f5": "01-01-2034",
		"aaff78bf08f52c304565c0f70f9dde376ef643ea5009a5ef8202cd5c0cdafbb3": "01-02-2034",
		"6580e3b6a4ed4ce027afac99f530a18326ce07df69efe577ae4c3e68c9b76c45": "01-03-2034",
		"c1bfa0b585152c057dd783893b7ffa85e2e243a05f3fca38066247cd559302f7": "01-04-2034",
		"4b19112ecd89c401f31faa0b858c6497c0e736b132420a331e1679763056f328": "01-05-2034",
		"87583702e687529f7889e43b97b0be3054fcf056b6a6a03fe4ba5ba5996056c8": "01-06-2034",
		"2d3115fb2deb64c8f282ad1b5d71cf047c388c65c7ebc90bd40bffffe1f925e0": "01-07-2034",
		"55e161148fcb554cc733aee1f09f73401a57a2be1f25eeaea4508375370557f3": "01-08-2034",
		"cbe30142771bf81d3290ef89c9c6e6e912caac19237fa0ecd15f79bc5b507289": "01-09-2034",
		"2b22940f021544afbd01d7e73c344cb9ca1d3923794091daa51c0f85f0ee9a82": "01-10-2034",
		"709cc0d0f747f8eee93e14670ea38e30babc0329e94acf637e7f8ccd419f01f8": "01-11-2034",
		"8f368c5bd19313f11a441c5b9d05afc75a86f3f8bbf86c810b378f4ea725e924": "01-12-2034",
		"d932fac4daf5524551c5b6a80a6fb66b14bc344a59b23025effe3af393cee5d2": "01-01-2035",
		"57469b1e68c01626e78ffa305e961b3e855b0663eb9b3b2ac51b901211bd458d": "01-02-2035",
		"e6e4ba40338178a4697df2a96301c76d228a87413a102dff3d5b8b76b131a75e": "01-03-2035",
		"3652556f8567e461c750412539ad2e11a9897502439a80b2c917bbcbd176b055": "01-04-2035",
		"a26809729a35945a6cd0dff7efaf2e16758b353d2cc5ef1e07d8e5fdc5ae20a5": "01-05-2035",
		"ca0e253b3381b2f6cd26527ff964a0c4c24799165930d03d2a90de15f11f9597": "01-06-2035",
		"729a6baa08897637353a9e280616d285e5629ddd04b5c05544ac3633c32ea9e9": "01-07-2035",
		"ed21e7890fc0c7fa3fc670608360805a68d1f73562909738eaa4f89c89ec21cd": "01-08-2035",
		"2e9ebd6a4c0788678d71c361452cc0cb8132da72fd8bf3648371c95183e5611f": "01-09-2035",
		"031bc909528cce6229c1fa4688e0adde02f9258d922fd6716fa80e916e8e8491": "01-10-2035",
		"10136a92f4d5eee67ac34d20af893bd2b102b0a2eb37527db2f1a9c8f4370514": "01-11-2035",
		"953e1984f199c5f0f280b4d6ae1bf87db23a284efed64e563508ea0f6da1da77": "01-12-2035",
		"851b591002dc082911771720341c78cb646a69872aaf8c7416038cce6a981f7e": "01-01-2036",
		"e9deb13378a636fd804afd9db011f7ffd8c4d8f4f6af59a1447ca0a5259aabf8": "01-02-2036",
		"f8adcc8347fb5567f40d45e9d2362199130f99e5e3a560eab8301c0490094b12": "01-03-2036",
		"a0ff260508a269d3074f7f98c4b7de085678d6c171f5eb65653c2358a24b174e": "01-04-2036",
		"b9aef72481eae655d18753b1d551cff65b0d682287646134a2497cc7f5a0d3e6": "01-05-2036",
		"8897c90a3f6e6d036da4b22e20ce74a9737e89cc61abbc4d0d7e3c5d6655b14a": "01-06-2036",
		"0c9ed8c7c45d29f3a18810cff9373507047cf1913b2a411837442f1e9ceb4e90": "01-07-2036",
		"edd851a8cf6e2e88c70e691dcae9b0f85bade775d006e089d7b6a72722c8b4d3": "01-08-2036",
		"17dbb8879240ecbf56e5035779ff1ae871ca6ade58f14daacd903a916208ce06": "01-09-2036",
		"85fd47449a028d1159d973992a10ddc9f9e2b3f0011b5fece23792741ef5dd2c": "01-10-2036",
		"8d992c4d84aa46d40c17d07a593a9ff9da543fbd1020fa9ceb5979aa537f889d": "01-11-2036",
		"230c9b3be9a80ce130763a7892e991a9c59839d594cb74aa71e8e3128c4281ec": "01-12-2036",
		"268f8dcc447860d482f6aa52bd3e7eba10047f5ce1d83968975fe242ecbda79a": "01-01-2037",
		"9454050ba831916b8ec3f8f289afe76d359e8b29b1756efd6345aeeaa1cbd042": "01-02-2037",
		"595e38cb78b0be00bbb87af344038518354f8db2334ec986e8eeaf03451c98aa": "01-03-2037",
		"daadfa4b90acb4fa57c1001e8a7e058df3cab02da1a7145848ca814b5ad22fbf": "01-04-2037",
		"f4b845b45f73d0216eba7f91890a5692673d3eecd4847478ecb6ffc004bc93f8": "01-05-2037",
		"38fc80639ececeb3de87a357b4b618a8bd3a6bbf3990885ede84aa35eba2a36a": "01-06-2037",
		"d0b97efbd351c60f11b3b36946e9d2694a1afced3acc319217962c51dbddc4cb": "01-07-2037",
		"f48476e6e6092be3259e10bc670f7db4b847a5c7e123bc9f2f827548904247bf": "01-08-2037",
		"72c9526714ec89e18400bba7cf65c6f1f92a532e0c03af28e780acaa5ddbf431": "01-09-2037",
		"1bffd37793639f0d1380d82884a2f8572255708b8cf242cb42404c7677cd2c45": "01-10-2037",
		"450a4752009e8dc5cbd731b9edb2a0e56e4d1af3c76c511167224200ad5bfb1f": "01-11-2037",
		"0ee53f0cef32608e713e7842b3d3b2a2f8a8ad233ca8b9ef15fdd10c8d4497cb": "01-12-2037",
		"97d542d564c35e651acccfea503c99bdcceb0fe056301a7f5b68895f7309d472": "01-01-2038",
		"59903d3c136ebd2e4adce6b0fe2c28189ccf6e44926032c6bfec45da9e8dec00": "01-02-2038",
		"dd35d4b977807a79bf75c410135d6dbade0ac39eb363dbe4be402418ee3813a1": "01-03-2038",
		"e37dc37034e12a3990b8a1308eb230a2d171c6f6f8a460e99358bc61791f3ad7": "01-04-2038",
		"f254774bd72163a7cd94ff936af0db081d04fd6d3a953798d84a2503d98d0fbd": "01-05-2038",
		"ed3d91972b08db99ef0cd425073f0873afaa40280484c534b452b0a0eb93b6bf": "01-06-2038",
		"8ecd4bd707472632925edee25bbd2a1f275572446e42579ff6cd20faf1e13fae": "01-07-2038",
		"5614648730f90125247057e1ab47833169f113bfcfd646a5e6fbb634fbe12c0a": "01-08-2038",
		"d214171f348318432daf941454003f25e37f78e50edc72fe4f3655f88beb8669": "01-09-2038",
		"d103fb92f8af594f4a005b3c8abda8bdb2f027fd41864e1b72cf32d3faa137b6": "01-10-2038",
		"e92ed82848926e5d7e4a3f53e3c762823744f3a0ecb47fcc65e1d52035347d2f": "01-11-2038",
		"771ecb36747149e02b3fa6e64a2fdc9d9221df8a9ee523f26352626bd6f99437": "01-12-2038",
		"7cee008fbb10515c305adafbc2f99798f848425ffa17ffa06cf608f688c43c54": "01-01-2039",
		"cdc0d8f1846521aa44c7698f8d664ba562c2744566919bb7c11b06e8fe2e2e4a": "01-02-2039",
		"3a3b81a6612bf153dfc1958dac5b2df68fb8c6667bc1bf31e46b8c924b2c7c5d": "01-03-2039",
		"a0c5a6b9302f4650945ee3d916ce94a6dfdd56d3f5600e4bd20c6ffdd7040fec": "01-04-2039",
		"398711da1c3d8e3a779d81c109fedde71a6082bb479502a536228afaa1220f74": "01-05-2039",
		"06354d08891e8e38e662926938559a54a89c356e6c5f4ca86edf2be6ce8b4bdd": "01-06-2039",
		"ea20c1378d6190b6470d3cb4a75dc2dbbda392c5e66e2143a49d2853769b9a19": "01-07-2039",
		"1c37e4889df9067d7b52a323546382ec6e7a1f93ca7ac23e025972ebd644d5fe": "01-08-2039",
		"2bf3eac1f914958557e64294e8723eb22262c3a2d6d820937dc59fad6341665a": "01-09-2039",
		"1aae1fa288091051ccd335e85640a5934a6ab37ae32d41c624209cac58c8eb36": "01-10-2039",
		"0a09ded3f9b6b64fc252e187e759f126daee2e0726add90dadb2d15e8b07a32c": "01-11-2039",
		"d95e4ea980951ecbd29ad459491078e1d06dd8e150375a6f61792c5d375eab41": "01-12-2039",
		"7bd3b565066a0e15828fe45e01f44625b7eeea69a810d01b1c7f38963cc9dc0a": "01-01-2040",
		"fbe58fa4d2fbe4a1e4fe857ad8dd8b4d956af31f89cf8b4fa14a920663a4f8d3": "01-02-2040",
		"acfbef5e4fd82c6f63f7e7e4fa9dbd57da3444d7a54d8429fba461d482d8b2ca": "01-03-2040",
		"bdbf6856e7aa1c1e8484da39a1477a32726d2d786dcccc62fdb7099f39162ff1": "01-04-2040",
		"86979a50176143a834d780c52e7a1be4712dfff356d94bca1a1de33619e3c6df": "01-05-2040",
		"dadc7e88b9738e0ca86f225ede13c869f8e14bc745c5c960319cfa4a599cd43d": "01-06-2040",
		"284729f10976e362baa17eef0ccb21fdcc4dc76ba11394bd89d3f2146e4d97ff": "01-07-2040",
		"c1fee6d0e49dd6efe585a7a6e22483d55cb00bc14426ce59d66632f2c47ec1ff": "01-08-2040",
		"d6de717cfb77532ecc94e4bd8c41d386dc414913e918ed33c08c2316106ca038": "01-09-2040",
		"bf99dfba60d74be636a492beec6376b4554f4b4144631b452816fb8aeff2da7d": "01-10-2040",
		"d5ef9a81a18b4976045d8d66be871f3a2ef1b6671af54e17a2af5ee9bdaf6979": "01-11-2040",
		"ef43f73cef2b93d59fc6d4e996a314c45b60c8b6be7b229d0780dccc4ad9d29e": "01-12-2040",
		"d701b9b1fb5db70f4bef33cd10af39687221c90b4f02926e9c99ba579be73b86": "01-01-2041",
		"b53caa6fdab909cd8ddf3ef5461a423119ec8b30736f18837ee64fbace1424d9": "01-02-2041",
		"e65b5ebb83fe401ceba62f04cd66309cdc1045e781a8ac626a8f20343df6baf0": "01-03-2041",
		"d167672ed11e0d5ea7dbb8b06c92711afd83abe38f1fb561777f0e96160351dc": "01-04-2041",
		"41b977820ecf38ed9f1eab5b0070fe9f84dcdb858b1d409a9e64a3f8cbfb96c9": "01-05-2041",
		"c4af2677447b15504606846a5332d8817048fa2d95299a7cdf3ade81b85fd503": "01-06-2041",
		"8b81c663ecb084d5cfe5af8f511dbafa77538153f58eb0ea3918ef3ddfdded48": "01-07-2041",
		"5a9e04e75514dbf5835e82585ac9da46c192e3b56e0d62e610791cae1d72d370": "01-08-2041",
		"c7eba27a7d64541461ac0eb675bd7a8594535c0a3fecdbd304e716e943dd7a73": "01-09-2041",
		"c865c8c7e0866c5ab8741957cd1e6660cb19e5bb64efb06fc306310a23dc0d4d": "01-10-2041",
		"d46c70e1a7639469ce8574bb48bc2827dfa1ed095440164b8b5844f154b72b15": "01-11-2041",
		"31677358df726e54029ef63737a7caa2e95d967b7600de8714be7d329ce42914": "01-12-2041",
		"396376fc84126871c7b1ffc6092d6c80b8920e204ea6bf3e95b40c6dfdc37646": "01-01-2042",
		"6ff83e339ff3dd8f6d286109c1ca1072ee6db852efb1aa4fbb95165918adf6b7": "01-02-2042",
		"8584af81a4e4284c0ea3febbd16a2068f489b5a12e38f00f90efaf8f1d79583a": "01-03-2042",
		"03d0304638013c237e69daf0fc8df1eeb690277100ee9c272495016c3410df02": "01-04-2042",
		"5e53f09322eefe3ce948d4ba25fbd6befef1e162daedde116d551dd3e3fbbfb0": "01-05-2042",
		"bbfdc2954c638efeb2b758ce8f41ced953b88d3edeb07c474974321a067c95ff": "01-06-2042",
		"fd30d84757dbdf9af38d3a52d77a75a58f25730670030ae6b055bc3026362c83": "01-07-2042",
		"d238b3b94b1c76e062d3281922103c7459c3683be4fe2db9b33ec3c30f0e89ba": "01-08-2042",
		"d14d0e7ec70e0c8e12e9beabe1fde5c989338125c16bb4052343944db49f5c25": "01-09-2042",
		"bef1163a1e1d1ba716c27cf7edd90e7daae0cf50269e0c1e22495c2b71fef689": "01-10-2042",
		"f1c2149049a3d4df423f75b851bd776e7bc3f9297a7aab10e208a46ddd244481": "01-11-2042",
		"be9e4fdda73539fa05f6900ebd4b1dac502ba1e09c3691652dd7734593b23900": "01-12-2042",
		"38ea3787f48004d639c4cb2b4f2dcd3c6d32bc8ebfdda5fe6800a26e219c0bc3": "01-01-2043",
		"35573051f53b1f4089325154585b1d9cc1e6a68009c81fda4c20a9475fb15459": "01-02-2043",
		"96df500b25d35b9beaa55f3a0ae130e2121897ea3a0ae761f9e9ebeb426af1b3": "01-03-2043",
		"b0c19d5789b7dd69c30e5665f583f6b4e5e43f4c3b16b2bf10661d19e0017e47": "01-04-2043",
		"bdd9fdf982f6bd53a93ef68f056364373a015bf7b8410d4df896298071f37392": "01-05-2043",
		"61704d430fee4914e8df3569cf87f8cef46fb2de7dfc2fe7a8888c74f3f0af23": "01-06-2043",
		"36e61575a1122a390ca36a9fe53b7c55102e82398700e8acac9cc7749a4a27a0": "01-07-2043",
		"900c9245f5a42bd57e0439a5c35d63950d8885916297a49b064af0d112ba9510": "01-08-2043",
		"7b4cd03dc4b8d77bdb5e63964cd3d7037182f44408b4807b3553598e721c1c78": "01-09-2043",
		"bf111021871a3c1ee7f4cbd130eccd1725e8211fb2d686c2278bef4d4ebdb637": "01-10-2043",
		"376de44528fe5647edea794fc57a32cc278574d0707fdb8fa2c2ebda8a23da39": "01-11-2043",
		"d67bda71463acf0abd7199c58de46f68258b5bc1eb83aa3a49716ee80769e9bd": "01-12-2043",
		"457894850724781f2d397102fe6d62edbef9d7537c179443e4cf15076386419d": "01-01-2044",
		"c74726d257ce642c6ffb312087c708ad084cb5972845825aa13176d5b09fb823": "01-02-2044",
		"7b4e8701c09e274f8a7abc7e5cb5d49ad3ba150cd1bf164505b86353e03e899b": "01-03-2044",
		"2e5b901da28f1df26ff5534ba97a0e8ef8648b28e05462cabca02e23f0066685": "01-04-2044",
		"c8d861dc643e2f81e276c79b05e0a94f9c3d8cce5e11e3b194805c2b49c3a6fd": "01-05-2044",
		"01a32208e1c73b9b76dbb69b0cc613f9b86b6d4a5c08b6a5e1675bb66e07ea61": "01-06-2044",
		"fb16c08ad0d008808ab8d6883e80761869c66efacac7f9a70d55db80d0fd8f07": "01-07-2044",
		"9ecbe8d7d83b8409c6d0bf272c3d30e823c81faf9e18fe27d492cdf291fce954": "01-08-2044",
		"ea14af98d08c56c5fe9f587fd8410f058ad766adb1c2dbd00bba1b4f71852d9d": "01-09-2044",
		"d1988c9ec4e5c352cc0e77df23edc691023bbe6ee3b1342428517d317cdd335b": "01-10-2044",
		"1c085c33863eddfe184d42bb91d4b660a95202b19ba2f61a9dfb26a6f3f12c68": "01-11-2044",
		"3d159db8822cb93c06fcf49aa621fc6c245189cba6c5713c785edcd18f89c03f": "01-12-2044",
		"dba8e2f58f2cc9b143c7ab9878c196f69f547ac82a14b502554cf60b98743b73": "01-01-2045",
		"4a23252cf09f1cfb32d451e1992fce4b7490794712b05bb451d98561615ed348": "01-02-2045",
		"fab3cd7633c2a50b8503fce22a0f6aa6b331b3fecdf2e7bbffa88a90e2ccf5e3": "01-03-2045",
		"d9d9839fc1e322476ef56650dda682223157a78987f5e06d07035e1de15a5b1b": "01-04-2045",
		"44689457d5095c0c7a1bb9b823bb8622cbeb8f12fdf9c80791077f5129956515": "01-05-2045",
		"9f3beda9441e2eac0cec03078762022684cedaae882ea2adcdaaec25713fb834": "01-06-2045",
		"fbf51d75e2877bb04bad0c7ca3cee0582d9fd9b07f5c4e5b06029d0ffa6097b1": "01-07-2045",
		"311910804fca06b03169b0c1bad3048e87bd8dbc1792373c431c40bac9cccc2b": "01-08-2045",
		"7e065168e14f14464bf00f41549806da8f57c2be34c5dec6b516d4b008147995": "01-09-2045",
		"c8cad2886e18830970f8ffbe072fe13f0793ef95032d582eec38be33c579bff8": "01-10-2045",
		"ca423c8229da0db761a7c6097f63dd8753f1546d521af932391915efff3051bd": "01-11-2045",
		"abbdc9e3a582e9e268f1790d4a5e1d7d7711c47f44ab94242768f176beae67ab": "01-12-2045",
		"218a3ef2062cb28bb10821383082a1ffc684f2fb83a8d4cb4cb60c9620ea7c6f": "01-01-2046",
		"862e0386f48aa0da174e851c841ceac52d68675f04e43dcf213eecda31b625a6": "01-02-2046",
		"ae280fb9e3e8b38d005c89902f756d0366aff99f0824229550864ef3029b287e": "01-03-2046",
		"2afe6e5e28793e11e8ee67d9c488d31782caeddf4f4053f25df81d0eb2552ad4": "01-04-2046",
		"fb1ca375de8943164715c6b82f46296e5113fe418a2005f1aea983fb5bf61aab": "01-05-2046",
		"6648e1b30cdc6e95089916fd04a2d3a7078362144674ef26adecce7c71c8ece5": "01-06-2046",
		"d58ee633fb39491814ed487e133c45d0fb3a3960fd3614e40c5e0a00c39bc736": "01-07-2046",
		"5ed4513b29a5bf4452b1fa63a7e3e2e489c912c3e5c6c2be3a5240a7821b0c74": "01-08-2046",
		"7d93f78c6d88808fcfaf13dbe94f83bd77fd1ef8e4fa8c54d2614cfe2f2c618b": "01-09-2046",
		"b75769063e667ce79e11af1206db73686e179c3d0ac183a4079a0ccf736c8ed5": "01-10-2046",
		"e64ebd9af805b7bb316b15036b42c89255df2e68e6925f181dd9d55afab91572": "01-11-2046",
		"3683f98cf45f5c25d16a057f2fd917751c61c8bcb03ac095bec1b6ec94de695e": "01-12-2046",
		"eae80195ec42f221c776f0da48b7cef6cdeef6fcc124df0a07009c7477daac6a": "01-01-2047",
		"7ce7dee1e1f2928d37de14662472d0fed3b02abb163a16507515c3c05d260412": "01-02-2047",
		"68b7bc73afa148cd55c75ff6a75202c291d3def3227edd78389e288606f184b8": "01-03-2047",
		"5a66f3461c38a401ce9dc4eeed12c6329477a31e785ac44d9c863cd29cb0523e": "01-04-2047",
		"f5333f401faf7483a5a7aa354c3bfcbe003b95ef67b065db106613ac09777692": "01-05-2047",
		"f8dbddc7021b3bca596f2b9aa86796eb3d400ebd4f922e5d451736988fa71a66": "01-06-2047",
		"8f7d2ba3bcf98e4a04b69ec4840b3dafd7e02e45c5d2a593320fcb64f1dff558": "01-07-2047",
		"774f4a65cdc1d0548deaf69623c97e8053975672640621d00ba77b416e5f5e9d": "01-08-2047",
		"976c1034f84e875351ec2ca16a285f27e0781a0917600fd7e18ac6fb58635276": "01-09-2047",
		"6bd70283ba9916efb79591f668d39b623407953b01422cca9a69c031604219ab": "01-10-2047",
		"a3341aedeb8c04235aadd2515d613799b78498779b147893f33826a9e570c0bc": "01-11-2047",
		"579a532f06ccd597923cafcc4e8e839fb30e9cd37da6dcda7eb2a5be7fd132f7": "01-12-2047",
		"9d30ee07914a1534a6ab484f11f232d5d68e0e5bd92cf735c255d9ed3ca60a57": "01-01-2048",
		"8378b10f56d9a11665e428f6085feb893431ca12ba03522cee0aca714b932e41": "01-02-2048",
		"0cc48dd3fe2041f8def037437a0add41eee9ee44e92d062e07d05d9284e20fc2": "01-03-2048",
		"f92a4163829182093a61b82a619f94fd569a1972e40956142d85701fcff3f0b9": "01-04-2048",
		"939a4a52922b74489b87457c563673c5f23f1730f72c1e8a45f6794cbcc42c25": "01-05-2048",
		"74143e0bf2744a528540e80a958283c5b27789948b1e209c1c65e4a9edacf1c8": "01-06-2048",
		"c816659d945ee25872d719ae46a04b801c807d9df844ef5104ac543bb5650071": "01-07-2048",
		"900f07b074aa55c5dae774fbfbf3dd0220e38e891519ab7655cbcbc5f76b05b5": "01-08-2048",
		"be2f36181f34eeeb6271432029a80eddf2986125d6089f60dcc11b5d4490afb9": "01-09-2048",
		"ec99db9aed1fe3a738deb6da74dabd28f72f3cb898aac8c27517dee93b025575": "01-10-2048",
		"7617367775b5f856fae016adf5ea0dfd59b7fb05e78caa84923efb2cd6bf5d80": "01-11-2048",
		"6966968c5ebca314cc2cf803c55871d9ed79a9b28175efd565035e0551341a5b": "01-12-2048",
		"93fd6627172b896c076448e2edc0920b12a2ed82faf4d7b86b3002ca73f02e9e": "01-01-2049",
		"d1f09e3f63f71ef5b346a73826fd9d1c1fa9590b1561bdaa27591ab59868980c": "01-02-2049",
		"178e4ff4dabd84e7d4d42c83cf2d8bbe263ebfed5ebebafb49088b21821b63d4": "01-03-2049",
		"f1cdfe8ef6bdd1ff35d27e4222c157b84fcf91d591b53a3947d8372359e1014b": "01-04-2049",
		"8065389cb2951465fa02170b58d2bf6a3544fe5d8a2b6a5741b260f6a98eb6de": "01-05-2049",
		"d5ac149a6edd9fd9e70f888ea41153863b2d70ee96438fe8cb10440dd740b8b5": "01-06-2049",
		"e927c96c0a80999c2acf17b19e2d25a6486fce31d25637394a047f279791cdbb": "01-07-2049",
		"87043f34b5f969162b5d65dd22bbe8b993a3f6439a797a60b61ec637164f8ec2": "01-08-2049",
		"48e4eb8030d2dcc9f1b874cce0db271a5e8003b3a8f6692689117469acaadd22": "01-09-2049",
		"8ae02e8e8a6bc94123cc0dbe129020c766b3220977d9673ee665d8114ee10dba": "01-10-2049",
		"c4845e7d3f0f47887f146b24d92ba4fbbc7d7d8b213277f5c7e4ef806f62015e": "01-11-2049",
		"474b3a77d343e3d9ef695ed27b823960a7b98978f6d6ea38ca97e9c1d3753447": "01-12-2049",
		"b63887aeb7cedc42bc066ffe46f4ac56891af03427faf34b44db73cef6c6fb9f": "01-01-2050",
		"db215d5c5a7d1357f159bb2ae53dffa90b45081e235227b879ee3677c68e5400": "01-02-2050",
		"7dcf51111dd61326b8595864e87d5b3309cfa59f33ada23eee8e8dd4a6ccbfe8": "01-03-2050",
		"40193df87e81df6e7ec7b03323632f952e9326d2cb4115d4db86d4292947ce46": "01-04-2050",
		"cf72db69a1243fdff765f9905698b722747e261cc9229ac09d3b748c3de73246": "01-05-2050",
		"7fdf1de1e50c9724208868f44864c1aba5f3a94a8345041ee6a6aa06cf3df5d3": "01-06-2050",
		"288b795198695662fd402d2cb71ed0da22f782edb140ef6a176fabbaae9ec53b": "01-07-2050",
		"8eeae4f345124d3da39c97b7b35178f5f25c6c0fb053a9e225824a588ae5c0cd": "01-08-2050",
		"984db6c2ec9d3fe6ffb9b6f5401d9af8a95259fcb2941ac6ada7c8ca99a3ad27": "01-09-2050",
		"51f938a95c105315e532b712e0cb7fc18976a85651d237176977a597aea23bcf": "01-10-2050",
		"6abefb5f94f59860b65ac56ca40d7864e1b4394f3964e2d230412559b2e675a5": "01-11-2050",
		"f09cde8b6491094aef80c3ca60c3491b5532531b8832b243b2f14cd4bdec0ffa": "01-12-2050",
		"4c6bb82b89c368f69bcac195e3f887d3797d98898b73126112fcb68cfdd22947": "01-01-2051",
		"7d9383d1e44b8d76f7f073f882241296e7ea09cbc1241077d45237585a99fba5": "01-02-2051",
		"e96a0c263efc811026967ce533b9e8c1a4366db51b4685cfa157c1f0276d690b": "01-03-2051",
		"6cdcccf28a49c3bbae00efc087b08f536768dee0dee75b45224ec25dd865f746": "01-04-2051",
		"53bcbfdab76ef877d0271d1e096e8d38076ea5cabd89cd6cd1deec61f3218121": "01-05-2051",
		"b134cb8aa910f158e1872959adadbfb5f3e9604777c9db89d733b67fc8e6a235": "01-06-2051",
		"c2093fb4396b2b735584f9b1e7c4294d7609fefa29224f3d0cc296f073def1bb": "01-07-2051",
		"f9297be697a0b9ecf26652a3b8b04ea887e80029b13aed0df5d41c04e3d3e5a7": "01-08-2051",
		"c810b3710e5c1adbc0970d553ce2efb352de8287b9845241cdf38c66a2f4131d": "01-09-2051",
		"5d549da247b15e077e2c068425c53391fa08bd3faf56518fb49af09875eb30db": "01-10-2051",
		"075de27b60fa3dc712142532b1dfff6b2fd24bd93d037f3ef88699be967adf88": "01-11-2051",
		"1cabb9343fd28e2896e893509f8608c059cfeb0b879bf584e2723fb1d17594dd": "01-12-2051",
		"149b2a2c5ff8b615da146049a3c7ca1ad8345d400a3ffcb33ede653a59228d47": "01-01-2052",
		"c6fdf898c6317c71c548d807a8a60e32010cec35ab1ddee5668048ed5b277785": "01-02-2052",
		"6d29c8e8b390748841325a24b0c857236a510c83473ea3a1df4e3ab0af90c64e": "01-03-2052",
		"d366aed4e6b26c3f4c65935c5e728c3acb2418de098cc1502c2f026744334445": "01-04-2052",
		"a051fc3bd9cf176732e852001026b92c852c10bc3d495a64f246595a01cb0de7": "01-05-2052",
		"fc7f7fc9b6bbedfa751ca3e7ed8d0e3ddce89eb2212bddc585625406857a58bb": "01-06-2052",
		"b80734cb59aa19a93ad44f9ed026e3100e43ac6a367e9bed1e4d437e3e537a33": "01-07-2052",
		"453952d4d924883d5e0659a88e25e8f12274897581c6a4dd50b2793febb336e5": "01-08-2052",
		"c07bcc13c681e6bb9ff5a4e00ca31122d423bfb36df2f2dd1562b1bea595ba85": "01-09-2052",
		"2039953e510b8059a9d217fd570568646810b5fbd6ee0aa8532f6a6a302c196d": "01-10-2052",
		"332ead0023770cc136de33cab8c449d419687665f54e97a39fed23946117c758": "01-11-2052",
		"6dd9dc2fadb2c94c7f7de862802f87b2d163f12f79957861064cd9d5ed42961d": "01-12-2052",
		"fa20ed14b7c8876367afbe1dd7cf5d16348206a3d3cd334dc808172eee104904": "01-01-2053",
		"f69de155779578caaf8546788a715f4b782813ee570fe2dd67912425f9b601ce": "01-02-2053",
		"f07441f93aa99f4a7b2f36c4414e4fb673bff709ae34a6a8a443534d3c8b768b": "01-03-2053",
		"82ac19c0ad01ab2f7fb759f358333042e14ca681a2962d3cf426e6b5cbf1f0cc": "01-04-2053",
		"bdc68784d4b64565e140a6fcfd5d201b19834945a750db5304a7a9f69ea5bf6a": "01-05-2053",
		"16666f274ba632a5743cb347e94031eeb3a1cb3de9dc9d4f7c886e4b4e5246f0": "01-06-2053",
		"eaa15094332769f4cd1db1938ad6bd2f62d2e170cbb0ba91d7a6d0b34f527292": "01-07-2053",
		"ea9a50f6bdda475c9c46de29b11fbc0f274632d070cb873fcdd572148cf2b13a": "01-08-2053",
		"3a69c5fa0d4bc854e59c66fb3c207b18f5273bb103e90ea26e73aea4cad84d33": "01-09-2053",
		"fea7b9e8471318115104feb644ccca2fc65d64c8084d7122d6d6c89c32deaeeb": "01-10-2053",
		"a8a83a8b12cd758b466396e74d02de89f8d36dcfa9729c8e68051b21a8ee9b79": "01-11-2053",
		"6523a43580aa7e1eaf0037f27cab13eacef891c9503765c3d06f88b684e55b62": "01-12-2053",
		"004d67fb02a90830d3fe35b42bdb9b6315044b3faba926e396581f532b5f52cc": "01-01-2054",
		"f00509336b08d1e8a883b4d61047361cf8629d9ce18d1dea623e6534c66b71ce": "01-02-2054",
		"fce0fffce3d78f8c6f4dbaf68ceebfe3e06f875ca34d30cf3c935590ec47b710": "01-03-2054",
		"e071cb7b6fae33fdcede59e0bfb46dd67e1cd83d3ed2fde2c24ad844c1743f4f": "01-04-2054",
		"ac74f302ca95c52f3b2bc9f54c12bdbf1c231c6c603f7c59f81ce7f8c6d423ed": "01-05-2054",
		"fdd3ef94a15bb34e5b5cf583549b6be8d98528c1c0d7ec9ceca22251f4ea2a73": "01-06-2054",
		"f1537b3644d6a7153e290c7c05f66a16fbaa4c6b63df3777e89950e936d9ea72": "01-07-2054",
		"464fbf8833da53ae39a972c9334ae55e11736746b520c705428f80a76d26deb5": "01-08-2054",
		"bdce44b2eac759b12e521d680d06da160462c2b6e673393e0da9267086b65287": "01-09-2054",
		"01a6a3c9c4495117355eef9848de9d63b5b176c38720cb01115e3d110ed9d996": "01-10-2054",
		"686373858aebb812e81ab8553d86565e5cb7a4ccad11695f748670ed35643f62": "01-11-2054",
		"a4a15b61c05a898fcde6875ee8094f54a5ba462e9491ce7ae3522626da0cf59f": "01-12-2054",
		"5087fb17e4f399936a78f5c58cc583b7ff9c4d8415bc5847b2055a8b6c96af3d": "01-01-2055",
		"e3219201bfc46e581a805f5f48d001c89b553477c4302db518f3bca930ac7ea5": "01-02-2055",
		"bc52a6b708b5118435ae686fe63a21fb074f40d70c6f1131d22390a6adba76eb": "01-03-2055",
		"820a0775b57f3e92d8ccb9feaa65246d6c4c47f7eb5012490ec756873023d67c": "01-04-2055",
		"9a7181996494ebe84c9f6a21ada916db05fe9985766ae818d2beafc89cb7d0b4": "01-05-2055",
		"0e1fbb0f63a2b760d1de7198182697d6df6aad9f43555116a89103c45cbaf8eb": "01-06-2055",
		"60f8c61d9c9834d744cd40dc78ff1e5a4bc9c87653fa9c884518550eb681dd78": "01-07-2055",
		"87f09f87d416137dc6ecdfbae83efdce232128c5884b545c1b590b543c470997": "01-08-2055",
		"7d2a1a116010ade174f983657fd6859b99fea07efbbb2c435abfdc505d16debd": "01-09-2055",
		"887addb88b2d1daa3090ca49e8df3178a96499dd52d01d20d5db2bcdaf01557e": "01-10-2055",
		"77a7a235d8ea1b809bb05b9e26ad7a18673a2e17e43b4762c90c6246477d2afc": "01-11-2055",
		"acbca94aa2a586f9caece3923cf5e3bf39dd9d7c0240050b1f493fbcf069d3e3": "01-12-2055",
		"b387dcc08f77e08a59d62caaeba163df15063150658009413eee2cba535721d8": "01-01-2056",
		"9384fb8081b5ef6afd58fc6d90c87c8c5ad39f354ee51cdc56eb19873498b6c4": "01-02-2056",
		"bd71ca94be51b25f7e766d09b350ef990a83a250892ccdb173af400796ac3d81": "01-03-2056",
		"8fb9d0c00378dc879be548383c3a258a93cc4f2257fc3716f23959c49379c7a6": "01-04-2056",
		"6547c0a8bb2f7707272d121578075b52ed643520134f345b275fa14acf492971": "01-05-2056",
		"9d287a49193bfc7c5a44739634285c0509653226679d1f10e5fad32dff894fab": "01-06-2056",
		"d240d7414f1259d470fc67e64d71ade63b3a4bff22b889c2ef686f727639fd90": "01-07-2056",
		"f3272e23b01ab85602d40e10e64fc46e85bc5bd5dac7ad2e1e7d216fe0813368": "01-08-2056",
		"67e0ee220c99ff5840189f781ecd2d6716b52840dca5d3472e77558aebaa9549": "01-09-2056",
	}
}

func GetTriggerData(triggerType string) string {
	switch strings.ToLower(triggerType) {
	case "webhook":
		return "data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iNDgiIGhlaWdodD0iNDgiIHZpZXdCb3g9IjAgMCA0OCA0OCIgZmlsbD0ibm9uZSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj4KPHJlY3Qgd2lkdGg9IjQ4IiBoZWlnaHQ9IjQ4IiByeD0iOCIgZmlsbD0iIzIxQTBCRCIvPgo8cGF0aCBkPSJNMjMuOTYxNyAxOC4wOTk0QzI1LjAwMDQgMTguMDY5NiAyNS42ODE3IDE5LjE3NTIgMjUuMTg4MiAyMC4wODk2TDI1LjE3NDYgMjAuMTE1TDI1LjE5MDIgMjAuMTM5NEwyNy45ODMyIDI0LjY4MDRMMjguMDA0NiAyNC43MTU2TDI4LjA0MzcgMjQuN0MyOC41MzgzIDI0LjUwMDcgMjkuMDY3MSAyNC4zOTgyIDI5LjYwMDMgMjQuMzk4MkMzMS4wODE0IDI0LjM5ODkgMzIuNDQ5OSAyNS4xODkyIDMzLjE5MTIgMjYuNDcxNEMzNC43ODk2IDI5LjIzNzMgMzIuNzk0OCAzMi42OTY1IDI5LjYwMDMgMzIuNjk4QzI5LjM2ODEgMzIuNjk4IDI5LjE1MzkgMzIuNTczOSAyOS4wMzc4IDMyLjM3MjhDMjguNzg3NyAzMS45Mzk1IDI5LjEgMzEuMzk4MiAyOS42MDAzIDMxLjM5ODJDMzEuMjA2NyAzMS4zOTg4IDMyLjQ5NjEgMzAuMDcyMyAzMi40NSAyOC40NjY2QzMyLjM4NjcgMjYuMjczNiAyOS45NzM3IDI0Ljk3MTYgMjguMTA2MiAyNi4xMjI4QzI3LjgwMDggMjYuMzEwOCAyNy40MDAxIDI2LjIxNSAyNy4yMTE3IDI1LjkwOTlIMjcuMjEyNkwyNC4wODE4IDIwLjgyMkwyNC4wNjcxIDIwLjc5ODZIMjQuMDAwN0MyMy41MzIzIDIwLjc5ODYgMjMuMDk3MSAyMC41NTU4IDIyLjg1MTMgMjAuMTU3QzIyLjMwNjIgMTkuMjcyMyAyMi45MjMgMTguMTI5MyAyMy45NjE3IDE4LjA5OTRaTTE1LjA4MDggMjYuMDU3NEMxNS4zODE0IDI1LjY1NzIgMTYuMDAyNiAyNS43MzI4IDE2LjE5OSAyNi4xOTMxQzE2LjI3ODcgMjYuMzgwMSAxNi4yNjU3IDI2LjU5MTkgMTYuMTY3NyAyNi43NjY0TDE2LjEyMDggMjYuODM4NkMxNS43NDkxIDI3LjMzMSAxNS41NDg1IDI3LjkzMTYgMTUuNTUwNSAyOC41NDg2QzE1LjU1MDcgMzAuNzQyMyAxNy45MjYxIDMyLjExMzIgMTkuODI1OSAzMS4wMTY0QzIwLjcwNzUgMzAuNTA3MyAyMS4yNTA2IDI5LjU2NjYgMjEuMjUwNyAyOC41NDg2QzIxLjI1MDcgMjguMTg5NyAyMS41NDE0IDI3Ljg5ODQgMjEuOTAwMSAyNy44OTgySDI4LjQxNzdMMjguNDMyNCAyNy44NzM4QzI4Ljk1MiAyNi45NzM4IDMwLjI1MTYgMjYuOTczOCAzMC43NzEyIDI3Ljg3MzhDMzEuMjkwMyAyOC43NzM3IDMwLjY0MDMgMjkuODk4MiAyOS42MDEzIDI5Ljg5ODJDMjkuMTE5MiAyOS44OTgxIDI4LjY3MzUgMjkuNjQwOSAyOC40MzI0IDI5LjIyMzRMMjguNDE3NyAyOS4xOThIMjIuNDk4OEwyMi40OTE5IDI5LjI0QzIxLjk1OTcgMzIuMzg5NyAxOC4yMTc0IDMzLjc4MjIgMTUuNzU1NiAzMS43NDY4QzE0LjA0ODEgMzAuMzM0NyAxMy43NTA4IDI3LjgyOTYgMTUuMDgwOCAyNi4wNTc0Wk0yMC42NjA5IDE2Ljk5QzIyLjU1NTQgMTQuNDE3OSAyNi41MjQxIDE0Ljg2MTIgMjcuODA0NCAxNy43ODc4QzI3Ljg5NzMgMTguMDAwOCAyNy44NjkxIDE4LjI0NzQgMjcuNzMxMiAxOC40MzQzQzI3LjQzNCAxOC44MzY0IDI2LjgxMzQgMTguNzY2NCAyNi42MTMgMTguMzA4M1YxOC4zMDc0QzI1Ljk0NTQgMTYuNzc5MyAyNC4xMTM0IDE2LjE0ODUgMjIuNjQ2MiAxNi45NDEyQzIwLjcxNjIgMTcuOTg0IDIwLjYzODYgMjAuNzI1NiAyMi41MDY2IDIxLjg3NTdDMjIuODEyIDIyLjA2MzkgMjIuOTA3MyAyMi40NjM3IDIyLjcxOTUgMjIuNzY5M0wxOS41ODk2IDI3Ljg1NjJMMTkuNTc1IDI3Ljg4MDZMMTkuNTg4NiAyNy45MDZDMjAuMDc1IDI4LjgwNTUgMTkuNDIzNiAyOS44OTgzIDE4LjQwMTEgMjkuODk4MkMxNy45MTk2IDI5Ljg5NzggMTcuNDc0MyAyOS42NDEyIDE3LjIzMzIgMjkuMjI0NEMxNi43MTI5IDI4LjMyNDggMTcuMzYxOSAyNy4xOTg4IDE4LjQwMTEgMjcuMTk4SDE4LjQ2NzVMMTguNDgyMiAyNy4xNzQ2TDIxLjI3NjEgMjIuNjM1NUwyMS4yOTg2IDIyLjU5OTRMMjEuMjY2NCAyMi41NzFDMTkuNjQ2MSAyMS4xNTAxIDE5LjM4MjkgMTguNzI1MiAyMC42NjA5IDE2Ljk5WiIgZmlsbD0id2hpdGUiIHN0cm9rZT0iIzIxQTBCRCIgc3Ryb2tlLXdpZHRoPSIwLjEiLz4KPC9zdmc+Cg=="
	case "schedule":
		return "data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iNDgiIGhlaWdodD0iNDgiIHZpZXdCb3g9IjAgMCA0OCA0OCIgZmlsbD0ibm9uZSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj4KPHJlY3Qgd2lkdGg9IjQ4IiBoZWlnaHQ9IjQ4IiByeD0iOCIgZmlsbD0iI0UzQTQxQiIvPgo8cmVjdCB3aWR0aD0iMjQiIGhlaWdodD0iMjQiIHRyYW5zZm9ybT0idHJhbnNsYXRlKDEyIDEyKSIgZmlsbD0iI0UzQTQxQiIvPgo8Y2lyY2xlIGN4PSIyNCIgY3k9IjI0IiByPSI4Ljc1IiBzdHJva2U9IndoaXRlIiBzdHJva2Utd2lkdGg9IjEuNSIvPgo8cGF0aCBkPSJNMjguNSAyNEgyNC4yNUMyNC4xMTE5IDI0IDI0IDIzLjg4ODEgMjQgMjMuNzVWMjAuNSIgc3Ryb2tlPSJ3aGl0ZSIgc3Ryb2tlLXdpZHRoPSIxLjUiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIvPgo8L3N2Zz4="
	case "user-input", "user input", "userinput", "user_input":
		return "data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iNDgiIGhlaWdodD0iNDgiIHZpZXdCb3g9IjAgMCA0OCA0OCIgZmlsbD0ibm9uZSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj4KPHJlY3Qgd2lkdGg9IjQ4IiBoZWlnaHQ9IjQ4IiByeD0iOCIgZmlsbD0iIzg2MzZCNCIvPgo8cGF0aCBkPSJNMjEuMjgyMiAxNi43VjE0LjdNMTYuNzgyMiAyMS4ySDE0Ljc4MjJNMTcuOTc5MSAyNC41MDMyTDE2LjU2NDkgMjUuOTE3NE0yNS45OTk3IDE2LjQ4MjRMMjQuNTg1NCAxNy44OTY2TTE2LjU2NDggMTYuNDgyNUwxNy45NzkgMTcuODk2N00yNS4yODk4IDMyLjM1MDRMMjYuNzc3NyAyOC40NTc4QzI2Ljk3OTYgMjcuOTI5NSAyNy40NDggMjcuNTQ5IDI4LjAwNjUgMjcuNDU5N0wzMS42MjY0IDI2Ljg4MDVDMzMuMTkwOSAyNi42MzAyIDMzLjQ1ODUgMjQuNDkxNiAzMi4wMDQgMjMuODYzNEwyMi4zNDUyIDE5LjY5MjdDMjEuMTc1MSAxOS4xODc0IDE5LjkxNzkgMjAuMjAxMyAyMC4xNjQgMjEuNDUxOUwyMi4yNTczIDMyLjA5MDhDMjIuNTY0MyAzMy42NTEgMjQuNzIyMSAzMy44MzU4IDI1LjI4OTggMzIuMzUwNFoiIHN0cm9rZT0id2hpdGUiIHN0cm9rZS13aWR0aD0iMS4yNSIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIi8+Cjwvc3ZnPgo="
	case "subflow", "shuffle workflow", "shuffle_workflow", "shuffle-workflow":
		return "data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iNDgiIGhlaWdodD0iNDgiIHZpZXdCb3g9IjAgMCA0OCA0OCIgZmlsbD0ibm9uZSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj4KPHJlY3Qgd2lkdGg9IjQ4IiBoZWlnaHQ9IjQ4IiByeD0iOCIgZmlsbD0idXJsKCNwYWludDBfbGluZWFyXzMxN181OTcpIi8+CjxwYXRoIGQ9Ik0xNS45OTk4IDE2LjAwMTVMMTUuOTk5OCAyNS43NDA2TDE5LjIwMDEgMjUuNzQwNkwxOS4yMDAxIDE5LjI0ODVMMzEuOTk5OCAxOS4yNDg1TDMxLjk5OTggMTYuMDAxNUwxNS45OTk4IDE2LjAwMTVaIiBmaWxsPSJ3aGl0ZSIvPgo8cGF0aCBkPSJNMjguNzk5NCAyMi4yNjE3TDI4Ljc5OTQgMjguNzUzOEwxNS45OTk4IDI4Ljc1MzhMMTUuOTk5OCAzMi4wMDA4TDMxLjk5OTggMzIuMDAwOEwzMS45OTk4IDIyLjI2MTdMMjguNzk5NCAyMi4yNjE3WiIgZmlsbD0id2hpdGUiLz4KPHBhdGggZD0iTTI1LjczOSAyMi4yNjE3TDIyLjI2MDcgMjIuMjYxN0wyMi4yNjA3IDI1Ljc0TDI1LjczOSAyNS43NEwyNS43MzkgMjIuMjYxN1oiIGZpbGw9IndoaXRlIi8+CjxkZWZzPgo8bGluZWFyR3JhZGllbnQgaWQ9InBhaW50MF9saW5lYXJfMzE3XzU5NyIgeDE9Ii03LjcwNzc2ZS0wOSIgeTE9IjI3LjA3NjkiIHgyPSI0OC4wMDE0IiB5Mj0iMjYuOTM3NyIgZ3JhZGllbnRVbml0cz0idXNlclNwYWNlT25Vc2UiPgo8c3RvcCBzdG9wLWNvbG9yPSIjRkY4NDQ0Ii8+CjxzdG9wIG9mZnNldD0iMSIgc3RvcC1jb2xvcj0iI0YyNjQzQiIvPgo8L2xpbmVhckdyYWRpZW50Pgo8L2RlZnM+Cjwvc3ZnPgo="
	default:
		return ""
	}
}

func getAssignmentCode() string {
	return "Not implemented yet"
}

func getVulnerabilityComparison() string {
	return "Not implemented yet"
}

// For realtime checks of existing objects.
func getIocParsingScript() string {
	return `import json
import re
import os
import requests
import threading

def safe_parse_json(val, default=None):
    if val is None:
        return default
    if isinstance(val, (dict, list)):
        return val
    s = str(val).strip()
    if not s or s.startswith("$"):
        return default
    try:
        parsed = json.loads(s)
        if isinstance(parsed, str) and (parsed.startswith("{") or parsed.startswith("[")):
            try:
                parsed = json.loads(parsed)
            except Exception:
                pass
        return parsed
    except Exception:
        return default

input_raw = r"""$exec"""
input_data = ""
if not input_raw.startswith("$") and len(input_raw) > 0:
    input_data = input_raw
else:
    print(json.dumps({
        "success": False,
        "reason": "No input data"
    }))
    exit()

all_items = safe_parse_json(r"""$ioc_listing""", [])
if isinstance(all_items, dict) and "data" in all_items:
    all_items = all_items["data"]
if not isinstance(all_items, list):
    all_items = []

if not all_items:
    print(json.dumps({
        "success": False,
        "reason": "Bad input data from threat feed listing. Are the ioc patterns correct?"
    }))
    exit()

def sanitize_regex(pattern):
    pattern = str(pattern)
    if pattern.startswith("^"):
        pattern = pattern[1:]
    if pattern.endswith("$"):
        pattern = pattern[:-1]
    return pattern

def findall_with_limit(pattern, text, max_matches=None, timeout_seconds=5):
    results = []
    exception = [None]
    
    def search():
        try:
            for match in re.finditer(pattern, text):
                if max_matches and len(results) >= max_matches:
                    break
                results.append(match.group(0))
        except Exception as e:
            exception[0] = e
    
    thread = threading.Thread(target=search, daemon=True)
    thread.start()
    thread.join(timeout=timeout_seconds)
    
    if thread.is_alive():
        return results
    
    if exception[0]:
        return results

    return results

found_items = []
found_types = {}
for ioc_object in all_items:
    if isinstance(ioc_object, str):
        ioc_object = safe_parse_json(ioc_object, {})
    if not isinstance(ioc_object, dict):
        continue
    
    if not ioc_object.get("enabled"):
        continue
    
    raw_regex = ioc_object.get("regex")
    if not raw_regex:
        continue
    
    ioc_name = ioc_object.get("name") or "unknown"
    cleaned_regex = sanitize_regex(raw_regex)
    matches = findall_with_limit(cleaned_regex, input_data, max_matches=100, timeout_seconds=2)
    if not matches:
        continue
    
    found = []
    for match in matches:
        if match in found:
            continue
        if "shuffler.io" in match:
            continue
        if ioc_name == "domain" and re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", match):
            continue
        
        found.append(match)
        found_items.append({
            "value": match,
            "type": ioc_name,
        })
        
        found_types[ioc_name] = found_types.get(ioc_name, 0) + 1

target_key = r"""$exec.shuffle_datastore.key"""
target_cat = r"""$exec.shuffle_datastore.category"""
target_org = r"""$exec.shuffle_datastore.org_id"""

if target_key.startswith("$"):
    target_key = ""
if target_cat.startswith("$"):
    target_cat = ""
if target_org.startswith("$"):
    target_org = ""

if not found_items or not target_key or not target_cat:
    print(json.dumps({
        "success": True,
        "reason": "No new indicators to upload or missing target key/category",
        "types": found_types,
        "count": 0,
    }))
    exit()

full_body = [{
    "key": target_key,
    "category": target_cat,
    "org_id": target_org,
    "enrichments": found_items,
}]

upload_url = ""
if hasattr(self, "base_url") and self.base_url:
    upload_url = f"{self.base_url}/api/v2/datastore?bulk=true"
else:
    upload_url = "https://shuffler.io/api/v2/datastore?bulk=true"

parsed_headers = {}
auth_token = os.environ.get("SHUFFLE_AUTHORIZATION", "")
if auth_token:
    parsed_headers["Authorization"] = f"Bearer {auth_token}"
elif hasattr(self, "authorization") and hasattr(self, "current_execution_id"):
    upload_url += f"&authorization={self.authorization}&execution_id={self.current_execution_id}"

try:
    ret = requests.post(upload_url, json=full_body, headers=parsed_headers, timeout=15)
    if ret.status_code == 200:
        print(json.dumps({
            "success": True, 
            "reason": "Uploaded indicators to datastore with %d indicators" % (len(found_items)),
            "types": found_types,
            "count": len(found_items),
        }))
    else:
        print(json.dumps({
            "success": False,
            "reason": "Failed request with status %d: %s" % (ret.status_code, ret.text[:200]),
            "count": len(found_items),
        }))
except Exception as e:
    print(json.dumps({
        "success": False,
        "reason": "Failed request: %s" % e,
        "count": len(found_items),
    }))`
}

// For scheduled runs to ingest data
func getIocIngestionScript(orgId string) string {
	return `import os
import re
import json
import uuid
import time
import requests

def safe_parse_json(val, default=None):
    if val is None:
        return default
    if isinstance(val, (dict, list)):
        return val
    s = str(val).strip()
    if not s or s.startswith("$"):
        return default
    try:
        parsed = json.loads(s)
        if isinstance(parsed, str) and (parsed.startswith("{") or parsed.startswith("[")):
            try:
                parsed = json.loads(parsed)
            except Exception:
                pass
        return parsed
    except Exception:
        return default

all_urls = safe_parse_json(r'''$threat_feed_listing''', [])
if isinstance(all_urls, dict) and "data" in all_urls:
    all_urls = all_urls["data"]
if not isinstance(all_urls, list):
    all_urls = []

if len(all_urls) == 0:
    print(json.dumps({
        "success": False,
        "reason": "No threat feeds configured"
    }))
    exit()

input_data = []
for key in all_urls:
    if isinstance(key, str):
        key = safe_parse_json(key, {})
    if not isinstance(key, dict):
        continue

    if not key.get("enabled"):
        continue

    parsed_headers = {}
    raw_headers = key.get("headers") or ""
    if isinstance(raw_headers, str) and len(raw_headers) > 0:
        headers_list = raw_headers.split(";")
        for header in headers_list:
            if "=" in header:
                header_parts = header.split("=", 1)
                parsed_headers[header_parts[0].strip()] = header_parts[1].strip()
            else:
                parsed_headers[header.strip()] = ""

    feed_url = key.get("url")
    if not feed_url:
        continue

    try:
        resp = requests.get(feed_url, headers=parsed_headers, verify=False, timeout=15)
        content = {
            "status": resp.status_code,
            "body": resp.text,
            "url": feed_url,
        }
        if "type" in key:
            content["type"] = key["type"]
        input_data.append(content)
    except Exception:
        pass

ioc_regexes = safe_parse_json(r'''$ioc_listing''', [])
if isinstance(ioc_regexes, dict) and "data" in ioc_regexes:
    ioc_regexes = ioc_regexes["data"]
if not isinstance(ioc_regexes, list):
    ioc_regexes = []

if not ioc_regexes:
    print(json.dumps({
        "success": False,
        "reason": "Bad input data from ioc listing. Are the ioc patterns correct?"
    }))
    exit()

def sanitize_regex(pattern):
    pattern = str(pattern)
    if pattern.startswith("^"):
        pattern = pattern[1:]
    if pattern.endswith("$"):
        pattern = pattern[:-1]
    return pattern

regexsearch = {}
for ioc_object in ioc_regexes:
    if isinstance(ioc_object, str):
        ioc_object = safe_parse_json(ioc_object, {})
    if not isinstance(ioc_object, dict):
        continue
    
    if not ioc_object.get("enabled"):
        continue
    
    raw_regex = ioc_object.get("regex")
    if not raw_regex:
        continue

    ioc_name = ioc_object.get("name") or "unknown"
    regexsearch[ioc_name] = sanitize_regex(raw_regex)

if not regexsearch:
    print(json.dumps({
        "success": False,
        "reason": "No valid regexes found in ioc listing. Are the ioc patterns correct?"
    }))
    exit()

all_items = {}
if not isinstance(input_data, list):
    input_data = [input_data]

max_items = 1000
threat_timeout = 90 # days

for content in input_data:
    iocs = content.get("body") or ""
    if not iocs:
        continue

    found_type = ""
    if "type" in content and len(content["type"]) > 0:
        ctype = content["type"].lower()
        for k in regexsearch.keys():
            if k == ctype:
                found_type = k
                break
        if not found_type:
            continue

    if not found_type:
        searchspace = iocs[0:1000]
        for key, value in regexsearch.items():
            match = re.search(value, searchspace)
            if match:
                found_type = key
                break

    if len(found_type) == 0:
        continue

    appended_items = []
    discovered_split_index = -1
    datestamp_index = -1

    cnt = 0
    for line in iocs.split("\n"):
        if len(line) < 3:
            continue

        if line.startswith("#"):
            continue

        if cnt > max_items:
            continue

        line = line.split("#")[0].strip()
        linesplit = line.split(",")

        if discovered_split_index >= 0:
            if datestamp_index >= 0 and datestamp_index < len(linesplit):
                try:
                    timestamp = time.strptime(linesplit[datestamp_index], "%Y-%m-%d %H:%M:%S")
                    current_time = time.time()
                    if (current_time - time.mktime(timestamp)) / (24 * 3600) > threat_timeout:
                        continue
                except ValueError:
                    pass

            if discovered_split_index < len(linesplit):
                appended_items.append(linesplit[discovered_split_index])

        else:
            cnt += 1
            if len(linesplit) == 1:
                discovered_split_index = 0
            else:
                itemcnt = 0
                for item in linesplit:
                    try:
                        time.strptime(item, "%Y-%m-%d %H:%M:%S")
                        datestamp_index = itemcnt
                    except ValueError:
                        pass

                    match = re.search(regexsearch[found_type], item)
                    if match:
                        discovered_split_index = itemcnt
                        break

                    itemcnt += 1

                if discovered_split_index >= 0 and discovered_split_index < len(linesplit):
                    appended_items.append(linesplit[discovered_split_index])

    for item in appended_items:
        key = item.strip()
        if not key:
            continue

        if found_type in all_items and key in all_items[found_type]:
            if content.get("url") and content["url"] not in all_items[found_type][key].get("urls", []):
                all_items[found_type][key].setdefault("urls", []).append(content["url"])
        else:
            static_namespace = "c59d2471-df00-48ae-bc18-dd76e84a60df"
            stix_id = f"indicator--{uuid.uuid5(uuid.UUID(static_namespace), key)}"

            stix_pattern = ""
            if found_type == "md5":
                stix_pattern = f"[file:hashes.MD5 = '{key}']" 
            elif found_type == "sha1":
                stix_pattern = f"[file:hashes.SHA1 = '{key}']" 
            elif found_type == "sha256":
                stix_pattern = f"[file:hashes.SHA256 = '{key}']" 
            elif found_type in ("ip", "ipv4"):
                stix_pattern = f"[ipv4-addr:value = '{key}']" 
            elif found_type == "ipv6": 
                stix_pattern = f"[ipv6-addr:value = '{key}']" 
            elif found_type == "domain":
                stix_pattern = f"[domain-name:value = '{key}']" 
            else:
                stix_pattern = f"[{found_type}:value = '{key}']"

            if found_type not in all_items:
                all_items[found_type] = {}

            all_items[found_type][key] = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": stix_id,
                "pattern": stix_pattern,
                "pattern_type": "stix",
                "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "modified": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "x_raw_pattern": key,
                "urls": [content["url"]],
            }

upload_url = ""
if hasattr(self, "base_url") and self.base_url:
    upload_url = f"{self.base_url}/api/v2/datastore?bulk=true"
else:
    upload_url = "https://shuffler.io/api/v2/datastore?bulk=true"

parsed_headers = {}
auth_token = os.environ.get("SHUFFLE_AUTHORIZATION", "")
if auth_token:
    parsed_headers["Authorization"] = f"Bearer {auth_token}"
elif hasattr(self, "authorization") and hasattr(self, "current_execution_id"):
    upload_url += f"&authorization={self.authorization}&execution_id={self.current_execution_id}"

uploaded = {
    "sources": len(input_data),
}
for k, v in all_items.items():
    new_list = []
    cnt = 0
    for subkey, subval in v.items():
        subval["external_references"] = []
        for url in subval.get("urls", []):
            subval["external_references"].append({
                "source_name": "threatfeed",
                "url": url,
            })

        if "urls" in subval:
            del subval["urls"]

        new_list.append({
            "key": subkey,
            "category": f"ioc_{k}", 
            "value": json.dumps(subval),
        })

        cnt += 1
        if cnt >= 1000:
            break

    if len(new_list) > 0:
        try:
            requests.post(upload_url, json=new_list, headers=parsed_headers, timeout=15)
        except Exception:
            pass

    uploaded["uploaded_" + k] = len(new_list)

print(json.dumps(uploaded))
`
}

func GetHealthAppConfig() string {
	legacyConfig := GetHealthAppConfigLegacy()
	config := appConfig{}
	if err := json.Unmarshal([]byte(legacyConfig), &config); err != nil {
		log.Printf("[ERROR] Failed parsing legacy health app config: %s", err)
		return `{"success": false}`
	}

	if len(config.OpenAPI) == 0 {
		log.Printf("[ERROR] Legacy health app config missing OpenAPI data")
		return `{"success": false}`
	}

	configJSON, err := json.Marshal(config)
	if err != nil {
		log.Printf("[ERROR] Failed marshalling health app config: %s", err)
		return `{"success": false}`
	}

	return string(configJSON)
}

func GetHealthAppConfigLegacy() string {
	return "{\"success\":true,\"openapi\":\"eyJib2R5Ijoie1wiYmFzZVBhdGhcIjpcIi9cIixcImNvbXBvbmVudHNcIjp7XCJzZWN1cml0eVNjaGVtZXNcIjp7XCJCZWFyZXJBdXRoXCI6e1wiYmVhcmVyRm9ybWF0XCI6XCJVVUlEXCIsXCJzY2hlbWVcIjpcImJlYXJlclwiLFwidHlwZVwiOlwiaHR0cFwifX19LFwiZWRpdGluZ1wiOnRydWUsXCJpZFwiOlwiZWRhYTczZDQwMjM4ZWU2MDg3NGE4NTNkYzNjY2FhNmZcIixcImluZm9cIjp7XCJjb250YWN0XCI6e1wiZW1haWxcIjpcImZyaWtreUBzaHVmZmxlci5pb1wiLFwibmFtZVwiOlwiQGZyaWtreWxpa2VtZVwiLFwidXJsXCI6XCJodHRwczovL3R3aXR0ZXIuY29tL2ZyaWtreWxpa2VtZVwifSxcImRlc2NyaXB0aW9uXCI6XCJJbnRlZ3JhdGlvbnMgdG8gZXhlY3V0ZSBhY3Rpb25zIGluIFNodWZmbGVcIixcInRpdGxlXCI6XCJTaHVmZmxlLUNvcHlcIixcInZlcnNpb25cIjpcIjIuMFwiLFwieC1jYXRlZ29yaWVzXCI6W1wiT3RoZXJcIl0sXCJ4LWxvZ29cIjpcImRhdGE6aW1hZ2UvcG5nO2Jhc2U2NCxpVkJPUncwS0dnb0FBQUFOU1VoRVVnQUFBSzRBQUFDdUNBWUFBQUN2RERidUFBQUFBWE5TUjBJQXJzNGM2UUFBSUFCSlJFRlVlRjd0Zlh2UWJsZFozOXJmNVNRaDRSWVZKQnFCS1RxamRyQnFFc2lNNHpqVmNmQUtDaEVMVlFnbkNRZ0VRNkpPQll1MldOdiswYnQxcWhJU21hSmk2b3hUdFdEUW1VN3RvRGFvRlNwMVNpaFNuWTVXaStHY1E4NzErM1pucitmMmV5NXJ2MisrNy9oSDIzUCtTTDczZmZkZWU2MW4vWjdmYzFuUFdudHFUL0RmZkhlNzZzSlY3Zk4zcDNaVG05dFh0TmFlMzZicDJXMXVUMit0N1MvTnphSE5xYlY1WHI2Y3BpbjlLTmZPK2I3V0ptc3BOcnEwMlMrWThLcmxJZjJIL205dWMvOTUrVHhEVy8ybnFtMTNUZTh4dGRNZm8rMHVYMjV4djk3T2ZlR2grMzVvKzJrZWx1dEFYRFRZZVc1VDBjRHlpeGVWREh1YVRVNytFZFQrY3AvY0twSzBnY3VZSi95S20ySFI5SnVMTHVtODl0L2svb3R0YXA5czgvUkhoMjM2dloxNSt2V0xoKzJEMXovbHhLUFR2M2owL0JPQjRzb1RmVFB6bTlzMWJhOTk5Y0UwdmJYTjdlYlcycTUyQndEaUJwMVE3QWJSZ2JYTUJ3R0Ivb25BM2RNemFKOEFDS2JXRHFQY1pkZ2VHR2xpNTduTjA5U1d5Vis2UnEzd2hPbkZIalRXUmxTTWVKOU1aN3gvUjV2Z2g1S01GcDAzT1ZDUEJpQldXUzd5VllIaVZDL1BZSmtvY0dVVzhMcmV0eUZvaVJpSWpQSVVjVHZ5R0ZZOEFEbUJZVzRIVTV0K3ArM3Mvc2lUZHk4OFBQM0UvM3g4R3dCdkJPNThXOXR0ejJrdnU5VGFXNlo1K3NJMkVhdDY2U3I5TVFzcVFRRXk3RkVxaVdYQWlGcUdybXViUGpqaE9iWlR6YTQwZndHdDc2MHdWbitzU3JzU0F6S0tpRHNCbmZzVjc3ZDdtYWo3RjRzSzBQeWgvQ0tnYkx4OHNWcVc4WDBpb0dEUTJGSms4TEZ5T0xUUnZTcVgvc2RRTGgyeU1nOENVVzZPTzVIdjdkZDNtNEZNVDMyWldydllXdnZvNFRTOTdhbW5QL0VMMDBQdFlBM0FxOENkdjZjOTkyQnFiMit0M2RiYWRHSXpvUGdLTldzNFNjV2puS2FHM3d1V3BkYTlBdWcwSjNQRjF3RndNK0FIYkZtWXYxcFphdkdSZjZMSzdOMEtGU0krdTVQNUFweUYzNTFDTForeWU1RDduZnBYbW5CaGlaMUFrWVVITndZdHV4Y3IwRW4zaGpuVHZrV1c3OWJ0L056bVg1ajNwdTkvMmpzKzhmRVJlSWRQdjNCZnUzbDNwejB3dCttTEU4TXlmb1N4RW1rUzZJQWwyZVN3blFXVEIwMzNIL3NzalRXTm1ReFp0bVFHbmxoV0RPb2YzYXQ5N2IycmdHdk1ZNjVNWkRMcFFHOHptRkxQMU15MDRGV0pYNFREbEwvNU9kNFMrUGJWZEFkWmlOZ1VGSVY3SkdQbVh0c1ZPTDUxMTBjMERBbkV5WFJBSUk3Tit6V2tvcUNVNGt6d1JFMGZtUThQdi9OcFAvVS9mcnZDUXdtU0MvZTBMOXZkYisrZlc3cytzaHhETXZtbUdkeGwwOXBUTDdRZzVNQzI5Q3RNbEY0K0Z2SjhhS0xOZ1ZUcVcyM3lSNEhOa00zTTR0QVFLaXRUeVlVbTBrQ2g5MmFsVUFRNDVhbnU1UXVvYmFKeGNsVk1oU1Z3ZzltYlhTRG01RUw5cy81N3dwSVFISU5IbTdPbFZYSUx6WWRYTjZva2tYN3ZKL2NPNTYrNTlsMmYrTjBJM2lURkM5L1hidHFaMjYrMER0cEs4TlRFMEpJYlcwU1Z4K0FDaE1yUnY5ZVFOR0hhckdjalA1N0ZMVWdzdXBGTmJFYURHNUtpK0JLd2FuNlVQWkRoSWJOUktnY05KL3FjUWU2RGlVMXprR1hEei9UdFI2VVNBRTV6Qnpab0hQY0RIalEwaUFUb05PZWFtT2x0R0dqOXhPV3NDR1NMUG5teEhiem9NeC84bzBmd0hpZWh4YWU5TkxWZm5scjd3bUdLbzJCRGRQN0xsSTNjQXltbE5hV0lia2Flb0dKaUNWUUVRbkFKVXBaaTVMdTV5ZkZzMXRuQ015aE1rRTJ1RGZPSitJd3VXK0FWV3JxeEZYQ2o5U0VnVVN4a3Y2bi9IU21zOUV1SkppUFE0NjJTVnJQdnEyek5qcmxwT0M3S2FJWjBudG1FNWRsemF4K1o5dVp2Uko5WEViQmtEdzZlMDk3ZFdudDVBcFZONnRGY2hDSmQ0Z0Nla09tQjR4bWVKZ0dqOVo0NUdERXR0YzM1M0pHWlJzRXRRZy9Fb1drZkRvbVplZGtoNXpDWlBMWmE0Uk9vMkdVQzk4Y3JSZ1l3eXlpQmFKVGY3WDNlQ1ErSXo2djg3VUwycGJLYnBjbHB1YXpNMU9wT3FmRDhSQ0Y3cFc1VWhLbTFkei9sMHg5L2xXUWJkQ1l2M2R0ZTJuYW5uMjZ0V2ZaQXFCK0U1cFFqQWM3MGdLRkN6OVlnYWJEKzROdG41U2dDb2tVNWhRRUVrQVNpZ0VpZjJ1bXhLak94Q2dOeWtJN1lOcWFzWkVqY2FuS2JvaldReitMbDdiQml5TVFQRGFENHBza0YwVGxRMDFLNmRITnJERnhjeU9EdUw3a3NVSUtnY1FvOHpTSGJIRm9HdUFkV1NjdEJPUlFmbFl1d1pXYUVDV2xxN2NJODczem4wOTcxc2ZldzVGcWI3MnBQT254cWUyUnUweGM1TXhDQW1VMTJFcm9YUUVwM0pTWkxqeE1qVVQrckFJVVRYQkJhbVRVSWpLSVBXbE1xLzF3MnQ3VHNvc0F0d1ZNd01FMmlhRkpwaHRYbmNDa3pIMWRBdjUwUWlkbkE5STdHQlNSanhycFRnMFNLWmQ5VXkxZXRGK1NlUmMxNExJTk1EcElIL1cyc0xhN0UzS1lQUHpZZDN2TGNCLy93SEFuK3Z2YVNnNTMyYzYxTmJuRkJzdVdsSlhkZk9pSEFVeDNiZXRiRDVWaVFQRW5OaE5JZlE2eXEvTktYczhScDRUVWt1b0R6cDZ2QzVSOTlNTUZ0Ujk5c3Myc1JKbGRXdEx3TW5POWRaZzg4OWlpeUR4ckdWc1FVMWVWM3pSSmFJSWF5VkRrU05BT0xTM2Y3VWlHdmxGUmo5eTRWZHBFRktLQ2ZaMlg3b0ZhMktPS0dHRG1TTFN0MG9zL3RoWU81dmZUNmQvMzNYNXJtSDJ4WEg1eWRmcjNON2FhS2JiRkRtUVdWY09nUHpyWFUrVjNvUTE1R1ZDcE8rZGJlc0ptdWpzMUR5TFZTcDJVOXh0SkNsV2IzcHpEbUJiOGFHVERYVXdwc3NKeHFmVEZaQkdVUnRuRENFdmZBRmlZSUt1TWd6bXdUV0JGVll0VUxYbmhjWElMRjBkOFJ5Zkl5ck5ndjFuM3FFL2VNM0N0SEZQekxNSURUdVZBTzRzaEtoY200M3hFaDJqQjZWSUtKZEVWYldHQUJwbzI2UzkzL3phYytaZmVycHZQM3RTL2FuYVlQdGFudHlyQUtkUTltQ3VqZlJtKzRINjJJZWVURG9IUWlRajdTdnVlK2NTRFVsbm1TMW5pa2pza3NYZW0wMFF1UEo4MldZYlYvaVcyb3Zka1M1aFljRnU0TFBKT2VnVUhKb21VREprL0JYUUN0d2k3ZUQrMmJqSHVmbFdrekNOVEtRRUt5OHpFdVN4dVQreHl1RFRHNFo3eTQ0TVRPaEdFZzhxNnh6SXFtMmh4T0RNamM0WVBkYWVkTHBrdmYxMTdWNXVuQm1KZ1ZwdFZCSkxxdFRZbGZGWXVUNm9ZREg3YWRvS210TEN5c1pBNVlBWlJSNU5HZUFZbUFpdXFyVkIxV3hDVEtSdFkyNFF5c2hVczVWTElKTGxMTW80K2krLzc5eXIxamhYUytwUGp1cVo0aWpZM2s2Wm1ERmlESVJYQ2NSSlZLZ1VBU25QcnZrVzA5YUkyanA5c1g0TDZqemRQSkFYQ3RjN3FLRkZpUVprZXJrRXhEdHdQdHhqVjJrVUd2T1lDY242K1dvbUgzZmxTbGt4TGtjRnJUZ2lPNlhwa3NqcTBXWEZrc0k2YlFUUkJVZXZXWjRtWHRFWUJoTnAyNVZoTmJzTHU1Uk1DVTBkZlhjWUd4aG5GcmZsMWRDMThNTlBCTHU5aEFLYkxyazgyK3VDWWV1SENkQWlpN0ZuUlA3K3o5MDZYdm5SNlo1M1lUR3Yra0RmVEZ3UHlhMXlRTmExc0NhQWVNeUVndzB4V2pkTmV0dTNDb3htb0dGYXpsTXp6VDJwTXEzN0lDcmRnZGtWZHRaZHE4bU9xNGRFUXNhS1o2NEI1SXY4RW1JMmh0cVRTNUJ6UWNBTTZReGRhc1pYZnJSb0N0OCtQcVdyQUd4eFd4ZXNYUjVMc05hT09DZ1lLV3h2eklBdHcvYVhON0pxaWl6bStYSlRPRkl4TDg0QXFSd1RTR2EvTDlrR3NWVFlyZ3cyZTdDVEpBS2NGV3M5WkRGUXhDaXY3MXB2S3FVNzkxcGNwSk0wakRhOENVQWppOEhPb2lIMlV5WkovSTVJNmRvOUtORlRiTlE4K0xLeWNBT1d4WGdFVHREZkswUWJGS2JrbjRBZ1VOU2duaytyOFc0RjVvczlYWXV2bGZyYm9IVDhZdmlTSXpkamNpSmpNZG93Q1RPLzlZQnJSaGduaDl2YUF6elI1b1RoRklUWjg2RHBRd0FxNTgybktKVllaS2hERUVyQXQwSEZoa3VOdnVYTERKakZaa1hJQWs0Q1hCS0lGSW4rdjZYeUlYSThMZWE4b1hPN24ycW1Nc1lBK1pDN2RnTS9acGxjdTQ2TWZqY3JvNFhmeWVKV1BtbG9xRENaS3UrVWhoVkpyb1VoNWx3NEZwSy85Si9Obms1U00rM2NTZ3dlQUgwTy8yUTB4YlZTczNNSkZoU3dzMEpYbmxRRjdSbjVXZms2K2ZYQzVSWkdIYUZDZm9GNjVZcGcrTnhvZUIwb2FsWjFiWmV2N0VDYWkyQjVHMUVpdE16NHg4a1l0bHhBbHhGdDJ2V3ZKUG1XbnJ0Qnd2K1ROd3ZUTmVVRHhQQXpDSmxsWm9KYnl5YXdsWWI4N1VaNGttZnZuTVRFVjdlanlUYk9lK2VJRUcveWdDeDFrRXF0SkhUQ1l5VDFFeU5hREFKVm1DbWJQV3NySUo4RUtBbTNPYlBhN2MwWGJkbUtMOVh5dmt0aTAwaGtHbDRLRlBhd1RRSDd6ZEVpN0JLQ2t1bGN1N1lCK3dvYTZEVFl1M1FyM1d2blhHZGVOT1BvZEExaWVQdGJHd29TLzVVUHBGSDRDTGZIVnlVUjNEOCtNRWFhMUM5U0M0TnpLUlhqNGFuOVQ3YWk1bzQxSXBOK24zaU5XQTFkVS91c2NwZG1UTE9EQXhwN0dLYXBzQTB3Q0IwVDkvcTR6ZG4xakt4VURYZjlackNzK3NyaTZ6WExJTVBCSlZTSUVONTYwLzM1N3JnYXNnejVTdkl1QUhHOVlLalFMWkkvQlMwaDRIWWU3QmNHSkp3SVhRU0NqVUpXZ3pGNUNEWm51Rm9xYUhUQ3Y1SW5rMnhmbzJ0c2dnZzRsMUpXM3lTRXhMSmZkRkMyWDhhbVRhUGRCSEQrUGxrWURKWC9XM1IweEx1MFc3TjZlKzBySUtPRkl1K2I3d3R6SFVnV1ZybVZPLzZBR0xJQkpnQnl0dXdBMWJRZ0wyc0x4S1dUUFh1cXJ1eXN5NU5YSFpDbE9XVFM3U2tKVkxwU1hxaGRmMkpEWE9WU24yRkRWMVdpYjR5ZlFBWUIrUlVGVEl5SGpMc3VheXpTTHYzL0k5VkRES01IaFhNL3JjNGp1YWVhUTJ2RTlMayt2dlUwZSs4amMxWDAxalFjQXBEbW9MNUZiZDJFOE43QmxJZ0Jvdi9IZTREaTByOXRjQ0NGOS9rZXVnUmJRekFYZklOT0p2MHZYRFpjNG9GUkZZUGhlQUZsRjBrTno3dzRubTZCRExIY0lXa0t6bVlkVUhpVnJNcXl6VTFzRkdKMmoxK1Z5Wlg0aU1JOWl0Zldhak9oSlByb3RGMktMOUlJK2drZUJIcXBXVFVDZWNsVkNZMzF3dlVsbXFxbjdBUUo3amlWTHBGVXlNa3VCN1JpczVkak1ZMXhZanJGU1NUUmZ2aytkUU4yM3pzRGg5R0ptYjlpU3I1MHkwVlhqWjE0UDB6QUphMEFyOXdNYmZVaDVoWTRNcUM3SUpzT1dhTXVMeXFFdm5WRUlOektMMzhuUDFPWG92eTc4VFF2aVMwbXJPVXBXTXQ5eG03ZE9vRkxUYkxXcEFEajVZMllFL0svZ2JWY2dWRnNpcFdnQzgvcllTN1BMWUhSRTdOZWh0Z2hteVBqQndLMjMwYkd0OVZNT1JNeEY4VWE3d0trQTcyTFdBNUswVFBHTGJZaGV2azJYaEQ1TVVmR21oQU1PWnp6N01TdG0wOGlrd0pNZ1FGajVFRVIxZ3MxTEI1UGkwbW10VmltWklTTVZLSmxxQ1VSNTNuRU1XakhqWExHSmpuQitXWVEyVzNuTi9zMFhpVFNVRDZ3QVNueTdldDlNaDVDYzhzbXp3VTV6YllIZEdVSlNyV3BMRFcyN3poM1hZcGdtb0Z3M29FRGFqcjkyU2owNWFxYUZSOGZoKzlsb2ltMVFzRyt0b2phRjhIMzJRNkN3T2FtVy9LYkowQXEzUHdpQWJyWmhSV1ZnUUhuRkZNd1NXa1l6WVRFdndKenNvWUt5Rlc1S0dsWXBsQW43QUJPVGw1aW8vNzlXM3QzYnh2bDRTNTlISHNMQUI1eHNEb1Bqak5xczNmQ1NTMjhEbkI0YW1NZlJzd3F3Q2Rid0MzUUJVa1BoT2dGTHBKeDFtanZhbW15enh1SkxNTDM2RWlVdUJsRUNNWEFSdk9xMnNmcno4Ym4zMlJTOFlrQWxheGt1NUZ1c01kdU9PODhQQitnN2NBM0NyY0l6TzdmVGI0LzM4OXQrV1R1d01nRXRqbE9VOW1xRFNFVUg0Z3ZDVUdRcnpDYm91azR2Z3crcjh3R1NzVHZnL21GU245dnhjMEd6MUdhdnI4RHZIWkxiVVN4eEV6NjRWcTFxSjgya3JXTWIxbGtOYTVmYUpoVXhRTm93YWRMUkxVMm95MkpWek9mT29PTWlnczFiSVVjcHIyOFVGc3hhSjRCSldZcXF5eXBISG9MMXdGenB3ZVZtcU15NkFxZitwT1QvM1ExQVNHM3pBSXFnNVBqeFVlQzJMUUhSb3h6WnI1QVBRNmtMZWh0VXV6dWFCeGllTFVmcU10SE9CaWhFamUwVmJFSFBmMFRzdEM1WmdReU1pYlhWaTRjR0JMUG9KZDVqYUd3SFd2dWY1WnVTWE9Wb1haSnJxdWlsUmkxdG1xQlE1YkxYaUdvekZFa0lOaGRramE2U29RMWRobFZHU2I2T0RGNnliUUtOSldUNlgyM1dZSmNCSkQ0QXloOTVZeGVjVGcxQ3EreTN4WEszang4VUZuSkR4UVIySkJXdS9iWDFSbzJzRE1wd3Y1dkhGS3BHQitMTW1NMk1WSExKcVZOT0FDNTNid0xacFhncXJhbEJDd2ZsQWJHQko2dUFYbEUzYTFuNEFjQy9jdDBNWnAxVXpXRlhoRE5haG5mK21mSXFCV01oNWxsR3FNNldTYXgzNzNJVlpZZlB2ODZRajg1T2lKRTQvS1RpOHRzUFp2RjIyVHFtOXY1a1dRZHhFVy92SlgzZm10aG9mNWQ5bFVTSlprTjZ2Zmg4YVJFdXp1WDV2TGt2RS9rbHY5RHY2QTU2RGNwUGZlQnRSQUdOZVRJeFdvdmEzcDR2M1VuRG1DYlZrU0pXTmRGaTIybElEdHJMVU8wTUY0SFNKTWJDQ2RsaGswWjhDZ0lkVkZkaFdRMmtUWmJseVlwVUIwdGd3NzVOcmNZblJhd3RUZ2tDRTU5S0EvbjVnSUwrd3dBMUtYVTd2RFYxTWMrRDRSRzBsbTF4T2NoYzdNdmhnMzdGU0NkdlI4NkYycDM4UmQ1R1lQeXRXWGhVR3h4bGxDYXV4Tms1V3RpSmw2SlJQMjNVdWdoSWFBTGNQSDdleWhFbENyZkkxbkl1QUo4d3hDdmlXWFFzdTI0NEZKYU5OZ3lNVFovNVIwREkwU3pMUDQ1cUZaSDVRWEh6bUFTeEsxSXpwekxRckxWUmRTbVpXbnRPWGlFRXVaTy8wM0Y3ZGZwVEU3OHh2cUNQMkZ3K2ZMWUFIR1hkaGVuY0ZsOERwanNwRlNLeWFzNnE4S2ltTFdtb3hSNXRGSFlOcUlPYU5DZDg3WFdER2hhUjhsSmhnbiswTzdKdFNFeEhTUXFTMTNUM0FtMjBoYVNVNVRwMVhQeFlGNTlyeWs2T2F1SENVcTI5Vi9zYTlaUlZEMjBFZFp2NFQwOFJGQ1gydUVvVDJ5eUo5aS9Dc3JnRVl5TXBDMWRwVWh0OFVGek1jL3NvS1RMYk1iTlN6R0VJMCtQSjNEREJ0QmRSYjVaWFZNTDJ3S3I0WEN5QXM2cUNsRnBJVXhiazVNTDkwR1FNWEpqS2J5SDZUZlkyVG5nQm90YXF1SFdCTG5odzdTQTVGWHdzdXBUM0tQQ2h4bzYvL0RBQjE1Z2RaaC94MWRGK3krUjJCZ2xRK2I2MnVubTFtTDVob0U4TGFUdDdlcEowTGthWXFNSzB3RUNveStjV0xrZ1orRXJKSmpXN0t6ZGN5M3JnSlZrZU0yQnV3ckZwSkk1THB3cjI3dnFzWnVHRFhTQXZJSWF0WWk4M0swZ2EzUS8remE4ZGJiZXBKR1ZTZ3VVUzlWak1XeXVMbUoweXNvWVhUUVB5N21udEhaOW52ZCtEalo5TzlVVFlMMHlKUXRxMzE5WVFTWmFuZFUrTEtLYm5lSDFnNmd6eXRXUXNOR0R5SkZGQkFpd01Ed3VkdWRDc0c5d2xPb3V3cVVwM2FkUEhlM2VYVkhvTUZCaDIyOGphWm13Rm9wV0JHY1d2eGsvcUt4UjQwZlFtR3QwZWQ2TTB2WXZlallBU3JEVEpUNUMrclUxNTZ4cFpHUk5XUm44RE1vSXdrQWM3dk9xUlhvQjI1VEdOcncyWmRUd2tscGdRM0RXODF0bFFJdXhWRmw0TU9WV2RyUzhmK0dlUGFDR1ZFSmgrWHB4MjVoV0RCZW1sb2orYWhKZWxZN1pZWTQ1Wk02eUpPYXBSZTQyTExuU0swb3U1QWRHaThWQWxzUEtqSjVBbmtBUVUzUmVoMHdPNTI3MGlMV1YvSGRaODY1b1FUOXNINDZIOTkrd3hjNTRyQUJlalp2QS9BR0NyWTB0STJLQTQvVTVrczdtRXpuMUZzaENoU0JsVzVqeXdSaWlrdFlqWlp4eUhKeVRJSlpqMEdSNUFtODhlU3ZQRG00Q3E0RElyeWloV2pSTW43S2k5ZGtnT21aR2tWbWplb29wS1FRQjlWbW5oblF2b3pTbFBxN29WZHFwaE5nK2dYQWNxTXFsRVd0aSsyaUs1M2lzRUF5bW12Tks3aHhITGwxeWFGOHRWcmF2cDFESTZsODJreWNSbWZVeDErZ1FmSGhuTVBWaGRkSnN6THJpN2ZXMDNDYXRXWXpZZDNDb2h4QXhoTkwxZGVxWVIrbGJHdDVTRFoxNk9FcU52alI3TU1LejVtMytRbjVSQ1daZVdhbU5aaVlZa0Rub0pXajlVQUJ2VnRiaE5NYkxjVmFIbUVzWWY0T3BuSlJpNFhlMlY4ZnEyd21QUVdsRG1sQVRIdFpJcFZKUERyazJtQ2ducHJpQUJDS3hoQVMxRFNUbTd5VjVmZnNWSk41dDN0TmtuQTdoMFZ4bFU3RTRLTHNyYlNUcGZ4bGp4VmF1RTJFODlsUGdGZXJzSkZCdEhQR3VjTUJPVFBKRURRTG1wRVp5NnhnQ1dGWDJpR0Q4YTJCOTRXcjJJcTYzek4vQ0lZVUdyS1ppdUJzUUZIWkY4TUxTd0lvWElrcTFWdDZlb2RqRVZIdEFsUGo3VEtBRGFJZVNzWWdMRWgxU2FPYWdUdUJ1YWhoOGR6dkdJa1hacDJQd1YrWmFvQStLQ04zajluSVZZbmhoL2FOZHRieGsxWkVTZk91Q3NBalRGdVNMUjBqblVSZ3hETVl4WnQ4RTA0QjM1SmREWFFNY2JzN1d5czhncldNYXBJUVRRQ3hxNzV3VHJLQ3B6TG5vUTJGY3cwSDhrNitrQ3haRnE1UnhrWEoxYmJ6NU5MallWQWpESXVOSUdENUxobnoySVoxM3NyOVFRSmFHVmR0QXhZaHFzeUZmaUNuenc0QUU5Slo2d3djNXRqMFRWSkkzbGhkSEloR2ppZjJvTnpKQnhvcVNHYlREVWJwcEIwUlZoSVVYU1lBZzFkczM1dEpYc0dxUVl1OWRaNGZtMXJHSnVkcStaZENBU3Vtd2ZBczN3dno3ZW1HYml3Rk11K1p3ZWlPa3FzSWJJb3hjQmxrNmF0a1ptcWZCYko1QXp5akZHNVkzRUlGNENuK29GZUIySFRJRk1MeldrTkFQTGJNRUozNXMxS0doVjhRMHNTM1FvRkdTTWhNUzAzR2NCdXdhcTV4cjJ6QWpwWWpST1FjWjZXeHJjU0N6aWhBQ0IyZG5sVm5xZXhWazVaWWVrWCtWMExUSk5KTmdXalZnc2ZVcGVpZlEreGh3Yk8vTlpOSG9jd3JrOXZ4VWh5YVN2bGFJT2dwT1BLQkJHTm5QTjBYMWVEeXc0OVMwc1VoQXZiRDl2K04vMWcyL25Ddng0cmhPS0RCeE5hWEhic3Iwd3hnenE1bHZHM3dNaC8rWDFYbXBuYXdSLy90M2IyL3Z0YTI5bWo1NllhaW1BYlVrMHl1RUViNTlXdDFua0w3QWhEY1FXRlZGa2hwL052M3JPTnRQTHdhb3ZHYUgrWWFueWw3ZHhnYUkrWkdzem9hSUhBQ1FZV2dKYnJEOXVKMS94VTI3M3BwY2VHMi8rdkRSeDg3RCszTTMvM3hhM3Q3RnE5TlBpdjJVckY5d3FQM1FxVDZYTE53QklvM25BR2RNNzlmQXZUU3JhcUExZFAxd3VIWHNnZUxYODJiWEVlMUFDMElVOUw3TExLc29UcC9sL2QzczJFR3huK0NuQ1BxM0FLM0luZW9rRC9xdm1KV1I5dzA4ZCtQMXZDRFVFaStPcnErck0vTCtXZDJTcE5TenBzajd6RWNpUGNuRndFMmVWbGZ0OEswOHFTS0FqRmVSTGFTT0VlcUdPUUJVcXU5OXhPdk9iQks0eDdEUFFlZk96MzJwbS84ODNFdUFwYXJwOEdRSld1eldqanBIdGpVTFdabEpYRHU1UWFkTHA0SXRkS1V6ZVhxOC9mczhmZUtiNjBnb0VFN2tGbXk1RjVCNjNkdEUrckRDYm8vbHpJSGNCOXlNQzkrWXFyY0ZUc0VuQVhWMEZZMFMvRmxzdS9vM1NYTEdvd3NLaFBrVzAzKzhSU0hwQkRKWDh2QXplYUIzWVppaFV4WW1jRnA3cjYwZFNFc05pZHJWcVlKSTFXcFNkNHYwWFZRZ3hMcmU5aE8zSHlDdU1lRmJUTGZjYTRTM0FXc3dwNW03eXdYWDZtZ0VvV2UyUVd3L2tOcnNDcVgrUHhvMmxTVExmVnJ1VjAvcDU5T3hCRUFDa25NY0ZhT1FLcVRydjRsQStZbDdEMnpjTWVtSnE0TU9HRXhMNFBMZHNjdHYyVEQ3YTlLOEhaa2JIcmdjc29HdFpIckMxKzhNSkxyL0RxVEl1T0hyNnRNaENkZ3RLVnl1YjhOVG1IZUQ3d0FseUZBMmtVTldZT01TSStkZDQ2RW5LdnliVlFKQThFVUt6RXhOSTgvL2tLNHg0WnNYeGpCKzRQdmJpMVhmWnhlWTd5T1dXTzlYak9pOWltMzkvZEF3Qm9WUW5HZ1RkYWY3UGl0cFd3OTNPNUtMdWxCRnkreVJjY3F6dEF0NCtQUlNJeEZBenFvc0dWUUV3MHBWYVdjcG0wSytDSmt3OWNDYzZPZ1Y3eGNlZGxFVUl3d0pqelFYUU9udld4T21sVk1ZL0hFTjNqMjFvdFF0S0ZGN3RIWEZVQ0xoNnFyRDNDczdLTTBuTytKRG5jc2didWk4QUYvcTduOEVyZUxZRHQzUVlKenI3MUdGUDMvL2V0R3B4TlMybXJaZ0IwM3RaZURPT0J5NnpveE5sWkV0b05nR1V5WEdxZWhvRjRnWWxPNWN0Qk11ZS8rd1R0eFlWL3JzakRtQmJjVm5leHc3THMzV0lTN3RsWTNjcXNHa2VXUkxTbjBrVDlMa1d4NUUvTjgwRVB6dlp1dWdMY282b2ZBZmNsclUyN3NhWWkxaXlZZTdDa3UraDlOekZQQzI0alZZL2xSbE9ncGNmYTJ1Nmk3SnFpd3l6V2Z6cC96NG5PdU1sTUR4a1FISmkwSWdZUFhibWZTYmYzeDdTdGlCN0xQQjdMN0pDQmUvTVY0QjRIdUtkLzZDV1F4NldaeVJWNFlPSWRpZ1pNcTZER25nVnpQNnJ5MC9hOWxWY1hRUnpvODI4Nm9SRExoZElqQnp4RWc4eWszaStTVG8vOUkrdE1EQWlqenl4cEZiNXV1WEZaOGozNVFOdTdBdHlqNHJhbnd5SndlZFVTbWF6WWE3WThNbTRBNVc0NE1pdndJd3Vqa09PbjBHdDhmQUFBVkY5N095M0FwUjlXc3djZ0hDdVdrWGhSOWpqaEEycno3LzNoL053cUVLTXo5aGRCcWEvU2k4S3VBUGZJaU9VYmErRDJPV0pSeDFwalFhVlFWTmduNXFMeEVCZXRwZGs4UTd0Vk5DWERUbGJVWnVmNTgyODZzYmk2ME50UnVrb1pGRmhibW8wdVFxMXBjSFNwN1dHVFpydUpxSjVkdlk1cHVlNWdQbkh5Z2VrSzR4NGR2Z3JjSHB4cCthVDVxcEhNbGxsemgvU0JWWFdnRFVTSXRUQ3V1MEJraWxDenZvSWlkVjNzR2ZOMDdrMVgwY2NoY0x3SjhQMTdRajZ0NnZGMlRLdTZGWUk0L3I0SFo4ZDBGWEk0ZTNRVS9OOTI1OVRhcFk5OXFKMzVvVy9wd1JuOFF4RFQxeTVlaWJGSUw4L2xTQnVkUmZCcCsvMGIzVTVIWEJRQU1abVJaK2doZis3dXE4aTFIWjZna3N4R3lCSndlbGdkNUZoSWJuNnAwNkRFdEVzdm9WcWVCNXBQaU9GZEFNY0Y3ankzaSsvLzhYYndYLzhEWklMOEdiVVppM0U3T3pET0VMaCtBazBHeGIwWStQUUxuVnVtZVhpRFJ3SlIwWXNRUDNENDNpM3Y0NmZhd2FPL1U0SEsrN1U5azlBUGdRRTJCakJXTGtKNG4yOEdybmNiUjZ1eC9haW94T1p0bmdpNG8rVThFNTV3TXJLbExzMk5OQ29VcEkrWlZycldpNDM1M1ZHdy91SmVueWtEWG56Y2R4NDlPSnNQMi9rSDdtbVhmdU5ucU1pRXg0QXpJNFNzYjdjUE9XaEN5ZWdRRVlaWGtnM25ONWY4SmNPc1BnbTh0bWFJYlhtK29qV2NsY3RzbVJqVWNPQjNiaGpxQWFEOTRwVmpTQk1qRzg1SUFvWXQrY3NGWWdGN09qNlJXNjV2SUttZmU5UFZhWHM2Q0VLMFVlZlRnVzk0SG9FWUdEdXVzZ1p0Zk9tZGFER3doRE5UUUNoTGtjMGRsd080UDlzMy9xWUFrMEZaYUx1VkRQY1Y5QTBIZW9BalJybHJTb01hZUdobmdEOU1ROW1JTDdNZ3lZRU8rVFd5SG44dTVkN0JOb2hEWEp2dUxDOVRBTXV0ZzU1VG1NU0ZLWlRPTHdsdHpMUTZCQU50c0NDc2FNdlJvT2Z1dmpvVHNVd2FhNU15ZzVwdmJtOEVLcmtPOWdzbGRpZzM1UzJaQXp1S3h3N0dpMEplcXNNT0xnOXdmL05uZFQwOENBN0pWN2hSTkZJWjJoV0VxSmpqNUpoWlJRWWdONmdZbTJNeGZ5K3dJdjBaWms5UHNSbEU4WHJjd09BWjJtWS9GaW51Y2VPK0JHVU02R0wwZWt1azdvMDcwOEZaRlZocDNheFVIYmpvVWd2QWNsbWlDZERLR3ZQQWxMbUVLOFJjeU9oVUM3eDdRaE82TUpGTnVwcWFJSm11eWZQY3JycmovbU81Q3VlNnEvQWVPVVk1YkNXeUtTUjR3RkgxeW1abHdKRllVc0RaZnhEa2RxblQvY25sZ2dsQnhyUlh0VEJlSytJd0lOZHZCU29KSTdvbEt3bzFBcnpVbnpPby9SdUp4aFlrd3FKYkFxK001bStEN0FyRzlRSEI5Z2RoeVBOWXZLTzhYWFhBQkRPUFRteGtMZ2RjSHRnU25GMEdWK0VpQTFjZjRVMm9tc2YrQnl4ZkQ1azJNYUFwUEJsVFdRSmZMN0lXUmM2a210amNURGdVVDVoMkFBQWdBRWxFUVZSY2JOMUE1WElBc3QzREtGODE3K1Y5Y0tXNWM5SXFuYU9Xejhnd2xoOXZQdWdVeUM1VVJhVGV1a3d0QURjTHhjNUxFQzJ2YUZ4TkNNOHZTZ0sxT1psRkozUjFuWVlaRG9wbnVGaWhuYmpqSGNkajNIZmUweTc5SmpGdUtGWVBib0wwTzFzSlo3b3RrSWhnQXA5dnVTT2NBQTYwd3pmbXJTekN6VFhqMFcyQmdSMTRnMEtoRldGUVFKL0RQSzBjbnVJRTVYejNnSUdSZFZnZTFVc09IT0NoMlloSmtwMENsMXdEN2JCVWVKa3N3QVM1L0pGNjVQSEFZVGpWc2VvMFBWNkx6UE5CejBIalE3SE40bjZScS9BdHdaSFk4dU44Mk00aGNMdW9Cb1VoenJ6SHFGbWV0MTVVWWlsang3UU1PSjltQXJhMVNpMVpGblVBakNZWUhlYXdGY3ZObnk0Mm1MREFkWEhLT0hJTktpdm9YRzRBbkZLb1Z3anFFa1Z4T2NpTjdvdThHNE5XVUtkemQxOURMQ1k2M3JWR1JRY2x1cU9VbVQyZ2ppS3JaVnhqSGFGUU5UTExleWpTR3h2ZHM0blZGK0NldkwvdDNYSjA0SjUvNE0zdDRtOVljSlloRCtkajRia1h3SkNKdVRSSFFCZEJTcTNZSFcwSmRtWUlVMlRia01BTm1aOGRXTjdxcklHVjgvcC9ZUVcxMGl1ZWQ3YWxNc3J6UUpuc3VhTHQ2KzZCNUtyQis0L1dUeTJVV0tNdUpBZGNIVnM0WWtmOW5qQzE4SzZHcUtVV2NIaGZTTFJNZlNGSWlHOFRZVnZVdk9SeGp3ZmN6cmpkeHgzNG02TFErU2dsQnBNb3JhODd4YmRRa0dKRzF5QjRJaVNVdExDamZGUUdHbUZ4b2pxYjIwWHcxQnI5NDcxaENqaXNPUWdLTXJTVzVRc0hwWDFSTmhvWTJuSmxaWHBIaU1kTktaZWM5Vm5hTy9kR1pselFWbTFzcGROWVQydk9kUEpoQittYXVoWTNCenpSdjhIenZ3NlB6YmpuM3ZsbXlTcklTRFZnOFV3WkZCWVUzRWZBby9QSnFyaGdsRlVCdHBNL2szOGE3L1c1WkRtUllubUZrdS81eUhmZGNrV01EMktTYzYyUWFDQXprb3JIQXh4SlpIQXlVaVE5UmpzRHZ2Y1pMRC9sb0lseDhid3cwMG52SnVCa2dUUlc2Mm5qTm8xK0g3TlA1YXNOQVVGczRXNDVYSHpjZHh6TFZRRGdncTZpcDQ5K1ltQ0hDa3pDSnVvVEQ3YXpJSjdZbXFYbVZ0SldwbFM4TXBYMEtpdDh5V3lqUllqQjJJZzk3Wlc1SzBTVFRtalhKdjFCNElGeDVlTk9yLzZidUNKUWlCR1B2QVhHamRyWXdWSW9DOVpOY29DUGdsUHVpajZ4dlVPTXE1WHJ3Z3ZKYW9iS0pKUmxEL3NPRHk4emNFbXpXVVB5WVhuNG03M0FUa2Zyb3VMK3JZRTIrWDIxMGdvbVdBTERsK1NSdFBWOXkwR2haQlFPekhGdXF5VmNJb2U4VXNoK3ZucEZkSjFaV1hrUTN1dWVaK0hUY2hjY2VXQUFzR1Z3ZlM4SE4ydWk4c280blgzak5mUldCd2Urd3VSTFE2dXJZZU9sUkZjc000Z3lRMHBLNXNjdmg0cS9QZjhsQURld241OGMvclJoVXlqbGV1MFVSdWRHS1JON3NJR2YwaGVFY3hRWEEyQUdXV1RhMGVreWNwMXovWXFzVFpGVlFmK1UzbzBXdWN4Ri8zWFJ1V3ovNHVkN3BtYkFPMkdIVWxaQkFCN0JldmFOVHpMTUNpaEdwc2VaaWtwNFVXTWxReEhkZzhybjg2QW44WXdPVkY2ZWN6bUFlMi9QS2t4OWVWTm14TndESitBVjJmanF5QjFiQ1VQWGg1Z1FabjN3b3FQRWVoa1kyYTBZRXdaMVFZSXhxZXNadkE5aXhOSjAwbmhWcFJVeUFKNXAxV1N6ZThDKzV6QlRSZVBxOGd2RW41ODlkZUN5bm9UWGJNSXcrbzFveW9RVXZQcUJ4dHNQTzJ2djNlWExVc2RDRmJ5ODlWeVZwU2YrcnJyako0L3A0OTVMd1ptek9ObGxndFJTQWg3RFFtVkRRbk51QXJ6RjBVU0tyb1Z3dWViSGpSbXBKZ2VjcW56bUFaaHErbFBjSGZyYnZaZDNlZEttQUxwMEdldGFJempQTitYMmtlVk42WjM4dExla1hOSTN3RmtNNG0yc0JOelNyL1NNYXRwU0hHVG1XTUxldWJDOERJNTFITFhNT2w4dS85clNzVTF6RERabzRmU3FPMzV5T2s0ZTk5dzdPM0Q3Q1NtaVhZSE43RTJaQlJ2dGZQWVh0TjIvK3BYMjhyMUVGWlZsTVhONzZROStxeDM4MGU4WGVVdCtHS1N6cXVxMW5XYyt0KzAvLzZ0b3pzTUNUVEthUmY4UC8rTFAyOFhmK25jUXkyUlhnQmNHUE1ZVWFIV092azl3M3p2T3Bac2tWQ09wMUxrbEdITkpNOXI5NjhwWlBSNm5zMjlnNEZZakxVK1g4UTFnZVp5NWNQRGlET2RYaFllZytkWHo4V215KzAvYVlBRUFBdTZ4R2ZmaUIzNHVrb1h3bGk3SlJKb1NFZS9mK3JKMjlSMy9aQjBqSzcrZS9lbTN0d3Z2ZitlNHhKQmxSLy9MTXRpLytSdmF0Vy84WjBkKy9xVkhQOVRPdk8xbHZNdlg1RzVQR3IxK05SSUorT0RjR3dxZ1U5ZDh3WXhuV3E4Y295TzZoSnZQdnZGYXFjYzEzTkhLbGViUm45aUttQWlBekw4NEFXazFyUFlaUmROSUgvSTEzTWZGSnoxb1Y1Mzh5YmIzZ3FPdm5KMjdmL0Z4RGJpZU1CUEw2NVJJbUx6L3dwZTFxKzg4T25EUHZmdnQ3Znl2UGhBY091ZlRzb21tNzdSL0xJWDltNzZoWFh2MzBZRjc4T2lIMnVtM3ZaUlBKQWZ3eWFKUTVkZUtGZWpFNHBXSnVyVmtEdGhRT2ZOVnV5Q29rSEsva3BhTEJIVStPbTlNRWJqa1lQZ0M3N3h3VTAycWlMWDd0RjNPOUUxbEx0bXJEbmJaK1pvbHNQR2xkNWNmdUlUTUZjQXFkTWt5Nzk5Nlc3dm16bjk4Wk1ZNysrNkZjUitBK3hONHBHWWtKT0Nwbi9zditQcDI3UnVPRGx4Z1hJc3B1R1pGcHNZQzFCajk1M2tWN0pSQm1Jd1M2TEc3a2k0UUc4YzZlanNyMVhUMkRkZDYrQXpQQ1BOTTRFM1g4dHN3QTBCZGxkUE4xUS9BK1Y3Skh1aGxJZmQ0ZURoZmRjZFBUSmVUY2NsVzZUZ2hrR0FGREF5eXVBcVhGYmpGRWkwK2tvNUVNc3Jidi9ucmo4VzRDM0JQdisxbGJaSjNRSFJYT2JDN3lsOFVXcUNXMlZZdFpDWWtXd1h2djlHTFlWSStlSlRPQysrbTZIY2FjTTNIaWN1WW5sSlN5b3NuZUJ3QmtsSzVoUXR0MHJvUGZtMFVsZ0JLbWxodW1nL2IxWGY4eEdWMUZXcTJCYmtvc09tNy9WdGZlcG1BVzFzd0ZxeXhiUUQyNVFMdTh2S1NEc2Yrd0tWYUM3MlgzamRUNG1LMVRlN0xyeEVidXdjTzIySmRIZjNXOTBwSHBzZmZjSzB1UVBnTVFHSGl5eVZDMmpQbHQ0eVVXa25nRGF3Rkpva3JxYXJuTG5mNVZ5c3RTNExIQnU0Nzc1c3ZmZUE5UGZ3ZGxUUWk3WklMeFBXZ3JjMTd0NzUwT2o3alBraHFDb2NhWTFoS0lYOE43UDJidis3WWpIdm1iYmUxdVc5UHI1ZzJQcmVjRytyK3BqMXMrbDVocTZrV2ZpcmZYb291cG9JRXF2V0ljYmM0Z0U1OVRqeDFPcXpsazMvay9URjFUdFJ2MWlvb3AyQ2xUOHMrcDI2UDFxRzI1ZEM3NHdMMzdQMzN0a3VhVllpVFlreXJiTVM1UnZIN0xndmpQdHlCQzdzbC9RdjNGdCtBVUpYN2R6bUFlL29IdnExTmUvMnRPem5wajM2cEIxTFBraEVYcjFwYWJiVDBaeVYzNUlxQkN0ODV1QzlMQURnOS92cnJ5ajFuNWg3a1ZRdVNwQjJKWkNPMmgwSzFrRXNzVTdzd1dENnZ1ZzdpbGxZc1VIVFhYQmJnM3RjdUxWbUZvaGlJNnEydzFERDQrTk5sY2hVZWZoQUFrOEc1SkpqZCs0ZkI3YnBjd0cyN2l4V1JaNC9NdXdIYk12VlVlK0FJS0RKbHoweHdpQk1YZW9yZ1hLd1AraWNWTnFiSDMwREFOWTJMQlJSbDRRWHVYS0Jna2dHWi9HSHBBU1NndGIvQmJRajNpbXNCdXdDb3AyUWl4RlY0aWI5dDIwL0xEb2o3NzZOMG1BT3VNSjZzMWkzUFRKUFpzYlIvNjdjZTM4ZGw0S2EzR1EyekcyeUZGaCs3QjJmL2ROc1JwK3Q2Y1BZRDMyWW5rdU1jNnR3VURMaGMxdy91NG5VYmJUbktTV1NuRU5HekpDeFJhbFpVbTJGZld3a1ppbnBJU1poeHV5amdiZGlJZWo3UG44TnRtMFR4L1N6SGk5Nmd6OEhDTDNsM1F4bEo1bHJWREo3akEzZDVxK0tsRC95Y0VKcGFncWpJL0d3WUJ2V3Z1d3AzL2FNakErZmN1Mzk0UHYvd0ExWURyRFNqNHc5QzlUN24vaTJYQjdqVHJweVBDKzEzaE5ocXN5ZkhXQVJ1eW1TTFJ2S2R1VnhycVVZQUxidE5hR254MS83QzVibTdDaWt0d2I1TG5oSFlhOCsrZ0hNcFNQQ3lQcTVDdDBGdjRleDNFeDMzWUFVejNhODVhRmZmdVdRVmpzNjRERnpkTE5uN21hd0FXaURwUDFudi9SY2VEN2huMy8zRDdRSzZDaENFUUQvNDI0VloyRWgzVU8yMC9WdGVkSmtZbDkrNm8yNFp4akZheFUycnYyc0Y0SnEySWw1Yy9GcUJyMWprdkl3TG9GZkxUM0wyTGdoL0k5STQrL29uKytJbUNaTFNYZjdNZ3dSWVpRdi9BR1htWVBweUVBYytWZ0JQMHZibGk4c0tYTCsxaGxaUW9vc1FsZWY0akxzQTl6d0ZaL0l2WkY3a21kd2ZKNGlkdG5mTGk5cDF4M1lWWHQ2bTNSMDRuM2JnR2doZ2VpNFpmYWVLakFRODRiVlBJNTlXQ0kvZ0tnWVBwQUt4cWZUajhkYy8yVGZuL0F0a1B2Tm5vRm9xay9KYXZTcjRUYWttMHhYcVVMTlFXRUl6SjByVmZ6eHNWOS81NDVlQmNSL1MzYjBTcFpKUzRkbXdzY3FLbExQN3VNZHdGVExqUnRCa1phRUVBN3NxbDRWeFgrNTkzTUZXOUY1M1VKNFF6eERvTTJRV1dWUk5ncUZjRnBuaUJtb291cXpLdmZxYzN1UjA5dlZQUHF6MkVIbEVhajN0NEhRVXlUeEczOHcwYm55YzB2SWszV1VxMXRxbmZ3andaakw3cDdsZGZlZS9PaVp3djdkZC9JQ2NxMERtMXkyUHF4Q2N6NjJCNlluTEFOek91Q3RXenZ1TWZ2WHcySzdDUjVmZzdPVnoyOTFsRkJtWTBMbGVRQ3RrWllZWWxvRFZYdkRXY2JkSHJLempGZEoyRDRUc2dSVGFrdVVEd3BQNW1SNS8vWlBwWU9kRTQ4SjQrR2FjYkVZSVVwYWo1VEgwTDlCblRNR2ZXMDNMVE9PNlF4TnJYa2R2L1BJQWx4Y2cySjhxZHZ2YStWbjhmTTJ6enZ1M2Z1dDBYTVk5L3l1THE0RGo3OURnNFhjR0krRWEyNmtjOW0vNXV1bmF1NDllNUhPcEEvZmI1N2E3TE83SThwT3V4Tkw4bFc5a0lvdGpEbzZrdSt6RmZPWk9wSlZXejRtc3REamZ6cUk3SVBSZmVueXhBSmMzUzJLZHJVU0MyWDlaYzVpRnJueStsUzJBcnVqS2M2UXFYN1ZVM1FNM010TTJKSUhlMnU0WDNOcW02MjlNN29wZDZCV0N2amVGT256MGcrM2d6LzZRN3crZ2RTNlR1QzRTeHRKZ1Ryemd4ZTJhay84d1p1NVRmOG92cHRiTy9zdy9hT2QvN1Y4WDk4ZGpQcU8vVGJIUDNpMHZtcTU3MHpIVFlXLzk5dWJ6dURiV0R0clNQUkJIQUJkSHdMcXltNGQyVWxHZzdLelJWMjNGTjJ4RG1oNS8vVlBDTWFNVWhPbVVEOC91WjYwRGpiQS9PU3BjdmRjMlQ0cS9tL2ErRFpZNjJWTmdsaXlQK1J6V1JnQlRVTzF5Q3NKY1pnUXdaeExSeHErN3Z1MDg0emxGSmdMSVNCd2NIZ3ZLNlBCLy8zR2JIL3V6Z0dzaEM3ZENtYkUvTDlWaFMxYmhHSXo3NklmYnFiZVNqMnZobE9USmZVb3pBYTkvNFE4U2tiSFJHVWFSZnNJR2hMVnoyTGJZT3pjOS9sMVBDVTdDOGxCZXoxdDdtNlF4a3ByUURpanNyL2h1RmVWMGRaSDZnK3hiY1g0WVdGWk1xRlRhYVBDSnRqVlV6VWNUREI1c1Y2cTAyM1dsR0FpT2xKS0I5aWZITTM2ZGxScVhKYTRGT2lySThVRWxQWTk4R1lCN21vQnJjajYwMVVJZlFOZEVOZWw3ZTNuQlpyUTNUVktjbWthdDNNNW80ZFVsMFozQ3RGQzJMRUFBY0lscHR6aXNZMUJRZ1U0b21Zbmt1OUlsOEQwQnZZb3dhek12bWxGdFpYR3NFSDBqb3VubGpBenhnN2l1WXJ1Tmc5N0JYdHZFaWVGZERCMTZ2aUtZeHRIWWk0a044dXpwc0RjZG4zRnRBWUxtWXRsMlU2YTgwTXl6MG52V0d3WmlLbk9abzNTZmExc3dFYnhEY3hzWDRENlZEWHJZRWh4OHkrQXc5eGJOTkN4dzZwUFVOeGxGbDRFN20wRHJIWHdVVmc3V2ZMUlBBZ3FtZ29kZTFWYXc2NkpPdU9Ta1RaRnIwSnU4a1gxVUZpQklOU3FWd29nbFN1d3NkN2xBeDFrdzM2NnpNcFRIUFNad0Y4YWQ4U1hVVzVocEl3M3BOem9hYUY2QlFWMXc1UHhoemRMa3haOWdxdUVzaWM2NEpDbGZOSlA5eld3cWNMSjF2bURnMWxjT0xtQlM2Wm1aa1dvMFdzRUx3WktVeFBRU0o1NjQzbWdjbEwwL2YrVjlCZ0YwcU8vSk1wU01UaElwcllpTU4ybGJaTnp0KzBmQVBmb09qRXVQZnJpZGZzdkw1M2xuZDVvV3I4MjlZVFFvbFZOU0xFMjBDR1VkZU9BT3Jzak9FUWgzZ2VqRnlLcWo2Zkh2ZXBxdUU1bERiUThacHliY0FnR3dYV1F4Sm1KNlY0SkRsVDhrQlBLQ0JaTkpUWVJUWEcydVN1ZjFLd25rdEV1SmpyTmNPWnZXOU50WE0rVURVMFJsYWtaSWl5c2lrZ3EwY21KaVYvamtIdkRoSUpVRmFzeTRSd2Z1eFk5K3VKMWVzZ283OUxxb3ZDZ0VFOWIvcEowTFZoQkVzMkh2dE5EWmNiR0NFVUR3R0dJbG1mVENpWlVPU0ltdXhmVHA3M3FhMjZ4U00wdjJ0NnFVVnlGNFd6b2RuMUNPQlQ3ZXFRRkdKaGVrOFBzNnhkVVQyMytTRnNzWHkxVldKS1oxak5mOWN4TExLL0Qwa1VxLzJMOXdyRlVYT0pwY21EWDVMWmhaYVhaWmdEZ3U0NTU2aXdIWHEyRWNueW1XK0luRCtVaUFCTGJWaDVUK3NGUGVyaUk4Z1FtNHdyaHVPUlZIb0VXUG1DR0R3aE95MlJKd0JCTXRJYVIyUEM2bEdsTUg4b0ppSGNiZjREd0hCUWVRT1orOFFrK2xQdVFNQWllellXbFgzQmRwa3ZsRWVEMG9WUVo5Q2hnZEtIV0FWbytnSmdnM2dhcCtVcnJDYVlGVFVNN2pIb054dTZ0UUFkZUJOdTgrS2NrQ2M3ckcxRG1JNWdEVkhWU0N5b3RFQWUvNFJjQXZzL3JwMXoxdEVZMVJlN2hBNGNEWElQSjlwWTlqRmIrTUtVWm9DNTlXd2VQOFlZTWdnOG9tTlFJZThxWG1MSVRhZy9XNkNNMXBLaE5hWC9pdjdwcklyZ1ZYNkMxck82UXpBcnlrd0tJTS9GSkNUS05XK1ZNWnBEZTF4MlhjaXdtNDJZckl6Z1hrQnkyUXlyNnFLcmVjTTdhU213ZVY1QTNoVU5mZEhRUklBSkFFd0lVbDRCYW0xZ0ZIYmdQS0wveFF3eENibFpCaHlMNWZRcDFqNE5Vam9UelRVcGFObFY0ekczUW1XUDVuRzJWVndlUXk2eU9QdFFvaytyb1ZDVTFjcSszR2xoZzBFRWJ5OC9WMzZKL002THgzeTlkTjEzMzMwZXVCQ2JoL2cxNVFpTUF3UzVHZTcyc0h2RUxKSjlncG5OTnFhVDZnNWxkb3dXLy82Z0NPaXhyVHAxLzM5R0pxSy84RHRIMFZ0UDZBTzJGUVZoK3E2YXdya053a2pvT3hDbEJrRjNTTEM2c2lZY3ViVnpxOURmOE4vQytuR09FV2Q0N2FFOGlNNEdNcEdBdnV4MWp1ZWl0UFkxL3lmY0d5NUhzTTRQYmdUSUFiNWVyVG82eWxsQWQzOHgrR3NIYjhxU0liUjhObGpHN09JdGRrUzVDQm0zT05sbWR6RDQ0c3ZmeklETmQvR3VSYWE3L1BBaHZsZjlzMGFKbzFBaTBXQW5FL0VzL1dvR0N4bTFreVlQZ1dDcGFXaWc5akszN1oxMEF4dEJBOEtaUTZ1eW8zeDRDa1JOeEhpeStXbGJOakFWY1pselpMMmo5VGVMRW9mVWJYTjFTcUcrV3RRNW96RnJuSFQ1WFJLbVFnQlE0ekFOZE5yS3FSUkk3ZFgrd0NIQUhXcDhHUWFVMi9xbnUzZEQrS25SVXlNQ2Z6L21Hd1ZGcVlmUmtvelVsZEpaZURKSmxHS0ZuYmxManZuUlZmdDZwQzA2SVRGcGRaT1BvcnZ6TzQrN2pIY1JVV3h1MnVBcjQ5M2ZMNU5PY3IwVDhJRDBGdllBZGEwQXRxRElUYUJwTkJkaTFJR3VRcWFPZEFXVmFXTmFsWllvQitkelRKaGZrTkV5dkExcFprY2lxbWxJQjFEWGphZmhUTW1HbjlvN2dXWWJSVm1wK2RGRmtrRVYwU1d4K3BBYXVLQ0tXbllYS0JQY3BVNE9VRXJ1MlBEelcxMnlna1h3UGdHYXlHc2ZJS2RqVDYwamtEbnpneXRaL1hDRnpHa1Y4c2lPQmkrWkpjbC95bzByRWd1Z0FQVFRBNFJCN2NrcWNOVFptUFNsSUpaa1pMakhvUlFobGtLckJNMjF4MHFtL0tpb3FhL0ZxM0ltWVdTQ2NqcUJ6ZXY3aFE5bzVpZDJGS053YWw3K01XenNWVnVibnZPYnZ1bm1Pa3d6cmp2aUtkMW1pU3JseXo0Ry82b2hwenVaQ3BWVmhPcHJ5d0VIZVZpM1NRY0RKTFQ1OSszZlVHQ1pPbzM4c1B3dk96czZQUnRlRWpiQzRjVUwyMFk0d2RVcFlPY0wzakhyVExnZlhQL2RJMlBmMkd0Qnpvc1FyQ3oxcmhGZzFrd25RdWh1TUdzS2J4Z1lUWUw1Ylo5SmRXSnRNbXpZZmprakh4U3JML3ZDOXBWMy9UN2NsR2JmdkZzbkoyNmkydjZHZUhlYXZmajJFS0dZR2dvR3FCeE9JaU1Zd1hoZFNoNUVPaFRTWXlPY01BVmVlL2x5bDkrclVNWEtWUjFXNTZ4cWkwRVpZb3phZUo1QnY5WnJlUFMxTllZZU1rTTNuRjJrYlk4K0hjcnJuclI5ditDNzVwMjNuNmYvQzZDVkpaVDN4NGZjbjNMYStZMjg2ZTIxNnl0aEtwVDBrVmZrR1pIVW00MXhNNHY5a3VVNEtCVTMyb1RURFRldUN6QWpjSFlVRFpwa3pjT21VUFVFczNyK2ViSHlNME44N1RyaS9qZGtaZGdQdmFIMnY3TC96bUp6NWpWKzdvRWhER1hRNjlZOWdSVjIyd2tyaktXbG9SL1RLN1c3UVpFcUNvY3hHWk5sc2syY1hVdzJoajNLR1BCelMzUUM0bTlZdTEvVUc5cnBoaThvbkxiVzYyNHViQVJhNEM3VmdRMDNBRnVNZlZ2d0s0OGZDNmxGdlhjdWJTUlJxRGo3QXFoVTV1OTdnZlJuRFBJT0JEcHA2bk02LzlETHFVNFNtSi95eVUvR0k5WldueGh4aVEvdDdnNFBQMlk3L1NKR0RzRFdERm9wa0t5Q0gyRXN6NTRBcmpIaE81Qk54WFVuQTJJaHM1dWt6Tkt5SEY0ZFpTbGRnanJCQVRyek1zQ01HMksyalFiUjNUTktCbjZRNWNIeUdycndKWExqQWpBR0tINlNSVkhBUnBuRnMyWlcrYzRZaEZOdkpjYnJnS1ZnSXJhMm5rc28vZ2NMcm10Zi95aXF0d0RQQjI0SDcvSzl1MHV5ZDd4RFFBTXNzbVdMTUZwZlZsY2ZCMVhlRis2cWd2TmdwTWE4LzNSZWNFcjJseEZUNmo3L0sxdC9SVkFESzJEWUdZbzhlUXJNNkZPOE5Bajh4SVZZaXNpc0xCb0NuWllic0MzR09nVm56Y0JiZzdlektQR2JpZHJjQkQ4NXlhYXkxaWx4aVEyUmNXRXk4M2VOelJyOVhxNjNMZDFLWXpkMzNHa2dIbFBHalVzK1FldU9WZk1leDFkUmxvM3FZWHZObW92T0RvKzNtZWR1UzlROGJZaDRmdG10ZGRZZHpqUUpjWnQyY1ZyQjBYUm1pdHREaDh3bmlBRkhCRGZRQk85YlF4elZrRWJMMngrTnlFU2YvK3VBVzQxSW1xNElPREltNlYyQTRlYk5HamVrQlF5NmRMeEpJRXcyalZRSThEb1NmZ3pnaktWaXpOKy9POWxyUERyakR1Y1dETFdZWHZYM3hjeWlwRThNVHYzR2NtRlh2WGx2ZEJoeWVVWTJXQTRjY05SQ3kzdUNUMGZ6aVJmbmtSQmdFM3VnZTV3Z3RXYnl3eHZaWTk2RTQxYnZNSVFoN2Z5L3R0SkNlY2prV2lkeEVKY0crOWtnNDdLbnlKY2YrbVd6a2pHMmNnOWpHTnExMm8zUXBSZ0xTYm1kdjBQa01JMXF4OWRRbGpPWUhRN0ptN1BqTTBwWUdZQmw0aFIwc2RYZ1V0MFNiNncyNEQ0MHBabzFJM0M2ODgxWEg1YlY1Y2hSKzlFcHdkRmJYcTR5N0FGY2FseHNhWnBaQWhDaXhOaWYxWURKUmNBNkJtQy9qcHI4cW56VWZiOWtNVU9uQjdibmJaNHJtOEo4TlZTR2xxcXVOSVVlVU93UWh1Z3MvUjRsQ3BqVjRURElGWUNnYjU0QUhZZGF5VEE2MWRBZTR4SUV1M1h2em9mK2xaQlFWdVdvYVZSNkRSaHU5OEQ5TGloVHVqdzgyNWQwdGtkY3pZZnZscnNiUzl2c09BYnBaZ2NSV0VjU2xhTTQyanFBNVF5Y0JkS1hZdVRBeTlVWVZTR01YN1psUG1nYlM5UE1lTG1aNmx0UUQzdFQvYTlxKzRDa2NHTUFIM08zVFptQ2NxNzFwUTl3RWZsV09kZXZOa1ptbDJJSzJrWURuRUx0VkdaQXpnL3JYcHpGMmZ4YmVRaStEOUJpWHdxaFpYZ0tSSDBXUEJUQjRycTF4SXJYaXQ3R1loK1Qwa0xxOHd5K3Vpbm5URlZUZ3lhQjNqVGxSa002eXVjNU9aTEtRZVErV1hpaVg4MXBPRFdDRzA4cEREdElGN0lDTXJGamM2UXM3YytWa0w4TlFubGN5Qlc5a0NKczJTRWxidUhTZ3FpcHl6ajZqVTFKcHBtN0crUFNjenZMZ3RUM3J0UDcvQ3VNZUE3c0s0bi9wYjM5R21uY1V0ODREVWQ0OHBhTVhXZXdiRit5enJCTk9zVE9qYTU3Um16NU1HcG9KZE5McVlaY1ZaMHR4MDVxNW5rS0x3TjJYS3F6aWJGZDhVV1JSWFYzNkpFekhuK0l5a3EzTVBhb1doUWM5enV3TGNZNkNXZlZ3Q0xyMjhSS0MxNGN3TXZqUVh5L2hNUUZobWRXNW5GZVFKNDBzdjdKckFkbVFiVHQvNWpNVjQ5OStTajVLQmsxZEsrcGtGaGZrb3pMdkxFM0xtZUM1MzRnNVlGZ3VxNTdtZCtPcFh0YjNuZlhtUlV2Rkdqd1p1RWF5SXlMbEYza2NhSUdJMFRyczhPanBHQ3B2dmphYTZXejF3N0xpd2FxV2hiWjVoZlQzNGt6OXVqLy9zajFIaGxQNnJRR1d5YytCMlpCZGNEU2RQMzYrOEhTaFlXcnBYRmNTN25leStucm56R1VDNFllQXViUlYvczJYYU5PZER3TE5iTEx0Vi9IWWJtUFBhb1VmUmFLZTlUOHdLeUlFbGRLeTBKTjZ2Z3owMEsvdXNWS1RCNTFibDRIZGwxQ2FTNEpIa2FnY2I2VzNWeEx1MzJuQlRTQkNHcXJ6Y3p0ZDUwUEJKNTF1QTFwdExUd0xCclV2enFNVEJyOUQyOFVvSjJtSkJqR1pmWFFWaTNOQVI1eERMVW9jQmwwQlRiTG1RTHRkNVdqcEJRNjlaVktySUh0VHNuWGNheTNYMUJEdU5UY3lxUzNrNEhhaVlvNjAyVWFHOFRQb25QaWJidmZ3RXZpY1hTNHdxUEZPeUwrWFI5ZTQ2NkRTOG0wTXlONTZlK05wd2Y1bHI1UjNLMGpYWlBCcHR6eUNBUjQ3a0JRd0ZzTE40bkdDMU9RbkE5VUU0eEV3cWU2TEYwM2MrYzNHUE9SUEN2Vnl0cDZXUitkSXpDTXFLZTAzalJBcHl6Q2RJWmNoUUtuVFJJRGhKWE1RVmQxWVlON1AwTktKVkFVZVdrYzlxTFFvTHcxbTl6SnJHZnZXT0VSQjZPbnBJL0RRS2gxZmZUbU96N1k1Rm9xL0Y0Y3UrcFdkTHJ0K2pMM1dSU0FQa1ByMjF5MkVva2gwTmxZeHNqdkc1cSs0QmtCbnNlS2pUY2p4T0FxNzZVdGxFcHhUSjZQQzU3QjVvdjdIWXd0ckRRYk9hNXgybFRtdFoxb2FTQ256RitRTjZYL0pwNGdSWithWW5tckZjUWdjN24vZzFkTGdYS3VEQW5yTFd1eFVuL3JsaTJnVnJYSE9VbEMzUW8xaE9ZbUZmRkI1bFYyOWtwWDdJV1d4cis5QldpSWNzTlBZdHNxeGZrQ3JKUnNkS012R01TeFd5dzFJMU9XTGY1K3RBdyt3Tk5TQlNLZXlTSllpbFdLSjNUWVVpT3lLaTJOSGNFaDhOamhQMUl5MkNSZWVQZ243YjZlVDA3T3BzV21BellUYm9xTTdIZ0tXWUNRYytKODhuVVlkNnlkd21GbUwzSjlMMytyYkdEalYvc2d4d2hYOVBXd3hnelFKVnJsYWVpSEMvdVRxQ0JZWlR1Qk9Lc3R4enhvc0xUaGZOYldRVGIvTTRuYm5qbWZ6c2duMnNsZlgzbTRrSkxiVE9KcllDQnVWK1VTcm9ncmg3blYrcWpsaVlYRjNwQTgzSUIybmtSRHRxL0tZSU93RFpkblNFeFJ1Smkyc1cxN0dWYjdhQlo4aTBWTytzNk5RK1FTMDFrQWhDS05kQmg5MEpvcEVlQXl6RU5QYzFpZEM5WUlFS3pFajcwWkxZWjhPM1B4RTBaVnhPMy9GTXZqYWFicytrcVE2VCtNSHZBNnNZU1h1eTQwc1VmSENsUU1zcElZNGtiVVJWZ1RwM3RqakV4QldvRzFNQWhiSGV1RWxMR2s0UE1IOWJQb1R5UGFuSGg4YU1KWktud29sSXQ5Z1RnOU4rVXp4ZEJ2cmlHZE9SUUxmeTRMY2dLTExwOXJlU0FiQjZXaHMvWExlUnFDb3lCUEFXcTZUVUpHenBDU3VtaXNyVGQzeDJrcWNERHg5WWtXb2YrMTN4alRNbVVGOTdHNC81N0FGQTJJWU05d2FERTAvcTAvNkI0RVNjNDhuQlJ0SHZyRTUwZEl3QU13WEE3UWR4cjlSdENQMWdnYlNxRjQyMW54SGkvZ1VtMGgyeHBQVGFaUDhqZ3NJcGxwWW1jdWVyNkR3KzNMc0RhOWtENndnM2IyeExuYXplUkJUaUJFMUsxMlVHMXJrb1kvRnhFM0RaZk10aDBKajBOOWtOeXhvN2NKd3FsRzlyREZ0MXdzQzExekZTWnNZRXdZaUcrb0VHNHNIMmNMcXFWNkN1bkZFbUlVNTk0bVNZbVBCTUFWQjM3a1hwVTB3UVRhaGpXZzgrejdRSmhIclVwN2pQcWpSajEwbVZQd2ZKV2NFQ1c5cThWeWZUdUlPckpSdFlwRGhKK1Z5eXdGeEo2aDdKYnA2TWNkSGhyclJaK3U0bUNCR2lwQ3c5S3Q0alpta2J6elJiVkNTRlB1bVdrUEEyNzZUdFdPQUd3ZDFveFM0cG51U2JITzRBQUJNZVNVUkJWREdaWUNWYkFHQTdOckhvdXp1TXBUeHRsN3Z6T2UyRGxmUVJNTVlXVHVsWS9RNWtzaXc3VkhTZFJIeXJqZU9meWdMNXlrRlhMQVd1YnRxNWt1WGJIKytYbWNmNFU0VjBya0pZMFVrK1JPSFRzTm0yc2ZNMXk0dmJzbnNSQ3lveUtOeXFpdWpTeW1LRDY2TXdXZUlmZEEzRTlGVCtWN1FXRkJYM0s4SG01dUFPSnpZTFhkZ0l6a2ZMcGx2NjNDK09Dd3U4RXJpbVZJTDI4cnlLYUExR3dFaUZVdVlLYkdCNDhhZWQ1ZXNLdVJOcVk4MjZhcERuU2N6c3VyT09oQldaaHVuMEhjOWEvaWJVdzZyRzVwTnBFZ003OXJVOVFtTGVnWlZHdFJIYnNjclF4Q2pyREYyRFZDaXZCbFJ2OFJQa0ZCSWhqSmZsbytYZDVKQndEMDNvZ3p5dmdDUXpFQ3VQVDBPS1FlMWdpN3ROYkZ5NmJJUFpHdy9jdkRpZ2MyVnpXcElXWTB3SVQ0a211QWE5aDJUdEVDU0VPOGhKNjRFRlBxQzFGK3FabXlQQUZiL1VIM1pYSUI0ekhxQUJVTkk0UHB2V2QzckZLYStFRkw2VGoySm9xYXNqRnBYMzRtNTRoMWdJdHB3SmhkL01iVnhmc1ZQeEhab2J4dCtsSEMxOTMvdkh3T1h4RkpHM2psV0Z3SXJpbGxQWGZXNWtSc2pGcmdSeGZndzZIV1dRbUlEcjVvYmtTalBYRWQxWGJvc2NmYit3THJqcXdLWGVEbzVFQ21iYTB5cWM3S20xQ3lIQUdFVGVqdGdRZERWbzFXU1Y5K1V2UTRRTTV0ZVpwYzNSZVc5NmJYRmg4THZpVFdydm5HS0p3WE9kNlR0WnhVVWRMN2lBZ2tvenZaTW1kNEpZSFkxSExxcGZ3eFhqbU1FYmo4cktRRk0rQzlMTkFnMElabEJpbUFOSkd0VTBUYWRQUG9zcjU0cDdCNGdIcjRKdHhkS3h3bThxZ29sY0Fsa3hBL3FrNG5lT3pocHp6MVdBWjlNZis3anlYSEExaGdlMENUY3ljOWcyYlVpcXJDMHU2UDF5ZmQ4Q0dCWXhOb0NQQVl2V2g1clZzUUhQRkw1M1ZTaEZ3TEJPbFpac3BCanh1ZEVscVFneUwwS0orTmRlWGpPZE92bXNwZnRWSUJXNWlUK25CUUUyY2NGN01TWWFDVy8xbldkK0tSRW1nL01TWWZrM0ExWUV2cEV0RWVKUWFhOW10d3RmeHVBWFB3cnIwQzljWHVLOGtHZVZwM1VtaXl5QmMzdWNRa1NYMElBZ1Z0SzdGb0dOM1F4NlN3akYvOUU5b0I3bXNjbjNoVHRaRUZmYW9sVzhxM2swTjZTUUJTWjVmTXZDeU9tVE4zUmVjTlkybUI2aDk5NXpkaXpzeUtieWZRWXcwYUwrQkFBTFRBSURsQzVDRG5LY3FYRTV2blQyYmwwZlVEMEhXV1gwQmt4L2pTaEtoS0VGU2ZYaVFqUnJQZXBHWWZuRkgwU2VYQ1k3RHp4N09iWk9ZK1FJelNiWmtZWnpTelRBOHU0SHpUMXQwaDRXekRnUVZSWVM1MXpiQ2FSQTVaV3VLYVZNWGFtZHAxTW5iL0RYOUdaYzU3alBHbE5iZ1VidEhwUXJZdVhrT0FIemg5WEZCWE1idkRrSUFsSFdXdHFNSitCRVExSXBVQ0U0a1F1M0xUdFZ3VWZpU0lQOXNqQ0ovYWtsUTVlVHFXa2YzQ0psYStiQXZHaUIzRE04OE9UNVExZHR3NzI5NjhPRkNYUzd0RytDZFlXZFNiNWFjZVQrQ2d6MDRoQXowZmNBWEVWVzlJWE1iL0ZwbkNKQ0Q2Q25KdU5wZThTTVhiRVRjSEZBMGFIZklraHladGFTS0NxRERTdEMyQjlIUE9vemlteVFhQW1RTkxFRldKQ3ArOSswa3htM1d2ZTc1c0kwRmxtU1llM0JKdEJLOTBxL05yR29EVkFLNDZ1b0gwa0I1dEtURkFCU2hGb0c3RFMvbVdramNPa3pNRzVjWHBYcHB1K3R3WlhTdnlDOFloTmxmN2RBejRCUWc1bzJaNytLeDJ3NWErb0ZzOWlTeEZoOTF4YlZxcHBtK3pINDd5a1B1cVJoOVBXYjQ5b0Q2bGN4T2RKbXJ6dWcrM1VNdG1yQms5Y25MdVRqZFlGVDAwRnBER1RvYlI1c3BpRGVJRkRBczdsbm8rM2RQb2hEMGJnVlVBclVncUoyaFhLQVlzbFFMWEtwOVBsNmFDQmlUQkZPWStwS3d5M0xrMDUxSDdkOHY1Y0swQ2UrRTNBSE9jbGNZdWhXeFpDSmxJQk1TRTd6dGlvb1lUYUxxQTBtM2dLdGJJS0NHWFhMc0RSVHdRcHcvRTF2L01GL3RmdEJtc3FNb2JpS2xzVGRDOHdYTFZCdFFybVB6bDZqaVUrclZZVkxJNWFTenJ5bkJRSkowNEhycFJWMFZpS0lqdzNGN29NcUx5RWxhMTlLR1NvaXRURlBwMDUrRGhzREwzZ2RqNHV1ZzFEN0xQaEppdTZCTUthMjd0d0RtNzNxUHRLNzVNVHpUZXJDc1BiN3VVS2c1V0RDeGlyRnJLWHZWL1hWcHhqb2xLRFJ3b2V6UU1SU2xTa2N2c3liTDY3UExrQ2ZHU3dMVENPNUw0VUJndHk4YVlaZHgzUEJSMkhGc3pLWWJRdlplQmNCbnp2d2FVUG1ZWUNWMG9wT3AxN3pPVW1XT21CbWJFdVhTV2NRTkg0WnovdHVja2dvM09mbzI1ay9aQ01MQVBOTVo2QlVaektzMURmWTNLNGMwT1lxdCtLazhtdkwwR3FBTGpoM3BTb0E5OVltMkFqUHBCNjBDL0RCYkNmWndMeDBDb3VWV2hWTCs3R1JHZ0s3NitLVWJ6djY4OWFWNHBub2FqQlA0eVpIdkRjVG5Ib2Y5dFBTSnc5Y0dJU21vU2xkQTViTldIWWtPRWNHSzBuMGZyLzNaNlhKdWdJTEJpRXV3QVpHS1V3NGJYa0IwKzlKQ3MyK3VpNktGdW9mVDg2b250YXgwZktCcXJ6TTVIWTU4OERsR2NEY0tnU3pOaW1OYUxMblpoR1UvZStjQnhXRm9YdmRBWWR1S2gzZ3d6R3ZTcXZlZFVrdUNMZ0c0QWJ3WXlqR3FXd0JMSjU0eTZxV2p1NVM0TEo1b0l0MVV4eWJCWng5QlV4RWN3dzZPRmhJYjl0V0ZiQkJ4UFlUazNYcUo1UGhKcldEQXU0ZXNRS05qaXlKRUhiTVlEZ21Hd1I1bkVGWXNIMG8wUUlBamtNSjZwQzNUdnBzUDEwWmRDcC9Dc2RrZmwydVZVYzhjSStJNFh6T1hBR0hsRjI3RVQ2bVdSNFdhdzhLQytUR1pmT0FZNUJ1WjBzZ3YraDlFSW1GWjBsd0s0eXJKbDRDRHQzL2o2amlxTmxsdXdmS3M1WjZBcllvemgvWTRET3VGY3d3WUJ4OStNbWhLZlZzNFlEbTJCTEhUaFBlR1NFeXJlem1FSjJFdWczMnRwZ1FOdFRUS3ZDcndIYnoyRHJtZVd3ZU1ONjE4NG9GcTd1T1RVVVFjV09qeWM0a0czejNlaW1aUXp4UGVLcmdBd3RpK2tiK3VzaXpNeTRXWkloWHVzVWJ5RFhpZE5PN3liZmtEdEwvWU9oYUlRVE1sNW1GcFR6SWJMaFJtaGFiTmFFREpQSS9NcTNtWkh2M1JrbCswWGFuRk9KeStxek1Va0F2VDdITEJ3R0tUeFBsdytlR0Fhb0hFSkVzSDdpaXJocTZENEhWUUFnMEpnV0Z0dVNXMVR0aS9Mbkl0YnMxQ3NSOFJzWE5QNi9HV3BmVVhYTVdTVXhJLy9KVHIvbGNxb0tVem85T2xBNHNodkRTbjNqSTJnRnUwMHlFcFZWeXZTOXVrUE9ndHZZY1lCVlBtbVpUZWd2Z0hKNjFnQ3ltdW95NGhsVkNQbWVZdWRObExRajJtdDFJc3RtMGN3SHU5M29oeFgvQjZxbEFPV2xBVEJUY2lwenh3WFFrUGdjT01lR0tXRGx0aDkyS01JOWlXS2pidktBa080bEpqSjU5QWxsNDBMTFlDa0tSNnd5ZnBuelRwMTV6NDRWcG52dFo2bFQ4SFJpUE9oMitMRXl0Z0RZQUhFSHNPdXhvcjlKU0JCLzcybjVXb1lWeEFHaEtGVE1jb0J6MXhCaTd5c0tFTmpaaXNrR05jZXAzdUQrUlJWQmM5MXlhQ3BrUUlSeHZSVFl6cmM1RjZwdVJndytnSE1OTG9VMzJvNUhKeFMxalRyQkhKV0xodStSN3pwNE1yT00wdDR2VHFkcy85MC9uMXA1QnJrSEFaMit1QW9WZGw3Um5CWkIwVi9hSDFISFJlK1BBR0xoK2RvcSs5UXRjWU5YN3QxWWhCcUFBQ2lkUmpBcWN6UjBDZ2ZVKytva0VaclN1WjlES0VuQWFucGU5TFFqSk5KZW5DbzFBaThHazBQT29tQjk5NHVDU2dCTkVhZEp5OGNyc0VyaENsREVvaWRHQ2I1cEJUcTlIOGhMVE5QM3A5S25iUC9jL3RiWnpjeWswTldGRzBTWHBKVk9ZTlNxdXplUHk2V2EyZ1BjQXFETDVKY0MwQk1saGVFaTZzTlQ2ajl5QTY2dVQ2dHgzTHFSL1lhV1FHTXBQUjFUT3dLQU8wREVRcTFhTTZ2dXp2dzZBVTdjcDN6dmVxbE1SaGcwTlNZb2x5SXZ3TWltR0Uxa21Wc3NRTDhuTDA4Q0c1a3ZiTTBIQ2MvdmdkT28xTjc1am5xZVRibnFLakVCMFcrajZGUlBQQ0M5WmRzaUNrUzNNZENSd213WVpHT0VpTEppcEZTUDFuY2haRW9uaU4vb01palhsbUJxVDdyQzkyajI0ajhYc1BBZGREbDhvRi8waEt3OEJMMXJIeXZ6YWQzcDErWGJQNnRSTUE3d3o4ZmpZeXBMQnZLai95MWFRQkx5ZWpsT2dPb2IwdUpoYnUzLzZpMWZmK09xZGFYckFaRnhIaFlreFMvQ0JvT0RCMjIyOGRPWnBuRWNsWlFtejVpZW9QQUpWWUZQbFY0RXlleEY0V1FrRnpOWEhoaWEwY0JFcXdUdjZjVlZ6YklCUUJzWmVmQnRZQzBsaG9XYkVlejJRR1RUMUxvdTRGTURqY3hnbE4yOTFSVk9lVVM4dGJJcGpPRWVlOHNHT2FZa3VwOTFYVDZmdi9Md3ZQcnpVZnErMXRwdWpjNW9nVC9mQjlBRHp5TjQzY1FPWWJVMW1CUFlzajFwd2dVa3Jsb2tBR3ZsdURuVEpCMVp5VzU3bzh0ZzRkRW5Sc0wvZC9Vc2NTZzA2YjhuWVNHM09jU2NyMHI5Z3R2UXNyYzhkS2pQcHBmWFA3cThPNnNnczdlczRIQUM1V3dKViswMlVUZlAwSXdaVjcxYVBpOHFMTGlyRWpvR0RhVzdQbithN24zZlZxVE1YLzMxcjdZVWVvVmxqM2JKZVJmbWFkb0lLbjJndTNRRGlFcTRFVW9WdjZTZWJXNEd0Tm5iK1FWaE5IRE9SNjhwU0k3ZTJZWlF2cGdrSkIzV3c5U21UL2pKK3gySlN2eUttTTc3N2JjVk1jM3VXYjQvQUJaY0U4cmxPT2VVZFlqMDJHV2RrNkZIb3I0L0lZMU93aHk0Q1dpb2VUQ2oxZERoRC9QU05wOU1qNTg5ZS9NcmV5cW5iUCs4YjJ6ejkvTnphQ1lqS1ZZTTkxbGFBSUhCS21ZUEEwcWhCcm1OeUhRTFhQVy9BS3ZiNlZkL1hrRFNIU1lxMG4rc1B2RjlsM2FROVl2S3JQNEhGekx2VFY2SzgrdmhUQit6Q21qbHRXRXUzSldYWE5NSjQwUVZCNnkwckFUM0tvQ0lVR2tDc3JzdGJpWXA3V1RHNGRrUlZVbVdIazBtTEt4Zm5lZWZiYm5qdnc3OUE2dm5xNTF4OXVzMi9OYmYyZk5FeWxqVmtxclkwaFRSWXgzckZLZDNlRkdvSEIrY2VySmdaOVRYcEdnL3NnVW5XNXZTUERmNFhzeVd5ajA2czdwRWVnQmFlVVJLQTlGb21NU0FlODdRRm84TWVOdXFSeENKOURyaE8yTHNXWS9kQStrZlNvS0p3QTFFSjJzSHhzNVhTNS90anpVSmkycHg1K0VqYnZlYm1HMzd4RngvWDFoNjcvVGt2bitiNVhhMnpydEc1QW5rTlBQNDNBMjJIVVFWNFlKWWhhRmNHTC9EVUVybmVuanlObnIrU291UGJsM2Y4VWQ1RjVsdy84SFE1d1EzMm9TWEFlVk5kTTIwMS9tcGlBd05qSG5ROEg0TUFhbWsvUE1PVXFvc2tLWlpVYXE4RnEzd1R5YlFMVWtvSXpDaWxYU25Wd1h0eHJPQkcwWFJjT0Rob3I3anhWMzcxNTkyVjgyMXQ5OVMxei82cDFxWlg2c1FxZ2d2VGJVeVJFdU9lNnVYZXlsUkl6ckpnUEdFNXBnc1RETk1xTE9NaTF3WHpWZ2RpU2kxRndVeGFYS0FKTHlZMWNPTVFGR29LMEpyNUJtc1RuTTB2bjhydVdCcW5rYzI5Mzk0RTFpM01JeHlKWk9QenFiM1FlUnFDVXNRVHoyNklESElGMnJwRm4xdDd6dzNYUHYyVjAwTVBIU1NJUDNiSHM1ODdYNXArYVdydGk3WmhXbktpN0VWdDNpUlZlZExxeUtKeWUzc0FoVjhONjdMYmFqdFBEUWd1OHVxem5QSzl5dVppZGFReVdMYWliQXBtaEsyajFXSnhldzF3TEtqS1dXeW1wSXdQRTZNNmtHREpWV0owM0xaVjNRWGlVTGZIUkl5ZzlZS3ZVNk9RdnhkcHVheUZ0ZUg3UjVST0ZpbVU0L3IwWitqajNOcEhkZzczdnVGWjczdmZIeUpKdWI3KythdHZ2SG0vN2I1dmJ0UDFXZHVpK1JhbzJ1cVBtR252anlVZFljMHRFdC9KdFNEekEzdWZyQ0JJbzJZWVRqRXhNRUN5WTFzVW54UGIyWGgxUElPeVFjVzc3aGd3ZmxXQ2wwMmZUdUpSdVRoUGJVbFRBK0hZUFdEbjNrNGdaeVdvN3VWV1NORG1kV2svZEM5Wk1ETThaekxYVVRuRVR1UGdUSGwxRmlzM0ZDMklzcDlpNnBOdDJ2bmFHMzc1NGQvT0xRZCtlK3oyNTMxWm13L2UzK1pHNE8zL1N0RG0wMmc0Y2dmZ0RyU3BuTEE4MjlFdmczemtrQ215eGxxUW1aWnhheE9QWi90cTBMQUNISy9reGVMQ1NxQW9TeXJ5Tm05OERCOElSeFBBNDBMTGhzRExPNkRMQTVXVHIxdm1hYjM1Wk5CQ055SXVCcFpFckFqYmlqcFZxUnFVck5rbjkvYjJ2dVlaLy9hOXZ4c2dtbENodnovMnFzLzc4cm50dmN2Y0JrZHZDdGgxOXdEQnpnVkZmUUlMRTU1WHhMeC9hcE8yTnZqU3ArMXk0VTJOdzF5ckN0N1NYWTRwa1JWOElZOUU5anhIQkVQY2FxTXkwbWY0OFR2V0d5MkpGa3FqWHlVcnN3QjJHVEM4SmtEMlU3Z1ZQL0taaXpsVUYwQUJ3Yzl3U29WRlJVTkxSeExQSzYraGpEWGVQMCsvUDgySHR6L3JmYi8yU0FUdHdIN2JaWTk5eDdPZjI2YWR2OSttNlNXdHRhdkFkS3llKzFXeWRKLzQ0Ry9KaGV0Rk9wd2xHSFdYMnd5Z1FNbXJQenhnQlN6NHNlM2o3THYzNXJmd2EyRmlFeEFjNk1IdjB6cWhiZEp4ZWZ3MG5GaXpDOFJnR2xFR21FbUpxVUV2dXU0c0I1TS90TUFlWXNxMnZCcHBtWXZLeWlrMkxyUjVmbWpuWU9kdmYvYkREMys4QXUxRzRQWlIzSGJiN21QWC92YUwyOXplUHMzVDU3Zlc5dDA4OU41VmdsOVdsM0NQek1wQklnTW02czloNnNyYnh6Y0RTcHN0cTd3VThQMHlZcDZ3dkMxajJ3QThHaWI2ZkNCYXo2Q0p5VUk5TGY4ZWxaSEFCRGxhQW1KU1JKbG1POUdjdEE2VVJaR0E0SEhQb3o0bzZJczBZTXE4U0tPMm5NOGRKcWFWdURLNW0zcmY4c2dMOHp6L1FXdnpqOXh3M2ZYL1JySUhSd2F1a3VKZE56enA5T1BYZk8zaFRudnIzTnFYVHEzdGlzWUhKLzZKK2JTT25peEFrQXg0clJTcUtEalJDZ3BHSXVkcUJtNkpEa3d5RmdQUU9uQWtwdkJCSTFxUWtjUXhPRm1yRTFabEdiZ1Y1YjFsbFZkSVY1YXhSWFlOMk1vNDBxNkFOemhPS1pkT0NtOHpGeGxaTGJVSGp4eE04OSticjczKzEyNTg2S0d6UTlIQkQ5V3NydDczOFZjLzUrcW56SHQvWldmZXVXbHFoMS9SNXZiWFdtczN0bW02ZnA3bi9UcUlxNFRsQzV0THY5Y0lHd1JidXdhR1F6Nm1xZlM1QWdnNEE0QUxMcVpIem9xVTFXcXdNVEZINTU0TlF3MnZZeWhZb2NLWXdCdEVCVkJ0NFZ4dE1WdXBvczlWbmZEQThJTDhiQ2pqL2lGb09zdnlUUWI4VHJzWFc1ditvclgyaWRiYWg2YTI4eCtuYWZyZ013OTNQenE5OTczbnR3R3NYUE4vQUp2T0JYWFQxcXVUQUFBQUFFbEZUa1N1UW1DQ1wifSxcIm9wZW5hcGlcIjpcIjMuMC4wXCIsXCJwYXRoc1wiOntcIi9hcGkvdjEvYXBwc1wiOntcImdldFwiOntcIm9wZXJhdGlvbklkXCI6XCJHZXRfYXBwc1wiLFwicGFyYW1ldGVyc1wiOltdLFwicmVxdWVzdEJvZHlcIjp7XCJjb250ZW50XCI6e319LFwicmVzcG9uc2VzXCI6e1wiZGVmYXVsdFwiOntcImNvbnRlbnRcIjp7XCJ0ZXh0L3BsYWluXCI6e1wic2NoZW1hXCI6e1wiZXhhbXBsZVwiOlwiXCIsXCJ0eXBlXCI6XCJzdHJpbmdcIn19fSxcImRlc2NyaXB0aW9uXCI6XCJkZWZhdWx0XCJ9fSxcInN1bW1hcnlcIjpcIkdldCBhcHBzXCJ9fSxcIi9hcGkvdjEvZGlmZmVyZW50L2VuZHBvaW50XCI6e1wicG9zdFwiOntcIm9wZXJhdGlvbklkXCI6XCJTZWFyY2hfZm9yX2FwcHNcIixcInBhcmFtZXRlcnNcIjpbe1wiZGVzY3JpcHRpb25cIjpcIkdlbmVyYXRlZCBieSBzaHVmZmxlci5pbyBPcGVuQVBJXCIsXCJleGFtcGxlXCI6XCJ7XFxcInNlYXJjaFxcXCI6IFxcXCJBUFBOQU1FXFxcIn1cIixcImluXCI6XCJib2R5XCIsXCJtdWx0aWxpbmVcIjp0cnVlLFwibmFtZVwiOlwiYm9keVwiLFwicmVxdWlyZWRcIjpmYWxzZSxcInNjaGVtYVwiOntcInR5cGVcIjpcInN0cmluZ1wifX0se1wiZGVzY3JpcHRpb25cIjpcIkhlYWRlciBnZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSVwiLFwiZXhhbXBsZVwiOlwiYXBwbGljYXRpb24veC13d3ctZm9ybS11cmxlbmNvZGVkXCIsXCJpblwiOlwiaGVhZGVyXCIsXCJtdWx0aWxpbmVcIjpmYWxzZSxcIm5hbWVcIjpcIkNvbnRlbnQtVHlwZVwiLFwicmVxdWlyZWRcIjpmYWxzZSxcInNjaGVtYVwiOntcInR5cGVcIjpcInN0cmluZ1wifX1dLFwicmVxdWVzdEJvZHlcIjp7XCJjb250ZW50XCI6e1wiZXhhbXBsZVwiOntcImV4YW1wbGVcIjpcIntcXFwic2VhcmNoXFxcIjogXFxcIkFQUE5BTUVcXFwifVwifX0sXCJkZXNjcmlwdGlvblwiOlwiR2VuZXJhdGVkIGJ5IFNodWZmbGVyLmlvXCIsXCJyZXF1aXJlZFwiOmZhbHNlfSxcInJlc3BvbnNlc1wiOntcImRlZmF1bHRcIjp7XCJjb250ZW50XCI6e1widGV4dC9wbGFpblwiOntcInNjaGVtYVwiOntcImV4YW1wbGVcIjpcIntcXFwic3VjY2Vzc1xcXCI6IHRydWUsIFxcXCJyZWFzb25cXFwiOiBbXX1cIixcInR5cGVcIjpcInN0cmluZ1wifX19LFwiZGVzY3JpcHRpb25cIjpcImRlZmF1bHRcIn19LFwic3VtbWFyeVwiOlwiU2VhcmNoIGZvciBhcHBzXCJ9fSxcIi9hcGkvdjEvYXBwcy97YXBwX2lkfVwiOntcImRlbGV0ZVwiOntcIm9wZXJhdGlvbklkXCI6XCJEZWxldGVfYW5fYXBwXCIsXCJwYXJhbWV0ZXJzXCI6W3tcImRlc2NyaXB0aW9uXCI6XCJHZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSVwiLFwiaW5cIjpcInBhdGhcIixcIm5hbWVcIjpcImFwcF9pZFwiLFwicmVxdWlyZWRcIjp0cnVlLFwic2NoZW1hXCI6e1widHlwZVwiOlwic3RyaW5nXCJ9fV0sXCJyZXF1ZXN0Qm9keVwiOntcImNvbnRlbnRcIjp7fX0sXCJyZXNwb25zZXNcIjp7XCJkZWZhdWx0XCI6e1wiY29udGVudFwiOntcInRleHQvcGxhaW5cIjp7XCJzY2hlbWFcIjp7XCJleGFtcGxlXCI6XCJcIixcInR5cGVcIjpcInN0cmluZ1wifX19LFwiZGVzY3JpcHRpb25cIjpcImRlZmF1bHRcIn19LFwic3VtbWFyeVwiOlwiRGVsZXRlIGFuIGFwcFwifX0sXCIvYXBpL3YxL3VzZXJzXCI6e1wiZ2V0XCI6e1wib3BlcmF0aW9uSWRcIjpcIkdldF91c2Vyc1wiLFwicGFyYW1ldGVyc1wiOltdLFwicmVxdWVzdEJvZHlcIjp7XCJjb250ZW50XCI6e319LFwicmVzcG9uc2VzXCI6e1wiZGVmYXVsdFwiOntcImNvbnRlbnRcIjp7XCJ0ZXh0L3BsYWluXCI6e1wic2NoZW1hXCI6e1wiZXhhbXBsZVwiOlwiXCIsXCJ0eXBlXCI6XCJzdHJpbmdcIn19fSxcImRlc2NyaXB0aW9uXCI6XCJkZWZhdWx0XCJ9fSxcInN1bW1hcnlcIjpcIkdldCB1c2Vyc1wifX0sXCIvYXBpL3YxL3VzZXJzL2dlbmVyYXRlYXBpa2V5XCI6e1wicG9zdFwiOntcIm9wZXJhdGlvbklkXCI6XCJjdXJsX2h0dHBzc2h1ZmZsZXJpb2FwaXYxdXNlcnNnZW5lcmF0ZWFwaWtleV9IX0F1dGhvcml6YXRpb25fQmVhcmVyX0FQSUtFWV9kX3VzZXJfaWRfaWRcIixcInBhcmFtZXRlcnNcIjpbe1wiZGVzY3JpcHRpb25cIjpcIkdlbmVyYXRlZCBieSBzaHVmZmxlci5pbyBPcGVuQVBJXCIsXCJleGFtcGxlXCI6XCJ7XFxcInVzZXJfaWRcXFwiOiBcXFwiJHt1c2VyX2lkfVxcXCJ9XCIsXCJpblwiOlwiYm9keVwiLFwibXVsdGlsaW5lXCI6dHJ1ZSxcIm5hbWVcIjpcImJvZHlcIixcInJlcXVpcmVkXCI6ZmFsc2UsXCJzY2hlbWFcIjp7XCJ0eXBlXCI6XCJzdHJpbmdcIn19XSxcInJlcXVlc3RCb2R5XCI6e1wiY29udGVudFwiOntcImV4YW1wbGVcIjp7XCJleGFtcGxlXCI6XCJ7XFxcInVzZXJfaWRcXFwiOiBcXFwiJHt1c2VyX2lkfVxcXCJ9XCJ9fSxcImRlc2NyaXB0aW9uXCI6XCJHZW5lcmF0ZWQgYnkgU2h1ZmZsZXIuaW9cIixcInJlcXVpcmVkXCI6ZmFsc2V9LFwicmVzcG9uc2VzXCI6e1wiZGVmYXVsdFwiOntcImNvbnRlbnRcIjp7XCJ0ZXh0L3BsYWluXCI6e1wic2NoZW1hXCI6e1wiZXhhbXBsZVwiOlwie1xcXCJzdWNjZXNzXFxcIjogdHJ1ZSwgXFxcInVzZXJuYW1lXFxcIjogXFxcInVzZXJuYW1lXFxcIiwgXFxcInZlcmlmaWVkXFxcIjogZmFsc2UsIFxcXCJhcGlrZXlcXFwiOiBcXFwibmV3IGFwaWtleVxcXCJ9XCIsXCJ0eXBlXCI6XCJzdHJpbmdcIn19fSxcImRlc2NyaXB0aW9uXCI6XCJkZWZhdWx0XCJ9fSxcInN1bW1hcnlcIjpcImN1cmwgaHR0cHNzaHVmZmxlcmlvYXBpdjF1c2Vyc2dlbmVyYXRlYXBpa2V5IEggQXV0aG9yaXphdGlvbiBCZWFyZXIgQVBJS0VZIGQgdXNlcl9pZCBpZFwifX0sXCIvYXBpL3YxL3VzZXJzL3JlZ2lzdGVyXCI6e1wicG9zdFwiOntcIm9wZXJhdGlvbklkXCI6XCJVcGRhdGVfYV91c2VyXCIsXCJwYXJhbWV0ZXJzXCI6W3tcImRlc2NyaXB0aW9uXCI6XCJHZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSVwiLFwiZXhhbXBsZVwiOlwie1xcXCJ1c2VyX2lkXFxcIjogXFxcIiR7dXNlcl9pZH1cXFwiLCBcXFwicm9sZVxcXCI6IFxcXCIke3JvbGV9XFxcIn1cIixcImluXCI6XCJib2R5XCIsXCJtdWx0aWxpbmVcIjp0cnVlLFwibmFtZVwiOlwiYm9keVwiLFwicmVxdWlyZWRcIjpmYWxzZSxcInNjaGVtYVwiOntcInR5cGVcIjpcInN0cmluZ1wifX0se1wiZGVzY3JpcHRpb25cIjpcIkhlYWRlciBnZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSVwiLFwiZXhhbXBsZVwiOlwiYXBwbGljYXRpb24veC13d3ctZm9ybS11cmxlbmNvZGVkXCIsXCJpblwiOlwiaGVhZGVyXCIsXCJtdWx0aWxpbmVcIjpmYWxzZSxcIm5hbWVcIjpcIkNvbnRlbnQtVHlwZVwiLFwicmVxdWlyZWRcIjpmYWxzZSxcInNjaGVtYVwiOntcInR5cGVcIjpcInN0cmluZ1wifX1dLFwicmVxdWVzdEJvZHlcIjp7XCJjb250ZW50XCI6e1wiZXhhbXBsZVwiOntcImV4YW1wbGVcIjpcIntcXFwidXNlcl9pZFxcXCI6IFxcXCIke3VzZXJfaWR9XFxcIiwgXFxcInJvbGVcXFwiOiBcXFwiJHtyb2xlfVxcXCJ9XCJ9fSxcImRlc2NyaXB0aW9uXCI6XCJHZW5lcmF0ZWQgYnkgU2h1ZmZsZXIuaW9cIixcInJlcXVpcmVkXCI6ZmFsc2V9LFwicmVzcG9uc2VzXCI6e1wiZGVmYXVsdFwiOntcImNvbnRlbnRcIjp7XCJ0ZXh0L3BsYWluXCI6e1wic2NoZW1hXCI6e1wiZXhhbXBsZVwiOlwie1xcXCJzdWNjZXNzXFxcIjogdHJ1ZX1cXG5cIixcInR5cGVcIjpcInN0cmluZ1wifX19LFwiZGVzY3JpcHRpb25cIjpcImRlZmF1bHRcIn19LFwic3VtbWFyeVwiOlwiVXBkYXRlIGEgdXNlclwifX0sXCIvYXBpL3YxL3VzZXJzL3t1c2VyaWR9XCI6e1wiZGVsZXRlXCI6e1wib3BlcmF0aW9uSWRcIjpcIkRlYWN0aXZhdGVfb3JfQWN0aXZhdGVfYV91c2VyXCIsXCJwYXJhbWV0ZXJzXCI6W3tcImRlc2NyaXB0aW9uXCI6XCJHZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSVwiLFwiaW5cIjpcInBhdGhcIixcIm5hbWVcIjpcInVzZXJpZFwiLFwicmVxdWlyZWRcIjp0cnVlLFwic2NoZW1hXCI6e1widHlwZVwiOlwic3RyaW5nXCJ9fV0sXCJyZXF1ZXN0Qm9keVwiOntcImNvbnRlbnRcIjp7fX0sXCJyZXNwb25zZXNcIjp7XCJkZWZhdWx0XCI6e1wiY29udGVudFwiOntcInRleHQvcGxhaW5cIjp7XCJzY2hlbWFcIjp7XCJleGFtcGxlXCI6XCJ7XFxcInN1Y2Nlc3NcXFwiOiB0cnVlfVxcblwiLFwidHlwZVwiOlwic3RyaW5nXCJ9fX0sXCJkZXNjcmlwdGlvblwiOlwiZGVmYXVsdFwifX0sXCJzdW1tYXJ5XCI6XCJEZWFjdGl2YXRlIG9yIEFjdGl2YXRlIGEgdXNlclwifX0sXCIvYXBpL3YxL3dvcmtmbG93c1wiOntcImdldFwiOntcIm9wZXJhdGlvbklkXCI6XCJMaXN0X3dvcmtmbG93c1wiLFwicGFyYW1ldGVyc1wiOltdLFwicmVxdWVzdEJvZHlcIjp7XCJjb250ZW50XCI6e319LFwicmVzcG9uc2VzXCI6e1wiZGVmYXVsdFwiOntcImNvbnRlbnRcIjp7XCJ0ZXh0L3BsYWluXCI6e1wic2NoZW1hXCI6e1wiZXhhbXBsZVwiOlwiXCIsXCJ0eXBlXCI6XCJzdHJpbmdcIn19fSxcImRlc2NyaXB0aW9uXCI6XCJkZWZhdWx0XCJ9fSxcInN1bW1hcnlcIjpcIkxpc3Qgd29ya2Zsb3dzXCJ9LFwicG9zdFwiOntcIm9wZXJhdGlvbklkXCI6XCJDcmVhdGVfbmV3X1dvcmtmbG93XCIsXCJwYXJhbWV0ZXJzXCI6W3tcImRlc2NyaXB0aW9uXCI6XCJHZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSVwiLFwiZXhhbXBsZVwiOlwie1xcXCJuYW1lXFxcIjogXFxcIkV4YW1wbGUgQVBJIHdvcmtmbG93XFxcIiwgXFxcImRlc2NyaXB0aW9uXFxcIjogXFxcIkRlc2NyaXB0aW9uIGZvciB0aGUgd29ya2Zsb3dcXFwifVwiLFwiaW5cIjpcImJvZHlcIixcIm11bHRpbGluZVwiOnRydWUsXCJuYW1lXCI6XCJib2R5XCIsXCJyZXF1aXJlZFwiOmZhbHNlLFwic2NoZW1hXCI6e1widHlwZVwiOlwic3RyaW5nXCJ9fSx7XCJkZXNjcmlwdGlvblwiOlwiSGVhZGVyIGdlbmVyYXRlZCBieSBzaHVmZmxlci5pbyBPcGVuQVBJXCIsXCJleGFtcGxlXCI6XCJhcHBsaWNhdGlvbi94LXd3dy1mb3JtLXVybGVuY29kZWRcIixcImluXCI6XCJoZWFkZXJcIixcIm11bHRpbGluZVwiOmZhbHNlLFwibmFtZVwiOlwiQ29udGVudC1UeXBlXCIsXCJyZXF1aXJlZFwiOmZhbHNlLFwic2NoZW1hXCI6e1widHlwZVwiOlwic3RyaW5nXCJ9fV0sXCJyZXF1ZXN0Qm9keVwiOntcImNvbnRlbnRcIjp7XCJleGFtcGxlXCI6e1wiZXhhbXBsZVwiOlwie1xcXCJuYW1lXFxcIjogXFxcIkV4YW1wbGUgQVBJIHdvcmtmbG93XFxcIiwgXFxcImRlc2NyaXB0aW9uXFxcIjogXFxcIkRlc2NyaXB0aW9uIGZvciB0aGUgd29ya2Zsb3dcXFwifVwifX0sXCJkZXNjcmlwdGlvblwiOlwiR2VuZXJhdGVkIGJ5IFNodWZmbGVyLmlvXCIsXCJyZXF1aXJlZFwiOmZhbHNlfSxcInJlc3BvbnNlc1wiOntcImRlZmF1bHRcIjp7XCJjb250ZW50XCI6e1widGV4dC9wbGFpblwiOntcInNjaGVtYVwiOntcImV4YW1wbGVcIjpcIlwiLFwidHlwZVwiOlwic3RyaW5nXCJ9fX0sXCJkZXNjcmlwdGlvblwiOlwiZGVmYXVsdFwifX0sXCJzdW1tYXJ5XCI6XCJDcmVhdGUgbmV3IFdvcmtmbG93XCJ9fSxcIi9hcGkvdjEvd29ya2Zsb3dzL3t3b3JrZmxvd19pZH1cIjp7XCJkZWxldGVcIjp7XCJvcGVyYXRpb25JZFwiOlwiRGVsZXRlX2Ffd29ya2Zsb3dcIixcInBhcmFtZXRlcnNcIjpbe1wiZGVzY3JpcHRpb25cIjpcIkdlbmVyYXRlZCBieSBzaHVmZmxlci5pbyBPcGVuQVBJXCIsXCJpblwiOlwicGF0aFwiLFwibmFtZVwiOlwid29ya2Zsb3dfaWRcIixcInJlcXVpcmVkXCI6dHJ1ZSxcInNjaGVtYVwiOntcInR5cGVcIjpcInN0cmluZ1wifX1dLFwicmVxdWVzdEJvZHlcIjp7XCJjb250ZW50XCI6e319LFwicmVzcG9uc2VzXCI6e1wiZGVmYXVsdFwiOntcImNvbnRlbnRcIjp7XCJ0ZXh0L3BsYWluXCI6e1wic2NoZW1hXCI6e1wiZXhhbXBsZVwiOlwie1xcXCJzdWNjZXNzXFxcIjogdHJ1ZX1cXG5cIixcInR5cGVcIjpcInN0cmluZ1wifX19LFwiZGVzY3JpcHRpb25cIjpcImRlZmF1bHRcIn19LFwic3VtbWFyeVwiOlwiRGVsZXRlIGEgd29ya2Zsb3dcIn0sXCJnZXRcIjp7XCJvcGVyYXRpb25JZFwiOlwiR2V0X1dvcmtmbG93XCIsXCJwYXJhbWV0ZXJzXCI6W3tcImRlc2NyaXB0aW9uXCI6XCJHZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSVwiLFwiaW5cIjpcInBhdGhcIixcIm5hbWVcIjpcIndvcmtmbG93X2lkXCIsXCJyZXF1aXJlZFwiOnRydWUsXCJzY2hlbWFcIjp7XCJ0eXBlXCI6XCJzdHJpbmdcIn19XSxcInJlcXVlc3RCb2R5XCI6e1wiY29udGVudFwiOnt9fSxcInJlc3BvbnNlc1wiOntcImRlZmF1bHRcIjp7XCJjb250ZW50XCI6e1widGV4dC9wbGFpblwiOntcInNjaGVtYVwiOntcImV4YW1wbGVcIjpcIlwiLFwidHlwZVwiOlwic3RyaW5nXCJ9fX0sXCJkZXNjcmlwdGlvblwiOlwiZGVmYXVsdFwifX0sXCJzdW1tYXJ5XCI6XCJHZXQgV29ya2Zsb3dcIn0sXCJwdXRcIjp7XCJvcGVyYXRpb25JZFwiOlwiU2F2ZV93b3JrZmxvd1wiLFwicGFyYW1ldGVyc1wiOlt7XCJkZXNjcmlwdGlvblwiOlwiR2VuZXJhdGVkIGJ5IHNodWZmbGVyLmlvIE9wZW5BUElcIixcImluXCI6XCJwYXRoXCIsXCJuYW1lXCI6XCJ3b3JrZmxvd19pZFwiLFwicmVxdWlyZWRcIjp0cnVlLFwic2NoZW1hXCI6e1widHlwZVwiOlwic3RyaW5nXCJ9fSx7XCJkZXNjcmlwdGlvblwiOlwiR2VuZXJhdGVkIGJ5IHNodWZmbGVyLmlvIE9wZW5BUElcIixcImV4YW1wbGVcIjpcIntcXFwiYWN0aW9uc1xcXCI6W10sXFxcImJyYW5jaGVzXFxcIjpbXSxcXFwidHJpZ2dlcnNcXFwiOltdLFxcXCJzY2hlZHVsZXNcXFwiOm51bGwsXFxcImlkXFxcIjpcXFwid29ya2Zsb3dfaWRcXFwiLFxcXCJpc192YWxpZFxcXCI6dHJ1ZSxcXFwibmFtZVxcXCI6XFxcIkV4YW1wbGUgd29ya2Zsb3dcXFwiLFxcXCJkZXNjcmlwdGlvblxcXCI6XFxcIkRlc2NyaXB0aW9uIGZvciB0aGUgd29ya2Zsb3dcXFwiLFxcXCJzdGFydFxcXCI6XFxcIlxcXCIsXFxcIm93bmVyXFxcIjpcXFwiNDY2OTQ2M2YtZjk4ZS00ZDg2LTg5MWQtNzZlZGFjNDM1NmM2XFxcIixcXFwic2hhcmluZ1xcXCI6XFxcInByaXZhdGVcXFwiLFxcXCJleGVjdXRpb25fb3JnXFxcIjp7XFxcIm5hbWVcXFwiOlxcXCJcXFwiLFxcXCJvcmdcXFwiOlxcXCJcXFwiLFxcXCJ1c2Vyc1xcXCI6bnVsbCxcXFwiaWRcXFwiOlxcXCJcXFwifSxcXFwid29ya2Zsb3dfdmFyaWFibGVzXFxcIjpudWxsfVwiLFwiaW5cIjpcImJvZHlcIixcIm11bHRpbGluZVwiOnRydWUsXCJuYW1lXCI6XCJib2R5XCIsXCJyZXF1aXJlZFwiOmZhbHNlLFwic2NoZW1hXCI6e1widHlwZVwiOlwic3RyaW5nXCJ9fSx7XCJkZXNjcmlwdGlvblwiOlwiSGVhZGVyIGdlbmVyYXRlZCBieSBzaHVmZmxlci5pbyBPcGVuQVBJXCIsXCJleGFtcGxlXCI6XCJhcHBsaWNhdGlvbi94LXd3dy1mb3JtLXVybGVuY29kZWRcIixcImluXCI6XCJoZWFkZXJcIixcIm11bHRpbGluZVwiOmZhbHNlLFwibmFtZVwiOlwiQ29udGVudC1UeXBlXCIsXCJyZXF1aXJlZFwiOmZhbHNlLFwic2NoZW1hXCI6e1widHlwZVwiOlwic3RyaW5nXCJ9fV0sXCJyZXF1ZXN0Qm9keVwiOntcImNvbnRlbnRcIjp7XCJleGFtcGxlXCI6e1wiZXhhbXBsZVwiOlwie1xcXCJhY3Rpb25zXFxcIjpbXSxcXFwiYnJhbmNoZXNcXFwiOltdLFxcXCJ0cmlnZ2Vyc1xcXCI6W10sXFxcInNjaGVkdWxlc1xcXCI6bnVsbCxcXFwiaWRcXFwiOlxcXCJ3b3JrZmxvd19pZFxcXCIsXFxcImlzX3ZhbGlkXFxcIjp0cnVlLFxcXCJuYW1lXFxcIjpcXFwiRXhhbXBsZSB3b3JrZmxvd1xcXCIsXFxcImRlc2NyaXB0aW9uXFxcIjpcXFwiRGVzY3JpcHRpb24gZm9yIHRoZSB3b3JrZmxvd1xcXCIsXFxcInN0YXJ0XFxcIjpcXFwiXFxcIixcXFwib3duZXJcXFwiOlxcXCI0NjY5NDYzZi1mOThlLTRkODYtODkxZC03NmVkYWM0MzU2YzZcXFwiLFxcXCJzaGFyaW5nXFxcIjpcXFwicHJpdmF0ZVxcXCIsXFxcImV4ZWN1dGlvbl9vcmdcXFwiOntcXFwibmFtZVxcXCI6XFxcIlxcXCIsXFxcIm9yZ1xcXCI6XFxcIlxcXCIsXFxcInVzZXJzXFxcIjpudWxsLFxcXCJpZFxcXCI6XFxcIlxcXCJ9LFxcXCJ3b3JrZmxvd192YXJpYWJsZXNcXFwiOm51bGx9XCJ9fSxcImRlc2NyaXB0aW9uXCI6XCJHZW5lcmF0ZWQgYnkgU2h1ZmZsZXIuaW9cIixcInJlcXVpcmVkXCI6ZmFsc2V9LFwicmVzcG9uc2VzXCI6e1wiZGVmYXVsdFwiOntcImNvbnRlbnRcIjp7XCJ0ZXh0L3BsYWluXCI6e1wic2NoZW1hXCI6e1wiZXhhbXBsZVwiOlwie1xcXCJzdWNjZXNzXFxcIjogdHJ1ZX1cIixcInR5cGVcIjpcInN0cmluZ1wifX19LFwiZGVzY3JpcHRpb25cIjpcImRlZmF1bHRcIn19LFwic3VtbWFyeVwiOlwiU2F2ZSB3b3JrZmxvd1wifX0sXCIvYXBpL3YxL3dvcmtmbG93cy97d29ya2Zsb3dfaWR9L2V4ZWN1dGVcIjp7XCJwb3N0XCI6e1wib3BlcmF0aW9uSWRcIjpcIkV4ZWN1dGVfV29ya2Zsb3dcIixcInBhcmFtZXRlcnNcIjpbe1wiZGVzY3JpcHRpb25cIjpcIkdlbmVyYXRlZCBieSBzaHVmZmxlci5pbyBPcGVuQVBJXCIsXCJpblwiOlwicGF0aFwiLFwibmFtZVwiOlwid29ya2Zsb3dfaWRcIixcInJlcXVpcmVkXCI6dHJ1ZSxcInNjaGVtYVwiOntcInR5cGVcIjpcInN0cmluZ1wifX0se1wiZGVzY3JpcHRpb25cIjpcIkdlbmVyYXRlZCBieSBzaHVmZmxlci5pbyBPcGVuQVBJXCIsXCJleGFtcGxlXCI6XCJcIixcImluXCI6XCJib2R5XCIsXCJtdWx0aWxpbmVcIjp0cnVlLFwibmFtZVwiOlwiYm9keVwiLFwicmVxdWlyZWRcIjpmYWxzZSxcInNjaGVtYVwiOntcInR5cGVcIjpcInN0cmluZ1wifX1dLFwicmVxdWVzdEJvZHlcIjp7XCJjb250ZW50XCI6e1wiZXhhbXBsZVwiOntcImV4YW1wbGVcIjpcIlwifX0sXCJkZXNjcmlwdGlvblwiOlwiR2VuZXJhdGVkIGJ5IFNodWZmbGVyLmlvXCIsXCJyZXF1aXJlZFwiOmZhbHNlfSxcInJlc3BvbnNlc1wiOntcImRlZmF1bHRcIjp7XCJjb250ZW50XCI6e1widGV4dC9wbGFpblwiOntcInNjaGVtYVwiOntcImV4YW1wbGVcIjpcIntcXFwic3VjY2Vzc1xcXCI6IHRydWUsIFxcXCJleGVjdXRpb25faWRcXFwiOiBcXFwiNmU1ODYzOWUtYTI0Zi00YWY4LWI2MmItZDZmY2MyYmMxMGY0XFxcIiwgXFxcImF1dGhvcml6YXRpb25cXFwiOiBcXFwiMjZmYjMwNGYtOTJjOS00Y2E1LTk3MzUtOTE3M2NlODA1NjllXFxcIn1cIixcInR5cGVcIjpcInN0cmluZ1wifX19LFwiZGVzY3JpcHRpb25cIjpcImRlZmF1bHRcIn19LFwic3VtbWFyeVwiOlwiRXhlY3V0ZSBXb3JrZmxvd1wifX0sXCIvYXBpL3YxL3dvcmtmbG93cy97d29ya2Zsb3dfaWR9L2V4ZWN1dGlvbnNcIjp7XCJnZXRcIjp7XCJvcGVyYXRpb25JZFwiOlwiTGlzdF9leGVjdXRpb25zX2Zvcl9hX1dvcmtmbG93XCIsXCJwYXJhbWV0ZXJzXCI6W3tcImRlc2NyaXB0aW9uXCI6XCJHZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSVwiLFwiaW5cIjpcInBhdGhcIixcIm5hbWVcIjpcIndvcmtmbG93X2lkXCIsXCJyZXF1aXJlZFwiOnRydWUsXCJzY2hlbWFcIjp7XCJ0eXBlXCI6XCJzdHJpbmdcIn19XSxcInJlcXVlc3RCb2R5XCI6e1wiY29udGVudFwiOnt9fSxcInJlc3BvbnNlc1wiOntcImRlZmF1bHRcIjp7XCJjb250ZW50XCI6e1widGV4dC9wbGFpblwiOntcInNjaGVtYVwiOntcImV4YW1wbGVcIjpcIntcXFwidHlwZVxcXCI6XFxcIndvcmtmbG93XFxcIixcXFwic3RhdHVzXFxcIjpcXFwiQUJPUlRFRFxcXCIsXFxcInN0YXJ0XFxcIjpcXFwiXFxcIixcXFwiZXhlY3V0aW9uX2FyZ3VtZW50XFxcIjpcXFwiREFUQSBUTyBFWEVDVVRFIFdJVEhcXFwiLFxcXCJleGVjdXRpb25faWRcXFwiOlxcXCJhZDliYWFjNy1kYzMwLTQyZGEtYmIxZi0xOGI4NDMwOWNmYjdcXFwiLFxcXCJ3b3JrZmxvd19pZFxcXCI6XFxcIjhmM2M2YTEwLWY1Y2EtNDMyYy1hZWY5LWM1ZTAzODE2NmM0NVxcXCIsXFxcImxhc3Rfbm9kZVxcXCI6XFxcIlxcXCIsXFxcImF1dGhvcml6YXRpb25cXFwiOlxcXCI2MmIzZGU1Ni05ZGUwLTQ5ODMtYWQ3Mi1lNjNjNDJkMTIzZjhcXFwiLFxcXCJyZXN1bHRcXFwiOlxcXCJcXFwiLFxcXCJzdGFydGVkX2F0XFxcIjoxNTkxMDc0ODEyLFxcXCJjb21wbGV0ZWRfYXRcXFwiOjE1OTEwNzQ4NTcsXFxcInByb2plY3RfaWRcXFwiOlxcXCJzaHVmZmxlXFxcIixcXFwibG9jYXRpb25zXFxcIjpbXFxcImV1cm9wZS13ZXN0MlxcXCJdLFxcXCJ3b3JrZmxvd1xcXCI6e1xcXCJhY3Rpb25zXFxcIjpbe1xcXCJhcHBfbmFtZVxcXCI6XFxcInRlc3RpbmdcXFwiLFxcXCJhcHBfdmVyc2lvblxcXCI6XFxcIjEuMC4wXFxcIixcXFwiYXBwX2lkXFxcIjpcXFwiYzU2N2ZjMTAtOWMxNS00MDNlLWI3MmMtNjU1MGU5ZTc2YmM4XFxcIixcXFwiZXJyb3JzXFxcIjpudWxsLFxcXCJpZFxcXCI6XFxcImRlMTA3OThlLTJjNjYtNGUwYy1iZmRkLThiNjQ1YThlMzc0OFxcXCIsXFxcImlzX3ZhbGlkXFxcIjp0cnVlLFxcXCJpc1N0YXJ0Tm9kZVxcXCI6dHJ1ZSxcXFwic2hhcmluZ1xcXCI6dHJ1ZSxcXFwicHJpdmF0ZV9pZFxcXCI6XFxcIlxcXCIsXFxcImxhYmVsXFxcIjpcXFwidGVzdGluZ18xXFxcIixcXFwic21hbGxfaW1hZ2VcXFwiOlxcXCJcXFwiLFxcXCJsYXJnZV9pbWFnZVxcXCI6XFxcIlxcXCIsXFxcImVudmlyb25tZW50XFxcIjpcXFwiU2h1ZmZsZVxcXCIsXFxcIm5hbWVcXFwiOlxcXCJyZXBlYXRfYmFja190b19tZVxcXCIsXFxcInBhcmFtZXRlcnNcXFwiOlt7XFxcImRlc2NyaXB0aW9uXFxcIjpcXFwibWVzc2FnZSB0byByZXBlYXRcXFwiLFxcXCJpZFxcXCI6XFxcIlxcXCIsXFxcIm5hbWVcXFwiOlxcXCJjYWxsXFxcIixcXFwiZXhhbXBsZVxcXCI6XFxcIlxcXCIsXFxcInZhbHVlXFxcIjpcXFwiMjMyLjIxLjEwLjEyXFxcIixcXFwibXVsdGlsaW5lXFxcIjp0cnVlLFxcXCJhY3Rpb25fZmllbGRcXFwiOlxcXCJcXFwiLFxcXCJ2YXJpYW50XFxcIjpcXFwiU1RBVElDX1ZBTFVFXFxcIixcXFwicmVxdWlyZWRcXFwiOnRydWUsXFxcInNjaGVtYVxcXCI6e1xcXCJ0eXBlXFxcIjpcXFwic3RyaW5nXFxcIn19XSxcXFwicG9zaXRpb25cXFwiOntcXFwieFxcXCI6LTMyNi43NTAzODE2NjYxMTgsXFxcInlcXFwiOjUyLjUwMDIyMjQ1NjgyMzA4fSxcXFwicHJpb3JpdHlcXFwiOjB9LHtcXFwiYXBwX25hbWVcXFwiOlxcXCJWaXJ1c3RvdGFsXFxcIixcXFwiYXBwX3ZlcnNpb25cXFwiOlxcXCIxLjAuMFxcXCIsXFxcImFwcF9pZFxcXCI6XFxcImU1ZDYyNWNlZTkxZjVmODMyOGYyZjRlZjA5ZWYzMTNlXFxcIixcXFwiZXJyb3JzXFxcIjpudWxsLFxcXCJpZFxcXCI6XFxcImJkZWMwYTFjLTM4MWMtNGU5MC1iYTA0LWRiNDBkYjk4NDA2Y1xcXCIsXFxcImlzX3ZhbGlkXFxcIjp0cnVlLFxcXCJpc1N0YXJ0Tm9kZVxcXCI6ZmFsc2UsXFxcInNoYXJpbmdcXFwiOmZhbHNlLFxcXCJwcml2YXRlX2lkXFxcIjpcXFwiZTVkNjI1Y2VlOTFmNWY4MzI4ZjJmNGVmMDllZjMxM2VcXFwiLFxcXCJsYWJlbFxcXCI6XFxcIlZpcnVzdG90YWxfMVxcXCIsXFxcInNtYWxsX2ltYWdlXFxcIjpcXFwiXFxcIixcXFwibGFyZ2VfaW1hZ2VcXFwiOlxcXCJcXFwiLFxcXCJlbnZpcm9ubWVudFxcXCI6XFxcIlNodWZmbGVcXFwiLFxcXCJuYW1lXFxcIjpcXFwiZ2V0X2lwX3JlcG9ydFxcXCIsXFxcInBhcmFtZXRlcnNcXFwiOlt7XFxcImRlc2NyaXB0aW9uXFxcIjpcXFwiVGhlIGFwaWtleSB0byB1c2VcXFwiLFxcXCJpZFxcXCI6XFxcIlxcXCIsXFxcIm5hbWVcXFwiOlxcXCJhcGlrZXlcXFwiLFxcXCJleGFtcGxlXFxcIjpcXFwiXFxcIixcXFwidmFsdWVcXFwiOlxcXCJcXFwiLFxcXCJtdWx0aWxpbmVcXFwiOmZhbHNlLFxcXCJhY3Rpb25fZmllbGRcXFwiOlxcXCJWVCBBUElLRVlcXFwiLFxcXCJ2YXJpYW50XFxcIjpcXFwiV09SS0ZMT1dfVkFSSUFCTEVcXFwiLFxcXCJyZXF1aXJlZFxcXCI6dHJ1ZSxcXFwic2NoZW1hXFxcIjp7XFxcInR5cGVcXFwiOlxcXCJzdHJpbmdcXFwifX0se1xcXCJkZXNjcmlwdGlvblxcXCI6XFxcIkdlbmVyYXRlZCBieSBzaHVmZmxlci5pbyBPcGVuQVBJXFxcIixcXFwiaWRcXFwiOlxcXCJcXFwiLFxcXCJuYW1lXFxcIjpcXFwiaXBcXFwiLFxcXCJleGFtcGxlXFxcIjpcXFwiXFxcIixcXFwidmFsdWVcXFwiOlxcXCIxMjguMC4wLjExXFxcIixcXFwibXVsdGlsaW5lXFxcIjpmYWxzZSxcXFwiYWN0aW9uX2ZpZWxkXFxcIjpcXFwiXFxcIixcXFwidmFyaWFudFxcXCI6XFxcIlNUQVRJQ19WQUxVRVxcXCIsXFxcInJlcXVpcmVkXFxcIjp0cnVlLFxcXCJzY2hlbWFcXFwiOntcXFwidHlwZVxcXCI6XFxcInN0cmluZ1xcXCJ9fV0sXFxcInBvc2l0aW9uXFxcIjp7XFxcInhcXFwiOi02NTcuOTk5ODY0NzgxMTQ2NSxcXFwieVxcXCI6NTIuMDAwOTUzMDc0ODIwNjE1fSxcXFwicHJpb3JpdHlcXFwiOjB9XSxcXFwiYnJhbmNoZXNcXFwiOlt7XFxcImRlc3RpbmF0aW9uX2lkXFxcIjpcXFwiYmRlYzBhMWMtMzgxYy00ZTkwLWJhMDQtZGI0MGRiOTg0MDZjXFxcIixcXFwiaWRcXFwiOlxcXCI3YWQ4NDc2OS0zZTdmLTQ4YWYtYWY3My04MDJiYzkzYjVjMmNcXFwiLFxcXCJzb3VyY2VfaWRcXFwiOlxcXCJkZTEwNzk4ZS0yYzY2LTRlMGMtYmZkZC04YjY0NWE4ZTM3NDhcXFwiLFxcXCJsYWJlbFxcXCI6XFxcIlxcXCIsXFxcImhhc19lcnJvcnNcXFwiOmZhbHNlLFxcXCJjb25kaXRpb25zXFxcIjpudWxsfV0sXFxcInRyaWdnZXJzXFxcIjpudWxsLFxcXCJzY2hlZHVsZXNcXFwiOm51bGwsXFxcImlkXFxcIjpcXFwiOGYzYzZhMTAtZjVjYS00MzJjLWFlZjktYzVlMDM4MTY2YzQ1XFxcIixcXFwiaXNfdmFsaWRcXFwiOnRydWUsXFxcIm5hbWVcXFwiOlxcXCJWVCB0ZXN0aW5nXFxcIixcXFwiZGVzY3JpcHRpb25cXFwiOlxcXCJIZWxvXFxcIixcXFwic3RhcnRcXFwiOlxcXCJkZTEwNzk4ZS0yYzY2LTRlMGMtYmZkZC04YjY0NWE4ZTM3NDhcXFwiLFxcXCJvd25lclxcXCI6XFxcIjQ2Njk0NjNmLWY5OGUtNGQ4Ni04OTFkLTc2ZWRhYzQzNTZjNlxcXCIsXFxcInNoYXJpbmdcXFwiOlxcXCJwcml2YXRlXFxcIixcXFwiZXhlY3V0aW9uX29yZ1xcXCI6e1xcXCJuYW1lXFxcIjpcXFwiXFxcIixcXFwib3JnXFxcIjpcXFwiXFxcIixcXFwidXNlcnNcXFwiOm51bGwsXFxcImlkXFxcIjpcXFwiXFxcIn0sXFxcIndvcmtmbG93X3ZhcmlhYmxlc1xcXCI6W3tcXFwiZGVzY3JpcHRpb25cXFwiOlxcXCJcXFwiLFxcXCJpZFxcXCI6XFxcImVjMTZlOWE2LTVkMTMtNDZiYS04NjEzLWViZjMwMTU2OWY0NFxcXCIsXFxcIm5hbWVcXFwiOlxcXCJWVCBBUElLRVlcXFwiLFxcXCJ2YWx1ZVxcXCI6XFxcIlxcXCJ9XX0sXFxcInJlc3VsdHNcXFwiOm51bGx9XCIsXCJ0eXBlXCI6XCJzdHJpbmdcIn19fSxcImRlc2NyaXB0aW9uXCI6XCJkZWZhdWx0XCJ9fSxcInN1bW1hcnlcIjpcIkxpc3QgZXhlY3V0aW9ucyBmb3IgYSBXb3JrZmxvd1wifX0sXCIvYXBpL3YxL3dvcmtmbG93cy97d29ya2Zsb3dfaWR9L2V4ZWN1dGlvbnMve2V4ZWN1dGlvbl9pZH0vYWJvcnRcIjp7XCJnZXRcIjp7XCJvcGVyYXRpb25JZFwiOlwiQWJvcnRfV29ya2Zsb3dfRXhlY3V0aW9uXCIsXCJwYXJhbWV0ZXJzXCI6W3tcImRlc2NyaXB0aW9uXCI6XCJHZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSVwiLFwiaW5cIjpcInBhdGhcIixcIm5hbWVcIjpcIndvcmtmbG93X2lkXCIsXCJyZXF1aXJlZFwiOnRydWUsXCJzY2hlbWFcIjp7XCJ0eXBlXCI6XCJzdHJpbmdcIn19LHtcImRlc2NyaXB0aW9uXCI6XCJHZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSVwiLFwiaW5cIjpcInBhdGhcIixcIm5hbWVcIjpcImV4ZWN1dGlvbl9pZFwiLFwicmVxdWlyZWRcIjp0cnVlLFwic2NoZW1hXCI6e1widHlwZVwiOlwic3RyaW5nXCJ9fV0sXCJyZXF1ZXN0Qm9keVwiOntcImNvbnRlbnRcIjp7fX0sXCJyZXNwb25zZXNcIjp7XCJkZWZhdWx0XCI6e1wiY29udGVudFwiOntcInRleHQvcGxhaW5cIjp7XCJzY2hlbWFcIjp7XCJleGFtcGxlXCI6XCJ7XFxcInN1Y2Nlc3NcXFwiOiB0cnVlfVxcblwiLFwidHlwZVwiOlwic3RyaW5nXCJ9fX0sXCJkZXNjcmlwdGlvblwiOlwiZGVmYXVsdFwifX0sXCJzdW1tYXJ5XCI6XCJBYm9ydCBXb3JrZmxvdyBFeGVjdXRpb25cIn19fSxcInNjaGVtZXNcIjpbXCJcIl0sXCJzZXJ2ZXJzXCI6W3tcInVybFwiOlwiXCJ9XSxcInRhZ3NcIjpbe1wibmFtZVwiOlwiU09BUlwifSx7XCJuYW1lXCI6XCJBdXRvbWF0aW9uXCJ9LHtcIm5hbWVcIjpcIlNodWZmbGVcIn1dfSIsImlkIjoiZWRhYTczZDQwMjM4ZWU2MDg3NGE4NTNkYzNjY2FhNmYiLCJzdWNjZXNzIjp0cnVlfQ==\",\"app\":\"eyJuYW1lIjoiU2h1ZmZsZV9Db3B5IiwiYXBwX3ZlcnNpb24iOiIxLjEuMCIsImlkIjoiZWRhYTczZDQwMjM4ZWU2MDg3NGE4NTNkYzNjY2FhNmYiLCJsaW5rIjoiIiwiaXNfdmFsaWQiOnRydWUsImdlbmVyYXRlZCI6dHJ1ZSwiZG93bmxvYWRlZCI6ZmFsc2UsInNoYXJpbmciOnRydWUsInZlcmlmaWVkIjpmYWxzZSwiaW52YWxpZCI6ZmFsc2UsImFjdGl2YXRlZCI6dHJ1ZSwidGVzdGVkIjpmYWxzZSwiaGFzaCI6IiIsInByaXZhdGVfaWQiOiJlZGFhNzNkNDAyMzhlZTYwODc0YTg1M2RjM2NjYWE2ZiIsImVudmlyb25tZW50IjoiU2h1ZmZsZSIsInNtYWxsX2ltYWdlIjoiZGF0YTppbWFnZS9wbmc7YmFzZTY0LGlWQk9SdzBLR2dvQUFBQU5TVWhFVWdBQUFLNEFBQUN1Q0FZQUFBQ3ZERGJ1QUFBQUFYTlNSMElBcnM0YzZRQUFJQUJKUkVGVWVGN3RmWHZRYmxkWjM5cmY1U1FoNFJZVkpCcUJLVHFqZHJCcUVzaU00empWY2ZBS0NoRUxWUWduQ1FnRVE2Sk9CWXUyV052KzBidDFxaElTbWFKaTZveFR0V0RRbVU3dG9EYW9GU3AxU2loU25ZNVdpK0djUTg3MSszWm5yK2YyZXk1cnYyKys3L2hIMjNQK1NMNzNmZmRlZTYxbi9aN2ZjMW5QV250cVQvRGZmSGU3NnNKVjdmTjNwM1pUbTl0WHROYWUzNmJwMlcxdVQyK3Q3Uy9OemFITnFiVjVYcjZjcGluOUtOZk8rYjdXSm1zcE5ycTAyUytZOEtybElmMkgvbTl1Yy85NStUeERXLzJucW0xM1RlOHh0ZE1mbyswdVgyNXh2OTdPZmVHaCszNW8rMmtlbHV0QVhEVFllVzVUMGNEeWl4ZVZESHVhVFU3K0VkVCtjcC9jS3BLMGdjdVlKL3lLbTJIUjlKdUxMdW04OXQvay9vdHRhcDlzOC9SSGgyMzZ2WjE1K3ZXTGgrMkQxei9seEtQVHYzajAvQk9CNHNvVGZUUHptOXMxYmE5OTljRTB2YlhON2ViVzJxNTJCd0RpQnAxUTdBYlJnYlhNQndHQi9vbkEzZE16YUo4QUNLYldEcVBjWmRnZUdHbGk1N25OMDlTV3lWKzZScTN3aE9uRkhqVFdSbFNNZUo5TVo3eC9SNXZnaDVLTUZwMDNPVkNQQmlCV1dTN3lWWUhpVkMvUFlKa29jR1VXOExyZXR5Rm9pUmlJalBJVWNUdnlHRlk4QURtQllXNEhVNXQrcCszcy9zaVRkeTg4UFAzRS8zeDhHd0J2Qk81OFc5dHR6Mmt2dTlUYVc2WjUrc0kyRWF0NjZTcjlNUXNxUVFFeTdGRXFpV1hBaUZxR3JtdWJQampoT2JaVHphNDBmd0d0NzYwd1ZuK3NTcnNTQXpLS2lEc0JuZnNWNzdkN21hajdGNHNLMFB5aC9DS2diTHg4c1ZxVzhYMGlvR0RRMkZKazhMRnlPTFRSdlNxWC9zZFFMaDJ5TWc4Q1VXNk9PNUh2N2RkM200Rk1UMzJaV3J2WVd2dm80VFM5N2FtblAvRUwwMFB0WUEzQXE4Q2R2NmM5OTJCcWIyK3QzZGJhZEdJem9QZ0tOV3M0U2NXam5LYUczd3VXcGRhOUF1ZzBKM1BGMXdGd00rQUhiRm1ZdjFwWmF2R1JmNkxLN04wS0ZTSSt1NVA1QXB5RjM1MUNMWit5ZTVEN25mcFhtbkJoaVoxQWtZVUhOd1l0dXhjcjBFbjNoam5UdmtXVzc5YnQvTnptWDVqM3B1OS8yanMrOGZFUmVJZFB2M0JmdTNsM3B6MHd0K21MRThNeWZvU3hFbWtTNklBbDJlU3duUVdUQjAzM0gvc3NqVFdObVF4WnRtUUdubGhXRE9vZjNhdDk3YjJyZ0d2TVk2NU1aRExwUUc4em1GTFAxTXkwNEZXSlg0VERsTC81T2Q0UytQYlZkQWRaaU5nVUZJVjdKR1BtWHRzVk9MNTExMGMwREFuRXlYUkFJSTdOK3pXa29xQ1U0a3p3UkUwZm1ROFB2L05wUC9VL2ZydkNRd21TQy9lMEw5dmRiKytmVzdzK3NoeERNdm1tR2R4bDA5cFRMN1FnNU1DMjlDdE1sRjQrRnZKOGFLTE5nVlRxVzIzeVI0SE5rTTNNNHRBUUtpdFR5WVVtMGtDaDkyYWxVQVE0NWFudTVRdW9iYUp4Y2xWTWhTVndnOW1iWFNEbTVFTDlzLzU3d3BJUUhJTkhtN09sVlhJTHpZZFhONm9ra1g3dkovY081Nis1OWwyZitOMEkzaVRGQzkvWGJ0cVoyNiswRHRwSzhOVEUwSkliVzBTVngrQUNoTXJSdjllUU5HSGFyR2NqUDU3RkxVZ3N1cEZOYkVhREc1S2krQkt3YW42VVBaRGhJYk5SS2djTkovcWNRZTZEaVUxemtHWER6L1R0UjZVU0FFNXpCelpvSFBjREhqUTBpQVRvTk9lYW1PbHRHR2o5eE9Xc0NHU0xQbm14SGJ6b014LzhvMGZ3SGllaHhhZTlOTFZmbmxyN3dtR0tvMkJEZFA3TGxJM2NBeW1sTmFXSWJrYWVvR0ppQ1ZRRVFuQUpVcFppNUx1NXlmRnMxdG5DTXloTWtFMnVEZk9KK0l3dVcrQVZXcnF4RlhDajlTRWdVU3hrdjZuL0hTbXM5RXVKSmlQUTQ2MlNWclB2cTJ6TmpybHBPQzdLYUlaMG50bUU1ZGx6YXgrWjl1WnZSSjlYRWJCa0R3NmUwOTdkV250NUFwVk42dEZjaENKZDRnQ2VrT21CNHhtZUpnR2o5WjQ1R0RFdHRjMzUzSkdaUnNFdFFnL0VvV2tmRG9tWmVka2g1ekNaUExaYTRST28yR1VDOThjclJnWXd5eWlCYUpUZjdYM2VDUStJejZ2ODdVTDJwYkticGNscHVhek0xT3BPcWZEOFJDRjdwVzVVaEttMWR6L2wweDkvbFdRYmRDWXYzZHRlMm5hbm4yNnRXZlpBcUIrRTVwUWpBYzcwZ0tGQ3o5WWdhYkQrNE50bjVTZ0Nva1U1aFFFRWtBU2lnRWlmMnVteEtqT3hDZ055a0k3WU5xYXNaRWpjYW5LYm9qV1F6K0xsN2JCaXlNUVBEYUQ0cHNrRjBUbFEwMUs2ZEhOckRGeGN5T0R1TDdrc1VJS2djUW84elNIYkhGb0d1QWRXU2N0Qk9SUWZsWXV3WldhRUNXbHE3Y0k4NzN6bjA5NzFzZmV3NUZxYjcycFBPbnhxZTJSdTB4YzVNeENBbVUxMkVyb1hRRXAzSlNaTGp4TWpVVCtyQUlVVFhCQmFtVFVJaktJUFdsTXEvMXcydDdUc29zQXR3Vk13TUUyaWFGSnBodFhuY0NrekgxZEF2NTBRaWRuQTlJN0dCU1JqeHJwVGcwU0taZDlVeTFldEYrU2VSYzE0TElOTURwSUgvVzJzTGE3RTNLWVBQellkM3ZMY0IvL3dIQW4rdnZhU2c1MzJjNjFOYm5GQnN1V2xKWGRmT2lIQVV4M2JldGJENVZpUVBFbk5oTklmUTZ5cS9OS1hzOFJwNFRVa3VvRHpwNnZDNVI5OU1NRnRSOTlzczJzUkpsZFd0THdNbk85ZFpnODg5aWl5RHhyR1ZzUVUxZVYzelJKYUlJYXlWRGtTTkFPTFMzZjdVaUd2bEZSajl5NFZkcEVGS0tDZloyWDdvRmEyS09LR0dEbVNMU3Qwb3MvdGhZTzV2ZlQ2ZC8zM1g1cm1IMnhYSDV5ZGZyM043YWFLYmJGRG1RV1ZjT2dQenJYVStWM29RMTVHVkNwTytkYmVzSm11anMxRHlMVlNwMlU5eHRKQ2xXYjNwekRtQmI4YUdURFhVd3Bzc0p4cWZURlpCR1VSdG5EQ0V2ZkFGaVlJS3VNZ3ptd1RXQkZWWXRVTFhuaGNYSUxGMGQ4UnlmSXlyTmd2MW4zcUUvZU0zQ3RIRlB6TE1JRFR1VkFPNHNoS2hjbTQzeEVoMmpCNlZJS0pkRVZiV0dBQnBvMjZTOTMvemFjK1pmZXJwdlAzdFMvYW5hWVB0YW50eXJBS2RROW1DdWpmUm0rNEg2MkllZVREb0hRaVFqN1N2dWUrY1NEVWxubVMxbmlranNrc1hlbTAwUXVQSjgyV1liVi9pVzJvdmRrUzVoWWNGdTRMUEpPZWdVSEpvbVVESmsvQlhRQ3R3aTdlRCsyYmpIdWZsV2t6Q05US1FFS3k4ekV1U3h1VCt4eXVEVEc0Wjd5NDRNVE9oR0VnOHE2eHpJcW0yaHhPRE1qYzRZUGRhZWRMcGt2ZjExN1Y1dW5CbUpnVnB0VkJKTHF0VFlsZkZZdVQ2b1lESDdhZG9LbXRMQ3lzWkE1WUFaUlI1TkdlQVltQWl1cXJWQjFXeENUS1J0WTI0UXlzaFVzNVZMSUpMbExNbzQraSsvNzl5cjFqaFhTK3BQanVxWjRpalkzazZabURGaURJUlhDY1JKVktnVUFTblBydmtXMDlhSTJqcDlzWDRMNmp6ZFBKQVhDdGM3cUtGRmlRWmtlcmtFeER0d1B0eGpWMmtVR3ZPWUNjbjYrV29tSDNmbFNsa3hMa2NGclRnaU82WHBrc2pxMFdYRmtzSTZiUVRSQlVldldaNG1YdEVZQmhOcDI1VmhOYnNMdTVSTUNVMGRmWGNZR3hobkZyZmwxZEMxOE1OUEJMdTloQUtiTHJrODIrdUNZZXVIQ2RBaWk3Rm5SUDcrejkwNlh2blI2WjUzWVRHditrRGZURndQeWExeVFOYTFzQ2FBZU15RWd3MHhXamROZXR1M0NveG1vR0ZhemxNenpUMnBNcTM3SUNyZGdka1ZkdFpkcThtT3E0ZEVRc2FLWjY0QjVJdjhFbUkyaHRxVFM1QnpRY0FNNlF4ZGFzWlhmclJvQ3Q4K1BxV3JBR3h4V3hlc1hSNUxzTmFPT0NnWUtXeHZ6SUF0dy9hWE43SnFpaXptK1hKVE9GSXhMODRBcVJ3VFNHYS9MOWtHc1ZUWXJndzJlN0NUSkFLY0ZXczlaREZReENpdjcxcHZLcVU3OTFwY3BKTTBqRGE4Q1VBamk4SE9vaUgyVXlaSi9JNUk2ZG85S05GVGJOUTgrTEt5Y0FPV3hYZ0VUdERmSzBRYkZLYmtuNEFnVU5TZ25rK3I4VzRGNW9zOVhZdXZsZnJib0hUOFl2aVNJemRqY2lKak1kb3dDVE8vOVlCclJoZ25oOXZhQXp6UjVvVGhGSVRaODZEcFF3QXE1ODJuS0pWWVpLaERFRXJBdDBIRmhrdU52dVhMREpqRlprWElBazRDWEJLSUZJbit2Nlh5SVhJOExlYThvWE83bjJxbU1zWUErWkM3ZGdNL1pwbGN1NDZNZmpjcm80WGZ5ZUpXUG1sb3FEQ1pLdStVaGhWSnJvVWg1bHc0RnBLLzlKL05uazVTTSszY1Nnd2VBSDBPLzJRMHhiVlNzM01KRmhTd3MwSlhubFFGN1JuNVdmazYrZlhDNVJaR0hhRkNmb0Y2NVlwZytOeG9lQjBvYWxaMWJaZXY3RUNhaTJCNUcxRWl0TXo0eDhrWXRseEFseEZ0MnZXdkpQbVducnRCd3YrVE53dlROZVVEeFBBekNKbGxab0pieXlhd2xZYjg3VVo0a21mdm5NVEVWN2VqeVRiT2UrZUlFRy95Z0N4MWtFcXRKSFRDWXlUMUV5TmFEQUpWbUNtYlBXc3JJSjhFS0FtM09iUGE3YzBYYmRtS0w5WHl2a3RpMDBoa0dsNEtGUGF3VFFIN3pkRWk3QktDa3VsY3U3WUIrd29hNkRUWXUzUXIzV3ZuWEdkZU5PUG9kQTFpZVB0Ykd3b1MvNVVQcEZINENMZkhWeVVSM0Q4K01FYWExQzlTQzROektSWGo0YW45VDdhaTVvNDFJcE4rbjNpTldBMWRVL3VzY3BkbVRMT0RBeHA3R0thcHNBMHdDQjBUOS9xNHpkbjFqS3hVRFhmOVpyQ3Mrc3JpNnpYTElNUEJKVlNJRU41NjAvMzU3cmdhc2d6NVN2SXVBSEc5WUtqUUxaSS9CUzBoNEhZZTdCY0dKSndJWFFTQ2pVSldnekY1Q0RabnVGb3FhSFRDdjVJbmsyeGZvMnRzZ2dnNGwxSlczeVNFeExKZmRGQzJYOGFtVGFQZEJIRCtQbGtZREpYL1czUjB4THUwVzdONmUrMHJJS09GSXUrYjd3dHpIVWdXVnJtVk8vNkFHTElCSmdCeXR1d0ExYlFnTDJzTHhLV1RQWHVxcnV5c3k1TlhIWkNsT1dUUzdTa0pWTHBTWHFoZGYySkRYT1ZTbjJGRFYxV2liNHlmUUFZQitSVUZUSXlIakxzdWF5elNMdjMvSTlWRERLTUhoWE0vcmM0anVhZWFRMnZFOUxrK3Z2VTBlKzhqYzFYMDFqUWNBcERtb0w1RmJkMkU4TjdCbElnQm92L0hlNERpMHI5dGNDQ0Y5L2tldWdSYlF6QVhmSU5PSnYwdlhEWmM0b0ZSRllQaGVBRmxGMGtOejd3NG5tNkJETEhjSVdrS3ptWWRVSGlWck1xeXpVMXNGR0oyajErVnlaWDRpTUk5aXRmV2FqT2hKUHJvdEYyS0w5SUkrZ2tlQkhxcFdUVUNlY2xWQ1kzMXd2VWxtcXFuN0FRSjdqaVZMcEZVeU1rdUI3UmlzNWRqTVkxeFlqckZTU1RSZnZrK2RRTjIzenNEaDlHSm1iOWlTcjUweTBWWGpaMTRQMHpBSmEwQXI5d01iZlVoNWhZNE1xQzdJSnNPV2FNdUx5cUV2blZFSU56S0wzOG5QMU9Yb3Z5NzhUUXZpUzBtck9VcFdNdDl4bTdkT29GTFRiTFdwQURqNVkyWUUvSy9nYlZjZ1ZGc2lwV2dDOC9yWVM3UExZSFJFN05laHRnaG15UGpCd0syMzBiR3Q5Vk1PUk14RjhVYTd3S2tBNzJMV0E1SzBUUEdMYlloZXZrMlhoRDVNVWZHbWhBTU9aeno3TVN0bTA4aWt3Sk1nUUZqNUVFUjFnczFMQjVQaTBtbXRWaW1aSVNNVktKbHFDVVI1M25FTVdqSGpYTEdKam5CK1dZUTJXM25OL3MwWGlUU1VENndBU255N2V0OU1oNUNjOHNtendVNXpiWUhkR1VKU3JXcExEVzI3emgzWFlwZ21vRnczb0VEYWpyOTJTajA1YXFhRlI4ZmgrOWxvaW0xUXNHK3RvamFGOEgzMlE2Q3dPYW1XL0tiSjBBcTNQd2lBYnJaaFJXVmdRSG5GRk13U1drWXpZVEV2d0p6c29ZS3lGVzVLR2xZcGxBbjdBQk9UbDVpby83OVczdDNieHZsNFM1OUhIc0xBQjV4c0RvUGpqTnFzM2ZDU1MyOERuQjRhbU1mUnN3cXdDZGJ3QzNRQlVrUGhPZ0ZMcEp4MW1qdmFtbXl6eHVKTE1MMzZFaVV1QmxFQ01YQVJ2T3Eyc2ZyejhibjMyUlM4WWtBbGF4a3U1RnVzTWR1T084OFBCK2c3Y0EzQ3JjSXpPN2ZUYjQvMzg5dCtXVHV3TWdFdGpsT1U5bXFEU0VVSDRndkNVR1FyekNib3VrNHZndytyOHdHU3NUdmcvbUZTbjl2eGMwR3oxR2F2cjhEdkhaTGJVU3h4RXo2NFZxMXFKODJrcldNYjFsa05hNWZhSmhVeFFOb3dhZExSTFUyb3kySlZ6T2ZPb09NaWdzMWJJVWNwcjI4VUZzeGFKNEJKV1lxcXl5cEhIb0wxd0Z6cHdlVm1xTXk2QXFmK3BPVC8zUTFBU0czekFJcWc1UGp4VWVDMkxRSFJveHpacjVBUFE2a0xlaHRVdXp1YUJ4aWVMVWZxTXRIT0JpaEVqZTBWYkVIUGYwVHN0QzVaZ1F5TWliWFZpNGNHQkxQb0pkNWphR3dIV3Z1ZjVadVNYT1ZvWFpKcnF1aWxSaTF0bXFCUTViTFhpR296RkVrSU5oZGtqYTZTb1ExZGhsVkdTYjZPREY2eWJRS05KV1Q2WDIzV1lKY0JKRDRBeWg5NVl4ZWNUZzFDcSt5M3hYSzNqeDhVRm5KRHhRUjJKQld1L2JYMVJvMnNETXB3djV2SEZLcEdCK0xNbU0yTVZITEpxVk5PQUM1M2J3TFpwWGdxcmFsQkN3ZmxBYkdCSjZ1QVhsRTNhMW40QWNDL2N0ME1acDFVeldGWGhETmFobmYrbWZJcUJXTWg1bGxHcU02V1NheDM3M0lWWllmUHY4NlFqODVPaUpFNC9LVGk4dHNQWnZGMjJUcW05djVrV1FkeEVXL3ZKWDNmbXRob2Y1ZDlsVVNKWmtONnZmaDhhUkV1enVYNXZMa3ZFL2tsdjlEdjZBNTZEY3BQZmVCdFJBR05lVEl4V292YTNwNHYzVW5EbUNiVmtTSldOZEZpMjJsSUR0ckxVTzBNRjRIU0pNYkNDZGxoazBaOENnSWRWRmRoV1Eya1RaYmx5WXBVQjB0Z3c3NU5yY1luUmF3dFRna0NFNTlLQS9uNWdJTCt3d0ExS1hVN3ZEVjFNYytENFJHMGxtMXhPY2hjN012aGczN0ZTQ2R2Ujg2RjJwMzhSZDVHWVB5dFdYaFVHeHhsbENhdXhOazVXdGlKbDZKUlAyM1V1Z2hJYUFMY1BIN2V5aEVsQ3JmSTFuSXVBSjh3eEN2aVdYUXN1MjQ0RkphTk5neU1UWi81UjBESTBTekxQNDVxRlpINVFYSHptQVN4SzFJenB6TFFyTFZSZFNtWldudE9YaUVFdVpPLzAzRjdkZnBURTc4eHZxQ1AyRncrZkxZQUhHWGRoZW5jRmw4RHBqc3BGU0t5YXM2cThLaW1MV21veFI1dEZIWU5xSU9hTkNkODdYV0RHaGFSOGxKaGduKzBPN0p0U0V4SFNRcVMxM1QzQW0yMGhhU1U1VHAxWFB4WUY1OXJ5azZPYXVIQ1VxMjlWL3NhOVpSVkQyMEVkWnY0VDA4UkZDWDJ1RW9UMnl5SjlpL0NzcmdFWXlNcEMxZHBVaHQ4VUZ6TWMvc29LVExiTWJOU3pHRUkwK1BKM0REQnRCZFJiNVpYVk1MMndLcjRYQ3lBczZxQ2xGcElVeGJrNU1MOTBHUU1YSmpLYnlINlRmWTJUbmdCb3RhcXVIV0JMbmh3N1NBNUZYd3N1cFQzS1BDaHhvNi8vREFCMTVnZFpoL3gxZEYreStSMkJnbFErYjYydW5tMW1MNWhvRThMYVR0N2VwSjBMa2FZcU1LMHdFQ295K2NXTGtnWitFckpKalc3S3pkY3kzcmdKVmtlTTJCdXdyRnBKSTVMcHdyMjd2cXNadUdEWFNBdklJYXRZaTgzSzBnYTNRLyt6YThkYmJlcEpHVlNndVVTOVZqTVd5dUxtSjB5c29ZWFRRUHk3bW50SFo5bnZkK0RqWjlPOVVUWUwweUpRdHEzMTlZUVNaYW5kVStMS0tibmVIMWc2Z3p5dFdRc05HRHlKRkZCQWl3TUR3dWR1ZENzRzl3bE9vdXdxVXAzYWRQSGUzZVhWSG9NRkJoMjI4amFabXdGb3BXQkdjV3Z4ay9xS3hSNDBmUW1HdDBlZDZNMHZZdmVqWUFTckRUSlQ1QytyVTE1NnhwWkdSTldSbjhETW9Jd2tBYzd2T3FSWG9CMjVUR05ydzJaZFR3a2xwZ1EzRFc4MXRsUUl1eFZGbDRNT1ZXZHJTOGYrR2VQYUNHVkVKaCtYcHgyNWhXREJlbWxvaithaEplbFk3WllZNDVaTTZ5Sk9hcFJlNDJMTG5TSzBvdTVBZEdpOFZBbHNQS2pKNUFua0FRVTNSZWgwd081MjcwaUxXVi9IZFo4NjVvUVQ5c0g0Nkg5OSt3eGM1NHJBQmVqWnZBL0FHQ3JZMHRJMktBNC9VNWtzN21Fem4xRnNoQ2hTQmxXNWp5d1JpaWt0WWpaWnh5SEp5VElKWmowR1I1QW04OGVTdlBEbTRDcTRESXJ5aWhXalJNbjdLaTlka2dPbVpHa1ZtamVvb3BLUVFCOVZtbmhuUXZvelNsUHE3b1ZkcXBoTmcrZ1hBY3FNcWxFV3RpKzJpSzUzaXNFQXltbXZOSzdoeEhMbDF5YUY4dFZyYXZwMURJNmw4Mmt5Y1JtZlV4MStnUWZIaG5NUFZoZGRKc3pMcmk3ZlcwM0NhdFdZellkM0NvaHhBeGhOTDFkZXFZUitsYkd0NVNEWjE2T0VxTnZqUjdNTUt6NW0zK1FuNVJDV1plV2FtTlppWVlrRG5vSldqOVVBQnZWdGJoTk1iTGNWYUhtRXNZZjRPcG5KUmk0WGUyVjhmcTJ3bVBRV2xEbWxBVEh0WklwVkpQRHJrMm1DZ25wcmlBQkNLeGhBUzFEU1RtN3lWNWZmc1ZKTjV0M3ROa25BN2gwVnhsVTdFNEtMc3JiU1RwZnhsanhWYXVFMkU4OWxQZ0ZlcnNKRkJ0SFBHdWNNQk9UUEpFRFFMbXBFWnk2eGdDV0ZYMmlHRDhhMkI5NFdyMklxNjN6Ti9DSVlVR3JLWml1QnNRRkhaRjhNTFN3SW9YSWtxMVZ0NmVvZGpFVkh0QWxQajdUS0FEYUllU3NZZ0xFaDFTYU9hZ1R1QnVhaGg4ZHp2R0lrWFpwMlB3VitaYW9BK0tDTjNqOW5JVlluaGgvYU5kdGJ4azFaRVNmT3VDc0FqVEZ1U0xSMGpuVVJneERNWXhadDhFMDRCMzVKZERYUU1jYnM3V3lzOGdyV01hcElRVFFDeHE3NXdUcktDcHpMbm9RMkZjdzBIOGs2K2tDeFpGcTVSeGtYSjFiYno1TkxqWVZBakRJdU5JR0Q1TGhuejJJWjEzc3I5UVFKYUdWZHRBeFlocXN5RmZpQ256dzRBRTlKWjZ3d2M1dGowVFZKSTNsaGRISWhHamlmMm9OekpCeG9xU0diVERVYnBwQjBSVmhJVVhTWUFnMWRzMzV0SlhzR3FRWXU5ZFo0Zm0xckdKdWRxK1pkQ0FTdW13ZkFzM3d2ejdlbUdiaXdGTXUrWndlaU9rcXNJYklveGNCbGs2YXRrWm1xZkJiSjVBenlqRkc1WTNFSUY0Q24rb0ZlQjJIVElGTUx6V2tOQVBMYk1FSjM1czFLR2hWOFEwc1MzUW9GR1NNaE1TMDNHY0J1d2FxNXhyMnpBanBZalJPUWNaNld4cmNTQ3ppaEFDQjJkbmxWbnFleFZrNVpZZWtYK1YwTFRKTkpOZ1dqVmdzZlVwZWlmUSt4aHdiTy9OWk5Ib2N3cms5dnhVaHlhU3ZsYUlPZ3BPUEtCQkdOblBOMFgxZUR5dzQ5UzBzVWhBdmJEOXYrTi8xZzIvbkN2eDRyaE9LREJ4TmFYSGJzcjB3eGd6cTVsdkczd01oLytYMVhtcG5hd1IvL3QzYjIvdnRhMjltajU2WWFpbUFiVWsweXVFRWI1OVd0MW5rTDdBaERjUVdGVkZraHAvTnYzck9OdFBMd2FvdkdhSCtZYW55bDdkeGdhSStaR3N6b2FJSEFDUVlXZ0pickQ5dUoxL3hVMjczcHBjZUcyLyt2RFJ4ODdEKzNNMy8zeGEzdDdGcTlOUGl2MlVyRjl3cVAzUXFUNlhMTndCSW8zbkFHZE03OWZBdlRTcmFxQTFkUDF3dUhYc2dlTFg4MmJYRWUxQUMwSVU5TDdMTEtzb1RwL2wvZDNzMkVHeG4rQ25DUHEzQUszSW5lb2tEL3F2bUpXUjl3MDhkK1AxdkNEVUVpK09ycStyTS9MK1dkMlNwTlN6cHNqN3pFY2lQY25Gd0UyZVZsZnQ4SzA4cVNLQWpGZVJMYVNPRWVxR09RQlVxdTk5eE92T2JCSzR4N0RQUWVmT3ozMnBtLzg4M0V1QXBhcnA4R1FKV3V6V2pqcEh0alVMV1psSlhEdTVRYWRMcDRJdGRLVXplWHE4L2ZzOGZlS2I2MGdvRUU3a0ZteTVGNUI2M2R0RStyRENiby9seklIY0I5eU1DOStZcXJjRlRzRW5BWFYwRlkwUy9GbHN1L28zU1hMR293c0toUGtXMDMrOFJTSHBCREpYOHZBemVhQjNZWmloVXhZbWNGcDdyNjBkU0VzTmlkclZxWUpJMVdwU2Q0djBYVlFneExyZTloTzNIeUN1TWVGYlRMZmNhNFMzQVdzd3A1bTd5d1hYNm1nRW9XZTJRV3cva05yc0NxWCtQeG8ybFNUTGZWcnVWMC9wNTlPeEJFQUNrbk1jRmFPUUtxVHJ2NGxBK1lsN0QyemNNZW1KcTRNT0dFeEw0UExkc2N0djJURDdhOUs4SFprYkhyZ2Nzb0d0WkhyQzErOE1KTHIvRHFUSXVPSHI2dE1oQ2RndEtWeXViOE5UbUhlRDd3QWx5RkEya1VOV1lPTVNJK2RkNDZFbkt2eWJWUUpBOEVVS3pFeE5JOC8va0s0eDRac1h4akIrNFB2YmkxWGZaeGVZN3lPV1dPOVhqT2k5aW0zOS9kQXdCb1ZRbkdnVGRhZjdQaXRwV3c5M081S0x1bEJGeSt5UmNjcXp0QXQ0K1BSU0l4RkF6cW9zR1ZRRXcwcFZhV2NwbTBLK0NKa3c5Y0NjNk9nVjd4Y2VkbEVVSXd3Smp6UVhRT252V3hPbWxWTVkvSEVOM2oyMW90UXRLRkY3dEhYRlVDTGg2cXJEM0NzN0tNMG5PK0pEbmNzZ2J1aThBRi9xN244RXJlTFlEdDNRWUp6cjcxR0ZQMy8vZXRHcHhOUzJtclpnQjAzdFplRE9PQnk2em94TmxaRXRvTmdHVXlYR3FlaG9GNGdZbE81Y3RCTXVlLyt3VHR4WVYvcnNqRG1CYmNWbmV4dzdMczNXSVM3dGxZM2Nxc0drZVdSTFNuMGtUOUxrV3g1RS9OODBFUHp2WnV1Z0xjbzZvZkFmY2xyVTI3c2FZaTFpeVllN0NrdStoOU56RlBDMjRqVlkvbFJsT2dwY2ZhMnU2aTdKcWl3eXpXZnpwL3o0bk91TWxNRHhrUUhKaTBJZ1lQWGJtZlNiZjN4N1N0aUI3TFBCN0w3SkNCZS9NVjRCNEh1S2QvNkNXUXg2V1p5UlY0WU9JZGlnWk1xNkRHbmdWelA2cnkwL2E5bFZjWFFSem84Mjg2b1JETGhkSWpCenhFZzh5azNpK1NUby85SSt0TURBaWp6eXhwRmI1dXVYRlo4ajM1UU51N0F0eWo0cmFud3lKd2VkVVNtYXpZYTdZOE1tNEE1VzQ0TWl2d0l3dWprT09uMEd0OGZBQUFWRjk3T3kzQXBSOVdzd2NnSEN1V2tYaFI5ampoQTJyejcvM2gvTndxRUtNejloZEJxYS9TaThLdUFQZklpT1ViYStEMk9XSlJ4MXBqUWFWUVZOZ241cUx4RUJldHBkazhRN3RWTkNYRFRsYlVadWY1ODI4NnNiaTYwTnRSdWtvWkZGaGJtbzB1UXExcGNIU3A3V0dUWnJ1SnFKNWR2WTVwdWU1Z1BuSHlnZWtLNHg0ZHZncmNIcHhwK2FUNXFwSE1sbGx6aC9TQlZYV2dEVVNJdFRDdXUwQmtpbEN6dm9JaWRWM3NHZk4wN2sxWDBjY2hjTHdKOFAxN1FqNnQ2dkYyVEt1NkZZSTQvcjRIWjhkMEZYSTRlM1FVL045MjU5VGFwWTk5cUozNW9XL3B3Um44UXhEVDF5NWVpYkZJTDgvbFNCdWRSZkJwKy8wYjNVNUhYQlFBTVptUlorZ2hmKzd1cThpMUhaNmdrc3hHeUJKd2VsZ2Q1RmhJYm42cDA2REV0RXN2b1ZxZUI1cFBpT0ZkQU1jRjdqeTNpKy8vOFhid1gvOERaSUw4R2JVWmkzRTdPekRPRUxoK0FrMEd4YjBZK1BRTG5WdW1lWGlEUndKUjBZc1FQM0Q0M2kzdjQ2ZmF3YU8vVTRISys3VTlrOUFQZ1FFMkJqQldMa0o0bjI4R3JuY2JSNnV4L2Fpb3hPWnRuZ2k0bytVOEU1NXdNcktsTHMyTk5Db1VwSStaVnJyV2k0MzUzVkd3L3VKZW55a0RYbnpjZHg0OU9Kc1AyL2tIN21tWGZ1Tm5xTWlFeDRBekk0U3NiN2NQT1doQ3llZ1FFWVpYa2czbk41ZjhKY09zUGdtOHRtYUliWG0rb2pXY2xjdHNtUmpVY09CM2JoanFBYUQ5NHBWalNCTWpHODVJQW9ZdCtjc0ZZZ0Y3T2o2Ulc2NXZJS21mZTlQVmFYczZDRUswVWVmVGdXOTRIb0VZR0R1dXNnWnRmT21kYURHd2hETlRRQ2hMa2MwZGx3TzRQOXMzL3FZQWswRlphTHVWRFBjVjlBMEhlb0FqUnJsclNvTWFlR2huZ0Q5TVE5bUlMN01neVlFTytUV3lIbjh1NWQ3Qk5vaERYSnZ1TEM5VEFNdXRnNTVUbU1TRktaVE9Md2x0ekxRNkJBTnRzQ0NzYU12Um9PZnV2am9Uc1V3YWE1TXlnNXB2Ym04RUtya085Z3NsZGlnMzVTMlpBenVLeHc3R2kwSmVxc01PTGc5d2YvTm5kVDA4Q0E3SlY3aFJORklaMmhXRXFKamo1SmhaUlFZZ042Z1ltMk14Znkrd0l2MFpaazlQc1JsRThYcmN3T0FaMm1ZL0ZpbnVjZU8rQkdVTTZHTDBla3VrN28wNzA4RlpGVmhwM2F4VUhiam9VZ3ZBY2xtaUNkREtHdlBBbExtRUs4UmN5T2hVQzd4N1FoTzZNSkZOdXBxYUlKbXV5ZlBjcnJyai9tTzVDdWU2cS9BZU9VWTViQ1d5S1NSNHdGSDF5bVpsd0pGWVVzRFpmeERrZHFuVC9jbmxnZ2xCeHJSWHRUQmVLK0l3SU5kdkJTb0pJN29sS3dvMUFyelVuek9vL1J1SnhoWWt3cUpiQXErTTVtK0Q3QXJHOVFIQjlnZGh5UE5ZdktPOFhYWEFCRE9QVG14a0xnZGNIdGdTbkYwR1YrRWlBMWNmNFUyb21zZitCeXhmRDVrMk1hQXBQQmxUV1FKZkw3SVdSYzZrbXRqY1REZ1VUNWgyQUFBZ0FFbEVRVlJjYk4xQTVYSUFzdDNES0Y4MTcrVjljS1c1YzlJcW5hT1d6OGd3bGg5dlB1Z1V5QzVVUmFUZXVrd3RBRGNMeGM1TEVDMnZhRnhOQ004dlNnSzFPWmxGSjNSMW5ZWVpEb3BudUZpaG5iampIY2RqM0hmZTB5NzlKakZ1S0ZZUGJvTDBPMXNKWjdvdGtJaGdBcDl2dVNPY0FBNjB3emZtclN6Q3pUWGowVzJCZ1IxNGcwS2hGV0ZRUUovRFBLMGNudUlFNVh6M2dJR1JkVmdlMVVzT0hPQ2gyWWhKa3AwQ2wxd0Q3YkJVZUprc3dBUzUvSkY2NVBIQVlUalZzZW8wUFY2THpQTkJ6MEhqUTdITjRuNlJxL0F0d1pIWTh1TjgyTTRoY0x1b0JvVWh6cnpIcUZtZXQxNVVZaWxqeDdRTU9KOW1BcmExU2kxWkZuVUFqQ1lZSGVhd0Zjdk5ueTQybUxEQWRYSEtPSElOS2l2b1hHNEFuRktvVndqcUVrVnhPY2lON291OEc0TldVS2R6ZDE5RExDWTYzclZHUlFjbHVxT1VtVDJnamlLclpWeGpIYUZRTlRMTGV5alNHeHZkczRuVkYrQ2V2TC90M1hKMDRKNS80TTN0NG05WWNKWWhEK2RqNGJrWHdKQ0p1VFJIUUJkQlNxM1lIVzBKZG1ZSVUyVGJrTUFObVo4ZFdON3FySUdWOC9wL1lRVzEwaXVlZDdhbE1zcnpRSm5zdWFMdDYrNkI1S3JCKzQvV1R5MlVXS011SkFkY0hWczRZa2Y5bmpDMThLNkdxS1VXY0hoZlNMUk1mU0ZJaUc4VFlWdlV2T1J4andmY3pyamR4eDM0bTZMUStTZ2xCcE1vcmE4N3hiZFFrR0pHMXlCNElpU1V0TENqZkZRR0dtRnhvanFiMjBYdzFCcjk0NzFoQ2ppc09RZ0tNclNXNVFzSHBYMVJOaG9ZMm5KbFpYcEhpTWROS1plYzlWbmFPL2RHWmx6UVZtMXNwZE5ZVDJ2T2RQSmhCK21hdWhZM0J6elJ2OEh6dnc2UHpiam4zdmxteVNySVNEVmc4VXdaRkJZVTNFZkFvL1BKcXJoZ2xGVUJ0cE0vazM4YTcvVzVaRG1SWW5tRmt1LzV5SGZkY2tXTUQyS1NjNjJRYUNBemtvckhBeHhKWkhBeVVpUTlSanNEdnZjWkxEL2xvSWx4OGJ3dzAwbnZKdUJrZ1RSVzYybmpObzErSDdOUDVhc05BVUZzNFc0NVhIemNkeHpMVlFEZ2dxNmlwNDkrWW1DSENrekNKdW9URDdheklKN1ltcVhtVnRKV3BsUzhNcFgwS2l0OHlXeWpSWWpCMklnOTdaVzVLMFNUVG1qWEp2MUI0SUZ4NWVOT3IvNmJ1Q0pRaUJHUHZBWEdqZHJZd1ZJb0M5Wk5jb0NQZ2xQdWlqNnh2VU9NcTVYcndndkphb2JLSkpSbEQvc09EeTh6Y0VteldVUHlZWG40bTczQVRrZnJvdUwrcllFMitYMjEwZ29tV0FMRGwrU1J0UFY5eTBHaFpCUU96SEZ1cXlWY0lvZThVc2grdm5wRmRKMVpXWGtRM3V1ZVorSFRjaGNjZVdBQXNHVndmUzhITjJ1aThzbzRuWDNqTmZSV0J3ZSt3dVJMUTZ1clllT2xSRmNzTTRneVEwcEs1c2N2aDRxL1BmOGxBRGV3bjU4Yy9yUmhVeWpsZXUwVVJ1ZEdLUk43c0lHZjBoZUVjeFFYQTJBR1dXVGEwZWt5Y3Axei9ZcXNUWkZWUWYrVTNvMFd1Y3hGLzNYUnVXei80dWQ3cG1iQU8yR0hVbFpCQUI3QmV2YU5UekxNQ2loR3BzZVppa3A0VVdNbFF4SGRnOHJuODZBbjhZd09WRjZlY3ptQWUyL1BLa3g5ZVZObXhOd0RKK0FWMmZqcXlCMWJDVVBYaDVnUVpuM3dvcVBFZWhrWTJhMFlFd1oxUVlJeHFlc1p2QTlpeE5KMDBuaFZwUlV5QUo1cDFXU3plOEMrNXpCVFJlUHE4Z3ZFbjU4OWRlQ3lub1RYYk1JdytvMW95b1FVdlBxQnh0c1BPMnZ2M2VYTFVzZENGYnk4OVZ5VnBTZitycnJqSjQvcDQ5NUx3Wm16T05sbGd0UlNBaDdEUW1WRFFuTnVBcnpGMFVTS3JvVnd1ZWJIalJtcEpnZWNxbnptQVpocStsUGNIZnJidlpkM2VkS21BTHAwR2V0YUl6alBOK1gya2VWTjZaMzh0TGVrWE5JM3dGa000bTJzQk56U3IvU01hdHBTSEdUbVdNTGV1YkM4REk1MUhMWE1PbDh1LzlyU3NVMXpERFpvNGZTcU8zNXlPazRlOTl3N08zRDdDU21pWFlITjdFMlpCUnZ0ZlBZWHROMi8rcFgyOHIxRUZaVmxNWE43NlE5K3F4MzgwZThYZVV0K0dLU3pxdXExbldjK3QrMC8vNnRvenNNQ1RUS2FSZjhQLytMUDI4WGYrbmNReTJSWGdCY0dQTVlVYUhXT3ZrOXczenZPcFpza1ZDT3AxTGtsR0hOSk05cjk2OHBaUFI2bnMyOWc0RllqTFUrWDhRMWdlWnk1Y1BEaURPZFhoWWVnK2RYejhXbXkrMC9hWUFFQUF1NnhHZmZpQjM0dWtvWHdsaTdKUkpvU0VlL2YrckoyOVIzL1pCMGpLNytlL2VtM3R3dnZmK2U0eEpCbFIvL0xNdGkvK1J2YXRXLzhaMGQrL3FWSFA5VE92TzFsdk12WDVHNVBHcjErTlJJSitPRGNHd3FnVTlkOHdZeG5XcThjb3lPNmhKdlB2dkZhcWNjMTNOSEtsZWJSbjlpS21BaUF6TDg0QVdrMXJQWVpSZE5JSC9JMTNNZkZKejFvVjUzOHliYjNncU92bkoyN2YvRnhEYmllTUJQTDY1UkltTHovd3BlMXErODhPbkRQdmZ2dDdmeXZQaEFjT3VmVHNvbW03N1IvTElYOW03NmhYWHYzMFlGNzhPaUgydW0zdlpSUEpBZnd5YUpRNWRlS0ZlakU0cFdKdXJWa0R0aFFPZk5WdXlDb2tISy9rcGFMQkhVK09tOU1FYmprWVBnQzc3eHdVMDJxaUxYN3RGM085RTFsTHRtckRuYlorWm9sc1BHbGQ1Y2Z1SVRNRmNBcWRNa3k3OTk2Vzd2bXpuOThaTVk3Kys2RmNSK0EreE40cEdZa0pPQ3BuL3N2K1BwMjdSdU9EbHhnWElzcHVHWkZwc1lDMUJqOTUza1Y3SlJCbUl3UzZMRzdraTRRRzhjNmVqc3IxWFQyRGRkNitBelBDUE5NNEUzWDh0c3dBMEJkbGRQTjFRL0ErVjdKSHVobElmZDRlRGhmZGNkUFRKZVRjY2xXNlRnaGtHQUZEQXl5dUFxWEZiakZFaTAra281RU1zcmJ2L25yajhXNEMzQlB2KzFsYlpKM1FIUlhPYkM3eWw4VVdxQ1cyVll0WkNZa1d3WHZ2OUdMWVZJK2VKVE9DKyttNkhjYWNNM0hpY3VZbmxKU3lvc25lQndCa2xLNWhRdHQwcm9QZm0wVWxnQkttbGh1bWcvYjFYZjh4R1YxRldxMkJia29zT203L1Z0ZmVwbUFXMXN3RnF5eGJRRDI1UUx1OHZLU0RzZit3S1ZhQzcyWDNqZFQ0bUsxVGU3THJ4RWJ1d2NPMjJKZEhmM1c5MHBIcHNmZmNLMHVRUGdNUUdIaXl5VkMyalBsdDR5VVdrbmdEYXdGSm9rcnFhcm5MbmY1VnlzdFM0TEhCdTQ3NzVzdmZlQTlQZndkbFRRaTdaSUx4UFdncmMxN3Q3NTBPajdqUGtocUNvY2FZMWhLSVg4TjdQMmJ2KzdZakh2bWJiZTF1VzlQcjVnMlByZWNHK3IrcGoxcytsNWhxNmtXZmlyZlhvb3Vwb0lFcXZXSWNiYzRnRTU5VGp4MU9xemxrMy9rL1RGMVR0UnYxaW9vcDJDbFQ4cytwMjZQMXFHMjVkQzc0d0wzN1AzM3RrdWFWWWlUWWt5cmJNUzVSdkg3TGd2alB0eUJDN3NsL1F2M0Z0K0FVSlg3ZHptQWUvb0h2cTFOZS8ydE96bnBqMzZwQjFMUGtoRVhyMXBhYmJUMFp5VjM1SXFCQ3Q4NXVDOUxBRGc5L3ZycnlqMW41aDdrVlF1U3BCMkpaQ08yaDBLMWtFc3NVN3N3V0Q2dnVnN2lsbFlzVUhUWFhCYmczdGN1TFZtRm9oaUk2cTJ3MURENCtOTmxjaFVlZmhBQWs4RzVKSmpkKzRmQjdicGN3RzI3aXhXUlo0L011d0hiTXZWVWUrQUlLREpsejB4d2lCTVhlb3JnWEt3UCtpY1ZOcWJIMzBEQU5ZMkxCUlJsNFFYdVhLQmdrZ0daL0dIcEFTU2d0Yi9CYlFqM2ltc0J1d0NvcDJRaXhGVjRpYjl0MjAvTERvajc3Nk4wbUFPdU1KNnMxaTNQVEpQWnNiUi82N2NlMzhkbDRLYTNHUTJ6RzJ5RkZoKzdCMmYvZE5zUnArdDZjUFlEMzJZbmt1TWM2dHdVRExoYzF3L3U0blViYlRuS1NXU25FTkd6SkN4UmFsWlVtMkZmV3drWmlucElTWmh4dXlqZ2JkaUllajdQbjhOdG0wVHgvU3pIaTk2Z3o4SENMM2wzUXhsSjVsclZESjdqQTNkNXErS2xEL3ljRUpwYWdxakkvR3dZQnZXdnV3cDMvYU1qQStmY3UzOTRQdi93QTFZRHJEU2o0dzlDOVQ3bi9pMlhCN2pUcnB5UEMrMTNoTmhxc3lmSFdBUnV5bVNMUnZLZHVWeHJxVVlBTGJ0TmFHbngxLzdDNWJtN0Npa3R3YjVMbmhIWWE4KytnSE1wU1BDeVBxNUN0MEZ2NGV4M0V4MzNZQVV6M2E4NWFGZmZ1V1FWanM2NERGemRMTm43bWF3QVdpRHBQMW52L1JjZUQ3aG4zLzNEN1FLNkNoQ0VRRC80MjRWWjJFaDNVTzIwL1Z0ZWRKa1lsOSs2bzI0WnhqRmF4VTJydjJzRjRKcTJJbDVjL0ZxQnIxamt2SXdMb0ZmTFQzTDJMZ2gvSTlJNCsvb24rK0ltQ1pMU1hmN01nd1JZWlF2L0FHWG1ZUHB5RUFjK1ZnQlAwdmJsaThzS1hMKzFobFpRb29zUWxlZjRqTHNBOXp3RlovSXZaRjdrbWR3Zko0aWR0bmZMaTlwMXgzWVZYdDZtM1IwNG4zYmdHZ2hnZWk0WmZhZUtqQVE4NGJWUEk1OVdDSS9nS2dZUHBBS3hxZlRqOGRjLzJUZm4vQXRrUHZObm9Gb3FrL0phdlNyNFRha20weFhxVUxOUVdFSXpKMHJWZnp4c1Y5LzU0NWVCY1IvUzNiMFNwWkpTNGRtd3NjcUtsTFA3dU1kd0ZUTGpSdEJrWmFFRUE3c3FsNFZ4WCs1OTNNRlc5RjUzVUo0UXp4RG9NMlFXV1ZSTmdxRmNGcG5pQm1vb3Vxekt2ZnFjM3VSMDl2VlBQcXoyRUhsRWFqM3Q0SFFVeVR4RzM4dzBibnljMHZJazNXVXExdHFuZndqd1pqTDdwN2xkZmVlL09pWnd2N2RkL0lDY3EwRG0xeTJQcXhDY3o2MkI2WW5MQU56T3VDdFd6dnVNZnZYdzJLN0NSNWZnN09WejI5MWxGQm1ZMExsZVFDdGtaWVlZbG9EVlh2RFdjYmRIckt6akZkSjJENFRzZ1JUYWt1VUR3cFA1bVI1Ly9aUHBZT2RFNDhKNCtHYWNiRVlJVXBhajVUSDBMOUJuVE1HZlcwM0xUT082UXhOclhrZHYvUElBbHhjZzJKOHFkdnZhK1ZuOGZNMnp6dnUzZnV0MFhNWTkveXVMcTREajc5RGc0WGNHSStFYTI2a2M5bS81dXVuYXU0OWU1SE9wQS9mYjU3YTdMTzdJOHBPdXhOTDhsVzlrSW90akRvNmt1K3pGZk9aT3BKVld6NG1zdERqZnpxSTdJUFJmZW55eEFKYzNTMktkclVTQzJYOVpjNWlGcm55K2xTMkFydWpLYzZRcVg3VlUzUU0zTXRNMkpJSGUydTRYM05xbTYyOU03b3BkNkJXQ3ZqZUZPbnowZyszZ3ovNlE3dytnZFM2VHVDNFN4dEpnVHJ6Z3hlMmFrLzh3WnU1VGY4b3ZwdGJPL3N3L2FPZC83VjhYOThkalBxTy9UYkhQM2kwdm1xNTcwekhUWVcvOTl1Ynp1RGJXRHRyU1BSQkhBQmRId0xxeW00ZDJVbEdnN0t6UlYyM0ZOMnhEbWg1Ly9WUENNYU1VaE9tVUQ4L3VaNjBEamJBL09TcGN2ZGMyVDRxL20vYStEWlk2MlZOZ2xpeVArUnpXUmdCVFVPMXlDc0pjWmdRd1p4TFJ4cSs3dnUwODR6bEZKZ0xJU0J3Y0hndks2UEIvLzNHYkgvdXpnR3NoQzdkQ21iRS9MOVZoUzFiaEdJejc2SWZicWJlU2oydmhsT1RKZlVvekFhOS80UThTa2JIUkdVYVJmc0lHaExWejJMYllPemM5L2wxUENVN0M4bEJlejF0N202UXhrcHJRRGlqc3IvaHVGZVYwZFpINmcreGJjWDRZV0ZaTXFGVGFhUENKdGpWVXpVY1REQjVzVjZxMDIzV2xHQWlPbEpLQjlpZkhNMzZkbFJxWEphNEZPaXJJOFVFbFBZOThHWUI3bW9CcmNqNjAxVUlmUU5kRU5lbDdlM25CWnJRM1RWS2Nta2F0M001bzRkVWwwWjNDdEZDMkxFQUFjSWxwdHppc1kxQlFnVTRvbVlua3U5SWw4RDBCdllvd2F6TXZtbEZ0WlhHc0VIMGpvdW5sakF6eGc3aXVZcnVOZzk3Qlh0dkVpZUZkREIxNnZpS1l4dEhZaTRrTjh1enBzRGNkbjNGdEFZTG1ZdGwyVTZhODBNeXowbnZXR3daaUtuT1pvM1NmYTFzd0VieERjeHNYNEQ2VkRYcllFaHg4eStBdzl4Yk5OQ3h3NnBQVU54bEZsNEU3bTBEckhYd1VWZzdXZkxSUEFncW1nb2RlMVZhdzY2Sk91T1NrVFpGcjBKdThrWDFVRmlCSU5TcVZ3b2dsU3V3c2Q3bEF4MWt3MzY2ek1wVEhQU1p3RjhhZDhTWFVXNWhwSXczcE56b2FhRjZCUVYxdzVQeGh6ZExreFo5Z3F1RXNpYzY0SkNsZk5KUDl6V3dxY0xKMXZtRGcxbGNPTG1CUzZabVprV28wV3NFTHdaS1V4UFFTSjU2NDNtZ2NsTDAvZitWOUJnRjBxTy9KTXBTTVRoSXByWWlNTjJsYlpOenQrMGZBUGZvT2pFdVBmcmlkZnN2TDUzbG5kNW9XcjgyOVlUUW9sVk5TTEUyMENHVWRlT0FPcnNqT0VRaDNnZWpGeUtxajZmSHZlcHF1RTVsRGJROFpweWJjQWdHd1hXUXhKbUo2VjRKRGxUOGtCUEtDQlpOSlRZUlRYRzJ1U3VmMUt3bmt0RXVKanJOY09adlc5TnRYTStVRFUwUmxha1pJaXlzaWtncTBjbUppVi9qa0h2RGhJSlVGYXN5NFJ3ZnV4WTkrdUoxZXNnbzc5THFvdkNnRUU5Yi9wSjBMVmhCRXMySHZ0TkRaY2JHQ0VVRHdHR0lsbWZUQ2laVU9TSW11eGZUcDczcWEyNnhTTTB2MnQ2cVVWeUY0V3pvZG4xQ09CVDdlcVFGR0poZWs4UHM2eGRVVDIzK1NGc3NYeTFWV0pLWjFqTmY5Y3hMTEsvRDBrVXEvMkw5d3JGVVhPSnBjbURYNUxaaFphWFpaZ0RndTQ1NTZpd0hYcTJFY255bVcrSW5EK1VpQUJMYlZoNVQrc0ZQZXJpSThnUW00d3JodU9SVkhvRVdQbUNHRHdoT3kyUkp3QkJNdElhUjJQQzZsR2xNSDhvSmlIY2JmNER3SEJRZVFPWis4UWsrbFB1UU1BaWV6WVdsWDNCZHBrdmxFZUQwb1ZRWjlDaGdkS0hXQVZvK2dKZ2czZ2FwK1VyckNhWUZUVU03akhvTnh1NnRRQWRlQk51OCtLY2tDYzdyRzFEbUk1Z0RWSFZTQ3lvdEVBZS80UmNBdnMvcnAxejF0RVkxUmU3aEE0Y0RYSVBKOXBZOWpGYitNS1Vab0M1OVd3ZVA4WVlNZ2c4b21OUUllOHFYbUxJVGFnL1c2Q00xcEtoTmFYL2l2N3BySXJnVlg2QzFyTzZRekFyeWt3S0lNL0ZKQ1RLTlcrVk1acERlMXgyWGNpd200MllySXpnWGtCeTJReXI2cUtyZWNNN2FTbXdlVjVBM2hVTmZkSFFSSUFKQUV3SVVsNEJhbTFnRkhiZ1BLTC94UXd4Q2JsWkJoeUw1ZlFwMWo0TlVqb1R6VFVwYU5sVjR6RzNRbVdQNW5HMlZWd2VReTZ5T1B0UW9rK3JvVkNVMWNxKzNHbGhnMEVFYnk4L1YzNkovTTZMeDN5OWROMTMzMzBldUJDYmgvZzE1UWlNQXdTNUdlNzJzSHZFTEpKOWdwbk5OcWFUNmc1bGRvd1cvLzZnQ09peHJUcDEvMzlHSnFLLzhEdEgwVnRQNkFPMkZRVmgrcTZhd3JrTndram9PeENsQmtGM1NMQzZzaVljdWJWenE5RGY4Ti9DK25HT0VXZDQ3YUU4aU00R01wR0F2dXgxanVlaXRQWTEveWZjR3k1SHNNNFBiZ1RJQWI1ZXJUbzZ5bGxBZDM4eCtHc0hiOHFTSWJSOE5sakc3T0l0ZGtTNUNCbTNPTmxtZHpENDRzdmZ6SUROZC9HdVJhYTcvUEFodmxmOXMwYUpvMUFpMFdBbkUvRXMvV29HQ3htMWt5WVBnV0NwYVdpZzlqSzM3WjEwQXh0QkE4S1pRNnV5bzN4NENrUk54SGl5K1dsYk5qQVZjWmx6WkwyajlUZUxFb2ZVYlhOMVNxRytXdFE1b3pGcm5IVDVYUkttUWdCUTR6QU5kTnJLcVJSSTdkWCt3Q0hBSFdwOEdRYVUyL3FudTNkRCtLblJVeU1DZnovbUd3VkZxWWZSa296VWxkSlplREpKbEdLRm5ibExqdm5SVmZ0NnBDMDZJVEZwZFpPUG9ydnpPNCs3akhjUlVXeHUydUFyNDkzZkw1Tk9jcjBUOElEMEZ2WUFkYTBBdHFESVRhQnBOQmRpMUlHdVFxYU9kQVdWYVdOYWxaWW9CK2R6VEpoZmtORXl2QTFwWmtjaXFtbElCMURYamFmaFRNbUduOW83Z1dZYlJWbXArZEZGa2tFVjBTV3grcEFhdUtDS1duWVhLQlBjcFU0T1VFcnUyUER6VzEyeWdrWHdQZ0dheUdzZklLZGpUNjBqa0Ruemd5dFovWENGekdrVjhzaU9CaStaSmNsL3lvMHJFZ3VnQVBUVEE0UkI3Y2txY05UWm1QU2xJSlprWkxqSG9SUWhsa0tyQk0yMXgwcW0vS2lvcWEvRnEzSW1ZV1NDY2pxQnpldjdoUTlvNWlkMkZLTndhbDcrTVd6c1ZWdWJudk9idnVubU9rd3pyanZpS2QxbWlTcmx5ejRHLzZvaHB6dVpDcFZWaE9wcnl3RUhlVmkzU1FjREpMVDU5KzNmVUdDWk9vMzhzUHd2T3pzNlBSdGVFamJDNGNVTDIwWTR3ZFVwWU9jTDNqSHJUTGdmWFAvZEkyUGYyR3RCem9zUXJDejFyaEZnMWt3blF1aHVNR3NLYnhnWVRZTDViWjlKZFdKdE1tellmamtqSHhTckwvdkM5cFYzL1Q3Y2xHYmZ2RnNuSjI2aTJ2NkdlSGVhdmZqMkVLR1lHZ29HcUJ4T0lpTVl3WGhkU2g1RU9oVFNZeU9jTUFWZWUvbHlsOStyVU1YS1ZSMVc1NnhxaTBFWllvemFlSjVCdjlacmVQUzFOWVllTWtNM25GMmtiWTgrSGNycm5yUjl2K0M3NXAyM242Zi9DNkNWSlpUM3g0ZmNuM0xhK1kyODZlMjE2eXRoS3BUMGtWZmtHWkhVbTQxeE00djlrdVU0S0JVMzJvVFREVGV1Q3pBamNIWVVEWnBremNPbVVQVUVzM3IrZWJIeU0wTjg3VHJpL2pka1pkZ1B2YUgydjdML3ptSno1alYrN29FaERHWFE2OVk5Z1JWMjJ3a3JqS1dsb1IvVEs3VzdRWkVxQ29jeEdaTmxzazJjWFV3MmhqM0tHUEJ6UzNRQzRtOVl1MS9VRzlycGhpOG9uTGJXNjI0dWJBUmE0QzdWZ1EwM0FGdU1mVnZ3SzQ4ZkM2bEZ2WGN1YlNSUnFEajdBcWhVNXU5N2dmUm5EUElPQkRwcDZuTTYvOURMcVU0U21KL3l5VS9HSTlaV254aHhpUS90N2c0UFAyWTcvU0pHRHNEV0RGb3BrS3lDSDJFc3o1NEFyakhoTzVCTnhYVW5BMkloczV1a3pOS3lIRjRkWlNsZGdqckJBVHJ6TXNDTUcySzJqUWJSM1ROS0JuNlE1Y0h5R3Jyd0pYTGpBakFHS0g2U1JWSEFScG5GczJaVytjNFloRk52SmNicmdLVmdJcmEybmtzby9nY0xybXRmL3lpcXR3RFBCMjRINy9LOXUwdXlkN3hEUUFNc3NtV0xNRnBmVmxjZkIxWGVGKzZxZ3ZOZ3BNYTgvM1JlY0VyMmx4RlQ2ajcvSzF0L1JWQURLMkRZR1lvOGVRck02Rk84TkFqOHhJVllpc2lzTEJvQ25aWWJzQzNHT2dWbnpjQmJnN2V6S1BHYmlkcmNCRDg1eWFheTFpbHhpUTJSY1dFeTgzZU56UnI5WHE2M0xkMUtZemQzM0drZ0hsUEdqVXMrUWV1T1ZmTWV4MWRSbG8zcVlYdk5tb3ZPRG8rM21lZHVTOVE4YlloNGZ0bXRkZFlkempRSmNadDJjVnJCMFhSbWl0dERoOHduaUFGSEJEZlFCTzliUXh6VmtFYkwyeCtOeUVTZi8rdUFXNDFJbXE0SU9ESW02VjJBNGViTkdqZWtCUXk2ZEx4SklFdzJqVlFJOERvU2ZnemdqS1Zpek4rL085bHJQRHJqRHVjV0RMV1lYdlgzeGN5aXBFOE1UdjNHY21GWHZYbHZkQmh5ZVVZMldBNGNjTlJDeTN1Q1QwZnppUmZua1JCZ0UzdWdlNXdndFdieXd4dlpZOTZFNDFidk1JUWg3ZnkvdHRKQ2VjamtXaWR4RUpjRys5a2c0N0tueUpjZittV3prakcyY2c5akdOcTEybzNRcFJnTFNibWR2MFBrTUkxcXg5ZFFsak9ZSFE3Sm03UGpNMHBZR1lCbDRoUjBzZFhnVXQwU2I2dzI0RDQwcFpvMUkzQzY4ODFYSDViVjVjaFIrOUVwd2RGYlhxNHk3QUZjYWx4c2FacFpBaENpeE5pZjFZREpSY0E2Qm1DL2pwcjhxbnpVZmI5a01VT25CN2JuYlo0cm04SjhOVlNHbHFxdU5JVWVVT3dRaHVncy9SNGxDcGpWNFRESUZZQ2diNTRBSFlkYXlUQTYxZEFlNHhJRXUzWHZ6b2YrbFpCUVZ1V29hVlI2RFJodTk4RDlMaWhUdWp3ODI1ZDB0a2Rjellmdmxyc2JTOXZzT0FicFpnY1JXRWNTbGFNNDJqcUE1UXljQmRLWFl1VEF5OVVZVlNHTVg3WmxQbWdiUzlQTWVMbVo2bHRRRDN0VC9hOXErNENrY0dNQUgzTzNUWm1DY3E3MXBROXdFZmxXT2Rldk5rWm1sMklLMmtZRG5FTHRWR1pBemcvclhwekYyZnhiZVFpK0Q5QmlYd3FoWlhnS1JIMFdQQlRCNHJxMXhJclhpdDdHWWgrVDBrTHE4d3krdWlublRGVlRneWFCM2pUbFJrTTZ5dWM1T1pMS1FlUStXWGlpWDgxcE9EV0NHMDhwRER0SUY3SUNNckZqYzZRczdjK1ZrTDhOUW5sY3lCVzlrQ0pzMlNFbGJ1SFNncWlweXpqNmpVMUpwcG03RytQU2N6dkxndFQzcnRQNy9DdU1lQTdzSzRuL3BiMzlHbW5jVXQ4NERVZDQ4cGFNWFdld2JGK3l6ckJOT3NUT2phNTdSbXo1TUdwb0pkTkxxWVpjVlowdHgwNXE1bmtLTHdOMlhLcXppYkZkOFVXUlJYVjM2SkV6SG4rSXlrcTNNUGFvV2hRYzl6dXdMY1k2Q1dmVndDTHIyOFJLQzE0Y3dNdmpRWHkvaE1RRmhtZFc1bkZlUUo0MHN2N0pyQWRtUWJUdC81ak1WNDk5K1NqNUtCazFkSytwa0ZoZmtvekx2TEUzTG1lQzUzNGc1WUZndXE1N21kK09wWHRiM25mWG1SVXZGR2p3WnVFYXlJeUxsRjNrY2FJR0kwVHJzOE9qcEdDcHZ2amFhNld6MXc3TGl3YXFXaGJaNWhmVDM0a3o5dWovL3NqMUhobFA2clFHV3ljK0IyWkJkY0RTZFAzNis4SFNoWVdycFhGY1M3bmV5K25ybnpHVUM0WWVBdWJSVi9zMlhhTk9kRHdMTmJMTHRWL0hZYm1QUGFvVWZSYUtlOVQ4d0t5SUVsZEt5MEpONnZnejAwSy91c1ZLVEI1MWJsNEhkbDFDYVM0SkhrYWdjYjZXM1Z4THUzMm5CVFNCQ0dxcnpjenRkNTBQQko1MXVBMXB0TFR3TEJyVXZ6cU1UQnI5RDI4VW9KMm1KQmpHWmZYUVZpM05BUjV4RExVb2NCbDBCVGJMbVFMdGQ1V2pwQlE2OVpWS3JJSHRUc25YY2F5M1gxQkR1TlRjeXFTM2s0SGFpWW82MDJVYUc4VFBvblBpYmJ2ZndFdmljWFM0d3FQRk95TCtYUjllNDY2RFM4bTBNeU41NmUrTnB3ZjVscjVSM0swalhaUEJwdHp5Q0FSNDdrQlF3RnNMTjRuR0MxT1FuQTlVRTR4RXdxZTZMRjAzYytjM0dQT1JQQ3ZWeXRwNldSK2RJekNNcUtlMDNqUkFweXpDZElaY2hRS25UUklEaEpYTVFWZDFZWU43UDBOS0pWQVVlV2tjOXFMUW9MdzFtOXpKckdmdldPRVJCNk9ucEkvRFFLaDFmZlRtT3o3WTVGb3EvRjRjdStwV2RMcnQrakwzV1JTQVBrUHIyMXkyRW9raDBObFl4c2p2RzVxKzRCa0Juc2VLalRjanhPQXE3NlV0bEVweFRKNlBDNTdCNW92N0hZd3RyRFFiT2E1eDJsVG10WjFvYVNDbnpGK1FONlgvSnA0Z1JaK2FZbm1yRmNRZ2M3bi9nMWRMZ1hLdURBbnJMV3V4VW4vcmxpMmdWclhIT1VsQzNRbzFoT1ltRmZGQjVsVjI5a3BYN0lXV3hyKzlCV2lJY3NOUFl0c3F4ZmtDckpSc2RLTXZHTVN4V3l3MUkxT1dMZjUrdEF3K3dOTlNCU0tleVNKWWlsV0tKM1RZVWlPeUtpMk5IY0VoOE5qaFAxSXkyQ1JlZVBnbjdiNmVUMDdPcHNXbUF6WVRib3FNN0hnS1dZQ1FjK0o4OG5VWWQ2eWR3bUZtTDNKOUwzK3JiR0RqVi9zZ3h3aFg5UFd3eGd6UUpWcmxhZWlIQy91VHFDQllaVHVCT0tzdHh6eG9zTFRoZk5iV1FUYi9NNG5ibmptZnpzZ24yc2xmWDNtNGtKTGJUT0pyWUNCdVYrVVNyb2dyaDduVitxamxpWVhGM3BBODNJQjJua1JEdHEvS1lJT3dEWmRuU0V4UnVKaTJzVzE3R1ZiN2FCWjhpMFZPK3M2TlErUVMwMWtBaENLTmRCaDkwSm9wRWVBeXpFTlBjMWlkQzlZSUVLekVqNzBaTFlaOE8zUHhFMFpWeE8zL0ZNdmphYWJzK2txUTZUK01IdkE2c1lTWHV5NDBzVWZIQ2xRTXNwSVk0a2JVUlZnVHAzdGpqRXhCV29HMU1BaGJIZXVFbExHazRQTUg5YlBvVHlQYW5IaDhhTUpaS253b2xJdDlnVGc5TitVenhkQnZyaUdkT1JRTGZ5NExjZ0tMTHA5cmVTQWJCNldocy9YTGVScUNveUJQQVdxNlRVSkd6cENTdW1pc3JUZDN4MmtxY0REeDlZa1dvZisxM3hqVE1tVUY5N0c0LzU3QUZBMklZTTl3YURFMC9xMC82QjRFU2M0OG5CUnRIdnJFNTBkSXdBTXdYQTdRZHhyOVJ0Q1AxZ2diU3FGNDIxbnhIaS9nVW0waDJ4cFBUYVpQOGpnc0lwbHBZbWN1ZXI2RHcrM0xzRGE5a0Q2d2czYjJ4TG5hemVSQlRpQkUxSzEyVUcxcmtvWS9GeEUzRFpmTXRoMEpqME45a055eG83Y0p3cWxHOXJERnQxd3NDMTF6RlNac1lFd1lpRytvRUc0c0gyY0xxcVY2Q3VuRkVtSVU1OTRtU1ltUEJNQVZCMzdrWHBVMHdRVGFoaldnOCt6N1FKaEhyVXA3alBxalJqMTBtVlB3ZkpXY0VDVzlxOFZ5ZlR1SU9ySlJ0WXBEaEorVnl5d0Z4SjZoN0picDZNY2RIaHJyUlordTRtQ0JHaXBDdzlLdDRqWm1rYnp6UmJWQ1NGUHVtV2tQQTI3NlR0V09BR3dkMW94UzRwbnVTYkhPNEFBQk1lU1VSQlZER1pZQ1ZiQUdBN05ySG91enVNcFR4dGw3dnpPZTJEbGZRUk1NWVdUdWxZL1E1a3NpdzdWSFNkUkh5cmplT2Z5Z0w1eWtGWExBV3VidHE1a3VYYkgrK1htY2Y0VTRWMHJrSlkwVWsrUk9IVHNObTJzZk0xeTR2YnNuc1JDeW95S055cWl1alN5bUtENjZNd1dlSWZkQTNFOUZUK1Y3UVdGQlgzSzhIbTV1QU9KellMWGRnSXprZkxwbHY2M0MrT0N3dThFcmltVklMMjhyeUthQTFHd0VpRlV1WUtiR0I0OGFlZDVlc0t1Uk5xWTgyNmFwRG5TY3pzdXJPT2hCV1podW4wSGM5YS9pYlV3NnJHNXBOcEVnTTc5clU5UW1MZWdaVkd0Ukhic2NyUXhDanJERjJEVkNpdkJsUnY4UlBrRkJJaGpKZmxvK1hkNUpCd0QwM29nenl2Z0NRekVDdVBUME9LUWUxZ2k3dE5iRnk2YklQWkd3L2N2RGlnYzJWeldwSVdZMHdJVDRrbXVBYTloMlR0RUNTRU84aEo2NEVGUHFDMUYrcVpteVBBRmIvVUgzWlhJQjR6SHFBQlVOSTRQcHZXZDNyRkthK0VGTDZUajJKb3Fhc2pGcFgzNG01NGgxZ0l0cHdKaGQvTWJWeGZzVlB4SFpvYnh0K2xIQzE5My92SHdPWHhGSkczamxXRndJcmlsbFBYZlc1a1JzakZyZ1J4Zmd3NkhXV1FtSURyNW9ia1NqUFhFZDFYYm9zY2ZiK3dMcmpxd0tYZURvNUVDbWJhMHlxYzdLbTFDeUhBR0VUZWp0Z1FkRFZvMVdTVjkrVXZRNFFNNXRlWnBjM1JlVzk2YlhGaDhMdmlUV3J2bkdLSndYT2Q2VHRaeFVVZEw3aUFna296dlpNbWQ0SllIWTFITHFwZnd4WGptTUViajhyS1FGTStDOUxOQWcwSVpsQmltQU5KR3RVMFRhZFBQb3NyNTRwN0I0Z0hyNEp0eGRLeHdtOHFnb2xjQWxreEEvcWs0bmVPemhwenoxV0FaOU1mKzdqeVhIQTFoZ2UwQ1RjeWM5ZzJiVWlxckMwdTZQMXlmZDhDR0JZeE5vQ1BBWXZXaDVyVnNRSFBGTDUzVlNoRndMQk9sWlpzcEJqeHVkRWxxUWd5TDBLSitOZGVYak9kT3Ztc3BmdFZJQlc1aVQrbkJRRTJjY0Y3TVNZYUNXLzFuV2QrS1JFbWcvTVNZZmszQTFZRXZwRXRFZUpRYWE5bXR3dGZ4dUFYUHdycjBDOWNYdUs4a0dlVnAzVW1peXlCYzN1Y1FrU1gwSUFnVnRLN0ZvR04zUXg2U3dqRi85RTlvQjdtc2NuM2hUdFpFRmZhb2xXOHEzazBONlNRQlNaNWZNdkN5T21UTjNSZWNOWTJtQjZoOTk1emRpenN5S2J5ZlFZdzBhTCtCQUFMVEFJRGxDNUNEbktjcVhFNXZuVDJibDBmVUQwSFdXWDBCa3gvalNoS2hLRUZTZlhpUWpSclBlcEdZZm5GSDBTZVhDWTdEeng3T2JaT1krUUl6U2Jaa1laelN6VEE4dTRIelQxdDBoNFd6RGdRVlJZUzUxemJDYVJBNVpXdUthVk1YYW1kcDFNbmIvRFg5R1pjNTdqUEdsTmJnVWJ0SHBRcll1WGtPQUh6aDlYRkJYTWJ2RGtJQWxIV1d0cU1KK0JFUTFJcFVDRTRrUXUzTFR0VndVZmlTSVA5c2pDSi9ha2xRNWVUcVdrZjNDSmxhK2JBdkdpQjNETTg4T1Q1UTFkdHc3Mjk2OE9GQ1hTN3RHK0NkWVdkU2I1YWNlVCtDZ3owNGhBejBmY0FYRVZXOUlYTWIvRnBuQ0pDRDZDbkp1TnBlOFNNWGJFVGNIRkEwYUhmSWtoeVp0YVNLQ3FERFN0QzJCOUhQT296aW15UWFBbVFOTEVGV0pDcCs5KzBreG0zV3ZlNzVzSTBGbG1TWWUzQkp0Qks5MHEvTnJHb0RWQUs0NnVvSDBrQjV0S1RGQUJTaEZvRzdEUy9tV2tqY09rek1HNWNYcFhwcHUrdHdaWFN2eUM4WWhObGY3ZEF6NEJRZzVvMlo3K0t4Mnc1YStvRnM5aVN4Rmg5MXhiVnFwcG0rekg0N3lrUHVxUmg5UFdiNDlvRDZsY3hPZEptcnp1ZyszVU10bXJCazljbkx1VGpkWUZUMDBGcERHVG9iUjVzcGlEZUlGREFzN2xubyszZFBvaEQwYmdWVUFyVWdxSjJoWEtBWXNsUUxYS3A5UGw2YUNCaVRCRk9ZK3BLd3kzTGswNTFIN2Q4djVjSzBDZStFM0FIT2NsY1l1aFd4WkNKbElCTVNFN3p0aW9vWVRhTHFBMG0zZ0t0YklLQ0dYWExzRFJUd1Fwdy9FMXYvTUYvdGZ0Qm1zcU1vYmlLbHNUZEM4d1hMVkJ0UXJtUHpsNmppVStyVllWTEk1YVN6cnluQlFKSjA0SHJwUlYwVmlLSWp3M0Y3b01xTHlFbGExOUtHU29pdFRGUHAwNStEaHNETDNnZGo0dXVnMUQ3TFBoSml1NkJNS2EyN3R3RG03M3FQdEs3NU1UelRlckNzUGI3dVVLZzVXREN4aXJGcktYdlYvWFZweGpvbEtEUndvZXpRTVJTbFNrY3ZzeWJMNjdQTGtDZkdTd0xUQ081TDRVQmd0eThhWVpkeDNQQlIySEZzektZYlF2WmVCY0JuenZ3YVVQbVlZQ1Ywb3BPcDE3ek9VbVdPbUJtYkV1WFNXY1FOSDRaei90dWNrZ28zT2ZvMjVrL1pDTUxBUE5NWjZCVVp6S3MxRGZZM0s0YzBPWXF0K0trOG12TDBHcUFMamgzcFNvQTk5WW0yQWpQcEI2MEMvREJiQ2Zad0x4MENvdVZXaFZMKzdHUkdnSzc2K0tVYnp2Njg5YVY0cG5vYWpCUDR5Wkh2RGNUbkhvZjl0UFNKdzljR0lTbW9TbGRBNWJOV0hZa09FY0dLMG4wZnIvM1o2WEp1Z0lMQmlFdXdBWkdLVXc0YlhrQjArOUpDczIrdWk2S0Z1b2ZUODZvbnRheDBmS0JxcnpNNUhZNTg4RGxHY0RjS2dTek5pbU5hTExuWmhHVS9lK2NCeFdGb1h2ZEFZZHVLaDNnd3pHdlNxdmVkVWt1Q0xnRzRBYndZeWpHcVd3QkxKNTR5NnFXanU1UzRMSjVvSXQxVXh5YkJaeDlCVXhFY3d3Nk9GaEliOXRXRmJCQnhQWVRrM1hxSjVQaEpyV0RBdTRlc1FLTmppeUpFSGJNWURnbUd3UjVuRUZZc0gwbzBRSUFqa01KNnBDM1R2cHNQMTBaZENwL0NzZGtmbDJ1VlVjOGNJK0k0WHpPWEFHSGxGMjdFVDZtV1I0V2F3OEtDK1RHWmZPQVk1QnVaMHNnditoOUVJbUZaMGx3SzR5ckpsNENEdDMvajZqaXFObGx1d2ZLczVaNkFyWW96aC9ZNERPdUZjd3dZQng5K01taEtmVnM0WURtMkJMSFRoUGVHU0V5cmV6bUVKMkV1ZzMydHBnUU50VFRLdkNyd0hiejJEcm1lV3dlTU42MTg0b0ZxN3VPVFVVUWNXT2p5YzRrRzN6M2VpbVpRenhQZUtyZ0F3dGkra2IrdXNpek15NFdaSWhYdXNVYnlEWGlkTk83eWJma0R0TC9ZT2hhSVFUTWw1bUZwVHpJYkxoUm1oYWJOYUVESlBJL01xM21aSHYzUmtsKzBYYW5GT0p5K3F6TVVrQXZUN0hMQndHS1R4UGx3K2VHQWFvSEVKRXNIN2lpcmhxNkQ0SFZRQWcwSmdXRnR1U1cxVHRpL0xuSXRiczFDc1I4UnNYTlA2L0dXcGZVWFhNV1NVeEkvL0pUci9sY3FvS1V6bzlPbEE0c2h2RFNuM2pJMmdGdTAweUVwVlZ5dlM5dWtQT2d0dlljWUJWUG1tWlRlZ3ZnSEo2MWdDeW11b3k0aGxWQ1BtZVl1ZE5sTFFqMm10MUlzdG0wY3dIdTkzb2h4WC9CNnFsQU9XbEFUQlRjaXB6eHdYUWtQZ2NPTWVHS1dEbHRoOTJLTUk5aVdLamJ2S0FrTzRsSmpKNTlBbGw0MExMWUNrS1I2d3lmcG56VHAxNXo0NFZwbnZ0WjZsVDhIUmlQT2gyK0xFeXRnRFlBSEVIc091eG9yOUpTQkIvNzJuNVdvWVZ4QUdoS0ZUTWNvQnoxeEJpN3lzS0VOalppc2tHTmNlcDN1RCtSUlZCYzkxeWFDcGtRSVJ4dlJUWXpyYzVGNnB1Umd3K2dITU5Mb1UzMm81SEp4UzFqVHJCSEpXTGh1K1I3enA0TXJPTTB0NHZUcWRzLzkwL24xcDVCcmtIQVoyK3VBb1ZkbDdSbkJaQjBWL2FIMUhIUmUrUEFHTGgrZG9xKzlRdGNZTlg3dDFZaEJxQUFDaWRSakFxY3pSMENnZlUrK29rRVpyU3VaOURLRW5BYW5wZTlMUWpKTkplbkNvMUFpOEdrMFBPb21COTk0dUNTZ0JORWFkSnk4Y3JzRXJoQ2xERW9pZEdDYjVwQlRxOUg4aExUTlAzcDlLbmJQL2MvdGJaemN5azBOV0ZHMFNYcEpWT1lOU3F1emVQeTZXYTJnUGNBcURMNUpjQzBCTWxoZUVpNnNOVDZqOXlBNjZ1VDZ0eDNMcVIvWWFXUUdNcFBSMVRPd0tBTzBERVFxMWFNNnZ1enZ3NkFVN2NwM3p2ZXFsTVJoZzBOU1lvbHlJdndNaW1HRTFrbVZzc1FMOG5MMDhDRzVrdmJNMEhDYy92Z2RPbzFONzVqbnFlVGJucUtqRUIwVytqNkZSUFBDQzlaZHNpQ2tTM01kQ1J3bXdZWkdPRWlMSmlwRlNQMW5jaFpFb25pTi9vTWlqWGxtQnFUN3JDOTJqMjRqOFhzUEFkZERsOG9GLzBoS3c4Qkwxckh5dnphZDNwMStYYlA2dFJNQTd3ejhmall5cExCdktqL3kxYVFCTHllamxPZ09vYjB1SmhidTMvNmkxZmYrT3FkYVhyQVpGeEhoWWt4Uy9DQm9PREIyMjI4ZE9acG5FY2xaUW16NWllb1BBSlZZRlBsVjRFeWV4RjRXUWtGek5YSGhpYTBjQkVxd1R2NmNWVnpiSUJRQnNaZWZCdFlDMGxob1diRWV6MlFHVFQxTG91NEZNRGpjeGdsTjI5MVJWT2VVUzh0Yklwak9FZWU4c0dPYVlrdXA5MVhUNmZ2L0x3dlByelVmcSsxdHB1amM1b2dUL2ZCOUFEenlONDNjUU9ZYlUxbUJQWXNqMXB3Z1Vrcmxva0FHdmx1RG5USkIxWnlXNTdvOHRnNGRFblJzTC9kL1VzY1NnMDZiOG5ZU0czT2NTY3IwcjlndHZRc3JjOGRLalBwcGZYUDdxOE82c2dzN2VzNEhBQzVXd0pWKzAyVVRmUDBJd1pWNzFhUGk4cUxMaXJFam9HRGFXN1BuK2E3bjNmVnFUTVgvMzFyN1lVZW9WbGozYkplUmZtYWRvSUtuMmd1M1FEaUVxNEVVb1Z2NlNlYlc0R3RObmIrUVZoTkhET1I2OHBTSTdlMllaUXZwZ2tKQjNXdzlTbVQvakoreDJKU3Z5S21NNzc3YmNWTWMzdVdiNC9BQlpjRThybE9PZVVkWWowMkdXZGs2RkhvcjQvSVkxT3doeTRDV2lvZVRDajFkRGhEL1BTTnA5TWo1ODllL01yZXlxbmJQKzhiMnp6OS9OemFDWWpLVllNOTFsYUFJSEJLbVlQQTBxaEJybU55SFFMWFBXL0FLdmI2VmQvWGtEU0hTWXEwbitzUHZGOWwzYVE5WXZLclA0SEZ6THZUVjZLOCt2aFRCK3pDbWpsdFdFdTNKV1hYTk1KNDBRVkI2eTByQVQzS29DSVVHa0NzcnN0YmlZcDdXVEc0ZGtSVlVtV0hrMG1MS3hmbmVlZmJibmp2dzc5QTZ2bnE1MXg5dXMyL05iZjJmTkV5bGpWa3FyWTBoVFJZeDNyRktkM2VGR29IQitjZXJKZ1o5VFhwR2cvc2dVblc1dlNQRGY0WHN5V3lqMDZzN3BFZWdCYWVVUktBOUZvbU1TQWU4N1FGbzhNZU51cVJ4Q0o5RHJoTzJMc1dZL2RBK2tmU29LSndBMUVKMnNIeHM1WFM1L3RqelVKaTJweDUrRWpidmVibUczN3hGeC9YMWg2Ny9Ua3ZuK2I1WGEyenJ0RzVBbmtOUFA0M0EyMkhVUVY0WUpZaGFGY0dML0RVRXJuZW5qeU5ucitTb3VQYmwzZjhVZDVGNWx3LzhIUTV3UTMyb1NYQWVWTmRNMjAxL21waUF3TmpIblE4SDRNQWFtay9QTU9VcW9za0taWlVhcThGcTN3VHliUUxVa29JekNpbFhTblZ3WHR4ck9CRzBYUmNPRGhvcjdqeFYzNzE1OTJWODIxdDk5UzF6LzZwMXFaWDZzUXFnZ3ZUYlV5UkV1T2U2dVhleWxSSXpySmdQR0U1cGdzVEROTXFMT01pMXdYelZnZGlTaTFGd1V4YVhLQUpMeVkxY09NUUZHb0swSnI1Qm1zVG5NMHZuOHJ1V0JxbmtjMjkzOTRFMWkzTUl4eUpaT1B6cWIzUWVScUNVc1FUejI2SURISUYycnBGbjF0N3p3M1hQdjJWMDBNUEhTU0lQM2JIczU4N1g1cCthV3J0aTdaaFduS2k3RVZ0M2lSVmVkTHF5S0p5ZTNzQWhWOE42N0xiYWp0UERRZ3U4dXF6blBLOXl1WmlkYVF5V0xhaWJBcG1oSzJqMVdKeGV3MXdMS2pLV1d5bXBJd1BFNk02a0dESlZXSjAzTFpWM1FYaVVMZkhSSXlnOVlLdlU2T1F2eGRwdWF5RnRlSDdSNVJPRmltVTQvcjBaK2pqM05wSGRnNzN2dUZaNzN2Zkh5Skp1YjcrK2F0dnZIbS83YjV2YnRQMVdkdWkrUmFvMnVxUG1HbnZqeVVkWWMwdEV0L0p0U0R6QTN1ZnJDQklvMllZVGpFeE1FQ3lZMXNVbnhQYjJYaDFQSU95UWNXNzdoZ3dmbFdDbDAyZlR1SlJ1VGhQYlVsVEErSFlQV0RuM2s0Z1p5V283dVZXU05EbWRXay9kQzlaTURNOFp6TFhVVG5FVHVQZ1RIbDFGaXMzRkMySXNwOWk2cE50MnZuYUczNzU0ZC9PTFFkK2UrejI1MzFabXcvZTMrWkc0TzMvU3REbTAyZzRjZ2ZnRHJTcG5MQTgyOUV2ZzN6a2tDbXl4bHFRbVpaeGF4T1BaL3RxMExBQ0hLL2t4ZUxDU3FBb1N5cnlObTk4REI4SVJ4UEE0MExMaHNETE82RExBNVdUcjF2bWFiMzVaTkJDTnlJdUJwWkVyQWpiaWpwVnFScVVyTmtuOS9iMnZ1WVovL2E5dnhzZ21sQ2h2ei8ycXMvNzhybnR2Y3ZjQmtkdkN0aDE5d0RCemdWRmZRSUxFNTVYeEx4L2FwTzJOdmpTcCsxeTRVMk53MXlyQ3Q3U1hZNHBrUlY4SVk5RTlqeEhCRVBjYXFNeTBtZjQ4VHZXR3kySkZrcWpYeVVyc3dCMkdUQzhKa0QyVTdnVlAvS1ppemxVRjBBQndjOXdTb1ZGUlVOTFJ4TFBLNitoakRYZVAwKy9QODJIdHovcmZiLzJTQVR0d0g3YlpZOTl4N09mMjZhZHY5K202U1d0dGF2QWRLeWUrMVd5ZEovNDRHL0poZXRGT3B3bEdIV1gyd3lnUU1tclB6eGdCU3o0c2UzajdMdjM1cmZ3YTJGaUV4QWM2TUh2MHpxaGJkSnhlZncwbkZpekM4UmdHbEVHbUVtSnFVRXZ1dTRzQjVNL3RNQWVZc3EydkJwcG1Zdkt5aWsyTHJSNWZtam5ZT2R2Zi9iREQzKzhBdTFHNFBaUjNIYmI3bVBYL3ZhTDI5emVQczNUNTdmVzl0MDg5TjVWZ2w5V2wzQ1B6TXBCSWdNbTZzOWg2c3JieHpjRFNwc3RxN3dVOFAweVlwNnd2QzFqMndBOEdpYjZmQ0JhejZDSnlVSTlMZjhlbFpIQUJEbGFBbUpTUkpsbU85R2N0QTZVUlpHQTRISFBvejRvNklzMFlNcThTS08ybk04ZEpxYVZ1REs1bTNyZjhzZ0w4enovUVd2emo5eHczZlgvUnJJSFJ3YXVrdUpkTnp6cDlPUFhmTzNoVG52cjNOcVhUcTN0aXNZSEovNkorYlNPbml4QWtBeDRyUlNxS0RqUkNncEdJdWRxQm02SkRrd3lGZ1BRT25Ba3B2QkJJMXFRa2NReE9GbXJFMVpsR2JnVjViMWxsVmRJVjVheFJYWU4yTW80MHE2QU56aE9LWmRPQ204ekZ4bFpMYlVIanh4TTg5K2JyNzMrMTI1ODZLR3pROUhCRDlXc3J0NzM4VmMvNStxbnpIdC9aV2ZldVdscWgxL1I1dmJYV21zM3RtbTZmcDduL1RxSXE0VGxDNXRMdjljSUd3UmJ1d2FHUXo2bXFmUzVBZ2c0QTRBTExxWkh6b3FVMVdxd01URkg1NTROUXcydll5aFlvY0tZd0J0RUJWQnQ0Vnh0TVZ1cG9zOVZuZkRBOElMOGJDamovaUZvT3N2eVRRYjhUcnNYVzV2K29yWDJpZGJhaDZhMjh4K25hZnJnTXc5M1B6cTk5NzNudHdHc1hQTi9BSnZPQlhYVDFxdVRBQUFBQUVsRlRrU3VRbUNDIiwibGFyZ2VfaW1hZ2UiOiJkYXRhOmltYWdlL3BuZztiYXNlNjQsaVZCT1J3MEtHZ29BQUFBTlNVaEVVZ0FBQUs0QUFBQ3VDQVlBQUFDdkREYnVBQUFBQVhOU1IwSUFyczRjNlFBQUlBQkpSRUZVZUY3dGZYdlFibGRaMzlyZjVTUWg0UllWSkJxQktUcWpkckJxRXNpTTR6alZjZkFLQ2hFTFZRZ25DUWdFUTZKT0JZdTJXTnYrMGJ0MXFoSVNtYUppNm94VHRXRFFtVTd0b0Rhb0ZTcDFTaWhTblk1V2krR2NRODcxKzNabnIrZjJleTVydjIrKzcvaEgyM1ArU0w3M2ZmZGVlNjFuL1o3ZmMxblBXbnRxVC9EZmZIZTc2c0pWN2ZOM3AzWlRtOXRYdE5hZTM2YnAyVzF1VDIrdDdTL056YUhOcWJWNVhyNmNwaW45S05mTytiN1dKbXNwTnJxMDJTK1k4S3JsSWYySC9tOXVjLzk1K1R4RFcvMm5xbTEzVGU4eHRkTWZvKzB1WDI1eHY5N09mZUdoKzM1bysya2VsdXRBWERUWWVXNVQwY0R5aXhlVkRIdWFUVTcrRWRUK2NwL2NLcEswZ2N1WUoveUttMkhSOUp1TEx1bTg5dC9rL290dGFwOXM4L1JIaDIzNnZaMTUrdldMaCsyRDF6L2x4S1BUdjNqMC9CT0I0c29UZlRQem05czFiYTk5OWNFMHZiWE43ZWJXMnE1MkJ3RGlCcDFRN0FiUmdiWE1Cd0dCL29uQTNkTXphSjhBQ0tiV0RxUGNaZGdlR0dsaTU3bk4wOVNXeVYrNlJxM3doT25GSGpUV1JsU01lSjlNWjd4L1I1dmdoNUtNRnAwM09WQ1BCaUJXV1M3eVZZSGlWQy9QWUprb2NHVVc4THJldHlGb2lSaUlqUElVY1R2eUdGWThBRG1CWVc0SFU1dCtwKzNzL3NpVGR5ODhQUDNFLzN4OEd3QnZCTzU4Vzl0dHoya3Z1OVRhVzZaNStzSTJFYXQ2NlNyOU1Rc3FRUUV5N0ZFcWlXWEFpRnFHcm11YlBqamhPYlpUemE0MGZ3R3Q3NjB3Vm4rc1Nyc1NBektLaURzQm5mc1Y3N2Q3bWFqN0Y0c0swUHloL0NLZ2JMeDhzVnFXOFgwaW9HRFEyRkprOExGeU9MVFJ2U3FYL3NkUUxoMnlNZzhDVVc2T081SHY3ZGQzbTRGTVQzMlpXcnZZV3Z2bzRUUzk3YW1uUC9FTDAwUHRZQTNBcThDZHY2Yzk5MkJxYjIrdDNkYmFkR0l6b1BnS05XczRTY1dqbkthRzN3dVdwZGE5QXVnMEozUEYxd0Z3TStBSGJGbVl2MXBaYXZHUmY2TEs3TjBLRlNJK3U1UDVBcHlGMzUxQ0xaK3llNUQ3bmZwWG1uQmhpWjFBa1lVSE53WXR1eGNyMEVuM2hqblR2a1dXNzlidC9Oem1YNWozcHU5LzJqcys4ZkVSZUlkUHYzQmZ1M2wzcHowd3QrbUxFOE15Zm9TeEVta1M2SUFsMmVTd25RV1RCMDMzSC9zc2pUV05tUXhadG1RR25saFdET29mM2F0OTdiMnJnR3ZNWTY1TVpETHBRRzh6bUZMUDFNeTA0RldKWDRURGxMLzVPZDRTK1BiVmRBZFppTmdVRklWN0pHUG1YdHNWT0w1MTEwYzBEQW5FeVhSQUlJN04reldrb3FDVTRrendSRTBmbVE4UHYvTnBQL1UvZnJ2Q1F3bVNDL2UwTDl2ZGIrK2ZXN3Mrc2h4RE12bW1HZHhsMDlwVEw3UWc1TUMyOUN0TWxGNCtGdko4YUtMTmdWVHFXMjN5UjRITmtNM000dEFRS2l0VHlZVW0wa0NoOTJhbFVBUTQ1YW51NVF1b2JhSnhjbFZNaFNWd2c5bWJYU0RtNUVMOXMvNTd3cElRSElOSG03T2xWWElMellkWE42b2trWDd2Si9jTzU2KzU5bDJmK04wSTNpVEZDOS9YYnRxWjI2KzBEdHBLOE5URTBKSWJXMFNWeCtBQ2hNclJ2OWVRTkdIYXJHY2pQNTdGTFVnc3VwRk5iRWFERzVLaStCS3dhbjZVUFpEaEliTlJLZ2NOSi9xY1FlNkRpVTF6a0dYRHovVHRSNlVTQUU1ekJ6Wm9IUGNESGpRMGlBVG9OT2VhbU9sdEdHajl4T1dzQ0dTTFBubXhIYnpvTXgvOG8wZndIaWVoeGFlOU5MVmZubHI3d21HS28yQkRkUDdMbEkzY0F5bWxOYVdJYmthZW9HSmlDVlFFUW5BSlVwWmk1THU1eWZGczF0bkNNeWhNa0UydURmT0orSXd1VytBVldycXhGWENqOVNFZ1VTeGt2Nm4vSFNtczlFdUpKaVBRNDYyU1ZyUHZxMnpOanJscE9DN0thSVowbnRtRTVkbHpheCtaOXVadlJKOVhFYkJrRHc2ZTA5N2RXbnQ1QXBWTjZ0RmNoQ0pkNGdDZWtPbUI0eG1lSmdHajlaNDVHREV0dGMzNTNKR1pSc0V0UWcvRW9Xa2ZEb21aZWRraDV6Q1pQTFphNFJPbzJHVUM5OGNyUmdZd3l5aUJhSlRmN1gzZUNRK0l6NnY4N1VMMnBiS2JwY2xwdWF6TTFPcE9xZkQ4UkNGN3BXNVVoS20xZHovbDB4OS9sV1FiZENZdjNkdGUybmFubjI2dFdmWkFxQitFNXBRakFjNzBnS0ZDejlZZ2FiRCs0TnRuNVNnQ29rVTVoUUVFa0FTaWdFaWYydW14S2pPeENnTnlrSTdZTnFhc1pFamNhbktib2pXUXorTGw3YkJpeU1RUERhRDRwc2tGMFRsUTAxSzZkSE5yREZ4Y3lPRHVMN2tzVUlLZ2NRbzh6U0hiSEZvR3VBZFdTY3RCT1JRZmxZdXdaV2FFQ1dscTdjSTg3M3puMDk3MXNmZXc1RnFiNzJwUE9ueHFlMlJ1MHhjNU14Q0FtVTEyRXJvWFFFcDNKU1pManhNalVUK3JBSVVUWEJCYW1UVUlqS0lQV2xNcS8xdzJ0N1Rzb3NBdHdWTXdNRTJpYUZKcGh0WG5jQ2t6SDFkQXY1MFFpZG5BOUk3R0JTUmp4cnBUZzBTS1pkOVV5MWV0RitTZVJjMTRMSU5NRHBJSC9XMnNMYTdFM0tZUFB6WWQzdkxjQi8vd0hBbit2dmFTZzUzMmM2MU5ibkZCc3VXbEpYZGZPaUhBVXgzYmV0YkQ1VmlRUEVuTmhOSWZRNnlxL05LWHM4UnA0VFVrdW9EenA2dkM1Ujk5TU1GdFI5OXNzMnNSSmxkV3RMd01uTzlkWmc4ODlpaXlEeHJHVnNRVTFlVjN6UkphSUlheVZEa1NOQU9MUzNmN1VpR3ZsRlJqOXk0VmRwRUZLS0NmWjJYN29GYTJLT0tHR0RtU0xTdDBvcy90aFlPNXZmVDZkLzMzWDVybUgyeFhINXlkZnIzTjdhYUtiYkZEbVFXVmNPZ1B6clhVK1Yzb1ExNUdWQ3BPK2RiZXNKbXVqczFEeUxWU3AyVTl4dEpDbFdiM3B6RG1CYjhhR1REWFV3cHNzSnhxZlRGWkJHVVJ0bkRDRXZmQUZpWUlLdU1nem13VFdCRlZZdFVMWG5oY1hJTEYwZDhSeWZJeXJOZ3YxbjNxRS9lTTNDdEhGUHpMTUlEVHVWQU80c2hLaGNtNDN4RWgyakI2VklLSmRFVmJXR0FCcG8yNlM5My96YWMrWmZlcnB2UDN0Uy9hbmFZUHRhbnR5ckFLZFE5bUN1amZSbSs0SDYySWVlVERvSFFpUWo3U3Z1ZStjU0RVbG5tUzFuaWtqc2tzWGVtMDBRdVBKODJXWWJWL2lXMm92ZGtTNWhZY0Z1NExQSk9lZ1VISm9tVURKay9CWFFDdHdpN2VEKzJiakh1ZmxXa3pDTlRLUUVLeTh6RXVTeHVUK3h5dURURzRaN3k0NE1UT2hHRWc4cTZ4eklxbTJoeE9ETWpjNFlQZGFlZExwa3ZmMTE3VjV1bkJtSmdWcHRWQkpMcXRUWWxmRll1VDZvWURIN2Fkb0ttdExDeXNaQTVZQVpSUjVOR2VBWW1BaXVxclZCMVd4Q1RLUnRZMjRReXNoVXM1VkxJSkxsTE1vNCtpKy83OXlyMWpoWFMrcFBqdXFaNGlqWTNrNlptREZpRElSWENjUkpWS2dVQVNuUHJ2a1cwOWFJMmpwOXNYNEw2anpkUEpBWEN0YzdxS0ZGaVFaa2Vya0V4RHR3UHR4alYya1VHdk9ZQ2NuNitXb21IM2ZsU2xreExrY0ZyVGdpTzZYcGtzanEwV1hGa3NJNmJRVFJCVWV2V1o0bVh0RVlCaE5wMjVWaE5ic0x1NVJNQ1UwZGZYY1lHeGhuRnJmbDFkQzE4TU5QQkx1OWhBS2JMcms4Mit1Q1lldUhDZEFpaTdGblJQNyt6OTA2WHZuUjZaNTNZVEd2K2tEZlRGd1B5YTF5UU5hMXNDYUFlTXlFZ3cweFdqZE5ldHUzQ294bW9HRmF6bE16elQycE1xMzdJQ3JkZ2RrVmR0WmRxOG1PcTRkRVFzYUtaNjRCNUl2OEVtSTJodHFUUzVCelFjQU02UXhkYXNaWGZyUm9DdDgrUHFXckFHeHhXeGVzWFI1THNOYU9PQ2dZS1d4dnpJQXR3L2FYTjdKcWlpem0rWEpUT0ZJeEw4NEFxUndUU0dhL0w5a0dzVlRZcmd3MmU3Q1RKQUtjRldzOVpERlF4Q2l2NzFwdktxVTc5MXBjcEpNMGpEYThDVUFqaThIT29pSDJVeVpKL0k1STZkbzlLTkZUYk5ROCtMS3ljQU9XeFhnRVR0RGZLMFFiRktia240QWdVTlNnbmsrcjhXNEY1b3M5WFl1dmxmcmJvSFQ4WXZpU0l6ZGpjaUpqTWRvd0NUTy85WUJyUmhnbmg5dmFBenpSNW9UaEZJVFo4NkRwUXdBcTU4Mm5LSlZZWktoREVFckF0MEhGaGt1TnZ1WExESmpGWmtYSUFrNENYQktJRkluK3Y2WHlJWEk4TGVhOG9YTzduMnFtTXNZQStaQzdkZ00vWnBsY3U0Nk1mamNybzRYZnllSldQbWxvcURDWkt1K1VoaFZKcm9VaDVsdzRGcEsvOUovTm5rNVNNKzNjU2d3ZUFIME8vMlEweGJWU3MzTUpGaFN3czBKWG5sUUY3Um41V2ZrNitmWEM1UlpHSGFGQ2ZvRjY1WXBnK054b2VCMG9hbFoxYlpldjdFQ2FpMkI1RzFFaXRNejR4OGtZdGx4QWx4RnQydld2SlBtV25ydEJ3ditUTnd2VE5lVUR4UEF6Q0psbFpvSmJ5eWF3bFliODdVWjRrbWZ2bk1URVY3ZWp5VGJPZStlSUVHL3lnQ3gxa0VxdEpIVENZeVQxRXlOYURBSlZtQ21iUFdzcklKOEVLQW0zT2JQYTdjMFhiZG1LTDlYeXZrdGkwMGhrR2w0S0ZQYXdUUUg3emRFaTdCS0NrdWxjdTdZQit3b2E2RFRZdTNRcjNXdm5YR2RlTk9Qb2RBMWllUHRiR3dvUy81VVBwRkg0Q0xmSFZ5VVIzRDgrTUVhYTFDOVNDNE56S1JYajRhbjlUN2FpNW80MUlwTituM2lOV0ExZFUvdXNjcGRtVExPREF4cDdHS2Fwc0Ewd0NCMFQ5L3E0emRuMWpLeFVEWGY5WnJDcytzcmk2elhMSU1QQkpWU0lFTjU2MC8zNTdyZ2FzZ3o1U3ZJdUFIRzlZS2pRTFpJL0JTMGg0SFllN0JjR0pKd0lYUVNDalVKV2d6RjVDRFpudUZvcWFIVEN2NUluazJ4Zm8ydHNnZ2c0bDFKVzN5U0V4TEpmZEZDMlg4YW1UYVBkQkhEK1Bsa1lESlgvVzNSMHhMdTBXN042ZSswcklLT0ZJdStiN3d0ekhVZ1dWcm1WTy82QUdMSUJKZ0J5dHV3QTFiUWdMMnNMeEtXVFBYdXFydXlzeTVOWEhaQ2xPV1RTN1NrSlZMcFNYcWhkZjJKRFhPVlNuMkZEVjFXaWI0eWZRQVlCK1JVRlRJeUhqTHN1YXl6U0x2My9JOVZEREtNSGhYTS9yYzRqdWFlYVEydkU5TGsrdnZVMGUrOGpjMVgwMWpRY0FwRG1vTDVGYmQyRThON0JsSWdCb3YvSGU0RGkwcjl0Y0NDRjkva2V1Z1JiUXpBWGZJTk9KdjB2WERaYzRvRlJGWVBoZUFGbEYwa056N3c0bm02QkRMSGNJV2tLem1ZZFVIaVZyTXF5elUxc0ZHSjJqMStWeVpYNGlNSTlpdGZXYWpPaEpQcm90RjJLTDlJSStna2VCSHFwV1RVQ2VjbFZDWTMxd3ZVbG1xcW43QVFKN2ppVkxwRlV5TWt1QjdSaXM1ZGpNWTF4WWpyRlNTVFJmdmsrZFFOMjN6c0RoOUdKbWI5aVNyNTB5MFZYaloxNFAwekFKYTBBcjl3TWJmVWg1aFk0TXFDN0lKc09XYU11THlxRXZuVkVJTnpLTDM4blAxT1hvdnk3OFRRdmlTMG1yT1VwV010OXhtN2RPb0ZMVGJMV3BBRGo1WTJZRS9LL2diVmNnVkZzaXBXZ0M4L3JZUzdQTFlIUkU3TmVodGdobXlQakJ3SzIzMGJHdDlWTU9STXhGOFVhN3dLa0E3MkxXQTVLMFRQR0xiWWhldmsyWGhENU1VZkdtaEFNT1p6ejdNU3RtMDhpa3dKTWdRRmo1RUVSMWdzMUxCNVBpMG1tdFZpbVpJU01WS0pscUNVUjUzbkVNV2pIalhMR0pqbkIrV1lRMlczbk4vczBYaVRTVUQ2d0FTbnk3ZXQ5TWg1Q2M4c216d1U1emJZSGRHVUpTcldwTERXMjd6aDNYWXBnbW9GdzNvRURhanI5MlNqMDVhcWFGUjhmaCs5bG9pbTFRc0crdG9qYUY4SDMyUTZDd09hbVcvS2JKMEFxM1B3aUFiclpoUldWZ1FIbkZGTXdTV2tZellURXZ3Snpzb1lLeUZXNUtHbFlwbEFuN0FCT1RsNWlvLzc5VzN0M2J4dmw0UzU5SEhzTEFCNXhzRG9QampOcXMzZkNTUzI4RG5CNGFtTWZSc3dxd0NkYndDM1FCVWtQaE9nRkxwSngxbWp2YW1teXp4dUpMTUwzNkVpVXVCbEVDTVhBUnZPcTJzZnJ6OGJuMzJSUzhZa0FsYXhrdTVGdXNNZHVPTzg4UEIrZzdjQTNDcmNJek83ZlRiNC8zODl0K1dUdXdNZ0V0amxPVTltcURTRVVINGd2Q1VHUXJ6Q2JvdWs0dmd3K3I4d0dTc1R2Zy9tRlNuOXZ4YzBHejFHYXZyOER2SFpMYlVTeHhFejY0VnExcUo4MmtyV01iMWxrTmE1ZmFKaFV4UU5vd2FkTFJMVTJveTJKVnpPZk9vT01pZ3MxYklVY3ByMjhVRnN4YUo0QkpXWXFxeXlwSEhvTDF3Rnpwd2VWbXFNeTZBcWYrcE9ULzNRMUFTRzN6QUlxZzVQanhVZUMyTFFIUm94elpyNUFQUTZrTGVodFV1enVhQnhpZUxVZnFNdEhPQmloRWplMFZiRUhQZjBUc3RDNVpnUXlNaWJYVmk0Y0dCTFBvSmQ1amFHd0hXdnVmNVp1U1hPVm9YWkpycXVpbFJpMXRtcUJRNWJMWGlHb3pGRWtJTmhka2phNlNvUTFkaGxWR1NiNk9ERjZ5YlFLTkpXVDZYMjNXWUpjQkpENEF5aDk1WXhlY1RnMUNxK3kzeFhLM2p4OFVGbkpEeFFSMkpCV3UvYlgxUm8yc0RNcHd2NXZIRktwR0IrTE1tTTJNVkhMSnFWTk9BQzUzYndMWnBYZ3FyYWxCQ3dmbEFiR0JKNnVBWGxFM2ExbjRBY0MvY3QwTVpwMVV6V0ZYaEROYWhuZittZklxQldNaDVsbEdxTTZXU2F4MzczSVZaWWZQdjg2UWo4NU9pSkU0L0tUaTh0c1BadkYyMlRxbTl2NWtXUWR4RVcvdkpYM2ZtdGhvZjVkOWxVU0paa042dmZoOGFSRXV6dVg1dkxrdkUva2x2OUR2NkE1NkRjcFBmZUJ0UkFHTmVUSXhXb3ZhM3A0djNVbkRtQ2JWa1NKV05kRmkyMmxJRHRyTFVPME1GNEhTSk1iQ0NkbGhrMFo4Q2dJZFZGZGhXUTJrVFpibHlZcFVCMHRndzc1TnJjWW5SYXd0VGdrQ0U1OUtBL241Z0lMK3d3QTFLWFU3dkRWMU1jK0Q0UkcwbG0xeE9jaGM3TXZoZzM3RlNDZHZSODZGMnAzOFJkNUdZUHl0V1hoVUd4eGxsQ2F1eE5rNVd0aUpsNkpSUDIzVXVnaElhQUxjUEg3ZXloRWxDcmZJMW5JdUFKOHd4Q3ZpV1hRc3UyNDRGSmFOTmd5TVRaLzVSMERJMFN6TFA0NXFGWkg1UVhIem1BU3hLMUl6cHpMUXJMVlJkU21aV250T1hpRUV1Wk8vMDNGN2RmcFRFNzh4dnFDUDJGdytmTFlBSEdYZGhlbmNGbDhEcGpzcEZTS3lhczZxOEtpbUxXbW94UjV0RkhZTnFJT2FOQ2Q4N1hXREdoYVI4bEpoZ24rME83SnRTRXhIU1FxUzEzVDNBbTIwaGFTVTVUcDFYUHhZRjU5cnlrNk9hdUhDVXEyOVYvc2E5WlJWRDIwRWRadjRUMDhSRkNYMnVFb1QyeXlKOWkvQ3NyZ0VZeU1wQzFkcFVodDhVRnpNYy9zb0tUTGJNYk5TekdFSTArUEozRERCdEJkUmI1WlhWTUwyd0tyNFhDeUFzNnFDbEZwSVV4Yms1TUw5MEdRTVhKaktieUg2VGZZMlRuZ0JvdGFxdUhXQkxuaHc3U0E1Rlh3c3VwVDNLUENoeG82Ly9EQUIxNWdkWmgveDFkRit5K1IyQmdsUStiNjJ1bm0xbUw1aG9FOExhVHQ3ZXBKMExrYVlxTUswd0VDb3krY1dMa2daK0VySkpqVzdLemRjeTNyZ0pWa2VNMkJ1d3JGcEpJNUxwd3IyN3Zxc1p1R0RYU0F2SUlhdFlpODNLMGdhM1EvK3phOGRiYmVwSkdWU2d1VVM5VmpNV3l1TG1KMHlzb1lYVFFQeTdtbnRIWjludmQrRGpaOU85VVRZTDB5SlF0cTMxOVlRU1phbmRVK0xLS2JuZUgxZzZnenl0V1FzTkdEeUpGRkJBaXdNRHd1ZHVkQ3NHOXdsT291d3FVcDNhZFBIZTNlWFZIb01GQmgyMjhqYVptd0ZvcFdCR2NXdnhrL3FLeFI0MGZRbUd0MGVkNk0wdll2ZWpZQVNyRFRKVDVDK3JVMTU2eHBaR1JOV1JuOERNb0l3a0FjN3ZPcVJYb0IyNVRHTnJ3MlpkVHdrbHBnUTNEVzgxdGxRSXV4VkZsNE1PVldkclM4ZitHZVBhQ0dWRUpoK1hweDI1aFdEQmVtbG9qK2FoSmVsWTdaWVk0NVpNNnlKT2FwUmU0MkxMblNLMG91NUFkR2k4VkFsc1BLako1QW5rQVFVM1JlaDB3TzUyNzBpTFdWL0hkWjg2NW9RVDlzSDQ2SDk5K3d4YzU0ckFCZWpadkEvQUdDclkwdEkyS0E0L1U1a3M3bUV6bjFGc2hDaFNCbFc1anl3Umlpa3RZalpaeHlISnlUSUpaajBHUjVBbTg4ZVN2UERtNENxNERJcnlpaFdqUk1uN0tpOWRrZ09tWkdrVm1qZW9vcEtRUUI5Vm1uaG5Rdm96U2xQcTdvVmRxcGhOZytnWEFjcU1xbEVXdGkrMmlLNTNpc0VBeW1tdk5LN2h4SExsMXlhRjh0VnJhdnAxREk2bDgya3ljUm1mVXgxK2dRZkhobk1QVmhkZEpzekxyaTdmVzAzQ2F0V1l6WWQzQ29oeEF4aE5MMWRlcVlSK2xiR3Q1U0RaMTZPRXFOdmpSN01NS3o1bTMrUW41UkNXWmVXYW1OWmlZWWtEbm9KV2o5VUFCdlZ0YmhOTWJMY1ZhSG1Fc1lmNE9wbkpSaTRYZTJWOGZxMndtUFFXbERtbEFUSHRaSXBWSlBEcmsybUNnbnByaUFCQ0t4aEFTMURTVG03eVY1ZmZzVkpONXQzdE5rbkE3aDBWeGxVN0U0S0xzcmJTVHBmeGxqeFZhdUUyRTg5bFBnRmVyc0pGQnRIUEd1Y01CT1RQSkVEUUxtcEVaeTZ4Z0NXRlgyaUdEOGEyQjk0V3IySXE2M3pOL0NJWVVHcktaaXVCc1FGSFpGOE1MU3dJb1hJa3ExVnQ2ZW9kakVWSHRBbFBqN1RLQURhSWVTc1lnTEVoMVNhT2FnVHVCdWFoaDhkenZHSWtYWnAyUHdWK1phb0ErS0NOM2o5bklWWW5oaC9hTmR0YnhrMVpFU2ZPdUNzQWpURnVTTFIwam5VUmd4RE1ZeFp0OEUwNEIzNUpkRFhRTWNiczdXeXM4Z3JXTWFwSVFUUUN4cTc1d1RyS0Nwekxub1EyRmN3MEg4azYra0N4WkZxNVJ4a1hKMWJiejVOTGpZVkFqREl1TklHRDVMaG56MklaMTNzcjlRUUphR1ZkdEF4WWhxc3lGZmlDbnp3NEFFOUpaNnd3YzV0ajBUVkpJM2xoZEhJaEdqaWYyb056SkJ4b3FTR2JURFVicHBCMFJWaElVWFNZQWcxZHMzNXRKWHNHcVFZdTlkWjRmbTFyR0p1ZHErWmRDQVN1bXdmQXMzd3Z6N2VtR2Jpd0ZNdStad2VpT2txc0liSW94Y0JsazZhdGtabXFmQmJKNUF6eWpGRzVZM0VJRjRDbitvRmVCMkhUSUZNTHpXa05BUExiTUVKMzVzMUtHaFY4UTBzUzNRb0ZHU01oTVMwM0djQnV3YXE1eHIyekFqcFlqUk9RY1o2V3hyY1NDemloQUNCMmRubFZucWV4Vms1Wllla1grVjBMVEpOSk5nV2pWZ3NmVXBlaWZRK3hod2JPL05aTkhvY3dyazl2eFVoeWFTdmxhSU9ncE9QS0JCR05uUE4wWDFlRHl3NDlTMHNVaEF2YkQ5ditOLzFnMi9uQ3Z4NHJoT0tEQnhOYVhIYnNyMHd4Z3pxNWx2RzN3TWgvK1gxWG1wbmF3Ui8vdDNiMi92dGEyOW1qNTZZYWltQWJVazB5dUVFYjU5V3QxbmtMN0FoRGNRV0ZWRmtocC9OdjNyT050UEx3YW92R2FIK1lhbnlsN2R4Z2FJK1pHc3pvYUlIQUNRWVdnSmJyRDl1SjEveFUyNzNwcGNlRzIvK3ZEUng4N0QrM00zLzN4YTN0N0ZxOU5QaXYyVXJGOXdxUDNRcVQ2WExOd0JJbzNuQUdkTTc5ZkF2VFNyYXFBMWRQMXd1SFhzZ2VMWDgyYlhFZTFBQzBJVTlMN0xMS3NvVHAvbC9kM3MyRUd4bitDbkNQcTNBSzNJbmVva0QvcXZtSldSOXcwOGQrUDF2Q0RVRWkrT3JxK3JNL0wrV2QyU3BOU3pwc2o3ekVjaVBjbkZ3RTJlVmxmdDhLMDhxU0tBakZlUkxhU09FZXFHT1FCVXF1OTl4T3ZPYkJLNHg3RFBRZWZPejMycG0vODgzRXVBcGFycDhHUUpXdXpXampwSHRqVUxXWmxKWER1NVFhZExwNEl0ZEtVemVYcTgvZnM4ZmVLYjYwZ29FRTdrRm15NUY1QjYzZHRFK3JEQ2JvL2x6SUhjQjl5TUM5K1lxcmNGVHNFbkFYVjBGWTBTL0Zsc3UvbzNTWExHb3dzS2hQa1cwMys4UlNIcEJESlg4dkF6ZWFCM1laaWhVeFltY0ZwN3I2MGRTRXNOaWRyVnFZSkkxV3BTZDR2MFhWUWd4THJlOWhPM0h5Q3VNZUZiVExmY2E0UzNBV3N3cDVtN3l3WFg2bWdFb1dlMlFXdy9rTnJzQ3FYK1B4bzJsU1RMZlZydVYwL3A1OU94QkVBQ2tuTWNGYU9RS3FUcnY0bEErWWw3RDJ6Y01lbUpxNE1PR0V4TDRQTGRzY3R2MlREN2E5SzhIWmtiSHJnY3NvR3RaSHJDMSs4TUpMci9EcVRJdU9IcjZ0TWhDZGd0S1Z5dWI4TlRtSGVEN3dBbHlGQTJrVU5XWU9NU0krZGQ0NkVuS3Z5YlZRSkE4RVVLekV4Tkk4Ly9rSzR4NFpzWHhqQis0UHZiaTFYZlp4ZVk3eU9XV085WGpPaTlpbTM5L2RBd0JvVlFuR2dUZGFmN1BpdHBXdzkzTzVLTHVsQkZ5K3lSY2NxenRBdDQrUFJTSXhGQXpxb3NHVlFFdzBwVmFXY3BtMEsrQ0prdzljQ2M2T2dWN3hjZWRsRVVJd3dKanpRWFFPbnZXeE9tbFZNWS9IRU4zajIxb3RRdEtGRjd0SFhGVUNMaDZxckQzQ3M3S00wbk8rSkRuY3NnYnVpOEFGL3E3bjhFcmVMWUR0M1FZSnpyNzFHRlAzLy9ldEdweE5TMm1yWmdCMDN0WmVET09CeTZ6b3hObFpFdG9OZ0dVeVhHcWVob0Y0Z1lsTzVjdEJNdWUvK3dUdHhZVi9yc2pEbUJiY1ZuZXh3N0xzM1dJUzd0bFkzY3FzR2tlV1JMU24wa1Q5TGtXeDVFL044MEVQenZadXVnTGNvNm9mQWZjbHJVMjdzYVlpMWl5WWU3Q2t1K2g5TnpGUEMyNGpWWS9sUmxPZ3BjZmEydTZpN0pxaXd5eldmenAvejRuT3VNbE1EeGtRSEppMElnWVBYYm1mU2JmM3g3U3RpQjdMUEI3TDdKQ0JlL01WNEI0SHVLZC82Q1dReDZXWnlSVjRZT0lkaWdaTXE2REduZ1Z6UDZyeTAvYTlsVmNYUVJ6bzgyODZvUkRMaGRJakJ6eEVnOHlrM2krU1RvLzlJK3RNREFpanp5eHBGYjV1dVhGWjhqMzVRTnU3QXR5ajRyYW53eUp3ZWRVU21hellhN1k4TW00QTVXNDRNaXZ3SXd1amtPT24wR3Q4ZkFBQVZGOTdPeTNBcFI5V3N3Y2dIQ3VXa1hoUjlqamhBMnJ6Ny8zaC9Od3FFS016OWhkQnFhL1NpOEt1QVBmSWlPVWJhK0QyT1dKUngxcGpRYVZRVk5nbjVxTHhFQmV0cGRrOFE3dFZOQ1hEVGxiVVp1ZjU4Mjg2c2JpNjBOdFJ1a29aRkZoYm1vMHVRcTFwY0hTcDdXR1RacnVKcUo1ZHZZNXB1ZTVnUG5IeWdla0s0eDRkdmdyY0hweHArYVQ1cXBITWxsbHpoL1NCVlhXZ0RVU0l0VEN1dTBCa2lsQ3p2b0lpZFYzc0dmTjA3azFYMGNjaGNMd0o4UDE3UWo2dDZ2RjJUS3U2RllJNC9yNEhaOGQwRlhJNGUzUVUvTjkyNTlUYXBZOTlxSjM1b1cvcHdSbjhReERUMXk1ZWliRklMOC9sU0J1ZFJmQnArLzBiM1U1SFhCUUFNWm1SWitnaGYrN3VxOGkxSFo2Z2tzeEd5Qkp3ZWxnZDVGaElibjZwMDZERXRFc3ZvVnFlQjVwUGlPRmRBTWNGN2p5M2krLy84WGJ3WC84RFpJTDhHYlVaaTNFN096RE9FTGgrQWswR3hiMFkrUFFMblZ1bWVYaURSd0pSMFlzUVAzRDQzaTN2NDZmYXdhTy9VNEhLKzdVOWs5QVBnUUUyQmpCV0xrSjRuMjhHcm5jYlI2dXgvYWlveE9adG5naTRvK1U4RTU1d01yS2xMczJOTkNvVXBJK1pWcnJXaTQzNTNWR3cvdUplbnlrRFhuemNkeDQ5T0pzUDIva0g3bW1YZnVObnFNaUV4NEF6STRTc2I3Y1BPV2hDeWVnUUVZWlhrZzNuTjVmOEpjT3NQZ204dG1hSWJYbStvaldjbGN0c21SalVjT0IzYmhqcUFhRDk0cFZqU0JNakc4NUlBb1l0K2NzRllnRjdPajZSVzY1dklLbWZlOVBWYVhzNkNFSzBVZWZUZ1c5NEhvRVlHRHV1c2dadGZPbWRhREd3aEROVFFDaExrYzBkbHdPNFA5czMvcVlBazBGWmFMdVZEUGNWOUEwSGVvQWpScmxyU29NYWVHaG5nRDlNUTltSUw3TWd5WUVPK1RXeUhuOHU1ZDdCTm9oRFhKdnVMQzlUQU11dGc1NVRtTVNGS1pUT0x3bHR6TFE2QkFOdHNDQ3NhTXZSb09mdXZqb1RzVXdhYTVNeWc1cHZibThFS3JrTzlnc2xkaWczNVMyWkF6dUt4dzdHaTBKZXFzTU9MZzl3Zi9ObmRUMDhDQTdKVjdoUk5GSVoyaFdFcUpqajVKaFpSUVlnTjZnWW0yTXhmeSt3SXYwWlprOVBzUmxFOFhyY3dPQVoybVkvRmludWNlTytCR1VNNkdMMGVrdWs3bzA3MDhGWkZWaHAzYXhVSGJqb1VndkFjbG1pQ2RES0d2UEFsTG1FSzhSY3lPaFVDN3g3UWhPNk1KRk51cHFhSUptdXlmUGNycnJqL21PNUN1ZTZxL0FlT1VZNWJDV3lLU1I0d0ZIMXltWmx3SkZZVXNEWmZ4RGtkcW5UL2NubGdnbEJ4clJYdFRCZUsrSXdJTmR2QlNvSkk3b2xLd28xQXJ6VW56T28vUnVKeGhZa3dxSmJBcStNNW0rRDdBckc5UUhCOWdkaHlQTll2S084WFhYQUJET1BUbXhrTGdkY0h0Z1NuRjBHVitFaUExY2Y0VTJvbXNmK0J5eGZENWsyTWFBcFBCbFRXUUpmTDdJV1JjNmttdGpjVERnVVQ1aDJBQUFnQUVsRVFWUmNiTjFBNVhJQXN0M0RLRjgxNytWOWNLVzVjOUlxbmFPV3o4Z3dsaDl2UHVnVXlDNVVSYVRldWt3dEFEY0x4YzVMRUMydmFGeE5DTTh2U2dLMU9abEZKM1IxbllZWkRvcG51RmlobmJqakhjZGozSGZlMHk3OUpqRnVLRllQYm9MME8xc0paN290a0loZ0FwOXZ1U09jQUE2MHd6Zm1yU3pDelRYajBXMkJnUjE0ZzBLaEZXRlFRSi9EUEswY251SUU1WHozZ0lHUmRWZ2UxVXNPSE9DaDJZaEprcDBDbDF3RDdiQlVlSmtzd0FTNS9KRjY1UEhBWVRqVnNlbzBQVjZMelBOQnowSGpRN0hONG42UnEvQXR3WkhZOHVOODJNNGhjTHVvQm9VaHpyekhxRm1ldDE1VVlpbGp4N1FNT0o5bUFyYTFTaTFaRm5VQWpDWVlIZWF3RmN2Tm55NDJtTERBZFhIS09ISU5LaXZvWEc0QW5GS29Wd2pxRWtWeE9jaU43b3U4RzROV1VLZHpkMTlETENZNjNyVkdSUWNsdXFPVW1UMmdqaUtyWlZ4akhhRlFOVExMZXlqU0d4dmRzNG5WRitDZXZML3QzWEowNEo1LzRNM3Q0bTlZY0pZaEQrZGo0YmtYd0pDSnVUUkhRQmRCU3EzWUhXMEpkbVlJVTJUYmtNQU5tWjhkV043cXJJR1Y4L3AvWVFXMTBpdWVkN2FsTXNyelFKbnN1YUx0Nis2QjVLckIrNC9XVHkyVVdLTXVKQWRjSFZzNFlrZjluakMxOEs2R3FLVVdjSGhmU0xSTWZTRklpRzhUWVZ2VXZPUnhqd2ZjenJqZHh4MzRtNkxRK1NnbEJwTW9yYTg3eGJkUWtHSkcxeUI0SWlTVXRMQ2pmRlFHR21GeG9qcWIyMFh3MUJyOTQ3MWhDamlzT1FnS01yU1c1UXNIcFgxUk5ob1kybkpsWlhwSGlNZE5LWmVjOVZuYU8vZEdabHpRVm0xc3BkTllUMnZPZFBKaEIrbWF1aFkzQnp6UnY4SHp2dzZQemJqbjN2bG15U3JJU0RWZzhVd1pGQllVM0VmQW8vUEpxcmhnbEZVQnRwTS9rMzhhNy9XNVpEbVJZbm1Ga3UvNXlIZmRja1dNRDJLU2M2MlFhQ0F6a29ySEF4eEpaSEF5VWlROVJqc0R2dmNaTEQvbG9JbHg4Ynd3MDBudkp1QmtnVFJXNjJuak5vMStIN05QNWFzTkFVRnM0VzQ1WEh6Y2R4ekxWUURnZ3E2aXA0OStZbUNIQ2t6Q0p1b1REN2F6SUo3WW1xWG1WdEpXcGxTOE1wWDBLaXQ4eVd5alJZakIySWc5N1pXNUswU1RUbWpYSnYxQjRJRng1ZU5Pci82YnVDSlFpQkdQdkFYR2pkcll3VklvQzlaTmNvQ1BnbFB1aWo2eHZVT01xNVhyd2d2SmFvYktKSlJsRC9zT0R5OHpjRW16V1VQeVlYbjRtNzNBVGtmcm91TCtyWUUyK1gyMTBnb21XQUxEbCtTUnRQVjl5MEdoWkJRT3pIRnVxeVZjSW9lOFVzaCt2bnBGZEoxWldYa1EzdXVlWitIVGNoY2NlV0FBc0dWd2ZTOEhOMnVpOHNvNG5YM2pOZlJXQndlK3d1UkxRNnVyWWVPbFJGY3NNNGd5UTBwSzVzY3ZoNHEvUGY4bEFEZXduNThjL3JSaFV5amxldTBVUnVkR0tSTjdzSUdmMGhlRWN4UVhBMkFHV1dUYTBla3ljcDF6L1lxc1RaRlZRZitVM28wV3VjeEYvM1hSdVd6LzR1ZDdwbWJBTzJHSFVsWkJBQjdCZXZhTlR6TE1DaWhHcHNlWmlrcDRVV01sUXhIZGc4cm44NkFuOFl3T1ZGNmVjem1BZTIvUEtreDllVk5teE53REorQVYyZmpxeUIxYkNVUFhoNWdRWm4zd29xUEVlaGtZMmEwWUV3WjFRWUl4cWVzWnZBOWl4TkowMG5oVnBSVXlBSjVwMVdTemU4Qys1ekJUUmVQcThndkVuNTg5ZGVDeW5vVFhiTUl3K28xb3lvUVV2UHFCeHRzUE8ydnYzZVhMVXNkQ0ZieTg5VnlWcFNmK3JycmpKNC9wNDk1THdabXpPTmxsZ3RSU0FoN0RRbVZEUW5OdUFyekYwVVNLcm9Wd3VlYkhqUm1wSmdlY3Fuem1BWmhxK2xQY0hmcmJ2WmQzZWRLbUFMcDBHZXRhSXpqUE4rWDJrZVZONlozOHRMZWtYTkkzd0ZrTTRtMnNCTnpTci9TTWF0cFNIR1RtV01MZXViQzhESTUxSExYTU9sOHUvOXJTc1UxekREWm80ZlNxTzM1eU9rNGU5OXc3TzNEN0NTbWlYWUhON0UyWkJSdnRmUFlYdE4yLytwWDI4cjFFRlpWbE1YTjc2UTkrcXgzODBlOFhlVXQrR0tTenF1cTFuV2MrdCswLy82dG96c01DVFRLYVJmOFAvK0xQMjhYZituY1F5MlJYZ0JjR1BNWVVhSFdPdms5dzN6dk9wWnNrVkNPcDFMa2xHSE5KTTlyOTY4cFpQUjZuczI5ZzRGWWpMVStYOFExZ2VaeTVjUERpRE9kWGhZZWcrZFh6OFdteSswL2FZQUVBQXU2eEdmZmlCMzR1a29Yd2xpN0pSSm9TRWUvZitySjI5UjMvWkIwaks3K2UvZW0zdHd2dmYrZTR4SkJsUi8vTE10aS8rUnZhdFcvOFowZCsvcVZIUDlUT3ZPMWx2TXZYNUc1UEdyMStOUklKK09EY0d3cWdVOWQ4d1l4bldxOGNveU82aEp2UHZ2RmFxY2MxM05IS2xlYlJuOWlLbUFpQXpMODRBV2sxclBZWlJkTklIL0kxM01mRkp6MW9WNTM4eWJiM2dxT3ZuSjI3Zi9GeERiaWVNQlBMNjVSSW1Mei93cGUxcSs4OE9uRFB2ZnZ0N2Z5dlBoQWNPdWZUc29tbTc3Ui9MSVg5bTc2aFhYdjMwWUY3OE9pSDJ1bTN2WlJQSkFmd3lhSlE1ZGVLRmVqRTRwV0p1clZrRHRoUU9mTlZ1eUNva0hLL2twYUxCSFUrT205TUViamtZUGdDNzd4d1UwMnFpTFg3dEYzTzlFMWxMdG1yRG5iWitab2xzUEdsZDVjZnVJVE1GY0FxZE1reTc5OTZXN3Ztem45OFpNWTcrKzZGY1IrQSt4TjRwR1lrSk9DcG4vc3YrUHAyN1J1T0RseGdYSXNwdUdaRnBzWUMxQmo5NTNrVjdKUkJtSXdTNkxHN2tpNFFHOGM2ZWpzcjFYVDJEZGQ2K0F6UENQTk00RTNYOHRzd0EwQmRsZFBOMVEvQStWN0pIdWhsSWZkNGVEaGZkY2RQVEplVGNjbFc2VGdoa0dBRkRBeXl1QXFYRmJqRkVpMCtrbzVFTXNyYnYvbnJqOFc0QzNCUHYrMWxiWkozUUhSWE9iQzd5bDhVV3FDVzJWWXRaQ1lrV3dYdnY5R0xZVkkrZUpUT0MrK202SGNhY00zSGljdVlubEpTeW9zbmVCd0JrbEs1aFF0dDByb1BmbTBVbGdCS21saHVtZy9iMVhmOHhHVjFGV3EyQmJrb3NPbTcvVnRmZXBtQVcxc3dGcXl4YlFEMjVRTHU4dktTRHNmK3dLVmFDNzJYM2pkVDRtSzFUZTdMcnhFYnV3Y08yMkpkSGYzVzkwcEhwc2ZmY0swdVFQZ01RR0hpeXlWQzJqUGx0NHlVV2tuZ0Rhd0ZKb2tycWFybkxuZjVWeXN0UzRMSEJ1NDc3NXN2ZmVBOVBmd2RsVFFpN1pJTHhQV2dyYzE3dDc1ME9qN2pQa2hxQ29jYVkxaEtJWDhON1AyYnYrN1lqSHZtYmJlMXVXOVByNWcyUHJlY0crcitwajFzK2w1aHE2a1dmaXJmWG9vdXBvSUVxdldJY2JjNGdFNTlUangxT3F6bGszL2svVEYxVHRSdjFpb29wMkNsVDhzK3AyNlAxcUcyNWRDNzR3TDM3UDMzdGt1YVZZaVRZa3lyYk1TNVJ2SDdMZ3ZqUHR5QkM3c2wvUXYzRnQrQVVKWDdkem1BZS9vSHZxMU5lLzJ0T3pucGozNnBCMUxQa2hFWHIxcGFiYlQwWnlWMzVJcUJDdDg1dUM5TEFEZzkvdnJyeWoxbjVoN2tWUXVTcEIySlpDTzJoMEsxa0Vzc1U3c3dXRDZ2dWc3aWxsWXNVSFRYWEJiZzN0Y3VMVm1Gb2hpSTZxMncxREQ0K05ObGNoVWVmaEFBazhHNUpKamQrNGZCN2JwY3dHMjdpeFdSWjQvTXV3SGJNdlZVZStBSUtESmx6MHh3aUJNWGVvcmdYS3dQK2ljVk5xYkgzMERBTlkyTEJSUmw0UVh1WEtCZ2tnR1ovR0hwQVNTZ3RiL0JiUWozaW1zQnV3Q29wMlFpeEZWNGliOXQyMC9MRG9qNzc2TjBtQU91TUo2czFpM1BUSlBac2JSLzY3Y2UzOGRsNEthM0dRMnpHMnlGRmgrN0IyZi9kTnNScCt0NmNQWUQzMllua3VNYzZ0d1VETGhjMXcvdTRuVWJiVG5LU1dTbkVOR3pKQ3hSYWxaVW0yRmZXd2taaW5wSVNaaHh1eWpnYmRpSWVqN1BuOE50bTBUeC9TekhpOTZnejhIQ0wzbDNReGxKNWxyVkRKN2pBM2Q1cStLbEQveWNFSnBhZ3FqSS9Hd1lCdld2dXdwMy9hTWpBK2ZjdTM5NFB2L3dBMVlEckRTajR3OUM5VDduL2kyWEI3alRycHlQQysxM2hOaHFzeWZIV0FSdXltU0xSdktkdVZ4cnFVWUFMYnROYUdueDEvN0M1Ym03Q2lrdHdiNUxuaEhZYTgrK2dITXBTUEN5UHE1Q3QwRnY0ZXgzRXgzM1lBVXozYTg1YUZmZnVXUVZqczY0REZ6ZExObjdtYXdBV2lEcFAxbnYvUmNlRDdobjMvM0Q3UUs2Q2hDRVFELzQyNFZaMkVoM1VPMjAvVnRlZEprWWw5KzZvMjRaeGpGYXhVMnJ2MnNGNEpxMklsNWMvRnFCcjFqa3ZJd0xvRmZMVDNMMkxnaC9JOUk0Ky9vbisrSW1DWkxTWGY3TWd3UllaUXYvQUdYbVlQcHlFQWMrVmdCUDB2YmxpOHNLWEwrMWhsWlFvb3NRbGVmNGpMc0E5endGWi9JdlpGN2ttZHdmSjRpZHRuZkxpOXAxeDNZVlh0Nm0zUjA0bjNiZ0dnaGdlaTRaZmFlS2pBUTg0YlZQSTU5V0NJL2dLZ1lQcEFLeHFmVGo4ZGMvMlRmbi9BdGtQdk5ub0ZvcWsvSmF2U3I0VGFrbTB4WHFVTE5RV0VJekowclZmenhzVjkvNTQ1ZUJjUi9TM2IwU3BaSlM0ZG13c2NxS2xMUDd1TWR3RlRMalJ0QmtaYUVFQTdzcWw0VnhYKzU5M01GVzlGNTNVSjRRenhEb00yUVdXVlJOZ3FGY0ZwbmlCbW9vdXF6S3ZmcWMzdVIwOXZWUFBxejJFSGxFYWozdDRIUVV5VHhHMzh3MGJueWMwdklrM1dVcTF0cW5md2p3WmpMN3A3bGRmZWUvT2lad3Y3ZGQvSUNjcTBEbTF5MlBxeENjejYyQjZZbkxBTnpPdUN0V3p2dU1mdlh3Mks3Q1I1Zmc3T1Z6MjkxbEZCbVkwTGxlUUN0a1pZWVlsb0RWWHZEV2NiZEhyS3pqRmRKMkQ0VHNnUlRha3VVRHdwUDVtUjUvL1pQcFlPZEU0OEo0K0dhY2JFWUlVcGFqNVRIMEw5Qm5UTUdmVzAzTFRPTzZReE5yWGtkdi9QSUFseGNnMko4cWR2dmErVm44Zk0yenp2dTNmdXQwWE1ZOS95dUxxNERqNzlEZzRYY0dJK0VhMjZrYzltLzV1dW5hdTQ5ZTVIT3BBL2ZiNTdhN0xPN0k4cE91eE5MOGxXOWtJb3RqRG82a3UrekZmT1pPcEpWV3o0bXN0RGpmenFJN0lQUmZlbnl4QUpjM1MyS2RyVVNDMlg5WmM1aUZybnkrbFMyQXJ1aktjNlFxWDdWVTNRTTNNdE0ySklIZTJ1NFgzTnFtNjI5TTdvcGQ2QldDdmplRk9uejBnKzNnei82UTd3K2dkUzZUdUM0U3h0SmdUcnpneGUyYWsvOHdadTVUZjhvdnB0Yk8vc3cvYU9kLzdWOFg5OGRqUHFPL1RiSFAzaTB2bXE1NzB6SFRZVy85OXVienVEYldEdHJTUFJCSEFCZEh3THF5bTRkMlVsR2c3S3pSVjIzRk4yeERtaDUvL1ZQQ01hTVVoT21VRDgvdVo2MERqYkEvT1NwY3ZkYzJUNHEvbS9hK0RaWTYyVk5nbGl5UCtSeldSZ0JUVU8xeUNzSmNaZ1F3WnhMUnhxKzd2dTA4NHpsRkpnTElTQndjSGd2SzZQQi8vM0diSC91emdHc2hDN2RDbWJFL0w5VmhTMWJoR0l6NzZJZmJxYmVTajJ2aGxPVEpmVW96QWE5LzRROFNrYkhSR1VhUmZzSUdoTFZ6MkxiWU96YzkvbDFQQ1U3QzhsQmV6MXQ3bTZReGtwclFEaWpzci9odUZlVjBkWkg2Zyt4YmNYNFlXRlpNcUZUYWFQQ0p0alZVelVjVERCNXNWNnEwMjNXbEdBaU9sSktCOWlmSE0zNmRsUnFYSmE0Rk9pckk4VUVsUFk5OEdZQjdtb0JyY2o2MDFVSWZRTmRFTmVsN2UzbkJaclEzVFZLY21rYXQzTTVvNGRVbDBaM0N0RkMyTEVBQWNJbHB0emlzWTFCUWdVNG9tWW5rdTlJbDhEMEJ2WW93YXpNdm1sRnRaWEdzRUgwam91bmxqQXp4ZzdpdVlydU5nOTdCWHR2RWllRmREQjE2dmlLWXh0SFlpNGtOOHV6cHNEY2RuM0Z0QVlMbVl0bDJVNmE4ME15ejBudldHd1ppS25PWm8zU2ZhMXN3RWJ4RGN4c1g0RDZWRFhyWUVoeDh5K0F3OXhiTk5DeHc2cFBVTnhsRmw0RTdtMERySFh3VVZnN1dmTFJQQWdxbWdvZGUxVmF3NjZKT3VPU2tUWkZyMEp1OGtYMVVGaUJJTlNxVndvZ2xTdXdzZDdsQXgxa3czNjZ6TXBUSFBTWndGOGFkOFNYVVc1aHBJdzNwTnpvYWFGNkJRVjF3NVB4aHpkTGt4WjlncXVFc2ljNjRKQ2xmTkpQOXpXd3FjTEoxdm1EZzFsY09MbUJTNlptWmtXbzBXc0VMd1pLVXhQUVNKNTY0M21nY2xMMC9mK1Y5QmdGMHFPL0pNcFNNVGhJcHJZaU1OMmxiWk56dCswZkFQZm9PakV1UGZyaWRmc3ZMNTNsbmQ1b1dyODI5WVRRb2xWTlNMRTIwQ0dVZGVPQU9yc2pPRVFoM2dlakZ5S3FqNmZIdmVwcXVFNWxEYlE4WnB5YmNBZ0d3WFdReEptSjZWNEpEbFQ4a0JQS0NCWk5KVFlSVFhHMnVTdWYxS3dua3RFdUpqck5jT1p2VzlOdFhNK1VEVTBSbGFrWklpeXNpa2dxMGNtSmlWL2prSHZEaElKVUZhc3k0UndmdXhZOSt1SjFlc2dvNzlMcW92Q2dFRTliL3BKMExWaEJFczJIdnRORFpjYkdDRVVEd0dHSWxtZlRDaVpVT1NJbXV4ZlRwNzNxYTI2eFNNMHYydDZxVVZ5RjRXem9kbjFDT0JUN2VxUUZHSmhlazhQczZ4ZFVUMjMrU0Zzc1h5MVZXSktaMWpOZjljeExMSy9EMGtVcS8yTDl3ckZVWE9KcGNtRFg1TFpoWmFYWlpnRGd1NDU1Nml3SFhxMkVjbnltVytJbkQrVWlBQkxiVmg1VCtzRlBlcmlJOGdRbTR3cmh1T1JWSG9FV1BtQ0dEd2hPeTJSSndCQk10SWFSMlBDNmxHbE1IOG9KaUhjYmY0RHdIQlFlUU9aKzhRaytsUHVRTUFpZXpZV2xYM0JkcGt2bEVlRDBvVlFaOUNoZ2RLSFdBVm8rZ0pnZzNnYXArVXJyQ2FZRlRVTTdqSG9OeHU2dFFBZGVCTnU4K0tja0NjN3JHMURtSTVnRFZIVlNDeW90RUFlLzRSY0F2cy9ycDF6MXRFWTFSZTdoQTRjRFhJUEo5cFk5akZiK01LVVpvQzU5V3dlUDhZWU1nZzhvbU5RSWU4cVhtTElUYWcvVzZDTTFwS2hOYVgvaXY3cHJJcmdWWDZDMXJPNlF6QXJ5a3dLSU0vRkpDVEtOVytWTVpwRGUxeDJYY2l3bTQyWXJJemdYa0J5MlF5cjZxS3JlY003YVNtd2VWNUEzaFVOZmRIUVJJQUpBRXdJVWw0QmFtMWdGSGJnUEtML3hRd3hDYmxaQmh5TDVmUXAxajROVWpvVHpUVXBhTmxWNHpHM1FtV1A1bkcyVlZ3ZVF5NnlPUHRRb2srcm9WQ1UxY3ErM0dsaGcwRUVieTgvVjM2Si9NNkx4M3k5ZE4xMzMzMGV1QkNiaC9nMTVRaU1Bd1M1R2U3MnNIdkVMSko5Z3BuTk5xYVQ2ZzVsZG93Vy8vNmdDT2l4clRwMS8zOUdKcUsvOER0SDBWdFA2QU8yRlFWaCtxNmF3cmtOd2tqb094Q2xCa0YzU0xDNnNpWWN1YlZ6cTlEZjhOL0MrbkdPRVdkNDdhRThpTTRHTXBHQXZ1eDFqdWVpdFBZMS95ZmNHeTVIc000UGJnVElBYjVlclRvNnlsbEFkMzh4K0dzSGI4cVNJYlI4TmxqRzdPSXRka1M1Q0JtM09ObG1kekQ0NHN2ZnpJRE5kL0d1UmFhNy9QQWh2bGY5czBhSm8xQWkwV0FuRS9Fcy9Xb0dDeG0xa3lZUGdXQ3BhV2lnOWpLMzdaMTBBeHRCQThLWlE2dXlvM3g0Q2tSTnhIaXkrV2xiTmpBVmNabHpaTDJqOVRlTEVvZlViWE4xU3FHK1d0UTVvekZybkhUNVhSS21RZ0JRNHpBTmROcktxUlJJN2RYK3dDSEFIV3A4R1FhVTIvcW51M2REK0tuUlV5TUNmei9tR3dWRnFZZlJrb3pVbGRKWmVESkpsR0tGbmJsTGp2blJWZnQ2cEMwNklURnBkWk9Qb3J2ek80KzdqSGNSVVd4dTJ1QXI0OTNmTDVOT2NyMFQ4SUQwRnZZQWRhMEF0cURJVGFCcE5CZGkxSUd1UXFhT2RBV1ZhV05hbFpZb0IrZHpUSmhma05FeXZBMXBaa2NpcW1sSUIxRFhqYWZoVE1tR245bzdnV1liUlZtcCtkRkZra0VWMFNXeCtwQWF1S0NLV25ZWEtCUGNwVTRPVUVydTJQRHpXMTJ5Z2tYd1BnR2F5R3NmSUtkalQ2MGprRG56Z3l0Wi9YQ0Z6R2tWOHNpT0JpK1pKY2wveW8wckVndWdBUFRUQTRSQjdja3FjTlRabVBTbElKWmtaTGpIb1JRaGxrS3JCTTIxeDBxbS9LaW9xYS9GcTNJbVlXU0NjanFCemV2N2hROW81aWQyRktOd2FsNytNV3pzVlZ1Ym52T2J2dW5tT2t3enJqdmlLZDFtaVNybHl6NEcvNm9ocHp1WkNwVlZoT3ByeXdFSGVWaTNTUWNESkxUNTkrM2ZVR0NaT28zOHNQd3ZPenM2UFJ0ZUVqYkM0Y1VMMjBZNHdkVXBZT2NMM2pIclRMZ2ZYUC9kSTJQZjJHdEJ6b3NRckN6MXJoRmcxa3duUXVodU1Hc0tieGdZVFlMNWJaOUpkV0p0TW16WWZqa2pIeFNyTC92QzlwVjMvVDdjbEdiZnZGc25KMjZpMnY2R2VIZWF2ZmoyRUtHWUdnb0dxQnhPSWlNWXdYaGRTaDVFT2hUU1l5T2NNQVZlZS9seWw5K3JVTVhLVlIxVzU2eHFpMEVaWW96YWVKNUJ2OVpyZVBTMU5ZWWVNa00zbkYya2JZOCtIY3JybnJSOXYrQzc1cDIzbjZmL0M2Q1ZKWlQzeDRmY24zTGErWTI4NmUyMTZ5dGhLcFQwa1Zma0daSFVtNDF4TTR2OWt1VTRLQlUzMm9UVERUZXVDekFqY0hZVURacGt6Y09tVVBVRXMzcitlYkh5TTBOODdUcmkvamRrWmRnUHZhSDJ2N0wvem1KejVqVis3b0VoREdYUTY5WTlnUlYyMndrcmpLV2xvUi9USzdXN1FaRXFDb2N4R1pObHNrMmNYVXcyaGozS0dQQnpTM1FDNG05WXUxL1VHOXJwaGk4b25MYlc2MjR1YkFSYTRDN1ZnUTAzQUZ1TWZWdndLNDhmQzZsRnZYY3ViU1JScURqN0FxaFU1dTk3Z2ZSbkRQSU9CRHBwNm5NNi85RExxVTRTbUoveXlVL0dJOVpXbnhoeGlRL3Q3ZzRQUDJZNy9TSkdEc0RXREZvcGtLeUNIMkVzejU0QXJqSGhPNUJOeFhVbkEySWhzNXVrek5LeUhGNGRaU2xkZ2pyQkFUcnpNc0NNRzJLMmpRYlIzVE5LQm42UTVjSHlHcnJ3SlhMakFqQUdLSDZTUlZIQVJwbkZzMlpXK2M0WWhGTnZKY2JyZ0tWZ0lyYTJua3NvL2djTHJtdGYveWlxdHdEUEIyNEg3L0s5dTB1eWQ3eERRQU1zc21XTE1GcGZWbGNmQjFYZUYrNnFndk5ncE1hOC8zUmVjRXIybHhGVDZqNy9LMXQvUlZBREsyRFlHWW84ZVFyTTZGTzhOQWo4eElWWWlzaXNMQm9DblpZYnNDM0dPZ1ZuemNCYmc3ZXpLUEdiaWRyY0JEODV5YWF5MWlseGlRMlJjV0V5ODNlTnpScjlYcTYzTGQxS1l6ZDMzR2tnSGxQR2pVcytRZXVPVmZNZXgxZFJsbzNxWVh2Tm1vdk9EbyszbWVkdVM5UThiWWg0ZnRtdGRkWWR6alFKY1p0MmNWckIwWFJtaXR0RGg4d25pQUZIQkRmUUJPOWJReHpWa0ViTDJ4K055RVNmLyt1QVc0MUltcTRJT0RJbTZWMkE0ZWJOR2pla0JReTZkTHhKSUV3MmpWUUk4RG9TZmd6Z2pLVml6TisvTzlsclBEcmpEdWNXRExXWVh2WDN4Y3lpcEU4TVR2M0djbUZYdlhsdmRCaHllVVkyV0E0Y2NOUkN5M3VDVDBmemlSZm5rUkJnRTN1Z2U1d2d0V2J5d3h2Wlk5NkU0MWJ2TUlRaDdmeS90dEpDZWNqa1dpZHhFSmNHKzlrZzQ3S255SmNmK21XemtqRzJjZzlqR05xMTJvM1FwUmdMU2JtZHYwUGtNSTFxeDlkUWxqT1lIUTdKbTdQak0wcFlHWUJsNGhSMHNkWGdVdDBTYjZ3MjRENDBwWm8xSTNDNjg4MVhINWJWNWNoUis5RXB3ZEZiWHE0eTdBRmNhbHhzYVpwWkFoQ2l4TmlmMVlESlJjQTZCbUMvanByOHFuelVmYjlrTVVPbkI3Ym5iWjRybThKOE5WU0dscXF1TklVZVVPd1FodWdzL1I0bENwalY0VERJRllDZ2I1NEFIWWRheVRBNjFkQWU0eElFdTNYdnpvZitsWkJRVnVXb2FWUjZEUmh1OThEOUxpaFR1anc4MjVkMHRrZGN6WWZ2bHJzYlM5dnNPQWJwWmdjUldFY1NsYU00MmpxQTVReWNCZEtYWXVUQXk5VVlWU0dNWDdabFBtZ2JTOVBNZUxtWjZsdFFEM3RUL2E5cSs0Q2tjR01BSDNPM1RabUNjcTcxcFE5d0VmbFdPZGV2TmtabWwySUsya1lEbkVMdFZHWkF6Zy9yWHB6RjJmeGJlUWkrRDlCaVh3cWhaWGdLUkgwV1BCVEI0cnExeElyWGl0N0dZaCtUMGtMcTh3eSt1aW5uVEZWVGd5YUIzalRsUmtNNnl1YzVPWkxLUWVRK1dYaWlYODFwT0RXQ0cwOHBERHRJRjdJQ01yRmpjNlFzN2MrVmtMOE5RbmxjeUJXOWtDSnMyU0VsYnVIU2dxaXB5emo2alUxSnBwbTdHK1BTY3p2TGd0VDNydFA3L0N1TWVBN3NLNG4vcGIzOUdtbmNVdDg0RFVkNDhwYU1YV2V3YkYreXpyQk5Pc1RPamE1N1JtejVNR3BvSmROTHFZWmNWWjB0eDA1cTVua0tMd04yWEtxemliRmQ4VVdSUlhWMzZKRXpIbitJeWtxM01QYW9XaFFjOXp1d0xjWTZDV2ZWd0NMcjI4UktDMTRjd012alFYeS9oTVFGaG1kVzVuRmVRSjQwc3Y3SnJBZG1RYlR0LzVqTVY0OTkrU2o1S0JrMWRLK3BrRmhma296THZMRTNMbWVDNTM0ZzVZRmd1cTU3bWQrT3BYdGIzbmZYbVJVdkZHandadUVheUl5TGxGM2tjYUlHSTBUcnM4T2pwR0NwdnZqYWE2V3oxdzdMaXdhcVdoYlo1aGZUMzRrejl1ai8vc2oxSGhsUDZyUUdXeWMrQjJaQmRjRFNkUDM2KzhIU2hZV3JwWEZjUzduZXkrbnJuekdVQzRZZUF1YlJWL3MyWGFOT2REd0xOYkxMdFYvSFlibVBQYW9VZlJhS2U5VDh3S3lJRWxkS3kwSk42dmd6MDBLL3VzVktUQjUxYmw0SGRsMUNhUzRKSGthZ2NiNlczVnhMdTMybkJUU0JDR3FyemN6dGQ1MFBCSjUxdUExcHRMVHdMQnJVdnpxTVRCcjlEMjhVb0oybUpCakdaZlhRVmkzTkFSNXhETFVvY0JsMEJUYkxtUUx0ZDVXanBCUTY5WlZLcklIdFRzblhjYXkzWDFCRHVOVGN5cVMzazRIYWlZbzYwMlVhRzhUUG9uUGliYnZmd0V2aWNYUzR3cVBGT3lMK1hSOWU0NjZEUzhtME15TjU2ZStOcHdmNWxyNVIzSzBqWFpQQnB0enlDQVI0N2tCUXdGc0xONG5HQzFPUW5BOVVFNHhFd3FlNkxGMDNjK2MzR1BPUlBDdlZ5dHA2V1IrZEl6Q01xS2UwM2pSQXB5ekNkSVpjaFFLblRSSURoSlhNUVZkMVlZTjdQME5LSlZBVWVXa2M5cUxRb0x3MW05ekpyR2Z2V09FUkI2T25wSS9EUUtoMWZmVG1PejdZNUZvcS9GNGN1K3BXZExydCtqTDNXUlNBUGtQcjIxeTJFb2toME5sWXhzanZHNXErNEJrQm5zZUtqVGNqeE9BcTc2VXRsRXB4VEo2UEM1N0I1b3Y3SFl3dHJEUWJPYTV4MmxUbXRaMW9hU0NuekYrUU42WC9KcDRnUlorYVlubXJGY1FnYzduL2cxZExnWEt1REFuckxXdXhVbi9ybGkyZ1ZyWEhPVWxDM1FvMWhPWW1GZkZCNWxWMjlrcFg3SVdXeHIrOUJXaUljc05QWXRzcXhma0NySlJzZEtNdkdNU3hXeXcxSTFPV0xmNSt0QXcrd05OU0JTS2V5U0pZaWxXS0ozVFlVaU95S2kyTkhjRWg4TmpoUDFJeTJDUmVlUGduN2I2ZVQwN09wc1dtQXpZVGJvcU03SGdLV1lDUWMrSjg4blVZZDZ5ZHdtRm1MM0o5TDMrcmJHRGpWL3NneHdoWDlQV3d4Z3pRSlZybGFlaUhDL3VUcUNCWVpUdUJPS3N0eHp4b3NMVGhmTmJXUVRiL000bmJuam1menNnbjJzbGZYM200a0pMYlRPSnJZQ0J1VitVU3JvZ3JoN25WK3FqbGlZWEYzcEE4M0lCMm5rUkR0cS9LWUlPd0RaZG5TRXhSdUppMnNXMTdHVmI3YUJaOGkwVk8rczZOUStRUzAxa0FoQ0tOZEJoOTBKb3BFZUF5ekVOUGMxaWRDOVlJRUt6RWo3MFpMWVo4TzNQeEUwWlZ4TzMvRk12amFhYnMra3FRNlQrTUh2QTZzWVNYdXk0MHNVZkhDbFFNc3BJWTRrYlVSVmdUcDN0ampFeEJXb0cxTUFoYkhldUVsTEdrNFBNSDliUG9UeVBhbkhoOGFNSlpLbndvbEl0OWdUZzlOK1V6eGRCdnJpR2RPUlFMZnk0TGNnS0xMcDlyZVNBYkI2V2hzL1hMZVJxQ295QlBBV3E2VFVKR3pwQ1N1bWlzclRkM3gya3FjRER4OVlrV29mKzEzeGpUTW1VRjk3RzQvNTdBRkEySVlNOXdhREUwL3EwLzZCNEVTYzQ4bkJSdEh2ckU1MGRJd0FNd1hBN1FkeHI5UnRDUDFnZ2JTcUY0MjFueEhpL2dVbTBoMnhwUFRhWlA4amdzSXBscFltY3VlcjZEdyszTHNEYTlrRDZ3ZzNiMnhMbmF6ZVJCVGlCRTFLMTJVRzFya29ZL0Z4RTNEWmZNdGgwSmowTjlrTnl4bzdjSndxbEc5ckRGdDF3c0MxMXpGU1pzWUV3WWlHK29FRzRzSDJjTHFxVjZDdW5GRW1JVTU5NG1TWW1QQk1BVkIzN2tYcFUwd1FUYWhqV2c4K3o3UUpoSHJVcDdqUHFqUmoxMG1WUHdmSldjRUNXOXE4VnlmVHVJT3JKUnRZcERoSitWeXl3RnhKNmg3SmJwNk1jZEhocnJSWit1NG1DQkdpcEN3OUt0NGpabWtienpSYlZDU0ZQdW1Xa1BBMjc2VHRXT0FHd2Qxb3hTNHBudVNiSE80QUFCTWVTVVJCVkRHWllDVmJBR0E3TnJIb3V6dU1wVHh0bDd2ek9lMkRsZlFSTU1ZV1R1bFkvUTVrc2l3N1ZIU2RSSHlyamVPZnlnTDV5a0ZYTEFXdWJ0cTVrdVhiSCsrWG1jZjRVNFYwcmtKWTBVaytST0hUc05tMnNmTTF5NHZic25zUkN5b3lLTnlxaXVqU3ltS0Q2Nk13V2VJZmRBM0U5RlQrVjdRV0ZCWDNLOEhtNXVBT0p6WUxYZGdJemtmTHBsdjYzQytPQ3d1OEVyaW1WSUwyOHJ5S2FBMUd3RWlGVXVZS2JHQjQ4YWVkNWVzS3VSTnFZODI2YXBEblNjenN1ck9PaEJXWmh1bjBIYzlhL2liVXc2ckc1cE5wRWdNNzlyVTlRbUxlZ1pWR3RSSGJzY3JReENqckRGMkRWQ2l2QmxSdjhSUGtGQkloakpmbG8rWGQ1SkJ3RDAzb2d6eXZnQ1F6RUN1UFQwT0tRZTFnaTd0TmJGeTZiSVBaR3cvY3ZEaWdjMlZ6V3BJV1kwd0lUNGttdUFhOWgyVHRFQ1NFTzhoSjY0RUZQcUMxRitxWm15UEFGYi9VSDNaWElCNHpIcUFCVU5JNFBwdldkM3JGS2ErRUZMNlRqMkpvcWFzakZwWDM0bTU0aDFnSXRwd0poZC9NYlZ4ZnNWUHhIWm9ieHQrbEhDMTkzL3ZId09YeEZKRzNqbFdGd0lyaWxsUFhmVzVrUnNqRnJnUnhmZ3c2SFdXUW1JRHI1b2JrU2pQWEVkMVhib3NjZmIrd0xyanF3S1hlRG81RUNtYmEweXFjN0ttMUN5SEFHRVRlanRnUWREVm8xV1NWOStVdlE0UU01dGVacGMzUmVXOTZiWEZoOEx2aVRXcnZuR0tKd1hPZDZUdFp4VVVkTDdpQWdrb3p2Wk1tZDRKWUhZMUhMcXBmd3hYam1NRWJqOHJLUUZNK0M5TE5BZzBJWmxCaW1BTkpHdFUwVGFkUFBvc3I1NHA3QjRnSHI0SnR4ZEt4d204cWdvbGNBbGt4QS9xazRuZU96aHB6ejFXQVo5TWYrN2p5WEhBMWhnZTBDVGN5YzlnMmJVaXFyQzB1NlAxeWZkOENHQll4Tm9DUEFZdldoNXJWc1FIUEZMNTNWU2hGd0xCT2xaWnNwQmp4dWRFbHFRZ3lMMEtKK05kZVhqT2RPdm1zcGZ0VklCVzVpVCtuQlFFMmNjRjdNU1lhQ1cvMW5XZCtLUkVtZy9NU1lmazNBMVlFdnBFdEVlSlFhYTltdHd0Znh1QVhQd3JyMEM5Y1h1SzhrR2VWcDNVbWl5eUJjM3VjUWtTWDBJQWdWdEs3Rm9HTjNReDZTd2pGLzlFOW9CN21zY24zaFR0WkVGZmFvbFc4cTNrME42U1FCU1o1Zk12Q3lPbVROM1JlY05ZMm1CNmg5OTV6ZGl6c3lLYnlmUVl3MGFMK0JBQUxUQUlEbEM1Q0RuS2NxWEU1dm5UMmJsMGZVRDBIV1dYMEJreC9qU2hLaEtFRlNmWGlRalJyUGVwR1lmbkZIMFNlWENZN0R6eDdPYlpPWStRSXpTYlprWVp6U3pUQTh1NEh6VDF0MGg0V3pEZ1FWUllTNTF6YkNhUkE1Wld1S2FWTVhhbWRwMU1uYi9EWDlHWmM1N2pQR2xOYmdVYnRIcFFyWXVYa09BSHpoOVhGQlhNYnZEa0lBbEhXV3RxTUorQkVRMUlwVUNFNGtRdTNMVHRWd1VmaVNJUDlzakNKL2FrbFE1ZVRxV2tmM0NKbGErYkF2R2lCM0RNODhPVDVRMWR0dzcyOTY4T0ZDWFM3dEcrQ2RZV2RTYjVhY2VUK0NnejA0aEF6MGZjQVhFVlc5SVhNYi9GcG5DSkNENkNuSnVOcGU4U01YYkVUY0hGQTBhSGZJa2h5WnRhU0tDcUREU3RDMkI5SFBPb3ppbXlRYUFtUU5MRUZXSkNwKzkrMGt4bTNXdmU3NXNJMEZsbVNZZTNCSnRCSzkwcS9OckdvRFZBSzQ2dW9IMGtCNXRLVEZBQlNoRm9HN0RTL21Xa2pjT2t6TUc1Y1hwWHBwdSt0d1pYU3Z5QzhZaE5sZjdkQXo0QlFnNW8yWjcrS3gydzVhK29GczlpU3hGaDkxeGJWcXBwbSt6SDQ3eWtQdXFSaDlQV2I0OW9ENmxjeE9kSm1yenVnKzNVTXRtckJrOWNuTHVUamRZRlQwMEZwREdUb2JSNXNwaURlSUZEQXM3bG5vKzNkUG9oRDBiZ1ZVQXJVZ3FKMmhYS0FZc2xRTFhLcDlQbDZhQ0JpVEJGT1krcEt3eTNMazA1MUg3ZDh2NWNLMENlK0UzQUhPY2xjWXVoV3haQ0psSUJNU0U3enRpb29ZVGFMcUEwbTNnS3RiSUtDR1hYTHNEUlR3UXB3L0Uxdi9NRi90ZnRCbXNxTW9iaUtsc1RkQzh3WExWQnRRcm1Qemw2amlVK3JWWVZMSTVhU3pyeW5CUUpKMDRIcnBSVjBWaUtJanczRjdvTXFMeUVsYTE5S0dTb2l0VEZQcDA1K0Roc0RMM2dkajR1dWcxRDdMUGhKaXU2Qk1LYTI3dHdEbTczcVB0Szc1TVR6VGVyQ3NQYjd1VUtnNVdEQ3hpckZyS1h2Vi9YVnB4am9sS0RSd29lelFNUlNsU2tjdnN5Ykw2N1BMa0NmR1N3TFRDTzVMNFVCZ3R5OGFZWmR4M1BCUjJIRnN6S1liUXZaZUJjQm56dndhVVBtWVlDVjBvcE9wMTd6T1VtV09tQm1iRXVYU1djUU5INFp6L3R1Y2tnbzNPZm8yNWsvWkNNTEFQTk1aNkJVWnpLczFEZlkzSzRjME9ZcXQrS2s4bXZMMEdxQUxqaDNwU29BOTlZbTJBalBwQjYwQy9EQmJDZlp3THgwQ291VldoVkwrN0dSR2dLNzYrS1VienY2ODlhVjRwbm9hakJQNHlaSHZEY1RuSG9mOXRQU0p3OWNHSVNtb1NsZEE1Yk5XSFlrT0VjR0swbjBmci8zWjZYSnVnSUxCaUV1d0FaR0tVdzRiWGtCMCs5SkNzMit1aTZLRnVvZlQ4Nm9udGF4MGZLQnFyek01SFk1ODhEbEdjRGNLZ1N6TmltTmFMTG5aaEdVL2UrY0J4V0ZvWHZkQVlkdUtoM2d3ekd2U3F2ZWRVa3VDTGdHNEFid1l5akdxV3dCTEo1NHk2cVdqdTVTNExKNW9JdDFVeHliQlp4OUJVeEVjd3c2T0ZoSWI5dFdGYkJCeFBZVGszWHFKNVBoSnJXREF1NGVzUUtOaml5SkVIYk1ZRGdtR3dSNW5FRllzSDBvMFFJQWprTUo2cEMzVHZwc1AxMFpkQ3AvQ3Nka2ZsMnVWVWM4Y0krSTRYek9YQUdIbEYyN0VUNm1XUjRXYXc4S0MrVEdaZk9BWTVCdVowc2d2K2g5RUltRlowbHdLNHlySmw0Q0R0My9qNmppcU5sbHV3ZktzNVo2QXJZb3poL1k0RE91RmN3d1lCeDkrTW1oS2ZWczRZRG0yQkxIVGhQZUdTRXlyZXptRUoyRXVnMzJ0cGdRTnRUVEt2Q3J3SGJ6MkRybWVXd2VNTjYxODRvRnE3dU9UVVVRY1dPanljNGtHM3ozZWltWlF6eFBlS3JnQXd0aStrYit1c2l6TXk0V1pJaFh1c1VieURYaWROTzd5YmZrRHRML1lPaGFJUVRNbDVtRnBUekliTGhSbWhhYk5hRURKUEkvTXEzbVpIdjNSa2wrMFhhbkZPSnkrcXpNVWtBdlQ3SExCd0dLVHhQbHcrZUdBYW9IRUpFc0g3aWlyaHE2RDRIVlFBZzBKZ1dGdHVTVzFUdGkvTG5JdGJzMUNzUjhSc1hOUDYvR1dwZlVYWE1XU1V4SS8vSlRyL2xjcW9LVXpvOU9sQTRzaHZEU24zakkyZ0Z1MDB5RXBWVnl2Uzl1a1BPZ3R2WWNZQlZQbW1aVGVndmdISjYxZ0N5bXVveTRobFZDUG1lWXVkTmxMUWoybXQxSXN0bTBjd0h1OTNvaHhYL0I2cWxBT1dsQVRCVGNpcHp4d1hRa1BnY09NZUdLV0RsdGg5MktNSTlpV0tqYnZLQWtPNGxKako1OUFsbDQwTExZQ2tLUjZ3eWZwbnpUcDE1ejQ0VnBudnRaNmxUOEhSaVBPaDIrTEV5dGdEWUFIRUhzT3V4b3I5SlNCQi83Mm41V29ZVnhBR2hLRlRNY29CejF4Qmk3eXNLRU5qWmlza0dOY2VwM3VEK1JSVkJjOTF5YUNwa1FJUnh2UlRZenJjNUY2cHVSZ3crZ0hNTkxvVTMybzVISnhTMWpUckJISldMaHUrUjd6cDRNck9NMHQ0dlRxZHMvOTAvbjFwNUJya0hBWjIrdUFvVmRsN1JuQlpCMFYvYUgxSEhSZStQQUdMaCtkb3ErOVF0Y1lOWDd0MVloQnFBQUNpZFJqQXFjelIwQ2dmVSsrb2tFWnJTdVo5REtFbkFhbnBlOUxRakpOSmVuQ28xQWk4R2swUE9vbUI5OTR1Q1NnQk5FYWRKeThjcnNFcmhDbERFb2lkR0NiNXBCVHE5SDhoTFROUDNwOUtuYlAvYy90Ylp6Y3lrME5XRkcwU1hwSlZPWU5TcXV6ZVB5NldhMmdQY0FxREw1SmNDMEJNbGhlRWk2c05UNmo5eUE2NnVUNnR4M0xxUi9ZYVdRR01wUFIxVE93S0FPMERFUXExYU02dnV6dnc2QVU3Y3AzenZlcWxNUmhnME5TWW9seUl2d01pbUdFMWttVnNzUUw4bkwwOENHNWt2Yk0wSENjL3ZnZE9vMU43NWpucWVUYm5xS2pFQjBXK2o2RlJQUENDOVpkc2lDa1MzTWRDUndtd1laR09FaUxKaXBGU1AxbmNoWkVvbmlOL29NaWpYbG1CcVQ3ckM5MmoyNGo4WHNQQWRkRGw4b0YvMGhLdzhCTDFySHl2emFkM3AxK1hiUDZ0Uk1BN3d6OGZqWXlwTEJ2S2oveTFhUUJMeWVqbE9nT29iMHVKaGJ1My82aTFmZitPcWRhWHJBWkZ4SGhZa3hTL0NCb09EQjIyMjhkT1pwbkVjbFpRbXo1aWVvUEFKVllGUGxWNEV5ZXhGNFdRa0Z6TlhIaGlhMGNCRXF3VHY2Y1ZWemJJQlFCc1plZkJ0WUMwbGhvV2JFZXoyUUdUVDFMb3U0Rk1EamN4Z2xOMjkxUlZPZVVTOHRiSXBqT0VlZThzR09hWWt1cDkxWFQ2ZnYvTHd2UHJ6VWZxKzF0cHVqYzVvZ1QvZkI5QUR6eU40M2NRT1liVTFtQlBZc2oxcHdnVWtybG9rQUd2bHVEblRKQjFaeVc1N284dGc0ZEVuUnNML2QvVXNjU2cwNmI4bllTRzNPY1NjcjByOWd0dlFzcmM4ZEtqUHBwZlhQN3E4TzZzZ3M3ZXM0SEFDNVd3SlYrMDJVVGZQMEl3WlY3MWFQaThxTExpckVqb0dEYVc3UG4rYTduM2ZWcVRNWC8zMXI3WVVlb1ZsajNiSmVSZm1hZG9JS24yZ3UzUURpRXE0RVVvVnY2U2ViVzRHdE5uYitRVmhOSERPUjY4cFNJN2UyWVpRdnBna0pCM1d3OVNtVC9qSit4MkpTdnlLbU03NzdiY1ZNYzN1V2I0L0FCWmNFOHJsT09lVWRZajAyR1dkazZGSG9yNC9JWTFPd2h5NENXaW9lVENqMWREaEQvUFNOcDlNajU4OWUvTXJleXFuYlArOGIyeno5L056YUNZaktWWU05MWxhQUlIQkttWVBBMHFoQnJtTnlIUUxYUFcvQUt2YjZWZC9Ya0RTSFNZcTBuK3NQdkY5bDNhUTlZdktyUDRIRnpMdlRWNks4K3ZoVEIrekNtamx0V0V1M0pXWFhOTUo0MFFWQjZ5MHJBVDNLb0NJVUdrQ3Nyc3RiaVlwN1dURzRka1JWVW1XSGswbUxLeGZuZWVmYmJuanZ3NzlBNnZucTUxeDl1czIvTmJmMmZORXlsalZrcXJZMGhUUll4M3JGS2QzZUZHb0hCK2NlckpnWjlUWHBHZy9zZ1VuVzV2U1BEZjRYc3lXeWowNnM3cEVlZ0JhZVVSS0E5Rm9tTVNBZTg3UUZvOE1lTnVxUnhDSjlEcmhPMkxzV1kvZEEra2ZTb0tKd0ExRUoyc0h4czVYUzUvdGp6VUppMnB4NStFamJ2ZWJtRzM3eEZ4L1gxaDY3L1Rrdm4rYjVYYTJ6cnRHNUFua05QUDQzQTIySFVRVjRZSlloYUZjR0wvRFVFcm5lbmp5Tm5yK1NvdVBibDNmOFVkNUY1bHcvOEhRNXdRMzJvU1hBZVZOZE0yMDEvbXBpQXdOakhuUThINE1BYW1rL1BNT1Vxb3NrS1paVWFxOEZxM3dUeWJRTFVrb0l6Q2lsWFNuVndYdHhyT0JHMFhSY09EaG9yN2p4VjM3MTU5MlY4MjF0OTlTMXovNnAxcVpYNnNRcWdndlRiVXlSRXVPZTZ1WGV5bFJJenJKZ1BHRTVwZ3NURE5NcUxPTWkxd1h6VmdkaVNpMUZ3VXhhWEtBSkx5WTFjT01RRkdvSzBKcjVCbXNUbk0wdm44cnVXQnFua2MyOTM5NEUxaTNNSXh5SlpPUHpxYjNRZVJxQ1VzUVR6MjZJREhJRjJycEZuMXQ3enczWFB2MlYwME1QSFNTSVAzYkhzNTg3WDVwK2FXcnRpN1poV25LaTdFVnQzaVJWZWRMcXlLSnllM3NBaFY4TjY3TGJhanRQRFFndTh1cXpuUEs5eXVaaWRhUXlXTGFpYkFwbWhLMmoxV0p4ZXcxd0xLaktXV3ltcEl3UEU2TTZrR0RKVldKMDNMWlYzUVhpVUxmSFJJeWc5WUt2VTZPUXZ4ZHB1YXlGdGVIN1I1Uk9GaW1VNC9yMForamozTnBIZGc3M3Z1Rlo3M3ZmSHlKSnViNysrYXR2dkhtLzdiNXZidFAxV2R1aStSYW8ydXFQbUdudmp5VWRZYzB0RXQvSnRTRHpBM3VmckNCSW8yWVlUakV4TUVDeVkxc1VueFBiMlhoMVBJT3lRY1c3N2hnd2ZsV0NsMDJmVHVKUnVUaFBiVWxUQStIWVBXRG4zazRnWnlXbzd1VldTTkRtZFdrL2RDOVpNRE04WnpMWFVUbkVUdVBnVEhsMUZpczNGQzJJc3A5aTZwTnQydm5hRzM3NTRkL09MUWQrZSt6MjUzMVptdy9lMytaRzRPMy9TdERtMDJnNGNnZmdEclNwbkxBODI5RXZnM3pra0NteXhscVFtWlp4YXhPUFovdHEwTEFDSEsva3hlTENTcUFvU3lyeU5tOThEQjhJUnhQQTQwTExoc0RMTzZETEE1V1RyMXZtYWIzNVpOQkNOeUl1QnBaRXJBamJpanBWcVJxVXJOa245L2IydnVZWi8vYTl2eHNnbWxDaHZ6LzJxcy83OHJudHZjdmNCa2R2Q3RoMTl3REJ6Z1ZGZlFJTEU1NVh4THgvYXBPMk52alNwKzF5NFUyTncxeXJDdDdTWFk0cGtSVjhJWTlFOWp4SEJFUGNhcU15MG1mNDhUdldHeTJKRmtxalh5VXJzd0IyR1RDOEprRDJVN2dWUC9LWml6bFVGMEFCd2M5d1NvVkZSVU5MUnhMUEs2K2hqRFhlUDArL1A4Mkh0ei9yZmIvMlNBVHR3SDdiWlk5OXg3T2YyNmFkdjkrbTZTV3R0YXZBZEt5ZSsxV3lkSi80NEcvSmhldEZPcHdsR0hXWDJ3eWdRTW1yUHp4Z0JTejRzZTNqN0x2MzVyZndhMkZpRXhBYzZNSHYwenFoYmRKeGVmdzBuRml6QzhSZ0dsRUdtRW1KcVVFdnV1NHNCNU0vdE1BZVlzcTJ2QnBwbVl2S3lpazJMclI1Zm1qbllPZHZmL2JERDMrOEF1MUc0UFpSM0hiYjdtUFgvdmFMMjl6ZVBzM1Q1N2ZXOXQwODlONVZnbDlXbDNDUHpNcEJJZ01tNnM5aDZzcmJ4emNEU3BzdHE3d1U4UDB5WXA2d3ZDMWoyd0E4R2liNmZDQmF6NkNKeVVJOUxmOGVsWkhBQkRsYUFtSlNSSmxtTzlHY3RBNlVSWkdBNEhIUG96NG82SXMwWU1xOFNLTzJuTThkSnFhVnVESzVtM3JmOHNnTDh6ei9RV3Z6ajl4dzNmWC9ScklIUndhdWt1SmROenpwOU9QWGZPM2hUbnZyM05xWFRxM3Rpc1lISi82SitiU09uaXhBa0F4NHJSU3FLRGpSQ2dwR0l1ZHFCbTZKRGt3eUZnUFFPbkFrcHZCQkkxcVFrY1F4T0ZtckUxWmxHYmdWNWIxbGxWZElWNWF4UlhZTjJNbzQwcTZBTnpoT0taZE9DbTh6RnhsWkxiVUhqeHhNODkrYnI3MysxMjU4NktHelE5SEJEOVdzcnQ3MzhWYy81K3Fuekh0L1pXZmV1V2xxaDEvUjV2YlhXbXMzdG1tNmZwN24vVHFJcTRUbEM1dEx2OWNJR3dSYnV3YUdRejZtcWZTNUFnZzRBNEFMTHFaSHpvcVUxV3F3TVRGSDU1NE5RdzJ2WXloWW9jS1l3QnRFQlZCdDRWeHRNVnVwb3M5Vm5mREE4SUw4YkNqai9pRm9Pc3Z5VFFiOFRyc1hXNXYrb3JYMmlkYmFoNmEyOHgrbmFmcmdNdzkzUHpxOTk3M250d0dzWFBOL0FKdk9CWFhUMXF1VEFBQUFBRWxGVGtTdVFtQ0MiLCJjb250YWN0X2luZm8iOnsibmFtZSI6IiIsInVybCI6IiJ9LCJmb2xkZXJfbW91bnQiOnsiZm9sZGVyX21vdW50IjpmYWxzZSwic291cmNlX2ZvbGRlciI6IiIsImRlc3RpbmF0aW9uX2ZvbGRlciI6IiJ9LCJhdXRoZW50aWNhdGlvbiI6eyJ0eXBlIjoiIiwicmVxdWlyZWQiOnRydWUsInBhcmFtZXRlcnMiOlt7ImRlc2NyaXB0aW9uIjoiIiwiaWQiOiIiLCJuYW1lIjoiYXBpa2V5IiwiZXhhbXBsZSI6IioqKioqKiIsIm11bHRpbGluZSI6ZmFsc2UsInJlcXVpcmVkIjpmYWxzZSwiaW4iOiIiLCJzY2hlbWEiOnsidHlwZSI6ImJlYXJlciJ9LCJzY2hlbWUiOiJiZWFyZXIifSx7ImRlc2NyaXB0aW9uIjoiVGhlIFVSTCBvZiB0aGUgYXBwIiwiaWQiOiIiLCJuYW1lIjoidXJsIiwiZXhhbXBsZSI6Imh0dHBzOi8vYXBpLXVybCIsInZhbHVlIjoiaHR0cHM6Ly9hcGktdXJsIiwibXVsdGlsaW5lIjpmYWxzZSwicmVxdWlyZWQiOnRydWUsImluIjoiIiwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2NoZW1lIjoiIn1dLCJyZWRpcmVjdF91cmkiOiIiLCJ0b2tlbl91cmkiOiIiLCJyZWZyZXNoX3VyaSI6IiIsInNjb3BlIjpudWxsLCJjbGllbnRfaWQiOiIiLCJjbGllbnRfc2VjcmV0IjoiIiwiZ3JhbnRfdHlwZSI6IiJ9LCJhY3Rpb25zIjpbeyJkZXNjcmlwdGlvbiI6IlxuXG4vYXBpL3YxL3VzZXJzL3t1c2VyaWR9IiwiaWQiOiIiLCJuYW1lIjoiZGVsZXRlX2RlYWN0aXZhdGVfb3JfYWN0aXZhdGVfYV91c2VyIiwiYXBwX2lkIjoiIiwibGFiZWwiOiJEZWFjdGl2YXRlIG9yIEFjdGl2YXRlIGEgdXNlciIsIm5vZGVfdHlwZSI6ImFjdGlvbiIsImVudmlyb25tZW50IjoiU2h1ZmZsZSIsInNoYXJpbmciOmZhbHNlLCJwcml2YXRlX2lkIjoiIiwicHVibGljX2lkIjoiIiwidGFncyI6bnVsbCwibGFyZ2VfaW1hZ2UiOiIiLCJhdXRoZW50aWNhdGlvbiI6bnVsbCwidGVzdGVkIjpmYWxzZSwicGFyYW1ldGVycyI6W3siZGVzY3JpcHRpb24iOiJUaGUgYXBpa2V5IHRvIHVzZSIsImlkIjoiIiwibmFtZSI6ImFwaWtleSIsImV4YW1wbGUiOiJUaGUgQVBJIGtleSB0byB1c2UuIFNwYWNlID0gc2tpcCIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOnRydWUsImNvbmZpZ3VyYXRpb24iOnRydWUsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiVGhlIFVSTCBvZiB0aGUgQVBJIiwiaWQiOiIiLCJuYW1lIjoidXJsIiwiZXhhbXBsZSI6Imh0dHBzOi8vYXBpLXVybCIsInZhbHVlIjoiaHR0cHM6Ly9hcGktdXJsIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOnRydWUsImNvbmZpZ3VyYXRpb24iOnRydWUsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiR2VuZXJhdGVkIGJ5IHNodWZmbGVyLmlvIE9wZW5BUEkiLCJpZCI6IiIsIm5hbWUiOiJ1c2VyaWQiLCJleGFtcGxlIjoiIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6dHJ1ZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQWRkIG9yIGVkaXQgaGVhZGVycyIsImlkIjoiIiwibmFtZSI6ImhlYWRlcnMiLCJleGFtcGxlIjoiQ29udGVudC1UeXBlPWFwcGxpY2F0aW9uL2pzb25cbkFjY2VwdD1hcHBsaWNhdGlvbi9qc29uXHJcbiIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjp0cnVlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkFkZCBvciBlZGl0IHF1ZXJpZXMiLCJpZCI6IiIsIm5hbWUiOiJxdWVyaWVzIiwiZXhhbXBsZSI6InZpZXc9YmFzaWNcdTAwMjZyZWRpcmVjdD10ZXN0IiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOnRydWUsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hlY2sgaWYgeW91IHdhbnQgdG8gdmVyaWZ5IHJlcXVlc3QiLCJpZCI6IiIsIm5hbWUiOiJzc2xfdmVyaWZ5IiwiZXhhbXBsZSI6IlRydWUiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6WyJGYWxzZSIsIlRydWUiXSwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hvb3NlIGlmIHdlIHNob3VsZCB3cml0ZSB0aGUgcmVzdWx0IHN0cmFpZ2h0IHRvIGEgZmlsZSBvciBub3QiLCJpZCI6IiIsIm5hbWUiOiJ0b19maWxlIiwiZXhhbXBsZSI6IkZhbHNlIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOlsiRmFsc2UiLCJUcnVlIl0sImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX1dLCJleGVjdXRpb25fdmFyaWFibGUiOnsiZGVzY3JpcHRpb24iOiIiLCJpZCI6IiIsIm5hbWUiOiIiLCJ2YWx1ZSI6IiJ9LCJyZXR1cm5zIjp7ImRlc2NyaXB0aW9uIjoiIiwiZXhhbXBsZSI6IiIsImlkIjoiIiwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifX0sImF1dGhlbnRpY2F0aW9uX2lkIjoiIiwiZXhhbXBsZSI6IiIsImF1dGhfbm90X3JlcXVpcmVkIjpmYWxzZSwic291cmNlX3dvcmtmbG93IjoiIiwicnVuX21hZ2ljX291dHB1dCI6ZmFsc2UsInJ1bl9tYWdpY19pbnB1dCI6ZmFsc2UsImV4ZWN1dGlvbl9kZWxheSI6MCwicmVxdWlyZWRfYm9keV9maWVsZHMiOm51bGwsImNhdGVnb3J5X2xhYmVsIjpudWxsLCJleGFtcGxlX3Jlc3BvbnNlIjoiIn0seyJkZXNjcmlwdGlvbiI6IlxuXG4vYXBpL3YxL3dvcmtmbG93cy97d29ya2Zsb3dfaWR9L2V4ZWN1dGlvbnMiLCJpZCI6IiIsIm5hbWUiOiJnZXRfbGlzdF9leGVjdXRpb25zX2Zvcl9hX3dvcmtmbG93IiwiYXBwX2lkIjoiIiwibGFiZWwiOiJMaXN0IGV4ZWN1dGlvbnMgZm9yIGEgV29ya2Zsb3ciLCJub2RlX3R5cGUiOiJhY3Rpb24iLCJlbnZpcm9ubWVudCI6IlNodWZmbGUiLCJzaGFyaW5nIjpmYWxzZSwicHJpdmF0ZV9pZCI6IiIsInB1YmxpY19pZCI6IiIsInRhZ3MiOm51bGwsImxhcmdlX2ltYWdlIjoiIiwiYXV0aGVudGljYXRpb24iOm51bGwsInRlc3RlZCI6ZmFsc2UsInBhcmFtZXRlcnMiOlt7ImRlc2NyaXB0aW9uIjoiVGhlIGFwaWtleSB0byB1c2UiLCJpZCI6IiIsIm5hbWUiOiJhcGlrZXkiLCJleGFtcGxlIjoiVGhlIEFQSSBrZXkgdG8gdXNlLiBTcGFjZSA9IHNraXAiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjp0cnVlLCJjb25maWd1cmF0aW9uIjp0cnVlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IlRoZSBVUkwgb2YgdGhlIEFQSSIsImlkIjoiIiwibmFtZSI6InVybCIsImV4YW1wbGUiOiJodHRwczovL2FwaS11cmwiLCJ2YWx1ZSI6Imh0dHBzOi8vYXBpLXVybCIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjp0cnVlLCJjb25maWd1cmF0aW9uIjp0cnVlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkdlbmVyYXRlZCBieSBzaHVmZmxlci5pbyBPcGVuQVBJIiwiaWQiOiIiLCJuYW1lIjoid29ya2Zsb3dfaWQiLCJleGFtcGxlIjoiIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6dHJ1ZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQWRkIG9yIGVkaXQgaGVhZGVycyIsImlkIjoiIiwibmFtZSI6ImhlYWRlcnMiLCJleGFtcGxlIjoiQ29udGVudC1UeXBlPWFwcGxpY2F0aW9uL2pzb25cbkFjY2VwdD1hcHBsaWNhdGlvbi9qc29uXHJcbiIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjp0cnVlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkFkZCBvciBlZGl0IHF1ZXJpZXMiLCJpZCI6IiIsIm5hbWUiOiJxdWVyaWVzIiwiZXhhbXBsZSI6InZpZXc9YmFzaWNcdTAwMjZyZWRpcmVjdD10ZXN0IiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOnRydWUsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hlY2sgaWYgeW91IHdhbnQgdG8gdmVyaWZ5IHJlcXVlc3QiLCJpZCI6IiIsIm5hbWUiOiJzc2xfdmVyaWZ5IiwiZXhhbXBsZSI6IlRydWUiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6WyJGYWxzZSIsIlRydWUiXSwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hvb3NlIGlmIHdlIHNob3VsZCB3cml0ZSB0aGUgcmVzdWx0IHN0cmFpZ2h0IHRvIGEgZmlsZSBvciBub3QiLCJpZCI6IiIsIm5hbWUiOiJ0b19maWxlIiwiZXhhbXBsZSI6IkZhbHNlIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOlsiRmFsc2UiLCJUcnVlIl0sImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX1dLCJleGVjdXRpb25fdmFyaWFibGUiOnsiZGVzY3JpcHRpb24iOiIiLCJpZCI6IiIsIm5hbWUiOiIiLCJ2YWx1ZSI6IiJ9LCJyZXR1cm5zIjp7ImRlc2NyaXB0aW9uIjoiIiwiZXhhbXBsZSI6IiIsImlkIjoiIiwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifX0sImF1dGhlbnRpY2F0aW9uX2lkIjoiIiwiZXhhbXBsZSI6IiIsImF1dGhfbm90X3JlcXVpcmVkIjpmYWxzZSwic291cmNlX3dvcmtmbG93IjoiIiwicnVuX21hZ2ljX291dHB1dCI6ZmFsc2UsInJ1bl9tYWdpY19pbnB1dCI6ZmFsc2UsImV4ZWN1dGlvbl9kZWxheSI6MCwicmVxdWlyZWRfYm9keV9maWVsZHMiOm51bGwsImNhdGVnb3J5X2xhYmVsIjpudWxsLCJleGFtcGxlX3Jlc3BvbnNlIjoiIn0seyJkZXNjcmlwdGlvbiI6IlxuXG4vYXBpL3YxL3dvcmtmbG93cy97d29ya2Zsb3dfaWR9L2V4ZWN1dGlvbnMve2V4ZWN1dGlvbl9pZH0vYWJvcnQiLCJpZCI6IiIsIm5hbWUiOiJnZXRfYWJvcnRfd29ya2Zsb3dfZXhlY3V0aW9uIiwiYXBwX2lkIjoiIiwibGFiZWwiOiJBYm9ydCBXb3JrZmxvdyBFeGVjdXRpb24iLCJub2RlX3R5cGUiOiJhY3Rpb24iLCJlbnZpcm9ubWVudCI6IlNodWZmbGUiLCJzaGFyaW5nIjpmYWxzZSwicHJpdmF0ZV9pZCI6IiIsInB1YmxpY19pZCI6IiIsInRhZ3MiOm51bGwsImxhcmdlX2ltYWdlIjoiIiwiYXV0aGVudGljYXRpb24iOm51bGwsInRlc3RlZCI6ZmFsc2UsInBhcmFtZXRlcnMiOlt7ImRlc2NyaXB0aW9uIjoiVGhlIGFwaWtleSB0byB1c2UiLCJpZCI6IiIsIm5hbWUiOiJhcGlrZXkiLCJleGFtcGxlIjoiVGhlIEFQSSBrZXkgdG8gdXNlLiBTcGFjZSA9IHNraXAiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjp0cnVlLCJjb25maWd1cmF0aW9uIjp0cnVlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IlRoZSBVUkwgb2YgdGhlIEFQSSIsImlkIjoiIiwibmFtZSI6InVybCIsImV4YW1wbGUiOiJodHRwczovL2FwaS11cmwiLCJ2YWx1ZSI6Imh0dHBzOi8vYXBpLXVybCIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjp0cnVlLCJjb25maWd1cmF0aW9uIjp0cnVlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkdlbmVyYXRlZCBieSBzaHVmZmxlci5pbyBPcGVuQVBJIiwiaWQiOiIiLCJuYW1lIjoid29ya2Zsb3dfaWQiLCJleGFtcGxlIjoiIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6dHJ1ZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiR2VuZXJhdGVkIGJ5IHNodWZmbGVyLmlvIE9wZW5BUEkiLCJpZCI6IiIsIm5hbWUiOiJleGVjdXRpb25faWQiLCJleGFtcGxlIjoiIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6dHJ1ZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQWRkIG9yIGVkaXQgaGVhZGVycyIsImlkIjoiIiwibmFtZSI6ImhlYWRlcnMiLCJleGFtcGxlIjoiQ29udGVudC1UeXBlPWFwcGxpY2F0aW9uL2pzb25cbkFjY2VwdD1hcHBsaWNhdGlvbi9qc29uXHJcbiIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjp0cnVlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkFkZCBvciBlZGl0IHF1ZXJpZXMiLCJpZCI6IiIsIm5hbWUiOiJxdWVyaWVzIiwiZXhhbXBsZSI6InZpZXc9YmFzaWNcdTAwMjZyZWRpcmVjdD10ZXN0IiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOnRydWUsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hlY2sgaWYgeW91IHdhbnQgdG8gdmVyaWZ5IHJlcXVlc3QiLCJpZCI6IiIsIm5hbWUiOiJzc2xfdmVyaWZ5IiwiZXhhbXBsZSI6IlRydWUiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6WyJGYWxzZSIsIlRydWUiXSwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hvb3NlIGlmIHdlIHNob3VsZCB3cml0ZSB0aGUgcmVzdWx0IHN0cmFpZ2h0IHRvIGEgZmlsZSBvciBub3QiLCJpZCI6IiIsIm5hbWUiOiJ0b19maWxlIiwiZXhhbXBsZSI6IkZhbHNlIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOlsiRmFsc2UiLCJUcnVlIl0sImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX1dLCJleGVjdXRpb25fdmFyaWFibGUiOnsiZGVzY3JpcHRpb24iOiIiLCJpZCI6IiIsIm5hbWUiOiIiLCJ2YWx1ZSI6IiJ9LCJyZXR1cm5zIjp7ImRlc2NyaXB0aW9uIjoiIiwiZXhhbXBsZSI6IiIsImlkIjoiIiwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifX0sImF1dGhlbnRpY2F0aW9uX2lkIjoiIiwiZXhhbXBsZSI6IiIsImF1dGhfbm90X3JlcXVpcmVkIjpmYWxzZSwic291cmNlX3dvcmtmbG93IjoiIiwicnVuX21hZ2ljX291dHB1dCI6ZmFsc2UsInJ1bl9tYWdpY19pbnB1dCI6ZmFsc2UsImV4ZWN1dGlvbl9kZWxheSI6MCwicmVxdWlyZWRfYm9keV9maWVsZHMiOm51bGwsImNhdGVnb3J5X2xhYmVsIjpudWxsLCJleGFtcGxlX3Jlc3BvbnNlIjoiIn0seyJkZXNjcmlwdGlvbiI6IlxuXG4vYXBpL3YxL3VzZXJzIiwiaWQiOiIiLCJuYW1lIjoiZ2V0X3VzZXJzIiwiYXBwX2lkIjoiIiwibGFiZWwiOiJHZXQgdXNlcnMiLCJub2RlX3R5cGUiOiJhY3Rpb24iLCJlbnZpcm9ubWVudCI6IlNodWZmbGUiLCJzaGFyaW5nIjpmYWxzZSwicHJpdmF0ZV9pZCI6IiIsInB1YmxpY19pZCI6IiIsInRhZ3MiOm51bGwsImxhcmdlX2ltYWdlIjoiIiwiYXV0aGVudGljYXRpb24iOm51bGwsInRlc3RlZCI6ZmFsc2UsInBhcmFtZXRlcnMiOlt7ImRlc2NyaXB0aW9uIjoiVGhlIGFwaWtleSB0byB1c2UiLCJpZCI6IiIsIm5hbWUiOiJhcGlrZXkiLCJleGFtcGxlIjoiVGhlIEFQSSBrZXkgdG8gdXNlLiBTcGFjZSA9IHNraXAiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjp0cnVlLCJjb25maWd1cmF0aW9uIjp0cnVlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IlRoZSBVUkwgb2YgdGhlIEFQSSIsImlkIjoiIiwibmFtZSI6InVybCIsImV4YW1wbGUiOiJodHRwczovL2FwaS11cmwiLCJ2YWx1ZSI6Imh0dHBzOi8vYXBpLXVybCIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjp0cnVlLCJjb25maWd1cmF0aW9uIjp0cnVlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkFkZCBvciBlZGl0IGhlYWRlcnMiLCJpZCI6IiIsIm5hbWUiOiJoZWFkZXJzIiwiZXhhbXBsZSI6IkNvbnRlbnQtVHlwZT1hcHBsaWNhdGlvbi9qc29uXG5BY2NlcHQ9YXBwbGljYXRpb24vanNvblxyXG4iLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6dHJ1ZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJBZGQgb3IgZWRpdCBxdWVyaWVzIiwiaWQiOiIiLCJuYW1lIjoicXVlcmllcyIsImV4YW1wbGUiOiJ2aWV3PWJhc2ljXHUwMDI2cmVkaXJlY3Q9dGVzdCIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjp0cnVlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkNoZWNrIGlmIHlvdSB3YW50IHRvIHZlcmlmeSByZXF1ZXN0IiwiaWQiOiIiLCJuYW1lIjoic3NsX3ZlcmlmeSIsImV4YW1wbGUiOiJUcnVlIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOlsiRmFsc2UiLCJUcnVlIl0sImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkNob29zZSBpZiB3ZSBzaG91bGQgd3JpdGUgdGhlIHJlc3VsdCBzdHJhaWdodCB0byBhIGZpbGUgb3Igbm90IiwiaWQiOiIiLCJuYW1lIjoidG9fZmlsZSIsImV4YW1wbGUiOiJGYWxzZSIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpbIkZhbHNlIiwiVHJ1ZSJdLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9XSwiZXhlY3V0aW9uX3ZhcmlhYmxlIjp7ImRlc2NyaXB0aW9uIjoiIiwiaWQiOiIiLCJuYW1lIjoiIiwidmFsdWUiOiIifSwicmV0dXJucyI6eyJkZXNjcmlwdGlvbiI6IiIsImV4YW1wbGUiOiIiLCJpZCI6IiIsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn19LCJhdXRoZW50aWNhdGlvbl9pZCI6IiIsImV4YW1wbGUiOiIiLCJhdXRoX25vdF9yZXF1aXJlZCI6ZmFsc2UsInNvdXJjZV93b3JrZmxvdyI6IiIsInJ1bl9tYWdpY19vdXRwdXQiOmZhbHNlLCJydW5fbWFnaWNfaW5wdXQiOmZhbHNlLCJleGVjdXRpb25fZGVsYXkiOjAsInJlcXVpcmVkX2JvZHlfZmllbGRzIjpudWxsLCJjYXRlZ29yeV9sYWJlbCI6bnVsbCwiZXhhbXBsZV9yZXNwb25zZSI6IiJ9LHsiZGVzY3JpcHRpb24iOiJcblxuL2FwaS92MS91c2Vycy9yZWdpc3RlciIsImlkIjoiIiwibmFtZSI6InBvc3RfdXBkYXRlX2FfdXNlciIsImFwcF9pZCI6IiIsImxhYmVsIjoiVXBkYXRlIGEgdXNlciIsIm5vZGVfdHlwZSI6ImFjdGlvbiIsImVudmlyb25tZW50IjoiU2h1ZmZsZSIsInNoYXJpbmciOmZhbHNlLCJwcml2YXRlX2lkIjoiIiwicHVibGljX2lkIjoiIiwidGFncyI6bnVsbCwibGFyZ2VfaW1hZ2UiOiIiLCJhdXRoZW50aWNhdGlvbiI6bnVsbCwidGVzdGVkIjpmYWxzZSwicGFyYW1ldGVycyI6W3siZGVzY3JpcHRpb24iOiJUaGUgYXBpa2V5IHRvIHVzZSIsImlkIjoiIiwibmFtZSI6ImFwaWtleSIsImV4YW1wbGUiOiJUaGUgQVBJIGtleSB0byB1c2UuIFNwYWNlID0gc2tpcCIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOnRydWUsImNvbmZpZ3VyYXRpb24iOnRydWUsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiVGhlIFVSTCBvZiB0aGUgQVBJIiwiaWQiOiIiLCJuYW1lIjoidXJsIiwiZXhhbXBsZSI6Imh0dHBzOi8vYXBpLXVybCIsInZhbHVlIjoiaHR0cHM6Ly9hcGktdXJsIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOnRydWUsImNvbmZpZ3VyYXRpb24iOnRydWUsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQWRkIG9yIGVkaXQgaGVhZGVycyIsImlkIjoiIiwibmFtZSI6ImhlYWRlcnMiLCJleGFtcGxlIjoiQ29udGVudC1UeXBlPWFwcGxpY2F0aW9uL2pzb25cbkFjY2VwdD1hcHBsaWNhdGlvbi9qc29uXHJcbiIsInZhbHVlIjoiQ29udGVudC1UeXBlPWFwcGxpY2F0aW9uL3gtd3d3LWZvcm0tdXJsZW5jb2RlZCIsIm11bHRpbGluZSI6dHJ1ZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJBZGQgb3IgZWRpdCBxdWVyaWVzIiwiaWQiOiIiLCJuYW1lIjoicXVlcmllcyIsImV4YW1wbGUiOiJ2aWV3PWJhc2ljXHUwMDI2cmVkaXJlY3Q9dGVzdCIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjp0cnVlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkNoZWNrIGlmIHlvdSB3YW50IHRvIHZlcmlmeSByZXF1ZXN0IiwiaWQiOiIiLCJuYW1lIjoic3NsX3ZlcmlmeSIsImV4YW1wbGUiOiJUcnVlIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOlsiRmFsc2UiLCJUcnVlIl0sImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkNob29zZSBpZiB3ZSBzaG91bGQgd3JpdGUgdGhlIHJlc3VsdCBzdHJhaWdodCB0byBhIGZpbGUgb3Igbm90IiwiaWQiOiIiLCJuYW1lIjoidG9fZmlsZSIsImV4YW1wbGUiOiJGYWxzZSIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpbIkZhbHNlIiwiVHJ1ZSJdLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJHZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSSIsImlkIjoiIiwibmFtZSI6ImJvZHkiLCJleGFtcGxlIjoie1widXNlcl9pZFwiOiBcIiR7dXNlcl9pZH1cIiwgXCJyb2xlXCI6IFwiJHtyb2xlfVwifSIsInZhbHVlIjoie1widXNlcl9pZFwiOiBcIiR7dXNlcl9pZH1cIiwgXCJyb2xlXCI6IFwiJHtyb2xlfVwifSIsIm11bHRpbGluZSI6dHJ1ZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9XSwiZXhlY3V0aW9uX3ZhcmlhYmxlIjp7ImRlc2NyaXB0aW9uIjoiIiwiaWQiOiIiLCJuYW1lIjoiIiwidmFsdWUiOiIifSwicmV0dXJucyI6eyJkZXNjcmlwdGlvbiI6IiIsImV4YW1wbGUiOiIiLCJpZCI6IiIsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn19LCJhdXRoZW50aWNhdGlvbl9pZCI6IiIsImV4YW1wbGUiOiIiLCJhdXRoX25vdF9yZXF1aXJlZCI6ZmFsc2UsInNvdXJjZV93b3JrZmxvdyI6IiIsInJ1bl9tYWdpY19vdXRwdXQiOmZhbHNlLCJydW5fbWFnaWNfaW5wdXQiOmZhbHNlLCJleGVjdXRpb25fZGVsYXkiOjAsInJlcXVpcmVkX2JvZHlfZmllbGRzIjpudWxsLCJjYXRlZ29yeV9sYWJlbCI6bnVsbCwiZXhhbXBsZV9yZXNwb25zZSI6IiJ9LHsiZGVzY3JpcHRpb24iOiJcblxuL2FwaS92MS9kaWZmZXJlbnQvZW5kcG9pbnQiLCJpZCI6IiIsIm5hbWUiOiJwb3N0X3NlYXJjaF9mb3JfYXBwcyIsImFwcF9pZCI6IiIsImxhYmVsIjoiU2VhcmNoIGZvciBhcHBzIiwibm9kZV90eXBlIjoiYWN0aW9uIiwiZW52aXJvbm1lbnQiOiJTaHVmZmxlIiwic2hhcmluZyI6ZmFsc2UsInByaXZhdGVfaWQiOiIiLCJwdWJsaWNfaWQiOiIiLCJ0YWdzIjpudWxsLCJsYXJnZV9pbWFnZSI6IiIsImF1dGhlbnRpY2F0aW9uIjpudWxsLCJ0ZXN0ZWQiOmZhbHNlLCJwYXJhbWV0ZXJzIjpbeyJkZXNjcmlwdGlvbiI6IlRoZSBhcGlrZXkgdG8gdXNlIiwiaWQiOiIiLCJuYW1lIjoiYXBpa2V5IiwiZXhhbXBsZSI6IlRoZSBBUEkga2V5IHRvIHVzZS4gU3BhY2UgPSBza2lwIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6dHJ1ZSwiY29uZmlndXJhdGlvbiI6dHJ1ZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJUaGUgVVJMIG9mIHRoZSBBUEkiLCJpZCI6IiIsIm5hbWUiOiJ1cmwiLCJleGFtcGxlIjoiaHR0cHM6Ly9hcGktdXJsIiwidmFsdWUiOiJodHRwczovL2FwaS11cmwiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6dHJ1ZSwiY29uZmlndXJhdGlvbiI6dHJ1ZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJBZGQgb3IgZWRpdCBoZWFkZXJzIiwiaWQiOiIiLCJuYW1lIjoiaGVhZGVycyIsImV4YW1wbGUiOiJDb250ZW50LVR5cGU9YXBwbGljYXRpb24vanNvblxuQWNjZXB0PWFwcGxpY2F0aW9uL2pzb25cclxuIiwidmFsdWUiOiJDb250ZW50LVR5cGU9YXBwbGljYXRpb24veC13d3ctZm9ybS11cmxlbmNvZGVkIiwibXVsdGlsaW5lIjp0cnVlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkFkZCBvciBlZGl0IHF1ZXJpZXMiLCJpZCI6IiIsIm5hbWUiOiJxdWVyaWVzIiwiZXhhbXBsZSI6InZpZXc9YmFzaWNcdTAwMjZyZWRpcmVjdD10ZXN0IiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOnRydWUsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hlY2sgaWYgeW91IHdhbnQgdG8gdmVyaWZ5IHJlcXVlc3QiLCJpZCI6IiIsIm5hbWUiOiJzc2xfdmVyaWZ5IiwiZXhhbXBsZSI6IlRydWUiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6WyJGYWxzZSIsIlRydWUiXSwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hvb3NlIGlmIHdlIHNob3VsZCB3cml0ZSB0aGUgcmVzdWx0IHN0cmFpZ2h0IHRvIGEgZmlsZSBvciBub3QiLCJpZCI6IiIsIm5hbWUiOiJ0b19maWxlIiwiZXhhbXBsZSI6IkZhbHNlIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOlsiRmFsc2UiLCJUcnVlIl0sImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkdlbmVyYXRlZCBieSBzaHVmZmxlci5pbyBPcGVuQVBJIiwiaWQiOiIiLCJuYW1lIjoiYm9keSIsImV4YW1wbGUiOiJ7XCJzZWFyY2hcIjogXCJBUFBOQU1FXCJ9IiwidmFsdWUiOiJ7XCJzZWFyY2hcIjogXCJBUFBOQU1FXCJ9IiwibXVsdGlsaW5lIjp0cnVlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX1dLCJleGVjdXRpb25fdmFyaWFibGUiOnsiZGVzY3JpcHRpb24iOiIiLCJpZCI6IiIsIm5hbWUiOiIiLCJ2YWx1ZSI6IiJ9LCJyZXR1cm5zIjp7ImRlc2NyaXB0aW9uIjoiIiwiZXhhbXBsZSI6IiIsImlkIjoiIiwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifX0sImF1dGhlbnRpY2F0aW9uX2lkIjoiIiwiZXhhbXBsZSI6IiIsImF1dGhfbm90X3JlcXVpcmVkIjpmYWxzZSwic291cmNlX3dvcmtmbG93IjoiIiwicnVuX21hZ2ljX291dHB1dCI6ZmFsc2UsInJ1bl9tYWdpY19pbnB1dCI6ZmFsc2UsImV4ZWN1dGlvbl9kZWxheSI6MCwicmVxdWlyZWRfYm9keV9maWVsZHMiOm51bGwsImNhdGVnb3J5X2xhYmVsIjpudWxsLCJleGFtcGxlX3Jlc3BvbnNlIjoiIn0seyJkZXNjcmlwdGlvbiI6IlxuXG4vYXBpL3YxL3VzZXJzL2dlbmVyYXRlYXBpa2V5IiwiaWQiOiIiLCJuYW1lIjoicG9zdF9jdXJsX2h0dHBzc2h1ZmZsZXJpb2FwaXYxdXNlcnNnZW5lcmF0ZWFwaWtleV9oX2F1dGhvcml6YXRpb25fYmVhcmVyX2FwaWtleV9kX3VzZXJfaWRfaWQiLCJhcHBfaWQiOiIiLCJsYWJlbCI6ImN1cmwgaHR0cHNzaHVmZmxlcmlvYXBpdjF1c2Vyc2dlbmVyYXRlYXBpa2V5IEggQXV0aG9yaXphdGlvbiBCZWFyZXIgQVBJS0VZIGQgdXNlcl9pZCBpZCIsIm5vZGVfdHlwZSI6ImFjdGlvbiIsImVudmlyb25tZW50IjoiU2h1ZmZsZSIsInNoYXJpbmciOmZhbHNlLCJwcml2YXRlX2lkIjoiIiwicHVibGljX2lkIjoiIiwidGFncyI6bnVsbCwibGFyZ2VfaW1hZ2UiOiIiLCJhdXRoZW50aWNhdGlvbiI6bnVsbCwidGVzdGVkIjpmYWxzZSwicGFyYW1ldGVycyI6W3siZGVzY3JpcHRpb24iOiJUaGUgYXBpa2V5IHRvIHVzZSIsImlkIjoiIiwibmFtZSI6ImFwaWtleSIsImV4YW1wbGUiOiJUaGUgQVBJIGtleSB0byB1c2UuIFNwYWNlID0gc2tpcCIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOnRydWUsImNvbmZpZ3VyYXRpb24iOnRydWUsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiVGhlIFVSTCBvZiB0aGUgQVBJIiwiaWQiOiIiLCJuYW1lIjoidXJsIiwiZXhhbXBsZSI6Imh0dHBzOi8vYXBpLXVybCIsInZhbHVlIjoiaHR0cHM6Ly9hcGktdXJsIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOnRydWUsImNvbmZpZ3VyYXRpb24iOnRydWUsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQWRkIG9yIGVkaXQgaGVhZGVycyIsImlkIjoiIiwibmFtZSI6ImhlYWRlcnMiLCJleGFtcGxlIjoiQ29udGVudC1UeXBlPWFwcGxpY2F0aW9uL2pzb25cbkFjY2VwdD1hcHBsaWNhdGlvbi9qc29uXHJcbiIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjp0cnVlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkFkZCBvciBlZGl0IHF1ZXJpZXMiLCJpZCI6IiIsIm5hbWUiOiJxdWVyaWVzIiwiZXhhbXBsZSI6InZpZXc9YmFzaWNcdTAwMjZyZWRpcmVjdD10ZXN0IiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOnRydWUsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hlY2sgaWYgeW91IHdhbnQgdG8gdmVyaWZ5IHJlcXVlc3QiLCJpZCI6IiIsIm5hbWUiOiJzc2xfdmVyaWZ5IiwiZXhhbXBsZSI6IlRydWUiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6WyJGYWxzZSIsIlRydWUiXSwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hvb3NlIGlmIHdlIHNob3VsZCB3cml0ZSB0aGUgcmVzdWx0IHN0cmFpZ2h0IHRvIGEgZmlsZSBvciBub3QiLCJpZCI6IiIsIm5hbWUiOiJ0b19maWxlIiwiZXhhbXBsZSI6IkZhbHNlIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOlsiRmFsc2UiLCJUcnVlIl0sImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkdlbmVyYXRlZCBieSBzaHVmZmxlci5pbyBPcGVuQVBJIiwiaWQiOiIiLCJuYW1lIjoiYm9keSIsImV4YW1wbGUiOiJ7XCJ1c2VyX2lkXCI6IFwiJHt1c2VyX2lkfVwifSIsInZhbHVlIjoie1widXNlcl9pZFwiOiBcIiR7dXNlcl9pZH1cIn0iLCJtdWx0aWxpbmUiOnRydWUsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfV0sImV4ZWN1dGlvbl92YXJpYWJsZSI6eyJkZXNjcmlwdGlvbiI6IiIsImlkIjoiIiwibmFtZSI6IiIsInZhbHVlIjoiIn0sInJldHVybnMiOnsiZGVzY3JpcHRpb24iOiIiLCJleGFtcGxlIjoiIiwiaWQiOiIiLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9fSwiYXV0aGVudGljYXRpb25faWQiOiIiLCJleGFtcGxlIjoiIiwiYXV0aF9ub3RfcmVxdWlyZWQiOmZhbHNlLCJzb3VyY2Vfd29ya2Zsb3ciOiIiLCJydW5fbWFnaWNfb3V0cHV0IjpmYWxzZSwicnVuX21hZ2ljX2lucHV0IjpmYWxzZSwiZXhlY3V0aW9uX2RlbGF5IjowLCJyZXF1aXJlZF9ib2R5X2ZpZWxkcyI6bnVsbCwiY2F0ZWdvcnlfbGFiZWwiOm51bGwsImV4YW1wbGVfcmVzcG9uc2UiOiIifSx7ImRlc2NyaXB0aW9uIjoiXG5cbi9hcGkvdjEvd29ya2Zsb3dzIiwiaWQiOiIiLCJuYW1lIjoiZ2V0X2xpc3Rfd29ya2Zsb3dzIiwiYXBwX2lkIjoiIiwibGFiZWwiOiJMaXN0IHdvcmtmbG93cyIsIm5vZGVfdHlwZSI6ImFjdGlvbiIsImVudmlyb25tZW50IjoiU2h1ZmZsZSIsInNoYXJpbmciOmZhbHNlLCJwcml2YXRlX2lkIjoiIiwicHVibGljX2lkIjoiIiwidGFncyI6bnVsbCwibGFyZ2VfaW1hZ2UiOiIiLCJhdXRoZW50aWNhdGlvbiI6bnVsbCwidGVzdGVkIjpmYWxzZSwicGFyYW1ldGVycyI6W3siZGVzY3JpcHRpb24iOiJUaGUgYXBpa2V5IHRvIHVzZSIsImlkIjoiIiwibmFtZSI6ImFwaWtleSIsImV4YW1wbGUiOiJUaGUgQVBJIGtleSB0byB1c2UuIFNwYWNlID0gc2tpcCIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOnRydWUsImNvbmZpZ3VyYXRpb24iOnRydWUsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiVGhlIFVSTCBvZiB0aGUgQVBJIiwiaWQiOiIiLCJuYW1lIjoidXJsIiwiZXhhbXBsZSI6Imh0dHBzOi8vYXBpLXVybCIsInZhbHVlIjoiaHR0cHM6Ly9hcGktdXJsIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOnRydWUsImNvbmZpZ3VyYXRpb24iOnRydWUsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQWRkIG9yIGVkaXQgaGVhZGVycyIsImlkIjoiIiwibmFtZSI6ImhlYWRlcnMiLCJleGFtcGxlIjoiQ29udGVudC1UeXBlPWFwcGxpY2F0aW9uL2pzb25cbkFjY2VwdD1hcHBsaWNhdGlvbi9qc29uXHJcbiIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjp0cnVlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkFkZCBvciBlZGl0IHF1ZXJpZXMiLCJpZCI6IiIsIm5hbWUiOiJxdWVyaWVzIiwiZXhhbXBsZSI6InZpZXc9YmFzaWNcdTAwMjZyZWRpcmVjdD10ZXN0IiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOnRydWUsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hlY2sgaWYgeW91IHdhbnQgdG8gdmVyaWZ5IHJlcXVlc3QiLCJpZCI6IiIsIm5hbWUiOiJzc2xfdmVyaWZ5IiwiZXhhbXBsZSI6IlRydWUiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6WyJGYWxzZSIsIlRydWUiXSwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hvb3NlIGlmIHdlIHNob3VsZCB3cml0ZSB0aGUgcmVzdWx0IHN0cmFpZ2h0IHRvIGEgZmlsZSBvciBub3QiLCJpZCI6IiIsIm5hbWUiOiJ0b19maWxlIiwiZXhhbXBsZSI6IkZhbHNlIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOlsiRmFsc2UiLCJUcnVlIl0sImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX1dLCJleGVjdXRpb25fdmFyaWFibGUiOnsiZGVzY3JpcHRpb24iOiIiLCJpZCI6IiIsIm5hbWUiOiIiLCJ2YWx1ZSI6IiJ9LCJyZXR1cm5zIjp7ImRlc2NyaXB0aW9uIjoiIiwiZXhhbXBsZSI6IiIsImlkIjoiIiwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifX0sImF1dGhlbnRpY2F0aW9uX2lkIjoiIiwiZXhhbXBsZSI6IiIsImF1dGhfbm90X3JlcXVpcmVkIjpmYWxzZSwic291cmNlX3dvcmtmbG93IjoiIiwicnVuX21hZ2ljX291dHB1dCI6ZmFsc2UsInJ1bl9tYWdpY19pbnB1dCI6ZmFsc2UsImV4ZWN1dGlvbl9kZWxheSI6MCwicmVxdWlyZWRfYm9keV9maWVsZHMiOm51bGwsImNhdGVnb3J5X2xhYmVsIjpudWxsLCJleGFtcGxlX3Jlc3BvbnNlIjoiIn0seyJkZXNjcmlwdGlvbiI6IlxuXG4vYXBpL3YxL3dvcmtmbG93cyIsImlkIjoiIiwibmFtZSI6InBvc3RfY3JlYXRlX25ld193b3JrZmxvdyIsImFwcF9pZCI6IiIsImxhYmVsIjoiQ3JlYXRlIG5ldyBXb3JrZmxvdyIsIm5vZGVfdHlwZSI6ImFjdGlvbiIsImVudmlyb25tZW50IjoiU2h1ZmZsZSIsInNoYXJpbmciOmZhbHNlLCJwcml2YXRlX2lkIjoiIiwicHVibGljX2lkIjoiIiwidGFncyI6bnVsbCwibGFyZ2VfaW1hZ2UiOiIiLCJhdXRoZW50aWNhdGlvbiI6bnVsbCwidGVzdGVkIjpmYWxzZSwicGFyYW1ldGVycyI6W3siZGVzY3JpcHRpb24iOiJUaGUgYXBpa2V5IHRvIHVzZSIsImlkIjoiIiwibmFtZSI6ImFwaWtleSIsImV4YW1wbGUiOiJUaGUgQVBJIGtleSB0byB1c2UuIFNwYWNlID0gc2tpcCIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOnRydWUsImNvbmZpZ3VyYXRpb24iOnRydWUsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiVGhlIFVSTCBvZiB0aGUgQVBJIiwiaWQiOiIiLCJuYW1lIjoidXJsIiwiZXhhbXBsZSI6Imh0dHBzOi8vYXBpLXVybCIsInZhbHVlIjoiaHR0cHM6Ly9hcGktdXJsIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOnRydWUsImNvbmZpZ3VyYXRpb24iOnRydWUsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQWRkIG9yIGVkaXQgaGVhZGVycyIsImlkIjoiIiwibmFtZSI6ImhlYWRlcnMiLCJleGFtcGxlIjoiQ29udGVudC1UeXBlPWFwcGxpY2F0aW9uL2pzb25cbkFjY2VwdD1hcHBsaWNhdGlvbi9qc29uXHJcbiIsInZhbHVlIjoiQ29udGVudC1UeXBlPWFwcGxpY2F0aW9uL3gtd3d3LWZvcm0tdXJsZW5jb2RlZCIsIm11bHRpbGluZSI6dHJ1ZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJBZGQgb3IgZWRpdCBxdWVyaWVzIiwiaWQiOiIiLCJuYW1lIjoicXVlcmllcyIsImV4YW1wbGUiOiJ2aWV3PWJhc2ljXHUwMDI2cmVkaXJlY3Q9dGVzdCIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjp0cnVlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkNoZWNrIGlmIHlvdSB3YW50IHRvIHZlcmlmeSByZXF1ZXN0IiwiaWQiOiIiLCJuYW1lIjoic3NsX3ZlcmlmeSIsImV4YW1wbGUiOiJUcnVlIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOlsiRmFsc2UiLCJUcnVlIl0sImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkNob29zZSBpZiB3ZSBzaG91bGQgd3JpdGUgdGhlIHJlc3VsdCBzdHJhaWdodCB0byBhIGZpbGUgb3Igbm90IiwiaWQiOiIiLCJuYW1lIjoidG9fZmlsZSIsImV4YW1wbGUiOiJGYWxzZSIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpbIkZhbHNlIiwiVHJ1ZSJdLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJHZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSSIsImlkIjoiIiwibmFtZSI6ImJvZHkiLCJleGFtcGxlIjoie1wibmFtZVwiOiBcIkV4YW1wbGUgQVBJIHdvcmtmbG93XCIsIFwiZGVzY3JpcHRpb25cIjogXCJEZXNjcmlwdGlvbiBmb3IgdGhlIHdvcmtmbG93XCJ9IiwidmFsdWUiOiJ7XCJuYW1lXCI6IFwiRXhhbXBsZSBBUEkgd29ya2Zsb3dcIiwgXCJkZXNjcmlwdGlvblwiOiBcIkRlc2NyaXB0aW9uIGZvciB0aGUgd29ya2Zsb3dcIn0iLCJtdWx0aWxpbmUiOnRydWUsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfV0sImV4ZWN1dGlvbl92YXJpYWJsZSI6eyJkZXNjcmlwdGlvbiI6IiIsImlkIjoiIiwibmFtZSI6IiIsInZhbHVlIjoiIn0sInJldHVybnMiOnsiZGVzY3JpcHRpb24iOiIiLCJleGFtcGxlIjoiIiwiaWQiOiIiLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9fSwiYXV0aGVudGljYXRpb25faWQiOiIiLCJleGFtcGxlIjoiIiwiYXV0aF9ub3RfcmVxdWlyZWQiOmZhbHNlLCJzb3VyY2Vfd29ya2Zsb3ciOiIiLCJydW5fbWFnaWNfb3V0cHV0IjpmYWxzZSwicnVuX21hZ2ljX2lucHV0IjpmYWxzZSwiZXhlY3V0aW9uX2RlbGF5IjowLCJyZXF1aXJlZF9ib2R5X2ZpZWxkcyI6bnVsbCwiY2F0ZWdvcnlfbGFiZWwiOm51bGwsImV4YW1wbGVfcmVzcG9uc2UiOiIifSx7ImRlc2NyaXB0aW9uIjoiXG5cbi9hcGkvdjEvd29ya2Zsb3dzL3t3b3JrZmxvd19pZH0iLCJpZCI6IiIsIm5hbWUiOiJnZXRfd29ya2Zsb3ciLCJhcHBfaWQiOiIiLCJsYWJlbCI6IkdldCBXb3JrZmxvdyIsIm5vZGVfdHlwZSI6ImFjdGlvbiIsImVudmlyb25tZW50IjoiU2h1ZmZsZSIsInNoYXJpbmciOmZhbHNlLCJwcml2YXRlX2lkIjoiIiwicHVibGljX2lkIjoiIiwidGFncyI6bnVsbCwibGFyZ2VfaW1hZ2UiOiIiLCJhdXRoZW50aWNhdGlvbiI6bnVsbCwidGVzdGVkIjpmYWxzZSwicGFyYW1ldGVycyI6W3siZGVzY3JpcHRpb24iOiJUaGUgYXBpa2V5IHRvIHVzZSIsImlkIjoiIiwibmFtZSI6ImFwaWtleSIsImV4YW1wbGUiOiJUaGUgQVBJIGtleSB0byB1c2UuIFNwYWNlID0gc2tpcCIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOnRydWUsImNvbmZpZ3VyYXRpb24iOnRydWUsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiVGhlIFVSTCBvZiB0aGUgQVBJIiwiaWQiOiIiLCJuYW1lIjoidXJsIiwiZXhhbXBsZSI6Imh0dHBzOi8vYXBpLXVybCIsInZhbHVlIjoiaHR0cHM6Ly9hcGktdXJsIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOnRydWUsImNvbmZpZ3VyYXRpb24iOnRydWUsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiR2VuZXJhdGVkIGJ5IHNodWZmbGVyLmlvIE9wZW5BUEkiLCJpZCI6IiIsIm5hbWUiOiJ3b3JrZmxvd19pZCIsImV4YW1wbGUiOiIiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjp0cnVlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJBZGQgb3IgZWRpdCBoZWFkZXJzIiwiaWQiOiIiLCJuYW1lIjoiaGVhZGVycyIsImV4YW1wbGUiOiJDb250ZW50LVR5cGU9YXBwbGljYXRpb24vanNvblxuQWNjZXB0PWFwcGxpY2F0aW9uL2pzb25cclxuIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOnRydWUsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQWRkIG9yIGVkaXQgcXVlcmllcyIsImlkIjoiIiwibmFtZSI6InF1ZXJpZXMiLCJleGFtcGxlIjoidmlldz1iYXNpY1x1MDAyNnJlZGlyZWN0PXRlc3QiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6dHJ1ZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJDaGVjayBpZiB5b3Ugd2FudCB0byB2ZXJpZnkgcmVxdWVzdCIsImlkIjoiIiwibmFtZSI6InNzbF92ZXJpZnkiLCJleGFtcGxlIjoiVHJ1ZSIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpbIkZhbHNlIiwiVHJ1ZSJdLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJDaG9vc2UgaWYgd2Ugc2hvdWxkIHdyaXRlIHRoZSByZXN1bHQgc3RyYWlnaHQgdG8gYSBmaWxlIG9yIG5vdCIsImlkIjoiIiwibmFtZSI6InRvX2ZpbGUiLCJleGFtcGxlIjoiRmFsc2UiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6WyJGYWxzZSIsIlRydWUiXSwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfV0sImV4ZWN1dGlvbl92YXJpYWJsZSI6eyJkZXNjcmlwdGlvbiI6IiIsImlkIjoiIiwibmFtZSI6IiIsInZhbHVlIjoiIn0sInJldHVybnMiOnsiZGVzY3JpcHRpb24iOiIiLCJleGFtcGxlIjoiIiwiaWQiOiIiLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9fSwiYXV0aGVudGljYXRpb25faWQiOiIiLCJleGFtcGxlIjoiIiwiYXV0aF9ub3RfcmVxdWlyZWQiOmZhbHNlLCJzb3VyY2Vfd29ya2Zsb3ciOiIiLCJydW5fbWFnaWNfb3V0cHV0IjpmYWxzZSwicnVuX21hZ2ljX2lucHV0IjpmYWxzZSwiZXhlY3V0aW9uX2RlbGF5IjowLCJyZXF1aXJlZF9ib2R5X2ZpZWxkcyI6bnVsbCwiY2F0ZWdvcnlfbGFiZWwiOm51bGwsImV4YW1wbGVfcmVzcG9uc2UiOiIifSx7ImRlc2NyaXB0aW9uIjoiXG5cbi9hcGkvdjEvd29ya2Zsb3dzL3t3b3JrZmxvd19pZH0iLCJpZCI6IiIsIm5hbWUiOiJkZWxldGVfYV93b3JrZmxvdyIsImFwcF9pZCI6IiIsImxhYmVsIjoiRGVsZXRlIGEgd29ya2Zsb3ciLCJub2RlX3R5cGUiOiJhY3Rpb24iLCJlbnZpcm9ubWVudCI6IlNodWZmbGUiLCJzaGFyaW5nIjpmYWxzZSwicHJpdmF0ZV9pZCI6IiIsInB1YmxpY19pZCI6IiIsInRhZ3MiOm51bGwsImxhcmdlX2ltYWdlIjoiIiwiYXV0aGVudGljYXRpb24iOm51bGwsInRlc3RlZCI6ZmFsc2UsInBhcmFtZXRlcnMiOlt7ImRlc2NyaXB0aW9uIjoiVGhlIGFwaWtleSB0byB1c2UiLCJpZCI6IiIsIm5hbWUiOiJhcGlrZXkiLCJleGFtcGxlIjoiVGhlIEFQSSBrZXkgdG8gdXNlLiBTcGFjZSA9IHNraXAiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjp0cnVlLCJjb25maWd1cmF0aW9uIjp0cnVlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IlRoZSBVUkwgb2YgdGhlIEFQSSIsImlkIjoiIiwibmFtZSI6InVybCIsImV4YW1wbGUiOiJodHRwczovL2FwaS11cmwiLCJ2YWx1ZSI6Imh0dHBzOi8vYXBpLXVybCIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjp0cnVlLCJjb25maWd1cmF0aW9uIjp0cnVlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkdlbmVyYXRlZCBieSBzaHVmZmxlci5pbyBPcGVuQVBJIiwiaWQiOiIiLCJuYW1lIjoid29ya2Zsb3dfaWQiLCJleGFtcGxlIjoiIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6dHJ1ZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQWRkIG9yIGVkaXQgaGVhZGVycyIsImlkIjoiIiwibmFtZSI6ImhlYWRlcnMiLCJleGFtcGxlIjoiQ29udGVudC1UeXBlPWFwcGxpY2F0aW9uL2pzb25cbkFjY2VwdD1hcHBsaWNhdGlvbi9qc29uXHJcbiIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjp0cnVlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkFkZCBvciBlZGl0IHF1ZXJpZXMiLCJpZCI6IiIsIm5hbWUiOiJxdWVyaWVzIiwiZXhhbXBsZSI6InZpZXc9YmFzaWNcdTAwMjZyZWRpcmVjdD10ZXN0IiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOnRydWUsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hlY2sgaWYgeW91IHdhbnQgdG8gdmVyaWZ5IHJlcXVlc3QiLCJpZCI6IiIsIm5hbWUiOiJzc2xfdmVyaWZ5IiwiZXhhbXBsZSI6IlRydWUiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6WyJGYWxzZSIsIlRydWUiXSwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hvb3NlIGlmIHdlIHNob3VsZCB3cml0ZSB0aGUgcmVzdWx0IHN0cmFpZ2h0IHRvIGEgZmlsZSBvciBub3QiLCJpZCI6IiIsIm5hbWUiOiJ0b19maWxlIiwiZXhhbXBsZSI6IkZhbHNlIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOlsiRmFsc2UiLCJUcnVlIl0sImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX1dLCJleGVjdXRpb25fdmFyaWFibGUiOnsiZGVzY3JpcHRpb24iOiIiLCJpZCI6IiIsIm5hbWUiOiIiLCJ2YWx1ZSI6IiJ9LCJyZXR1cm5zIjp7ImRlc2NyaXB0aW9uIjoiIiwiZXhhbXBsZSI6IiIsImlkIjoiIiwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifX0sImF1dGhlbnRpY2F0aW9uX2lkIjoiIiwiZXhhbXBsZSI6IiIsImF1dGhfbm90X3JlcXVpcmVkIjpmYWxzZSwic291cmNlX3dvcmtmbG93IjoiIiwicnVuX21hZ2ljX291dHB1dCI6ZmFsc2UsInJ1bl9tYWdpY19pbnB1dCI6ZmFsc2UsImV4ZWN1dGlvbl9kZWxheSI6MCwicmVxdWlyZWRfYm9keV9maWVsZHMiOm51bGwsImNhdGVnb3J5X2xhYmVsIjpudWxsLCJleGFtcGxlX3Jlc3BvbnNlIjoiIn0seyJkZXNjcmlwdGlvbiI6IlxuXG4vYXBpL3YxL3dvcmtmbG93cy97d29ya2Zsb3dfaWR9IiwiaWQiOiIiLCJuYW1lIjoicHV0X3NhdmVfd29ya2Zsb3ciLCJhcHBfaWQiOiIiLCJsYWJlbCI6IlNhdmUgd29ya2Zsb3ciLCJub2RlX3R5cGUiOiJhY3Rpb24iLCJlbnZpcm9ubWVudCI6IlNodWZmbGUiLCJzaGFyaW5nIjpmYWxzZSwicHJpdmF0ZV9pZCI6IiIsInB1YmxpY19pZCI6IiIsInRhZ3MiOm51bGwsImxhcmdlX2ltYWdlIjoiIiwiYXV0aGVudGljYXRpb24iOm51bGwsInRlc3RlZCI6ZmFsc2UsInBhcmFtZXRlcnMiOlt7ImRlc2NyaXB0aW9uIjoiVGhlIGFwaWtleSB0byB1c2UiLCJpZCI6IiIsIm5hbWUiOiJhcGlrZXkiLCJleGFtcGxlIjoiVGhlIEFQSSBrZXkgdG8gdXNlLiBTcGFjZSA9IHNraXAiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjp0cnVlLCJjb25maWd1cmF0aW9uIjp0cnVlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IlRoZSBVUkwgb2YgdGhlIEFQSSIsImlkIjoiIiwibmFtZSI6InVybCIsImV4YW1wbGUiOiJodHRwczovL2FwaS11cmwiLCJ2YWx1ZSI6Imh0dHBzOi8vYXBpLXVybCIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjp0cnVlLCJjb25maWd1cmF0aW9uIjp0cnVlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkdlbmVyYXRlZCBieSBzaHVmZmxlci5pbyBPcGVuQVBJIiwiaWQiOiIiLCJuYW1lIjoid29ya2Zsb3dfaWQiLCJleGFtcGxlIjoiIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6dHJ1ZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQWRkIG9yIGVkaXQgaGVhZGVycyIsImlkIjoiIiwibmFtZSI6ImhlYWRlcnMiLCJleGFtcGxlIjoiQ29udGVudC1UeXBlPWFwcGxpY2F0aW9uL2pzb25cbkFjY2VwdD1hcHBsaWNhdGlvbi9qc29uXHJcbiIsInZhbHVlIjoiQ29udGVudC1UeXBlPWFwcGxpY2F0aW9uL3gtd3d3LWZvcm0tdXJsZW5jb2RlZCIsIm11bHRpbGluZSI6dHJ1ZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJBZGQgb3IgZWRpdCBxdWVyaWVzIiwiaWQiOiIiLCJuYW1lIjoicXVlcmllcyIsImV4YW1wbGUiOiJ2aWV3PWJhc2ljXHUwMDI2cmVkaXJlY3Q9dGVzdCIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjp0cnVlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkNoZWNrIGlmIHlvdSB3YW50IHRvIHZlcmlmeSByZXF1ZXN0IiwiaWQiOiIiLCJuYW1lIjoic3NsX3ZlcmlmeSIsImV4YW1wbGUiOiJUcnVlIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOlsiRmFsc2UiLCJUcnVlIl0sImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkNob29zZSBpZiB3ZSBzaG91bGQgd3JpdGUgdGhlIHJlc3VsdCBzdHJhaWdodCB0byBhIGZpbGUgb3Igbm90IiwiaWQiOiIiLCJuYW1lIjoidG9fZmlsZSIsImV4YW1wbGUiOiJGYWxzZSIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpbIkZhbHNlIiwiVHJ1ZSJdLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJHZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSSIsImlkIjoiIiwibmFtZSI6ImJvZHkiLCJleGFtcGxlIjoie1wiYWN0aW9uc1wiOltdLFwiYnJhbmNoZXNcIjpbXSxcInRyaWdnZXJzXCI6W10sXCJzY2hlZHVsZXNcIjpudWxsLFwiaWRcIjpcIndvcmtmbG93X2lkXCIsXCJpc192YWxpZFwiOnRydWUsXCJuYW1lXCI6XCJFeGFtcGxlIHdvcmtmbG93XCIsXCJkZXNjcmlwdGlvblwiOlwiRGVzY3JpcHRpb24gZm9yIHRoZSB3b3JrZmxvd1wiLFwic3RhcnRcIjpcIlwiLFwib3duZXJcIjpcIjQ2Njk0NjNmLWY5OGUtNGQ4Ni04OTFkLTc2ZWRhYzQzNTZjNlwiLFwic2hhcmluZ1wiOlwicHJpdmF0ZVwiLFwiZXhlY3V0aW9uX29yZ1wiOntcIm5hbWVcIjpcIlwiLFwib3JnXCI6XCJcIixcInVzZXJzXCI6bnVsbCxcImlkXCI6XCJcIn0sXCJ3b3JrZmxvd192YXJpYWJsZXNcIjpudWxsfSIsInZhbHVlIjoie1wiYWN0aW9uc1wiOltdLFwiYnJhbmNoZXNcIjpbXSxcInRyaWdnZXJzXCI6W10sXCJzY2hlZHVsZXNcIjpudWxsLFwiaWRcIjpcIndvcmtmbG93X2lkXCIsXCJpc192YWxpZFwiOnRydWUsXCJuYW1lXCI6XCJFeGFtcGxlIHdvcmtmbG93XCIsXCJkZXNjcmlwdGlvblwiOlwiRGVzY3JpcHRpb24gZm9yIHRoZSB3b3JrZmxvd1wiLFwic3RhcnRcIjpcIlwiLFwib3duZXJcIjpcIjQ2Njk0NjNmLWY5OGUtNGQ4Ni04OTFkLTc2ZWRhYzQzNTZjNlwiLFwic2hhcmluZ1wiOlwicHJpdmF0ZVwiLFwiZXhlY3V0aW9uX29yZ1wiOntcIm5hbWVcIjpcIlwiLFwib3JnXCI6XCJcIixcInVzZXJzXCI6bnVsbCxcImlkXCI6XCJcIn0sXCJ3b3JrZmxvd192YXJpYWJsZXNcIjpudWxsfSIsIm11bHRpbGluZSI6dHJ1ZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9XSwiZXhlY3V0aW9uX3ZhcmlhYmxlIjp7ImRlc2NyaXB0aW9uIjoiIiwiaWQiOiIiLCJuYW1lIjoiIiwidmFsdWUiOiIifSwicmV0dXJucyI6eyJkZXNjcmlwdGlvbiI6IiIsImV4YW1wbGUiOiIiLCJpZCI6IiIsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn19LCJhdXRoZW50aWNhdGlvbl9pZCI6IiIsImV4YW1wbGUiOiIiLCJhdXRoX25vdF9yZXF1aXJlZCI6ZmFsc2UsInNvdXJjZV93b3JrZmxvdyI6IiIsInJ1bl9tYWdpY19vdXRwdXQiOmZhbHNlLCJydW5fbWFnaWNfaW5wdXQiOmZhbHNlLCJleGVjdXRpb25fZGVsYXkiOjAsInJlcXVpcmVkX2JvZHlfZmllbGRzIjpudWxsLCJjYXRlZ29yeV9sYWJlbCI6bnVsbCwiZXhhbXBsZV9yZXNwb25zZSI6IiJ9LHsiZGVzY3JpcHRpb24iOiJcblxuL2FwaS92MS93b3JrZmxvd3Mve3dvcmtmbG93X2lkfS9leGVjdXRlIiwiaWQiOiIiLCJuYW1lIjoicG9zdF9leGVjdXRlX3dvcmtmbG93IiwiYXBwX2lkIjoiIiwibGFiZWwiOiJFeGVjdXRlIFdvcmtmbG93Iiwibm9kZV90eXBlIjoiYWN0aW9uIiwiZW52aXJvbm1lbnQiOiJTaHVmZmxlIiwic2hhcmluZyI6ZmFsc2UsInByaXZhdGVfaWQiOiIiLCJwdWJsaWNfaWQiOiIiLCJ0YWdzIjpudWxsLCJsYXJnZV9pbWFnZSI6IiIsImF1dGhlbnRpY2F0aW9uIjpudWxsLCJ0ZXN0ZWQiOmZhbHNlLCJwYXJhbWV0ZXJzIjpbeyJkZXNjcmlwdGlvbiI6IlRoZSBhcGlrZXkgdG8gdXNlIiwiaWQiOiIiLCJuYW1lIjoiYXBpa2V5IiwiZXhhbXBsZSI6IlRoZSBBUEkga2V5IHRvIHVzZS4gU3BhY2UgPSBza2lwIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6dHJ1ZSwiY29uZmlndXJhdGlvbiI6dHJ1ZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJUaGUgVVJMIG9mIHRoZSBBUEkiLCJpZCI6IiIsIm5hbWUiOiJ1cmwiLCJleGFtcGxlIjoiaHR0cHM6Ly9hcGktdXJsIiwidmFsdWUiOiJodHRwczovL2FwaS11cmwiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6dHJ1ZSwiY29uZmlndXJhdGlvbiI6dHJ1ZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJHZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSSIsImlkIjoiIiwibmFtZSI6IndvcmtmbG93X2lkIiwiZXhhbXBsZSI6IiIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOnRydWUsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkFkZCBvciBlZGl0IGhlYWRlcnMiLCJpZCI6IiIsIm5hbWUiOiJoZWFkZXJzIiwiZXhhbXBsZSI6IkNvbnRlbnQtVHlwZT1hcHBsaWNhdGlvbi9qc29uXG5BY2NlcHQ9YXBwbGljYXRpb24vanNvblxyXG4iLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6dHJ1ZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJBZGQgb3IgZWRpdCBxdWVyaWVzIiwiaWQiOiIiLCJuYW1lIjoicXVlcmllcyIsImV4YW1wbGUiOiJ2aWV3PWJhc2ljXHUwMDI2cmVkaXJlY3Q9dGVzdCIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjp0cnVlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkNoZWNrIGlmIHlvdSB3YW50IHRvIHZlcmlmeSByZXF1ZXN0IiwiaWQiOiIiLCJuYW1lIjoic3NsX3ZlcmlmeSIsImV4YW1wbGUiOiJUcnVlIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOlsiRmFsc2UiLCJUcnVlIl0sImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkNob29zZSBpZiB3ZSBzaG91bGQgd3JpdGUgdGhlIHJlc3VsdCBzdHJhaWdodCB0byBhIGZpbGUgb3Igbm90IiwiaWQiOiIiLCJuYW1lIjoidG9fZmlsZSIsImV4YW1wbGUiOiJGYWxzZSIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpbIkZhbHNlIiwiVHJ1ZSJdLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJHZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSSIsImlkIjoiIiwibmFtZSI6ImJvZHkiLCJleGFtcGxlIjoiIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOnRydWUsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfV0sImV4ZWN1dGlvbl92YXJpYWJsZSI6eyJkZXNjcmlwdGlvbiI6IiIsImlkIjoiIiwibmFtZSI6IiIsInZhbHVlIjoiIn0sInJldHVybnMiOnsiZGVzY3JpcHRpb24iOiIiLCJleGFtcGxlIjoiIiwiaWQiOiIiLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9fSwiYXV0aGVudGljYXRpb25faWQiOiIiLCJleGFtcGxlIjoiIiwiYXV0aF9ub3RfcmVxdWlyZWQiOmZhbHNlLCJzb3VyY2Vfd29ya2Zsb3ciOiIiLCJydW5fbWFnaWNfb3V0cHV0IjpmYWxzZSwicnVuX21hZ2ljX2lucHV0IjpmYWxzZSwiZXhlY3V0aW9uX2RlbGF5IjowLCJyZXF1aXJlZF9ib2R5X2ZpZWxkcyI6bnVsbCwiY2F0ZWdvcnlfbGFiZWwiOm51bGwsImV4YW1wbGVfcmVzcG9uc2UiOiIifSx7ImRlc2NyaXB0aW9uIjoiXG5cbi9hcGkvdjEvYXBwcyIsImlkIjoiIiwibmFtZSI6ImdldF9hcHBzIiwiYXBwX2lkIjoiIiwibGFiZWwiOiJHZXQgYXBwcyIsIm5vZGVfdHlwZSI6ImFjdGlvbiIsImVudmlyb25tZW50IjoiU2h1ZmZsZSIsInNoYXJpbmciOmZhbHNlLCJwcml2YXRlX2lkIjoiIiwicHVibGljX2lkIjoiIiwidGFncyI6bnVsbCwibGFyZ2VfaW1hZ2UiOiIiLCJhdXRoZW50aWNhdGlvbiI6bnVsbCwidGVzdGVkIjpmYWxzZSwicGFyYW1ldGVycyI6W3siZGVzY3JpcHRpb24iOiJUaGUgYXBpa2V5IHRvIHVzZSIsImlkIjoiIiwibmFtZSI6ImFwaWtleSIsImV4YW1wbGUiOiJUaGUgQVBJIGtleSB0byB1c2UuIFNwYWNlID0gc2tpcCIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOnRydWUsImNvbmZpZ3VyYXRpb24iOnRydWUsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiVGhlIFVSTCBvZiB0aGUgQVBJIiwiaWQiOiIiLCJuYW1lIjoidXJsIiwiZXhhbXBsZSI6Imh0dHBzOi8vYXBpLXVybCIsInZhbHVlIjoiaHR0cHM6Ly9hcGktdXJsIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOnRydWUsImNvbmZpZ3VyYXRpb24iOnRydWUsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQWRkIG9yIGVkaXQgaGVhZGVycyIsImlkIjoiIiwibmFtZSI6ImhlYWRlcnMiLCJleGFtcGxlIjoiQ29udGVudC1UeXBlPWFwcGxpY2F0aW9uL2pzb25cbkFjY2VwdD1hcHBsaWNhdGlvbi9qc29uXHJcbiIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjp0cnVlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IkFkZCBvciBlZGl0IHF1ZXJpZXMiLCJpZCI6IiIsIm5hbWUiOiJxdWVyaWVzIiwiZXhhbXBsZSI6InZpZXc9YmFzaWNcdTAwMjZyZWRpcmVjdD10ZXN0IiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOnRydWUsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hlY2sgaWYgeW91IHdhbnQgdG8gdmVyaWZ5IHJlcXVlc3QiLCJpZCI6IiIsIm5hbWUiOiJzc2xfdmVyaWZ5IiwiZXhhbXBsZSI6IlRydWUiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6WyJGYWxzZSIsIlRydWUiXSwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQ2hvb3NlIGlmIHdlIHNob3VsZCB3cml0ZSB0aGUgcmVzdWx0IHN0cmFpZ2h0IHRvIGEgZmlsZSBvciBub3QiLCJpZCI6IiIsIm5hbWUiOiJ0b19maWxlIiwiZXhhbXBsZSI6IkZhbHNlIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOlsiRmFsc2UiLCJUcnVlIl0sImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX1dLCJleGVjdXRpb25fdmFyaWFibGUiOnsiZGVzY3JpcHRpb24iOiIiLCJpZCI6IiIsIm5hbWUiOiIiLCJ2YWx1ZSI6IiJ9LCJyZXR1cm5zIjp7ImRlc2NyaXB0aW9uIjoiIiwiZXhhbXBsZSI6IiIsImlkIjoiIiwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifX0sImF1dGhlbnRpY2F0aW9uX2lkIjoiIiwiZXhhbXBsZSI6IiIsImF1dGhfbm90X3JlcXVpcmVkIjpmYWxzZSwic291cmNlX3dvcmtmbG93IjoiIiwicnVuX21hZ2ljX291dHB1dCI6ZmFsc2UsInJ1bl9tYWdpY19pbnB1dCI6ZmFsc2UsImV4ZWN1dGlvbl9kZWxheSI6MCwicmVxdWlyZWRfYm9keV9maWVsZHMiOm51bGwsImNhdGVnb3J5X2xhYmVsIjpudWxsLCJleGFtcGxlX3Jlc3BvbnNlIjoiIn0seyJkZXNjcmlwdGlvbiI6IlxuXG4vYXBpL3YxL2FwcHMve2FwcF9pZH0iLCJpZCI6IiIsIm5hbWUiOiJkZWxldGVfYW5fYXBwIiwiYXBwX2lkIjoiIiwibGFiZWwiOiJEZWxldGUgYW4gYXBwIiwibm9kZV90eXBlIjoiYWN0aW9uIiwiZW52aXJvbm1lbnQiOiJTaHVmZmxlIiwic2hhcmluZyI6ZmFsc2UsInByaXZhdGVfaWQiOiIiLCJwdWJsaWNfaWQiOiIiLCJ0YWdzIjpudWxsLCJsYXJnZV9pbWFnZSI6IiIsImF1dGhlbnRpY2F0aW9uIjpudWxsLCJ0ZXN0ZWQiOmZhbHNlLCJwYXJhbWV0ZXJzIjpbeyJkZXNjcmlwdGlvbiI6IlRoZSBhcGlrZXkgdG8gdXNlIiwiaWQiOiIiLCJuYW1lIjoiYXBpa2V5IiwiZXhhbXBsZSI6IlRoZSBBUEkga2V5IHRvIHVzZS4gU3BhY2UgPSBza2lwIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6dHJ1ZSwiY29uZmlndXJhdGlvbiI6dHJ1ZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJUaGUgVVJMIG9mIHRoZSBBUEkiLCJpZCI6IiIsIm5hbWUiOiJ1cmwiLCJleGFtcGxlIjoiaHR0cHM6Ly9hcGktdXJsIiwidmFsdWUiOiJodHRwczovL2FwaS11cmwiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6dHJ1ZSwiY29uZmlndXJhdGlvbiI6dHJ1ZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJHZW5lcmF0ZWQgYnkgc2h1ZmZsZXIuaW8gT3BlbkFQSSIsImlkIjoiIiwibmFtZSI6ImFwcF9pZCIsImV4YW1wbGUiOiIiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjp0cnVlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJBZGQgb3IgZWRpdCBoZWFkZXJzIiwiaWQiOiIiLCJuYW1lIjoiaGVhZGVycyIsImV4YW1wbGUiOiJDb250ZW50LVR5cGU9YXBwbGljYXRpb24vanNvblxuQWNjZXB0PWFwcGxpY2F0aW9uL2pzb25cclxuIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOnRydWUsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQWRkIG9yIGVkaXQgcXVlcmllcyIsImlkIjoiIiwibmFtZSI6InF1ZXJpZXMiLCJleGFtcGxlIjoidmlldz1iYXNpY1x1MDAyNnJlZGlyZWN0PXRlc3QiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6dHJ1ZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJDaGVjayBpZiB5b3Ugd2FudCB0byB2ZXJpZnkgcmVxdWVzdCIsImlkIjoiIiwibmFtZSI6InNzbF92ZXJpZnkiLCJleGFtcGxlIjoiVHJ1ZSIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjpmYWxzZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpbIkZhbHNlIiwiVHJ1ZSJdLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJDaG9vc2UgaWYgd2Ugc2hvdWxkIHdyaXRlIHRoZSByZXN1bHQgc3RyYWlnaHQgdG8gYSBmaWxlIG9yIG5vdCIsImlkIjoiIiwibmFtZSI6InRvX2ZpbGUiLCJleGFtcGxlIjoiRmFsc2UiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6WyJGYWxzZSIsIlRydWUiXSwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfV0sImV4ZWN1dGlvbl92YXJpYWJsZSI6eyJkZXNjcmlwdGlvbiI6IiIsImlkIjoiIiwibmFtZSI6IiIsInZhbHVlIjoiIn0sInJldHVybnMiOnsiZGVzY3JpcHRpb24iOiIiLCJleGFtcGxlIjoiIiwiaWQiOiIiLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9fSwiYXV0aGVudGljYXRpb25faWQiOiIiLCJleGFtcGxlIjoiIiwiYXV0aF9ub3RfcmVxdWlyZWQiOmZhbHNlLCJzb3VyY2Vfd29ya2Zsb3ciOiIiLCJydW5fbWFnaWNfb3V0cHV0IjpmYWxzZSwicnVuX21hZ2ljX2lucHV0IjpmYWxzZSwiZXhlY3V0aW9uX2RlbGF5IjowLCJyZXF1aXJlZF9ib2R5X2ZpZWxkcyI6bnVsbCwiY2F0ZWdvcnlfbGFiZWwiOm51bGwsImV4YW1wbGVfcmVzcG9uc2UiOiIifSx7ImRlc2NyaXB0aW9uIjoiYWRkIGEgY3VzdG9tIGFjdGlvbiBmb3IgeW91ciBhcHAiLCJpZCI6IiIsIm5hbWUiOiJjdXN0b21fYWN0aW9uIiwiYXBwX2lkIjoiIiwibGFiZWwiOiIiLCJub2RlX3R5cGUiOiJhY3Rpb24iLCJlbnZpcm9ubWVudCI6IlNodWZmbGUiLCJzaGFyaW5nIjpmYWxzZSwicHJpdmF0ZV9pZCI6IiIsInB1YmxpY19pZCI6IiIsInRhZ3MiOm51bGwsImxhcmdlX2ltYWdlIjoiIiwiYXV0aGVudGljYXRpb24iOm51bGwsInRlc3RlZCI6ZmFsc2UsInBhcmFtZXRlcnMiOlt7ImRlc2NyaXB0aW9uIjoiVGhlIGFwaWtleSB0byB1c2UiLCJpZCI6IiIsIm5hbWUiOiJhcGlrZXkiLCJleGFtcGxlIjoiVGhlIEFQSSBrZXkgdG8gdXNlLiBTcGFjZSA9IHNraXAiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjp0cnVlLCJjb25maWd1cmF0aW9uIjp0cnVlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX0seyJkZXNjcmlwdGlvbiI6IlRoZSBodHRwIG1ldGhvZCB0byB1c2UiLCJpZCI6IiIsIm5hbWUiOiJtZXRob2QiLCJleGFtcGxlIjoiR0VUIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOlsiR0VUIiwiUE9TVCIsIlBVVCIsIkRFTEVURSIsIlBBVENIIl0sImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6dHJ1ZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiVGhlIFVSTCBvZiB0aGUgQVBJIiwiaWQiOiIiLCJuYW1lIjoidXJsIiwiZXhhbXBsZSI6Imh0dHBzOi8vYXBpLmV4YW1wbGUuY29tIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOmZhbHNlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6dHJ1ZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoidGhlIHBhdGggdG8gYWRkIHRvIHRoZSBiYXNlIHVybCIsImlkIjoiIiwibmFtZSI6InBhdGgiLCJleGFtcGxlIjoiL3VzZXJzL3Byb2ZpbGUiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQWRkIG9yIGVkaXQgaGVhZGVycyIsImlkIjoiIiwibmFtZSI6ImhlYWRlcnMiLCJleGFtcGxlIjoiQ29udGVudC1UeXBlOmFwcGxpY2F0aW9uL2pzb25cbkFjY2VwdDphcHBsaWNhdGlvbi9qc29uIiwidmFsdWUiOiIiLCJtdWx0aWxpbmUiOnRydWUsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6bnVsbCwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiQWRkIG9yIGVkaXQgcXVlcmllcyIsImlkIjoiIiwibmFtZSI6InF1ZXJpZXMiLCJleGFtcGxlIjoidmlldz1iYXNpY1x1MDAyNnJlZGlyZWN0PXRlc3QiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6dHJ1ZSwibXVsdGlzZWxlY3QiOmZhbHNlLCJvcHRpb25zIjpudWxsLCJhY3Rpb25fZmllbGQiOiIiLCJ2YXJpYW50IjoiIiwicmVxdWlyZWQiOmZhbHNlLCJjb25maWd1cmF0aW9uIjpmYWxzZSwidGFncyI6bnVsbCwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifSwic2tpcF9tdWx0aWNoZWNrIjpmYWxzZSwidmFsdWVfcmVwbGFjZSI6bnVsbCwidW5pcXVlX3RvZ2dsZWQiOmZhbHNlLCJlcnJvciI6IiIsImhpZGRlbiI6ZmFsc2V9LHsiZGVzY3JpcHRpb24iOiJDaGVjayBpZiB5b3Ugd2FudCB0byB2ZXJpZnkgcmVxdWVzdCIsImlkIjoiIiwibmFtZSI6InNzbF92ZXJpZnkiLCJleGFtcGxlIjoiRmFsc2UiLCJ2YWx1ZSI6IiIsIm11bHRpbGluZSI6ZmFsc2UsIm11bHRpc2VsZWN0IjpmYWxzZSwib3B0aW9ucyI6WyJGYWxzZSIsIlRydWUiXSwiYWN0aW9uX2ZpZWxkIjoiIiwidmFyaWFudCI6IiIsInJlcXVpcmVkIjpmYWxzZSwiY29uZmlndXJhdGlvbiI6ZmFsc2UsInRhZ3MiOm51bGwsInNjaGVtYSI6eyJ0eXBlIjoic3RyaW5nIn0sInNraXBfbXVsdGljaGVjayI6ZmFsc2UsInZhbHVlX3JlcGxhY2UiOm51bGwsInVuaXF1ZV90b2dnbGVkIjpmYWxzZSwiZXJyb3IiOiIiLCJoaWRkZW4iOmZhbHNlfSx7ImRlc2NyaXB0aW9uIjoiVGhlIGJvZHkgdG8gdXNlIiwiaWQiOiIiLCJuYW1lIjoiYm9keSIsImV4YW1wbGUiOiJ7XCJ1c2VybmFtZVwiOiBcImV4YW1wbGVfdXNlclwiLCBcImVtYWlsXCI6IFwidXNlckBleGFtcGxlLmNvbVwifSIsInZhbHVlIjoiIiwibXVsdGlsaW5lIjp0cnVlLCJtdWx0aXNlbGVjdCI6ZmFsc2UsIm9wdGlvbnMiOm51bGwsImFjdGlvbl9maWVsZCI6IiIsInZhcmlhbnQiOiIiLCJyZXF1aXJlZCI6ZmFsc2UsImNvbmZpZ3VyYXRpb24iOmZhbHNlLCJ0YWdzIjpudWxsLCJzY2hlbWEiOnsidHlwZSI6InN0cmluZyJ9LCJza2lwX211bHRpY2hlY2siOmZhbHNlLCJ2YWx1ZV9yZXBsYWNlIjpudWxsLCJ1bmlxdWVfdG9nZ2xlZCI6ZmFsc2UsImVycm9yIjoiIiwiaGlkZGVuIjpmYWxzZX1dLCJleGVjdXRpb25fdmFyaWFibGUiOnsiZGVzY3JpcHRpb24iOiIiLCJpZCI6IiIsIm5hbWUiOiIiLCJ2YWx1ZSI6IiJ9LCJyZXR1cm5zIjp7ImRlc2NyaXB0aW9uIjoiIiwiZXhhbXBsZSI6IiIsImlkIjoiIiwic2NoZW1hIjp7InR5cGUiOiJzdHJpbmcifX0sImF1dGhlbnRpY2F0aW9uX2lkIjoiIiwiZXhhbXBsZSI6IiIsImF1dGhfbm90X3JlcXVpcmVkIjpmYWxzZSwic291cmNlX3dvcmtmbG93IjoiIiwicnVuX21hZ2ljX291dHB1dCI6ZmFsc2UsInJ1bl9tYWdpY19pbnB1dCI6ZmFsc2UsImV4ZWN1dGlvbl9kZWxheSI6MCwicmVxdWlyZWRfYm9keV9maWVsZHMiOm51bGwsImNhdGVnb3J5X2xhYmVsIjpudWxsLCJleGFtcGxlX3Jlc3BvbnNlIjoiIn1dLCJ0YWdzIjpbIlNPQVIiLCJBdXRvbWF0aW9uIiwiU2h1ZmZsZSJdLCJjYXRlZ29yaWVzIjpbIk90aGVyIl0sImNyZWF0ZWQiOjE2ODI4MDYzOTAsImVkaXRlZCI6MTc0MDY2MDY1NiwibGFzdF9ydW50aW1lIjowLCJ2ZXJzaW9ucyI6bnVsbCwibG9vcF92ZXJzaW9ucyI6bnVsbCwib3duZXIiOiIwZDg4NGZjOC03ZDdhLTRiOTgtYWU0OC1lM2M0MThiYzEwYTEiLCJzaGFyaW5nX2NvbmZpZyI6IiIsInB1YmxpYyI6dHJ1ZSwicHVibGlzaGVkX2lkIjoiIiwiY2hpbGRfaWRzIjpbImQyYWFlNjNiN2E4NjYyOGU0NzZhNzI5ZWQ2OTNiZGRiIiwiZTI3MzUwMTJhMjFjMzZiYWE4ZDVhMjgzNmYwNTUyMjYiLCI1Mzk5ZmMzMWQzOGExMDQyYzljZDQ1OWI2NTk3MjNiMSIsImZjOTJjMWQ4MDZkZjBjOTZmMGMxNTJhN2I0M2IyODc4IiwiOWViNzg5MGFlMGFkMDlkNjQ4OGU2YmQ4NmFmMmQ0NWMiXSwicmVmZXJlbmNlX29yZyI6Ijc3ZDkxOGIzLWIzYTktNDFhZS1iZGUxLWI1MjkzYzUyYWVmMSIsInJlZmVyZW5jZV91cmwiOiIiLCJhY3Rpb25fZmlsZV9wYXRoIjoiIiwidGVtcGxhdGUiOmZhbHNlLCJkb2N1bWVudGF0aW9uIjoiIiwiZGVzY3JpcHRpb24iOiJJbnRlZ3JhdGlvbnMgdG8gZXhlY3V0ZSBhY3Rpb25zIGluIFNodWZmbGUiLCJkb2N1bWVudGF0aW9uX2Rvd25sb2FkX3VybCI6IiIsInByaW1hcnlfdXNlY2FzZXMiOm51bGwsInNraXBwZWRfYnVpbGQiOmZhbHNlLCJyZWZlcmVuY2VfaW5mbyI6eyJvbnByZW1fYmFja3VwIjpmYWxzZSwiaXNfcGFydG5lciI6ZmFsc2UsInBhcnRuZXJfY29udGFjdHMiOiIiLCJkb2N1bWVudGF0aW9uX3VybCI6IiIsImdpdGh1Yl91cmwiOiIiLCJ0cmlnZ2VycyI6bnVsbH0sImJsb2dwb3N0IjoiIiwidmlkZW8iOiIiLCJjb21wYW55X3VybCI6IiIsImNvbnRyaWJ1dG9ycyI6WyIwZDg4NGZjOC03ZDdhLTRiOTgtYWU0OC1lM2M0MThiYzEwYTEiXSwicmV2aXNpb25faWQiOiIiLCJjb2xsZWN0aW9uIjoiIn0=\"}"
}

// Should become a proper backend thing LOL
func GetUsecaseDataOld() string {
	return (`[
    {
        "name": "1. Collect",
        "color": "#FB47A0",
        "list": [
            {
                "name": "Email management",
				"priority": 100,
				"type": "communication",
				"last": "cases", 
                "items": {
                    "name": "Release a quarantined message",
                    "items": {}
                }
            },
            {
                "name": "EDR to ticket",
				"priority": 100,
				"type": "edr",
				"last": "cases",
                "items": {
                    "name": "Get host information",
                    "items": {}
                }
            },
            {
                "name": "SIEM to ticket",
				"priority": 100,
				"type": "siem",
				"last": "cases",
				"description": "Ensure tickets are forwarded to the correct destination. Alternatively add enrichment on its way there.",
				"video": "https://www.youtube.com/watch?v=FBISHA7V15c&t=197s&ab_channel=OpenSecure",
				"blogpost": "https://medium.com/shuffle-automation/introducing-shuffle-an-open-source-soar-platform-part-1-58a529de7d12",
				"reference_image": "/images/detectionframework.png",
                "items": {}
            }        
		]
    },
    {
        "name": "2. Enrich",
        "color": "#f4c20d",
        "list": [
            {
                "name": "Internal Enrichment",
				"priority": 100,
				"type": "intel",
                "items": {
                    "name": "...",
                    "items": {}
                }
            },
            {
                "name": "External Enrichment",
				"priority": 90,
				"type": "intel",
                "items": {
                    "name": "...",
                    "items": {}
                }
            },
            {
                "name": "Sandbox",
				"priority": 60,
				"type": "intel",
                "items": {
                    "name": "Use a sandbox to analyze",
                    "items": {}
                }
            }
        ]
    },
    {
        "name": "3. Detect",
        "color": "#3cba54",
        "list": [
            {
                "name": "Search SIEM (Sigma)",
				"priority": 90,
				"type": "siem",
				"last": "cases",
                "items": {
                    "name": "Endpoint",
                    "items": {}
                }
            },
            {
                "name": "Search EDR (OSQuery)",
				"type": "edr",
				"priority": 90,
				"last": "cases",
                "items": {}
            },
            {
                "name": "Search emails (Sublime)",
				"priority": 90,
				"type": "communication",
				"last": "cases",
                "items": {
                    "name": "Check headers and IOCs",
                    "items": {}
                }
            },
            {
                "name": "Automate Threathunt (Kestrel)",
				"priority": 50,
				"type": "edr",
				"last": "cases",
                "items": {}
            },
            {
                "name": "Search IOCs (ioc-finder)",
				"priority": 50,
				"type": "intel",
				"last": "cases",
                "items": {}
            },
            {
                "name": "Search files (Yara)",
				"priority": 50,
				"type": "intel",
				"last": "cases",
                "items": {}
            },
            {
                "name": "Memory Analysis (Volatility)",
				"priority": 50,
				"type": "intel",
                "items": {}
            },
            {
                "name": "IDS & IPS (Snort/Surricata)",
				"priority": 50,
				"type": "network",
				"last": "cases",
                "items": {}
            },
            {
                "name": "Honeypot access",
				"priority": 50,
				"type": "network",
				"last": "cases",
                "items": {
                    "name": "...",
                    "items": {}
                }
            }
        ]
    },
    {
        "name": "4. Respond",
        "color": "#4885ed",
        "list": [
            {
                "name": "Isolate Host",
				"old_name": "Quarantine host(s)",
				"priority": 80,
				"type": "edr",
                "items": {}
            },
            {
                "name": "Block an IP",
				"old_name": "Block IPs, URLs, Domains and Hashes",
				"priority": 75,
				"type": "network",
                "items": {}
            },
            {
                "name": "Kill a process",
				"priority": 50,
				"type": "edr",
                "items": {}
            },
            {
                "name": "Lock account",
				"old_name": "Lock/Delete/Reset account",
				"priority": 70,
				"type": "iam",
                "items": {}
            }
        ]
    },
    {
        "name": "5. Verify",
        "color": "#7f00ff",
        "list": [
            {
                "name": "Discover vulnerabilities",
								"priority": 80,
								"type": "assets",
                "items": {}
            },
            {
                "name": "Discover assets",
				"priority": 80,
				"type": "assets",
                "items": {}
            },
            {
                "name": "Ensure policies are followed",
				"priority": 80,
				"type": "assets",
                "items": {}
            },
            {
                "name": "Find Inactive users",
				"priority": 50,
				"type": "iam",
                "items": {}
            },
            {
                "name": "Botnet tracker",
				"priority": 50,
				"type": "network",
                "items": {}
            },
            {
                "name": "Ensure access rights match HR systems",
				"priority": 50,
				"type": "iam",
                "items": {}
            },
            {
                "name": "Ensure onboarding is followed",
				"priority": 50,
				"type": "iam",
                "items": {}
            },
            {
                "name": "Track third party SaaS apps",
				"priority": 50,
				"type": "iam",
                "items": {}
            },
            {
                "name": "Devices used for your cloud account",
				"priority": 50,
				"type": "assets",
                "items": {}
            },
            {
                "name": "Too much access in GCP/Azure/AWS other clouds",
				"priority": 50,
				"type": "assets",
                "items": {}
            },
            {
                "name": "Certificate validation",
				"priority": 50,
				"type": "assets",
                "items": {}
            },
            {
                "name": "Monitor domain creation and expiration",
				"priority": 50,
				"type": "assets",
                "items": {}
            },
            {
                "name": "Monitor new DNS entries for domain with passive DNS",
				"priority": 50,
				"type": "assets",
                "items": {}
            },
            {
                "name": "Monitor and track password dumps",
				"priority": 50,
				"type": "assets",
                "items": {}
            },
            {
                "name": "Monitor for mentions of domain on darknet sites",
				"priority": 50,
				"type": "assets",
                "items": {}
            },
            {
                "name": "Reporting",
				"priority": 50,
				"type": "assets",
				"keywords": ["report", "reporting", "sheets", "excel"],
				"keyword_matches": 1,
                "items": {
                    "name": "Monthly reports",
                    "items": {
                        "name": "...",
                        "items": {}
                    }
                }
            }
        ]
    }
]`)
}

func GetUsecaseData() string {
	return (`[
  {
    "name": "Ingest & Tool Setup",
    "description": "Connect your tools and get data flowing in. Start here.",
    "color": "#E7B008",
    "phase": "ingest",
    "step": 1,
    "list": [
      {
        "name": "Email reports",
        "type": "Email",
        "destination": "Cases",
        "running": false,
        "disabled": false,
        "id": "email_case_management_1",
        "source_id": "email",
        "target_id": "case_management",
        "tags": [
          "Alert",
          "Logs"
        ],
        "description": "User-reported phishing emails create cases for triage. Automating intake with deduplication and auto-enrichment drastically cuts analyst workload.",
        "agentic_description": "An agent parses reported emails, extracts and enriches all IOCs, determines phishing verdict using threat intel, and auto-closes low-risk reports while escalating confirmed campaigns.",
        "automation_label": "Ingest Tickets",
        "automation_category": "cases",
        "automation_area": "automatic_ingestion"
      },
      {
        "name": "SIEM alerts",
        "type": "SIEM",
        "destination": "Cases",
        "running": false,
        "disabled": false,
        "id": "siem_case_management_1",
        "source_id": "siem",
        "target_id": "case_management",
        "tags": [
          "Alert",
          "Detection",
          "Logs"
        ],
        "description": "SIEM-generated alerts are the primary trigger for new cases. Automating this flow ensures no critical detection goes uninvestigated and reduces mean time to respond (MTTR).",
        "agentic_description": "An agent triages incoming alerts, deduplicates them against open cases, scores severity using threat intel context, and auto-assigns to the right analyst based on type and on-call schedule.",
        "automation_label": "Ingest Tickets",
        "automation_category": "cases",
        "automation_area": "automatic_ingestion"
      },
      {
        "name": "EDR alerts",
        "type": "EDR",
        "destination": "Cases",
        "running": false,
        "disabled": false,
        "id": "edr_case_management_1",
        "source_id": "edr",
        "target_id": "case_management",
        "tags": [
          "Alert",
          "Detection"
        ],
        "description": "EDR-generated alerts (malware detections, suspicious process executions, ransomware behavior) are forwarded directly to Case Management to open or update incidents, bypassing the SIEM for faster response on high-confidence endpoint detections.",
        "agentic_description": "An agent evaluates EDR alert confidence, correlates with related endpoint events, determines if it belongs to an existing case, and either updates the case or creates a new one with a pre-filled investigation timeline.",
        "automation_label": "Ingest Tickets",
        "automation_category": "cases",
        "automation_area": "automatic_ingestion"
      },
      {
        "name": "Flow logs",
        "type": "Network",
        "destination": "SIEM",
        "running": false,
        "disabled": true,
        "id": "network_siem_1",
        "source_id": "network",
        "target_id": "siem",
        "tags": [
          "Logs",
          "Detection"
        ],
        "description": "Network flow logs (NetFlow, DNS, proxy) give the SIEM east-west and north-south visibility. Without them, lateral movement and C2 traffic go undetected.",
        "agentic_description": "An agent monitors ingested flow logs for anomalous patterns (beaconing, port scans, unusual data volumes), generates hypotheses, and creates enriched SIEM alerts with analyst-ready summaries.",
        "automation_area": "automatic_ingestion",
        "manual_verification": true
      },
      {
        "name": "Audit logs",
        "type": "Cloud",
        "destination": "SIEM",
        "running": false,
        "disabled": true,
        "id": "cloud_siem_1",
        "source_id": "cloud",
        "target_id": "siem",
        "tags": [
          "Logs",
          "Detection"
        ],
        "description": "Cloud audit logs (CloudTrail, Activity Log, Audit Logs) provide visibility into API calls, configuration changes, and access patterns across cloud environments.",
        "agentic_description": "An agent detects anomalous API call patterns, privilege escalation, and misconfiguration events in cloud audit logs, then generates prioritized SIEM alerts with remediation context.",
        "automation_area": "automatic_ingestion",
        "manual_verification": true
      },
      {
        "name": "Endpoint logs",
        "type": "Assets",
        "destination": "SIEM",
        "running": false,
        "disabled": true,
        "id": "asset_management_siem_1",
        "source_id": "asset_management",
        "target_id": "siem",
        "tags": [
          "Logs",
          "Detection",
          "Alert"
        ],
        "description": "Forwarding endpoint telemetry and asset logs (process events, file changes, network connections, vulnerability scan results) to the SIEM enriches correlation and enables asset-aware detections.",
        "agentic_description": "An agent normalises endpoint telemetry from diverse agents, tags each event with asset criticality and owner from the CMDB, and forwards structured logs to the SIEM with context that tunes alert priority.",
        "automation_area": "automatic_ingestion",
        "manual_verification": true
      },
      {
        "name": "Vulnerability Ingestion",
        "type": "Assets",
        "destination": "Cases",
        "running": false,
        "disabled": false,
        "id": "vulnerability_ingestion_1",
        "source_id": "asset_management",
        "target_id": "case_management",
        "tags": [
          "Ingest",
          "Vulnerability",
          "Logs"
        ],
        "description": "Ingest vulnerability findings (CVEs, misconfigurations, missing patches) from your scanners into a unified inventory so they can be correlated with assets and incidents.",
        "agentic_description": "An agent normalizes scanner output across vendors, deduplicates findings per asset, enriches each CVE with exploitability and threat intel, and keeps the vulnerability inventory continuously up to date.",
        "automation_label": "Ingest Vulnerabilities",
        "automation_category": "vulnerabilities",
        "automation_area": "automatic_ingestion",
        "custom_action": {
          "label": "Configure Vulnerabilities",
          "href": "/vulnerabilities",
          "description": "Open the vulnerability inventory to ingest CVEs from your scanners."
        }
      },
      {
        "name": "IOC feeds",
        "type": "Threat Intel",
        "destination": "Cases",
        "running": true,
        "disabled": false,
        "id": "threat_intel_ingest_1",
        "source_id": "threat_intel",
        "target_id": "case_management",
        "tags": [
          "Ingest",
          "Threat Intel",
          "Feeds",
          "IOCs"
        ],
        "description": "Ingest indicator of compromise (IOC) feeds from open-source intelligence (OSINT), commercial threat feeds, and ISACs into Shuffle to detect malicious IPs, domains, hashes, and URLs.",
        "agentic_description": "An agent continuously ingests and deduplicates threat feeds, normalizes indicators, tracks source confidence, and stages them for real-time incident matching.",
        "automation_label": "Enable Threat feeds",
        "automation_category": "cases",
        "automation_area": "threat_intel",
        "custom_action": {
          "label": "Threat Feeds",
          "href": "/incidents/threat-feeds",
          "description": "IOC feeds and Threat feeds refer to the same thing — manage your configured threat feeds and IOC sources."
        }
      }
    ]
  },
  {
    "name": "Context & Correlation",
    "description": "Enrich alerts with intelligence, assets, and identity data.",
    "color": "#1AC4E6",
    "phase": "correlation",
    "step": 2,
    "list": [
      {
        "name": "Telemetry",
        "type": "EDR",
        "destination": "SIEM",
        "running": false,
        "disabled": true,
        "id": "edr_siem_1",
        "source_id": "edr",
        "target_id": "siem",
        "tags": [
          "Logs",
          "Detection",
          "Correlation"
        ],
        "description": "Endpoint telemetry (process trees, file hashes, registry changes) enriches SIEM detections with host-level context, enabling accurate correlation rules.",
        "agentic_description": "An agent cross-references endpoint telemetry with known attack patterns, surfaces hidden process chains, and annotates SIEM events with host risk scores before they reach an analyst.",
        "automation_area": "correlation",
        "manual_verification": true
      },
      {
        "name": "Auth logs",
        "type": "IAM",
        "destination": "SIEM",
        "running": false,
        "disabled": true,
        "id": "iam_siem_1",
        "source_id": "iam",
        "target_id": "siem",
        "tags": [
          "Logs",
          "Detection",
          "Correlation"
        ],
        "description": "Authentication and authorization logs reveal credential abuse, impossible travel, privilege escalation, and brute-force attempts across the identity layer.",
        "agentic_description": "An agent detects impossible travel, credential stuffing patterns, and privilege escalation attempts in auth logs, then creates SIEM alerts with user risk context and recommended actions.",
        "automation_area": "correlation",
        "manual_verification": true
      },
      {
        "name": "Enrichment",
        "type": "Threat Intel",
        "destination": "Cases",
        "running": true,
        "disabled": false,
        "id": "threat_intel_case_management_1",
        "source_id": "threat_intel",
        "target_id": "case_management",
        "tags": [
          "Intel",
          "Correlation",
          "Context"
        ],
        "description": "Threat intelligence enriches cases with reputation scores, malware families, threat actor attribution, and related IOCs — giving analysts immediate context.",
        "agentic_description": "An agent autonomously enriches all observables in a case, maps findings to MITRE ATT&CK, identifies related campaigns, and updates case severity and recommended playbook based on findings.",
        "automation_label": "Enable Threat feeds",
        "automation_category": "cases",
        "automation_area": "threat_intel"
      },
      {
        "name": "Asset context",
        "type": "Assets",
        "destination": "Cases",
        "running": false,
        "disabled": true,
        "id": "asset_management_case_management_1",
        "source_id": "asset_management",
        "target_id": "case_management",
        "tags": [
          "Context",
          "Correlation"
        ],
        "description": "Asset context (owner, criticality, business unit, OS) helps analysts prioritize cases and understand blast radius during an incident.",
        "agentic_description": "An agent automatically fetches asset owner, business criticality, and known vulnerabilities for every observable in a case, recalculates impact score, and suggests prioritization.",
        "automation_area": "correlation"
      },
      {
        "name": "Vulnerability Correlation",
        "type": "Assets",
        "destination": "Cases",
        "running": false,
        "disabled": false,
        "id": "asset_management_case_management_vuln_1",
        "source_id": "asset_management",
        "target_id": "case_management",
        "tags": [
          "Context",
          "Correlation",
          "Vulnerability"
        ],
        "description": "Correlate known vulnerabilities (CVEs, misconfigurations, missing patches) on affected assets with active incidents — surfacing exploitable weaknesses that elevate risk and guide containment priorities.",
        "agentic_description": "An agent matches observables and affected hosts in a case against the vulnerability inventory, identifies exploitable CVEs aligned with the attack technique, recalculates incident severity, and recommends remediation or compensating controls.",
        "automation_label": "Vulnerability Correlation",
        "automation_category": "cases",
        "automation_area": "correlation"
      },
      {
        "name": "Phishing IOCs",
        "type": "Email",
        "destination": "Threat Intel",
        "running": false,
        "disabled": true,
        "id": "email_threat_intel_1",
        "source_id": "email",
        "target_id": "threat_intel",
        "tags": [
          "Intel",
          "Correlation",
          "Logs"
        ],
        "description": "Extracting IOCs from phishing emails (sender domains, URLs, attachments) and feeding them into threat intel platforms helps detect broader campaigns.",
        "agentic_description": "An agent detonates suspicious attachments and URLs in a sandbox, extracts all IOCs, correlates with known campaigns, and auto-publishes confirmed indicators to the threat intel platform.",
        "automation_area": "threat_intel"
      },
      {
        "name": "Identity events",
        "type": "Cloud",
        "destination": "IAM",
        "running": false,
        "disabled": true,
        "id": "cloud_iam_1",
        "source_id": "cloud",
        "target_id": "iam",
        "tags": [
          "Logs",
          "Correlation",
          "Detection"
        ],
        "description": "Cloud identity events (role changes, permission grants, federation configs) feed IAM monitoring to detect privilege escalation in cloud environments.",
        "agentic_description": "An agent tracks excessive permission grants, detects role assumption chains indicating privilege escalation, and triggers automated least-privilege review recommendations in IAM.",
        "automation_area": "correlation",
        "manual_verification": true
      },
      {
        "name": "Resource inventory",
        "type": "Cloud",
        "destination": "Assets",
        "running": false,
        "disabled": true,
        "id": "cloud_asset_management_1",
        "source_id": "cloud",
        "target_id": "asset_management",
        "tags": [
          "Logs",
          "Context"
        ],
        "description": "Auto-syncing cloud resources into the asset inventory ensures the CMDB stays current, preventing blind spots in vulnerability management and incident response.",
        "agentic_description": "An agent continuously reconciles cloud inventory with the CMDB, flags newly exposed resources, identifies shadow IT, and marks assets with missing security controls for immediate action.",
        "automation_area": "correlation",
        "manual_verification": true
      },
      {
        "name": "Incident Routing Rules",
        "type": "Cases",
        "destination": "Cases",
        "running": false,
        "disabled": false,
        "id": "case_management_incident_routing_1",
        "source_id": "case_management",
        "target_id": "case_management",
        "tags": [
          "Context",
          "Correlation",
          "Routing"
        ],
        "description": "Route incoming incidents to the right sub-organization based on tenant, source, severity, observables, or any field in the incident payload. Keeps multi-tenant environments tidy and ensures the right team owns each incident from the start.",
        "agentic_description": "An agent evaluates each new incident against your routing rules, decides which sub-organization should own it, and either suggests or executes the move with full audit trail.",
        "automation_area": "correlation",
        "automation_label": "Incident Routing Rules",
        "automation_category": "cases"
      }
    ]
  },
  {
    "name": "Agents & Response Actions",
    "description": "Automate containment, notifications, and remediation.",
    "color": "#EF4444",
    "phase": "response",
    "step": 3,
    "list": [
      {
        "name": "IOC feeds",
        "type": "Threat Intel",
        "destination": "Network",
        "running": true,
        "disabled": true,
        "id": "threat_intel_network_1",
        "source_id": "threat_intel",
        "target_id": "network",
        "tags": [
          "Intel",
          "Response",
          "Prevention"
        ],
        "description": "Threat intel feeds pushed to network devices include IPs, domains, URLs, and ASNs for perimeter blocking, as well as MITRE ATT&CK techniques used to inform detection rule tuning on IDS/IPS and NDR sensors. Network controls act at layer 3–7, so indicator types must be network-observable.",
        "agentic_description": "An agent curates and validates IOC feeds before pushing, deduplicates against existing block rules, removes expired indicators, and maps active techniques to IDS/IPS signatures — ensuring network policy stays accurate without manual review.",
        "automation_label": "Enable Threat feeds",
        "automation_category": "cases",
        "automation_area": "threat_intel"
      },
      {
        "name": "IOC feeds",
        "type": "Threat Intel",
        "destination": "EDR",
        "running": true,
        "disabled": true,
        "id": "threat_intel_edr_1",
        "source_id": "threat_intel",
        "target_id": "edr",
        "tags": [
          "Intel",
          "Response",
          "Prevention",
          "Detection"
        ],
        "description": "Endpoint-targeted IOC feeds include file hashes (MD5/SHA256), process names, registry keys, certificate thumbprints, and parent-child process trees for behavioral blocking. MITRE ATT&CK technique mappings inform custom detection rules. Unlike network devices, EDR can act on host-observable artifacts invisible to the perimeter.",
        "agentic_description": "An agent validates hash and behavioral indicator accuracy against multiple intel sources, maps techniques to EDR rule coverage gaps, prioritizes by threat severity, and generates a blocking report with rollback instructions.",
        "automation_label": "Enable Threat feeds",
        "automation_category": "cases",
        "automation_area": "threat_intel"
      },
      {
        "name": "Notifications",
        "type": "Cases",
        "destination": "Communication",
        "running": false,
        "disabled": false,
        "id": "case_management_communication_1",
        "source_id": "case_management",
        "target_id": "communication",
        "tags": [
          "Response",
          "Alert"
        ],
        "description": "Automated notifications keep stakeholders informed of incident status, escalations, and required actions — critical for SLA compliance and coordination.",
        "agentic_description": "An agent drafts context-aware incident summaries, determines the right audience and channel for each update, and adapts tone (technical vs. executive) based on the recipient.",
        "automation_label": "Notifications",
        "automation_category": "cases",
        "automation_area": "notifications"
      },
      {
        "name": "Disable accounts",
        "type": "Cases",
        "destination": "IAM",
        "running": false,
        "disabled": true,
        "id": "case_management_iam_1",
        "source_id": "case_management",
        "target_id": "iam",
        "tags": [
          "Response",
          "Containment"
        ],
        "description": "When a compromised account is identified, automated disablement through IAM stops the attacker from maintaining access while the investigation continues.",
        "agentic_description": "An agent validates the compromise signal, checks the user's business criticality, executes targeted disablement or session revocation, and documents the action with rollback steps in the case.",
        "automation_area": "response"
      },
      {
        "name": "Containment",
        "type": "Cases",
        "destination": "EDR",
        "running": false,
        "disabled": true,
        "id": "case_management_edr_1",
        "source_id": "case_management",
        "target_id": "edr",
        "tags": [
          "Response",
          "Containment"
        ],
        "description": "Network isolation or process killing on compromised endpoints contains the threat, preventing lateral movement while preserving forensic evidence.",
        "agentic_description": "An agent determines the right containment scope (process, network, host), triggers isolation, collects forensic artifacts autonomously, and creates a detailed timeline for the investigation.",
        "automation_area": "response"
      },
      {
        "name": "Cloud response",
        "type": "Cases",
        "destination": "Cloud",
        "running": false,
        "disabled": true,
        "id": "case_management_cloud_1",
        "source_id": "case_management",
        "target_id": "cloud",
        "tags": [
          "Response",
          "Containment"
        ],
        "description": "Automated response actions in cloud environments — revoking keys, isolating instances, modifying security groups — contain threats before they spread across cloud infrastructure.",
        "agentic_description": "An agent validates cloud response actions against blast radius, executes targeted remediation (revoke key, modify SG, snapshot + terminate instance), and logs all changes with rollback instructions.",
        "automation_area": "response"
      },
      {
        "name": "Block rules",
        "type": "Cases",
        "destination": "Network",
        "running": false,
        "disabled": true,
        "id": "case_management_network_1",
        "source_id": "case_management",
        "target_id": "network",
        "tags": [
          "Response",
          "Prevention",
          "Containment"
        ],
        "description": "Pushing firewall block rules from cases to network devices enables immediate perimeter-level containment of malicious IPs, domains, and traffic patterns.",
        "agentic_description": "An agent validates block rule candidates against allowlists and business-critical services, pushes rules to the right network segments, and auto-expires them with case closure.",
        "automation_area": "response"
      },
      {
        "name": "Quarantine",
        "type": "Cases",
        "destination": "Email",
        "running": false,
        "disabled": true,
        "id": "case_management_email_1",
        "source_id": "case_management",
        "target_id": "email",
        "tags": [
          "Response",
          "Containment"
        ],
        "description": "Quarantining or purging malicious emails from mailboxes during an active investigation prevents additional users from falling victim to the same campaign.",
        "agentic_description": "An agent searches all mailboxes for campaign variants, bulk-quarantines matching emails, notifies impacted users with safe-messaging guidance, and reports scope to the case.",
        "automation_area": "response"
      },
      {
        "name": "Forward Tickets",
        "type": "Cases",
        "destination": "Cases",
        "running": false,
        "disabled": false,
        "id": "case_management_cases_forward_1",
        "source_id": "case_management",
        "target_id": "case_management",
        "tags": [
          "Response",
          "Sync"
        ],
        "description": "Forward incident updates, status changes, and resolution notes to external ticketing systems, keeping all platforms in sync and ensuring stakeholders on other tools stay informed.",
        "agentic_description": "An agent detects significant case updates (status changes, new findings, escalations) and pushes structured updates to connected ticketing systems, mapping fields and priorities to each platform's schema.",
        "automation_label": "Forward Tickets",
        "automation_category": "cases",
        "automation_area": "forward_updates"
      },
      {
        "name": "Assign & Escalate",
        "type": "Cases",
        "destination": "Cases",
        "running": false,
        "disabled": false,
        "id": "case_management_assign_escalate_1",
        "source_id": "case_management",
        "target_id": "case_management",
        "tags": [
          "Response",
          "Assignment",
          "Escalation"
        ],
        "description": "Automatically assign incoming incidents to the right analyst based on on-call schedules, workload, and expertise. Escalate unacknowledged or aging incidents to the next tier to ensure SLA compliance.",
        "agentic_description": "An agent evaluates incoming incidents against team schedules, analyst skill sets, and current workload, assigns ownership, and monitors for SLA breaches to trigger automatic escalation to the next responder or management.",
        "automation_label": "Assign & Escalate",
        "automation_category": "cases",
        "automation_area": "assign_escalate"
      },
      {
        "name": "Schedules & Phone Notifications",
        "type": "Cases",
        "destination": "Communication",
        "running": false,
        "disabled": false,
        "id": "case_management_schedules_notifications_1",
        "source_id": "case_management",
        "target_id": "communication",
        "tags": [
          "Response",
          "On-Call",
          "Mobile",
          "Escalation",
          "Paging"
        ],
        "description": "Trigger phone notifications and emergency paging via the Shuffle Mobile App based on on-call team schedules, with automatic escalations across response tiers.",
        "agentic_description": "An agent monitors incoming critical incidents, determines the active on-call responder for the current shift, dispatches mobile app phone notifications and siren paging, and automatically escalates to higher tiers if unacknowledged.",
        "automation_label": "Schedules & Phone Notifications",
        "automation_category": "cases",
        "automation_area": "schedules_notifications"
      },
      {
        "name": "Vulnerability Response",
        "type": "Assets",
        "destination": "Cases",
        "running": false,
        "disabled": true,
        "support_only": true,
        "id": "asset_management_case_management_vuln_response_1",
        "source_id": "asset_management",
        "target_id": "case_management",
        "tags": [
          "Response",
          "Vulnerability",
          "Remediation"
        ],
        "description": "Automatically open remediation tasks, patch tickets, or compensating-control workflows for vulnerabilities discovered during incident investigation — closing the loop between detection and fix.",
        "agentic_description": "An agent triages each confirmed exploitable CVE on an affected host, opens a remediation ticket with owner and SLA, applies a compensating control where possible, and tracks the fix back to the originating incident.",
        "automation_area": "response",
        "custom_action": {
          "label": "Configure Vulnerabilities",
          "href": "/vulnerabilities",
          "description": "Open the vulnerability inventory to wire up remediation workflows."
        }
      },
      {
        "name": "Host Monitoring",
        "type": "Cases",
        "destination": "Assets",
        "running": false,
        "disabled": false,
        "id": "case_management_asset_management_monitors_1",
        "source_id": "case_management",
        "target_id": "asset_management",
        "tags": [
          "Response",
          "Monitoring",
          "Endpoint"
        ],
        "description": "Deploy host monitors to endpoints for real-time telemetry collection, compliance checks, and on-demand response action execution. Monitors enable direct interaction with hosts during investigations and continuous visibility into endpoint state.",
        "agentic_description": "An agent identifies hosts missing monitor coverage, generates the appropriate deployment command for each platform, tracks rollout status, and verifies telemetry is flowing back into the platform after install.",
        "automation_label": "Host Monitoring",
        "automation_category": "cases",
        "automation_area": "response",
        "custom_action": {
          "label": "Deploy Host Monitor",
          "href": "/monitors?add_host=true",
          "description": "Open the monitor deployment dialog to register a new host."
        }
      },
      {
        "name": "AI Incident Handling",
        "type": "Cases",
        "destination": "Cases",
        "running": false,
        "disabled": false,
        "id": "case_management_agent_ai_incident_handling_1",
        "source_id": "case_management",
        "target_id": "case_management",
        "tags": [
          "Response",
          "AI",
          "Agent",
          "Triage"
        ],
        "description": "Hand off new incidents to an AI Agent that triages, enriches, and resolves them end-to-end — assigning owners, gathering observables, executing safe response actions, and escalating only the cases that need a human.",
        "agentic_description": "An AI Agent picks up every new incident, builds full context from connected tools, decides the next-best action (assign, enrich, contain, close), executes the safe ones automatically, and queues high-impact actions for analyst approval.",
        "automation_area": "response",
        "custom_action": {
          "label": "Configure AI Agents",
          "href": "/agents",
          "description": "Open the Agents page to enable AI incident handling and choose which tools the agent may use."
        }
      }
    ]
  }
]`)
}

func getRelevantPeopleCode() string {
	return `# \${skip_liquid}\$
import json
import random
from datetime import datetime, time, timezone
from zoneinfo import ZoneInfo

def safe_parse_json(val, default=None):
    if val is None:
        return default
    if isinstance(val, (dict, list)):
        return val
    s = str(val).strip()
    if not s or s.startswith("$"):
        return default
    try:
        parsed = json.loads(s)
        if isinstance(parsed, str) and (parsed.startswith("{") or parsed.startswith("[")):
            try:
                parsed = json.loads(parsed)
            except Exception:
                pass
        return parsed
    except Exception:
        return default

cur_exec = safe_parse_json(r"""$exec""", {})
if not isinstance(cur_exec, dict):
    cur_exec = {}

raw_schedules = safe_parse_json(r"""$get_assignment_schedules.value.userSchedules""", [])
if not raw_schedules:
    raw_wrapper = safe_parse_json(r"""$get_assignment_schedules""", {})
    if isinstance(raw_wrapper, dict):
        raw_schedules = raw_wrapper.get("value", {})
        if isinstance(raw_schedules, dict):
            raw_schedules = raw_schedules.get("userSchedules", [])

if not isinstance(raw_schedules, list):
    raw_schedules = []

users = raw_schedules

def is_user_active(user, now_utc):
    if not isinstance(user, dict):
        return False
    if not user.get("enabled"):
        return False

    raw_scheds = user.get("schedules")
    if isinstance(raw_scheds, str):
        raw_scheds = safe_parse_json(raw_scheds, [])
    if not isinstance(raw_scheds, list):
        return False

    for sched in raw_scheds:
        if not isinstance(sched, dict):
            continue
        try:
            tz_str = sched.get("timezone") or "UTC"
            if not isinstance(tz_str, str):
                tz_str = "UTC"
            try:
                tz = ZoneInfo(tz_str)
            except Exception:
                tz = ZoneInfo("UTC")

            now_local = now_utc.astimezone(tz)

            start_date_str = sched.get("startDate")
            end_date_str = sched.get("endDate")
            if start_date_str and end_date_str:
                start_date = datetime.fromisoformat(str(start_date_str)).date()
                end_date = datetime.fromisoformat(str(end_date_str)).date()
                if not (start_date <= now_local.date() <= end_date):
                    continue

            days = sched.get("daysOfWeek")
            if isinstance(days, str):
                days = [x.strip() for x in days.split(",") if x.strip()]
            elif isinstance(days, (int, float)):
                days = [int(days)]
            elif not isinstance(days, (list, tuple, set)):
                days = []
            if days:
                # UI uses JS weekday indices (0=Sun, 1..6=Mon..Sat); also accept 7=Sun for legacy configs.
                weekday_js = now_local.isoweekday() % 7
                weekday_iso = now_local.isoweekday()
                allowed = set(str(d) for d in days)
                if str(weekday_js) not in allowed and str(weekday_iso) not in allowed:
                    continue

            start_time_str = sched.get("startTime")
            end_time_str = sched.get("endTime")
            if start_time_str and end_time_str:
                start_time = time.fromisoformat(str(start_time_str))
                end_time = time.fromisoformat(str(end_time_str))
                now_t = now_local.time()
                if start_time <= end_time:
                    if not (start_time <= now_t <= end_time):
                        continue
                else:
                    # Overnight shift (e.g. 22:00 -> 06:00)
                    if not (now_t >= start_time or now_t <= end_time):
                        continue

            return True
        except Exception:
            continue

    return False

def main():
    now_utc = datetime.now(timezone.utc)

    active_users = []
    tiers = {}
    tier_order = []
    for user in users:
        try:
            if isinstance(user, str):
                user = safe_parse_json(user, {})
            if not isinstance(user, dict):
                continue

            if is_user_active(user, now_utc):
                uid = str(user.get("userId") or user.get("id") or "").split("::")[0]
                uname = str(user.get("userName") or user.get("name") or user.get("email") or "")
                uemail = str(user.get("userEmail") or user.get("email") or "")
                ulevel = str(user.get("escalationLevel") or user.get("level") or "tier1").strip().lower()

                entry = {
                    "userId": uid,
                    "userName": uname,
                    "email": uemail,
                    "level": ulevel,
                }
                active_users.append(entry)
                if ulevel not in tiers:
                    tiers[ulevel] = []
                    tier_order.append(ulevel)
                tiers[ulevel].append(entry)
        except Exception:
            continue

    # Order default tiers first if present, then any custom/team tiers in configured order.
    default_order = ["tier1", "tier2", "tier3", "manager"]
    escalation_chain = [t for t in default_order if t in tiers] + [t for t in tier_order if t not in default_order]

    # Prefer earliest non-manager tier for initial assignment.
    assignee = ""
    if not cur_exec.get("assignee"):
        for tier_key in escalation_chain:
            if tier_key == "manager":
                continue
            candidates = [u["userName"] for u in tiers[tier_key] if u.get("userName")]
            if candidates:
                assignee = random.choice(candidates)
                break

    print(json.dumps({
        "assign": assignee,
        "all_available": active_users,
        "tiers": tiers,
        "escalation_chain": escalation_chain,
    }))

main()
`
}

func handleRelevantPeopleAgentPrepareCode() string {
	return `import json

def safe_parse_json(val, default=None):
    if val is None:
        return default
    if isinstance(val, (dict, list)):
        return val
    s = str(val).strip()
    if not s or s.startswith("$"):
        return default
    try:
        parsed = json.loads(s)
        if isinstance(parsed, str) and (parsed.startswith("{") or parsed.startswith("[")):
            try:
                parsed = json.loads(parsed)
            except Exception:
                pass
        return parsed
    except Exception:
        return default

raw_key = r"""$exec.shuffle_datastore.key"""
raw_cat = r"""$exec.shuffle_datastore.category"""
item_key = raw_key if not raw_key.startswith("$") else ""
item_cat = raw_cat if not raw_cat.startswith("$") else ""

cur_exec = safe_parse_json(r"""$exec""", {})
if not isinstance(cur_exec, dict):
    cur_exec = {}

if item_key and item_cat:
    try:
        db_res = self.get_key(item_key, category=item_cat)
        if isinstance(db_res, dict):
            val = db_res.get("value")
            if isinstance(val, str):
                val = safe_parse_json(val, {})
            if isinstance(val, dict) and val:
                cur_exec = val
        elif isinstance(db_res, str):
            val = safe_parse_json(db_res, {})
            if isinstance(val, dict) and val:
                cur_exec = val
    except Exception:
        pass

if not cur_exec:
    print(json.dumps({
        "success": False,
        "reason": "Failed to find the incident"
    }))
    exit()

activities = cur_exec.get("activity")
if not isinstance(activities, list):
    activities = []

agent_name = ""
ai_agent_activities = []
activities_changed = False

exec_id = getattr(self, "current_execution_id", "")

for activityIndex in range(len(activities)):
    activity = activities[activityIndex]
    if not isinstance(activity, dict):
        continue

    content = str(activity.get("content") or "")
    if "@aiagent" not in content.lower():
        continue

    if not activity.get("ai_handled"):
        activity["ai_handled"] = True
        if exec_id:
            activity["execution_id"] = exec_id
        activities_changed = True
        activities[activityIndex] = activity
    else:
        continue

    agent_name = "default"
    ai_agent_activities.append(activity)

assignee = ""
assignee_outer = safe_parse_json(r"""$find_relevant_people""", {})
if isinstance(assignee_outer, dict):
    msg = assignee_outer.get("message")
    if isinstance(msg, dict):
        assignee = str(msg.get("assign") or "")
    elif "assign" in assignee_outer:
        assignee = str(assignee_outer.get("assign") or "")

assignee_changed = len(assignee) > 0 and "@" in assignee and not cur_exec.get("assignee")

db_updated = False
if activities_changed or assignee_changed:
    if activities_changed:
        cur_exec["activity"] = activities
    if assignee_changed:
        cur_exec["assignee"] = assignee

    if item_key and item_cat:
        try:
            ret = self.set_key(item_key, json.dumps(cur_exec), category=item_cat)
            if (isinstance(ret, dict) and ret.get("success")) or ret is True:
                db_updated = True
        except Exception:
            pass

available_apps = ""
assigned_apps = safe_parse_json(r"""$get_assigned_apps""", {})
app_items = []
if isinstance(assigned_apps, dict):
    val = assigned_apps.get("value")
    if isinstance(val, str):
        val = safe_parse_json(val, [])
    if isinstance(val, list):
        app_items = val
    elif isinstance(assigned_apps.get("data"), list):
        app_items = assigned_apps["data"]
elif isinstance(assigned_apps, list):
    app_items = assigned_apps

for agent_config in app_items:
    if not isinstance(agent_config, dict):
        continue
    if agent_config.get("agent") != agent_name:
        continue
    
    tools = agent_config.get("tools") or []
    for tool in tools:
        if isinstance(tool, dict) and tool.get("name"):
            available_apps += tool["name"] + ","

if len(available_apps) > 0 and available_apps.endswith(","):
    available_apps = available_apps[:-1]

first_agent_activity = ai_agent_activities[0] if len(ai_agent_activities) > 0 else {"content": "", "id": "", "user": ""}

print(json.dumps({
    "assignee": assignee,
    "updated": db_updated,
    "agent": first_agent_activity,
    "assigned_apps": available_apps,
}))`
}

func handleRelevantPeopleAgentResponseCode() string {
	return `import json
import time

def safe_parse_json(val, default=None):
    if val is None:
        return default
    if isinstance(val, (dict, list)):
        return val
    s = str(val).strip()
    if not s or s.startswith("$"):
        return default
    try:
        parsed = json.loads(s)
        if isinstance(parsed, str) and (parsed.startswith("{") or parsed.startswith("[")):
            try:
                parsed = json.loads(parsed)
            except Exception:
                pass
        return parsed
    except Exception:
        return default

raw_key = r"""$exec.shuffle_datastore.key"""
raw_cat = r"""$exec.shuffle_datastore.category"""
item_key = raw_key if not raw_key.startswith("$") else ""
item_cat = raw_cat if not raw_cat.startswith("$") else ""

cur_exec = safe_parse_json(r"""$exec""", {})
if not isinstance(cur_exec, dict):
    cur_exec = {}

if item_key and item_cat:
    try:
        db_res = self.get_key(item_key, category=item_cat)
        if isinstance(db_res, dict):
            val = db_res.get("value")
            if isinstance(val, str):
                val = safe_parse_json(val, {})
            if isinstance(val, dict) and val:
                cur_exec = val
        elif isinstance(db_res, str):
            val = safe_parse_json(db_res, {})
            if isinstance(val, dict) and val:
                cur_exec = val
    except Exception:
        pass

if not cur_exec:
    print(json.dumps({
        "success": False,
        "reason": "Failed to find the incident"
    }))
    exit()

finding_uid = cur_exec.get("finding_uid") or cur_exec.get("id") or item_key
if not finding_uid:
    print(json.dumps({
        "success": False,
        "reason": "No finding_uid in the incident. Not updating."
    }))
    exit()

respond_to = safe_parse_json(r"""$handle_ai_agent_run""", {})
msg = respond_to.get("message") if isinstance(respond_to, dict) else {}
if not isinstance(msg, dict):
    msg = respond_to if isinstance(respond_to, dict) else {}

agent_act = msg.get("agent") or {}
if not isinstance(agent_act, dict) or not agent_act.get("content"):
    print(json.dumps({
        "success": False,
        "reason": "No comment to respond to"
    }))
    exit()

activities = cur_exec.get("activity")
if not isinstance(activities, list):
    activities = []

agent_response = r"""$run_questions.output"""
if agent_response.startswith("$"):
    agent_response = ""

timenow = int(time.time())
exec_id = getattr(self, "current_execution_id", "")

prepared_response = {
    "ai_handled": True,
    "attachments": [],
    "content": agent_response,
    "details": {},
    "id": "comment-%d" % timenow,
    "replyToId": agent_act.get("id", ""), 
    "replyToLabel": agent_act.get("user", ""),
    "timestamp": timenow,
    "type": "comment",
    "user": "@AIAgent",
    "is_agent": True,
    "execution_id": exec_id,
}

currentuser = "@aiagent"
for item in activities:
    if not isinstance(item, dict):
        continue
    if not item.get("replyToId"):
        continue
    if str(item.get("user", "")).lower() == currentuser and item.get("replyToId") == agent_act.get("id"):
        if item.get("content") == agent_response or len(str(item.get("content", ""))) > 0:
            print(json.dumps({
                "success": True,
                "reason": "Already answered with this message"
            }))
            exit()

activities.append(prepared_response)
cur_exec["activity"] = activities

if item_key and item_cat:
    try:
        ret = self.set_key(item_key, json.dumps(cur_exec), category=item_cat)
        if (isinstance(ret, dict) and ret.get("success")) or ret is True:
            print(json.dumps({
                "success": True,
                "updated": True,
                "comment": prepared_response,
            }))
        else:
            print(json.dumps({
                "success": False,
                "updated": False,
                "reason": "Failed to update the activity in the db",
            }))
    except Exception as e:
        print(json.dumps({
            "success": False,
            "updated": False,
            "reason": f"Exception updating activity: {e}",
        }))
else:
    print(json.dumps({
        "success": True,
        "updated": False,
        "comment": prepared_response,
        "reason": "No datastore key to persist to",
    }))`
}

func getConnectToResponderCode() string {
	return buildPagerResponderCode(false, "")
}

func getDynamicEscalateCode(escalateNodeId string) string {
	return buildPagerResponderCode(true, escalateNodeId)
}

func buildPagerResponderCode(isEscalationStep bool, escalateNodeId string) string {
	return fmt.Sprintf(`# \${skip_liquid}\$
import json
import os
import urllib.request
import urllib.error
import urllib.parse

IS_ESCALATION_STEP = %s
ESCALATE_NODE_ID = %q

def safe_parse_json(val, default=None):
    if val is None:
        return default
    if isinstance(val, (dict, list)):
        return val
    s = str(val).strip()
    if not s or s.startswith("$"):
        return default
    try:
        parsed = json.loads(s)
        if isinstance(parsed, str) and (parsed.startswith("{") or parsed.startswith("[")):
            try:
                parsed = json.loads(parsed)
            except Exception:
                pass
        return parsed
    except Exception:
        return default

cur_exec = safe_parse_json(r"""$exec""", {})
if not isinstance(cur_exec, dict):
    cur_exec = {}

relevant_people = safe_parse_json(r"""$find_relevant_people""", {})
if not isinstance(relevant_people, dict):
    relevant_people = {}
if isinstance(relevant_people.get("message"), dict):
    relevant_people = relevant_people["message"]

base_url = (os.environ.get("BASE_URL") or os.environ.get("SHUFFLE_BACKEND_URL") or "http://shuffle-backend:5001").rstrip("/")
auth_header = os.environ.get("AUTHORIZATION") or os.environ.get("SHUFFLE_API_KEY") or ""
exec_id = ""
try:
    exec_id = str(getattr(self, "current_execution_id", "") or "")
    if getattr(self, "url", ""):
        base_url = str(self.url).rstrip("/")
    if getattr(self, "authorization", ""):
        auth_header = str(self.authorization)
except Exception:
    pass
if not exec_id:
    exec_id = str(os.environ.get("EXECUTIONID") or "")

auth_value = f"Bearer {auth_header}" if auth_header and not auth_header.startswith("Bearer ") else auth_header

# Resolve escalation state (either from recursive $exec callback or initial $connect_to_responder).
escalation_chain = cur_exec.get("escalation_chain") if isinstance(cur_exec.get("escalation_chain"), list) else []
if not escalation_chain:
    escalation_chain = relevant_people.get("escalation_chain") if isinstance(relevant_people.get("escalation_chain"), list) else []

tiers_map = cur_exec.get("tiers") if isinstance(cur_exec.get("tiers"), dict) else {}
if not tiers_map:
    tiers_map = relevant_people.get("tiers") if isinstance(relevant_people.get("tiers"), dict) else {}

all_available = cur_exec.get("all_available") if isinstance(cur_exec.get("all_available"), list) else []
if not all_available:
    all_available = relevant_people.get("all_available") or []

if not escalation_chain and tiers_map:
    escalation_chain = [k for k, v in tiers_map.items() if isinstance(v, list) and len(v) > 0]

workflow_id = str(cur_exec.get("workflow_id") or "")
if not workflow_id and exec_id:
    try:
        res_req = urllib.request.Request(
            f"{base_url}/api/v1/streams/results",
            data=json.dumps({"execution_id": exec_id, "authorization": auth_header}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": auth_value},
            method="POST",
        )
        with urllib.request.urlopen(res_req, timeout=5) as r:
            if r.status == 200:
                exec_obj = safe_parse_json(r.read().decode("utf-8"), {})
                if isinstance(exec_obj, dict):
                    wf_obj = exec_obj.get("workflow") if isinstance(exec_obj.get("workflow"), dict) else {}
                    workflow_id = str(exec_obj.get("workflow_id") or wf_obj.get("id") or "")
    except Exception:
        pass

current_step = 0
prev_notif_id = ""

if IS_ESCALATION_STEP:
    prev_out = safe_parse_json(r"""$connect_to_responder""", {})
    if isinstance(prev_out, dict) and isinstance(prev_out.get("message"), dict):
        prev_out = prev_out["message"]
    if not isinstance(prev_out, dict):
        prev_out = {}

    # Recursive callback carries escalation_step & previous_notification_id directly in $exec.
    if "escalation_step" in cur_exec:
        try:
            current_step = int(cur_exec.get("escalation_step") or 0)
        except Exception:
            current_step = 0
        prev_notif_id = str(cur_exec.get("previous_notification_id") or "").strip()
    else:
        try:
            current_step = int(prev_out.get("escalation_step") or 0)
        except Exception:
            current_step = 0
        prev_notif_id = str(prev_out.get("notification_id") or "").strip()
        if not workflow_id:
            workflow_id = str(prev_out.get("workflow_id") or "")

    if prev_out.get("read") is True or prev_out.get("acknowledged") is True:
        print(json.dumps({"success": True, "escalated": False, "read": True, "reason": "Already marked as read"}))
        exit()

    if prev_notif_id:
        try:
            check_url = f"{base_url}/api/v1/notifications/{prev_notif_id}"
            if exec_id:
                check_url += f"?execution_id={urllib.parse.quote(exec_id)}"
            check_req = urllib.request.Request(
                check_url,
                headers={"Authorization": auth_value} if auth_value else {},
                method="GET",
            )
            with urllib.request.urlopen(check_req, timeout=5) as resp:
                if resp.status == 200:
                    notif_state = safe_parse_json(resp.read().decode("utf-8"), {})
                    if isinstance(notif_state, dict) and (notif_state.get("read") is True or notif_state.get("acknowledged") is True):
                        print(json.dumps({
                            "success": True,
                            "escalated": False,
                            "read": True,
                            "notification_id": prev_notif_id,
                            "reason": "Notification marked as read by responder",
                        }))
                        exit()
        except Exception:
            pass

    ds_meta = cur_exec.get("shuffle_datastore") if isinstance(cur_exec.get("shuffle_datastore"), dict) else {}
    item_key = str(ds_meta.get("key") or "")
    item_cat = str(ds_meta.get("category") or "")
    if item_key and item_cat:
        try:
            db_res = self.get_key(item_key, category=item_cat)
            val = db_res.get("value") if isinstance(db_res, dict) else db_res
            if isinstance(val, str):
                val = safe_parse_json(val, {})
            if isinstance(val, dict):
                status = str(val.get("status") or "").lower()
                if status in ("resolved", "closed"):
                    print(json.dumps({"success": True, "escalated": False, "reason": f"Incident already {status}"}))
                    exit()
        except Exception:
            pass

    target_step = current_step + 1
    if target_step >= len(escalation_chain):
        print(json.dumps({
            "success": True,
            "escalated": False,
            "reason": "Reached end of dynamic escalation chain",
            "escalation_step": current_step,
            "escalation_chain": escalation_chain,
        }))
        exit()
else:
    target_step = 0

assignee = relevant_people.get("assign") or ""
incident = cur_exec.get("incident") or cur_exec.get("data") or cur_exec
incident_id = str(incident.get("id") or cur_exec.get("execution_id") or "incident-auto")
incident_title = str(incident.get("title") or incident.get("name") or "On-call Incident Escalation")
severity = str(incident.get("severity") or "critical").lower()

target_tier = escalation_chain[target_step] if target_step < len(escalation_chain) else ""
target_user = None

if IS_ESCALATION_STEP:
    tier_candidates = tiers_map.get(target_tier) or [
        u for u in all_available if isinstance(u, dict) and str(u.get("level") or "").lower() == str(target_tier).lower()
    ]
    if tier_candidates and isinstance(tier_candidates[0], dict):
        target_user = tier_candidates[0]
    if not target_user:
        print(json.dumps({
            "success": True,
            "escalated": False,
            "pager_dispatched": False,
            "tier": target_tier,
            "escalation_step": target_step,
            "reason": f"No active responder in {target_tier}",
        }))
        exit()
else:
    for u in all_available:
        if isinstance(u, dict) and (u.get("userName") == assignee or u.get("email") == assignee):
            target_user = u
            break
    if not target_user and target_tier and isinstance(tiers_map.get(target_tier), list) and tiers_map[target_tier]:
        target_user = tiers_map[target_tier][0]
    if not target_user and all_available and isinstance(all_available[0], dict):
        target_user = all_available[0]

target_user_id = str(target_user.get("userId") or "") if target_user else ""
target_name = (target_user.get("userName") if target_user else "") or assignee or "On-Call Responder"
target_email = target_user.get("email", "") if target_user else ""
tier_level = target_tier or (target_user.get("level", "tier1") if target_user else "tier1")

tier_num = target_step + 1
if "2" in str(tier_level):
    tier_num = 2
elif "3" in str(tier_level):
    tier_num = 3
elif "manager" in str(tier_level).lower():
    tier_num = 4

pager_payload = {
    "type": "critical" if severity in ["critical", "high"] else "general",
    "incident_id": incident_id,
    "title": f"[{severity.upper()}] {incident_title}",
    "body": f"Urgent incident {'escalated' if IS_ESCALATION_STEP else 'assigned'} to {target_name}. Escalation tier: {tier_level}.",
    "source": "Shuffle Security Mobile Pager",
    "severity": severity,
    "tier": tier_num,
    "auto_escalate_seconds": 60,
    "target_user": target_name,
    "target_email": target_email,
}
if target_user_id:
    pager_payload["user_id"] = target_user_id
if exec_id:
    pager_payload["execution_id"] = exec_id

dispatched = False
dispatch_error = None
notification_id = ""

try:
    req = urllib.request.Request(
        f"{base_url}/api/v1/functions/pager",
        data=json.dumps(pager_payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": auth_value,
        },
        method="POST"
    )
    with urllib.request.urlopen(req, timeout=5) as response:
        if response.status in [200, 201, 204]:
            dispatched = True
            resp_data = safe_parse_json(response.read().decode("utf-8"), {})
            if isinstance(resp_data, dict):
                notification_id = str(resp_data.get("notification_id") or "")
except Exception as e:
    dispatch_error = str(e)

next_scheduled = False
if IS_ESCALATION_STEP and dispatched and (target_step + 1) < len(escalation_chain) and workflow_id and ESCALATE_NODE_ID:
    try:
        next_arg = {
            "escalation_step": target_step,
            "previous_notification_id": notification_id,
            "escalation_chain": escalation_chain,
            "tiers": tiers_map,
            "all_available": all_available,
            "workflow_id": workflow_id,
            "incident": incident,
        }
        if isinstance(cur_exec.get("shuffle_datastore"), dict):
            next_arg["shuffle_datastore"] = cur_exec["shuffle_datastore"]
        exec_url = (
            f"{base_url}/api/v1/workflows/{urllib.parse.quote(workflow_id)}/execute"
            f"?source_workflow={urllib.parse.quote(workflow_id)}"
            f"&source_execution={urllib.parse.quote(exec_id)}"
            f"&source_auth={urllib.parse.quote(auth_header)}"
            f"&start={urllib.parse.quote(ESCALATE_NODE_ID)}"
        )
        exec_req = urllib.request.Request(
            exec_url,
            data=json.dumps({"execution_argument": json.dumps(next_arg)}).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": auth_value,
            },
            method="POST",
        )
        with urllib.request.urlopen(exec_req, timeout=5) as eresp:
            if eresp.status in [200, 201, 202]:
                next_scheduled = True
    except Exception:
        pass

print(json.dumps({
    "success": True,
    "escalated": IS_ESCALATION_STEP,
    "escalation_step": target_step,
    "escalation_chain": escalation_chain,
    "connected_person": target_name,
    "user_id": target_user_id,
    "email": target_email,
    "tier": tier_level,
    "notification_id": notification_id,
    "workflow_id": workflow_id,
    "next_escalation_scheduled": next_scheduled,
    "pager_dispatched": dispatched,
    "dispatch_error": dispatch_error,
    "payload": pager_payload,
}))`, boolToPy(isEscalationStep), escalateNodeId)
}

func boolToPy(b bool) string {
	if b {
		return "True"
	}
	return "False"
}

func getRoutingValidationScript(targetCategory string) string {
	if targetCategory == "" {
		targetCategory = "shuffle-security_incidents"
	}

	script := `# \${skip_liquid}\$
import json
import re
import base64
import binascii
import html
import urllib.parse

# ── Evaluator helpers ────────────────────────────────────────────────────────

MAX_STRINGS = 400
MAX_DEPTH = 12
MIN_BASE64_LEN = 8
MAX_BASE64_LEN = 65536

_BASE64_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_EMBEDDED_B64_RE = re.compile(r"(?:data:[^;\s]+;base64,)?([A-Za-z0-9+/_-]{12,}={0,2}|[A-Za-z0-9+/_-]{6,}={1,2})")
_HEX_CONTINUOUS_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{8,})$")
_HEX_ESCAPED_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){2,}")
_UNICODE_ESCAPE_RE = re.compile(r"\\u[0-9a-fA-F]{4}")
_PCT_ENCODED_RE = re.compile(r"%[0-9a-fA-F]{2}")

BASELINE_CATEGORIES = {
    "incidents": "shuffle-security_incidents",
    "incident": "shuffle-security_incidents",
    "cases": "shuffle-security_incidents",
    "case": "shuffle-security_incidents",
    "case_management": "shuffle-security_incidents",
    "vulns": "shuffle-security_vulns",
    "vuln": "shuffle-security_vulns",
    "vulnerabilities": "shuffle-security_vulns",
    "vulnerability": "shuffle-security_vulns",
    "infrastructure": "shuffle-security_infrastructure",
    "infra": "shuffle-security_infrastructure",
    "assets": "shuffle-security_assets",
    "asset": "shuffle-security_assets",
    "hosts": "shuffle-security_assets",
    "endpoints": "shuffle-security_assets",
    "packages": "shuffle-security_packages",
    "package": "shuffle-security_packages",
    "dependencies": "shuffle-security_packages",
    "software": "shuffle-security_software",
    "apps": "shuffle-security_software",
    "applications": "shuffle-security_software",
    "users": "shuffle-security_users",
    "user": "shuffle-security_users",
    "identities": "shuffle-security_users",
}

OBSERVABLE_TYPE_ALIASES = {
    "ip": {"ip", "ip_address", "ipv4", "ipv6", "src_ip", "dst_ip", "ip_addr", "client_ip", "remote_ip"},
    "domain": {"domain", "domain_name", "hostname", "fqdn", "host", "dns"},
    "hostname": {"hostname", "host", "domain", "domain_name", "fqdn", "device_name"},
    "url": {"url", "uri", "link", "http_url"},
    "hash": {"hash", "file_hash", "md5", "sha1", "sha256", "sha512", "imp_hash", "ssdeep"},
    "md5": {"md5", "hash", "file_hash"},
    "sha1": {"sha1", "hash", "file_hash"},
    "sha256": {"sha256", "hash", "file_hash"},
    "email": {"email", "email_address", "email_addr", "sender", "recipient", "mail"},
    "user": {"user", "username", "user_name", "account", "actor_user", "uid"},
    "file": {"file", "file_name", "filename", "filepath", "file_path", "path"},
    "process": {"process", "process_name", "cmd_line", "command_line", "executable"},
}


def normalize_category(cat) -> str:
    if not cat or not isinstance(cat, str):
        return ""
    s = cat.strip()
    if not s or s.startswith("$"):
        return ""
    low = s.lower()
    if low in ("*", "all", "any"):
        return "*"
    if low.startswith("shuffle-security_"):
        suffix = low[len("shuffle-security_"):]
        if suffix in BASELINE_CATEGORIES:
            return BASELINE_CATEGORIES[suffix]
        return s
    if low in BASELINE_CATEGORIES:
        return BASELINE_CATEGORIES[low]
    return s


def _resolve_rule_category(rule: dict) -> str:
    if not isinstance(rule, dict):
        return "shuffle-security_incidents"
    raw_cat = rule.get("entityCategory") or rule.get("category") or ""
    norm = normalize_category(raw_cat)
    return norm or "shuffle-security_incidents"


def _categories_match(rule_cat, target_cat: str) -> bool:
    norm_target = normalize_category(target_cat) or "shuffle-security_incidents"
    norm_rule = normalize_category(rule_cat) or "shuffle-security_incidents"
    if norm_rule == "*":
        return True
    return norm_rule == norm_target or norm_rule.lower() == norm_target.lower()


def _is_mostly_printable(s: str, threshold: float = 0.85) -> bool:
    if not s:
        return False
    printable = sum(1 for ch in s if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(s)) >= threshold


def _decode_bytes_to_Printable(raw: bytes):
    if not raw:
        return None
    # Check for UTF-16LE (common in PowerShell -EncodedCommand payloads)
    if len(raw) >= 4 and len(raw) % 2 == 0:
        null_odds = sum(1 for i in range(1, len(raw), 2) if raw[i] == 0)
        if null_odds >= (len(raw) // 2) * 0.75:
            try:
                u16 = raw.decode("utf-16-le").rstrip("\x00")
                if u16 and _is_mostly_printable(u16):
                    return u16
            except Exception:
                pass
    try:
        decoded = raw.decode("utf-8")
        if _is_mostly_printable(decoded):
            return decoded
    except UnicodeDecodeError:
        pass
    try:
        decoded = raw.decode("latin-1")
        if _is_mostly_printable(decoded, 0.92):
            return decoded
    except UnicodeDecodeError:
        pass
    return None


def _looks_base64ish(s: str) -> bool:
    if not s or len(s) > MAX_BASE64_LEN:
        return False
    # Allow padded short base64 (e.g. "dGVzdA==" len 8) or longer unpadded tokens
    has_padding = s.endswith("=")
    if has_padding:
        if len(s) < 4 or len(s) % 4 != 0:
            return False
    else:
        if len(s) < MIN_BASE64_LEN:
            return False
        # Avoid treating plain lowercase/uppercase dictionary words as unpadded base64
        has_digit_or_sym = any(c.isdigit() or c in "+/_-" for c in s)
        has_mixed_case = any(c.islower() for c in s) and any(c.isupper() for c in s)
        if not has_digit_or_sym and not has_mixed_case and len(s) < 20:
            return False
    return bool(_BASE64_RE.match(s))


def _try_decode_base64(s: str):
    if not s or not isinstance(s, str):
        return None
    candidate = s.strip()
    if candidate.lower().startswith("data:") and ";base64," in candidate.lower():
        candidate = candidate.split(",", 1)[1].strip()
    # Handle multiline MIME base64
    if "\n" in candidate or "\r" in candidate:
        compact = re.sub(r"[\r\n\s]+", "", candidate)
    else:
        compact = candidate
    if not _looks_base64ish(compact):
        return None
    normalized = compact.replace("-", "+").replace("_", "/")
    pad = (4 - (len(normalized) % 4)) % 4
    if pad:
        if pad == 3:
            return None
        normalized += "=" * pad
    try:
        raw = base64.b64decode(normalized, validate=True)
    except (binascii.Error, ValueError):
        return None
    decoded = _decode_bytes_to_Printable(raw)
    if not decoded or decoded == s or decoded == compact:
        return None
    return decoded


def _try_decode_url(s: str):
    if not s or not isinstance(s, str):
        return None
    if _PCT_ENCODED_RE.search(s):
        try:
            unq = urllib.parse.unquote(s)
            if unq and unq != s and _is_mostly_printable(unq):
                return unq
        except Exception:
            pass
    if "+" in s and (_PCT_ENCODED_RE.search(s) or "=" in s or "&" in s):
        try:
            unq_plus = urllib.parse.unquote_plus(s)
            if unq_plus and unq_plus != s and _is_mostly_printable(unq_plus):
                return unq_plus
        except Exception:
            pass
    return None


def _try_decode_hex(s: str):
    if not s or not isinstance(s, str):
        return None
    stripped = s.strip()
    # Check \xNN\xNN escaped hex sequences
    if "\\x" in stripped and _HEX_ESCAPED_RE.search(stripped):
        try:
            def _replace_hex_seq(m):
                hex_bytes = bytes.fromhex(m.group(0).replace("\\x", ""))
                dec = _decode_bytes_to_Printable(hex_bytes)
                return dec if dec is not None else m.group(0)
            converted = _HEX_ESCAPED_RE.sub(_replace_hex_seq, stripped)
            if converted != stripped:
                return converted
        except Exception:
            pass
    # Check continuous hex string (e.g. 0x61646d696e or 48656c6c6f)
    m = _HEX_CONTINUOUS_RE.match(stripped)
    if m:
        hex_part = m.group(1)
        if len(hex_part) % 2 == 0 and len(hex_part) <= MAX_BASE64_LEN:
            try:
                raw = bytes.fromhex(hex_part)
                dec = _decode_bytes_to_Printable(raw)
                if dec and dec != stripped and _is_mostly_printable(dec, 0.9):
                    return dec
            except Exception:
                pass
    return None


def _try_decode_escapes_and_html(s: str):
    if not s or not isinstance(s, str):
        return None
    out = s
    if "&" in out and ";" in out:
        try:
            unesc = html.unescape(out)
            if unesc != out:
                out = unesc
        except Exception:
            pass
    if "\\u" in out and _UNICODE_ESCAPE_RE.search(out):
        try:
            unesc = _UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(0)[2:], 16)), out)
            if unesc != out and _is_mostly_printable(unesc):
                out = unesc
        except Exception:
            pass
    return out if out != s else None


def _decode_single_pass(s: str) -> list:
    if not s or not isinstance(s, str):
        return []
    variants = []
    # 1. Whole-string decodes
    for fn in (_try_decode_base64, _try_decode_url, _try_decode_hex, _try_decode_escapes_and_html):
        dec = fn(s)
        if dec and dec != s and dec not in variants:
            variants.append(dec)

    # 2. JWT token segments (header.payload.signature)
    if s.count(".") == 2 and " " not in s and len(s) >= 24:
        for seg in s.split(".")[:2]:
            dec = _try_decode_base64(seg)
            if dec and dec not in variants:
                variants.append(dec)

    # 3. Embedded base64 tokens inside command lines / log strings
    if (" " in s or "=" in s or ":" in s or "/" in s) and len(s) <= MAX_BASE64_LEN:
        for m in _EMBEDDED_B64_RE.finditer(s):
            tok = m.group(1)
            if tok and tok != s:
                dec = _try_decode_base64(tok)
                if dec and len(dec) >= 3 and dec not in variants:
                    variants.append(dec)
                    # Also provide the full string with the token decoded in-place
                    replaced = s.replace(m.group(0), dec)
                    if replaced != s and replaced not in variants:
                        variants.append(replaced)

    # 4. If s (or any decoded variant) is JSON, extract inner strings as well
    json_Check_list = [s] + list(variants)
    for candidate in json_Check_list:
        st = candidate.strip()
        if (st.startswith("{") and st.endswith("}")) or (st.startswith("[") and st.endswith("]")):
            try:
                parsed = json.loads(st)
                extracted = []
                _collect_all_strings(parsed, extracted)
                for ex in extracted:
                    if isinstance(ex, str) and ex and ex not in variants and ex != s:
                        variants.append(ex)
            except Exception:
                pass

    return variants


def _with_all_decodes(haystacks) -> list:
    seen = set()
    out = []

    def _add(val):
        if not isinstance(val, str):
            val = str(val)
        if val not in seen and len(out) < MAX_STRINGS:
            seen.add(val)
            out.append(val)
            return True
        return False

    queue = []
    for s in haystacks:
        if s is None:
            continue
        s_str = s if isinstance(s, str) else str(s)
        if _add(s_str):
            queue.append((s_str, 0))

    # Multi-pass decoding (up to 3 levels deep, e.g. URL -> Base64 -> JSON -> inner Base64)
    idx = 0
    while idx < len(queue) and len(out) < MAX_STRINGS:
        cur_str, depth = queue[idx]
        idx += 1
        if depth >= 3:
            continue
        for dec in _decode_single_pass(cur_str):
            if _add(dec):
                queue.append((dec, depth + 1))

    return out


def _try_coerce_structured(val):
    """If val is a string that is JSON or encoded (Base64/URL/Hex) JSON, parse and return the dict/list."""
    if isinstance(val, (dict, list)):
        return val
    if not isinstance(val, str):
        return None
    s = val.strip()
    if not s:
        return None
    candidates = [s]
    for fn in (_try_decode_base64, _try_decode_url, _try_decode_hex, _try_decode_escapes_and_html):
        dec = fn(s)
        if dec and dec not in candidates:
            candidates.append(dec)
            # Second pass (e.g. URL-encoded Base64 JSON)
            dec2 = _try_decode_base64(dec) or _try_decode_url(dec)
            if dec2 and dec2 not in candidates:
                candidates.append(dec2)

    for c in candidates:
        st = c.strip()
        if (st.startswith("{") and st.endswith("}")) or (st.startswith("[") and st.endswith("]")):
            try:
                parsed = json.loads(st)
                if isinstance(parsed, str):
                    try:
                        parsed = json.loads(parsed)
                    except Exception:
                        pass
                if isinstance(parsed, (dict, list)):
                    return parsed
            except Exception:
                pass
    return None


def _collect_all_strings(val, out, depth=0):
    if depth > MAX_DEPTH or len(out) >= MAX_STRINGS or val is None:
        return
    if isinstance(val, str):
        out.append(val)
        return
    if isinstance(val, bool):
        out.append("true" if val else "false")
        return
    if isinstance(val, (int, float)):
        if isinstance(val, float) and val.is_integer():
            out.append(str(int(val)))
        else:
            out.append(str(val))
        return
    if isinstance(val, list):
        for item in val:
            _collect_all_strings(item, out, depth + 1)
            if len(out) >= MAX_STRINGS:
                break
        return
    if isinstance(val, dict):
        for v in val.values():
            _collect_all_strings(v, out, depth + 1)
            if len(out) >= MAX_STRINGS:
                break


def _norm_key(k: str) -> str:
    return re.sub(r"[\s_\-]+", "", str(k or "").lower())


def _dict_lookup(d: dict, key: str):
    if not isinstance(d, dict) or not key:
        return False, None
    if key in d:
        return True, d[key]
    key_low = key.lower()
    for k, v in d.items():
        if str(k).lower() == key_low:
            return True, v
    key_norm = _norm_key(key)
    if key_norm:
        for k, v in d.items():
            if _norm_key(k) == key_norm:
                return True, v
    return False, None


def _split_field_path(path: str) -> list:
    if not path or not isinstance(path, str):
        return []
    s = path.strip()
    # Strip common root prefixes (exec.foo, $.foo, incident.foo)
    s = re.sub(r"^[$]\.?exec\.?", "", s, flags=re.IGNORECASE)
    s = re.sub(r"^[$]\.?", "", s)
    # Convert bracket notation like a['b.c'][0].d or a[0].b into segments
    tokens = []
    pos = 0
    n = len(s)
    buf = []
    while pos < n:
        ch = s[pos]
        if ch == ".":
            if buf:
                tokens.append("".join(buf))
                buf = []
            pos += 1
        elif ch == "[":
            if buf:
                tokens.append("".join(buf))
                buf = []
            end_bracket = s.find("]", pos + 1)
            if end_bracket == -1:
                buf.append(ch)
                pos += 1
            else:
                inner = s[pos + 1 : end_bracket].strip()
                if (inner.startswith("'") and inner.endswith("'")) or (inner.startswith('"') and inner.endswith('"')):
                    inner = inner[1:-1]
                if inner and inner != "*":
                    tokens.append(inner)
                pos = end_bracket + 1
        else:
            buf.append(ch)
            pos += 1
    if buf:
        tokens.append("".join(buf))
    return [t for t in tokens if t and t != "*"]


def _get_deep_parts(obj, parts: list, depth: int = 0):
    if obj is None or depth > MAX_DEPTH:
        return None
    if not parts:
        return obj

    if isinstance(obj, str):
        coerced = _try_coerce_structured(obj)
        if coerced is not None:
            obj = coerced
        else:
            return None

    head = parts[0]
    tail = parts[1:]

    if isinstance(obj, dict):
        # Also support composite dotted keys stored flat in dicts (e.g. customFields["a.b"])
        if len(parts) > 1:
            joined = ".".join(parts)
            found_flat, flat_val = _dict_lookup(obj, joined)
            if found_flat and flat_val is not None:
                return flat_val
        found, val = _dict_lookup(obj, head)
        if found:
            return _get_deep_parts(val, tail, depth + 1)
        return None

    if isinstance(obj, list):
        # Support explicit list index (e.g. evidences[0].actor or evidences.0.actor)
        if re.match(r"^-?\d+$", head):
            idx = int(head)
            if -len(obj) <= idx < len(obj):
                return _get_deep_parts(obj[idx], tail, depth + 1)
        vals = []
        for item in obj:
            v = _get_deep_parts(item, parts, depth + 1)
            if v is not None:
                if isinstance(v, list):
                    vals.extend(v)
                else:
                    vals.append(v)
        return vals if vals else None

    return None


def _get_deep(obj, path: str):
    if not path or obj is None:
        return None
    parts = _split_field_path(path)
    if not parts:
        return None
    return _get_deep_parts(obj, parts)


def _search_deep_by_suffix(obj, target_parts: list, depth: int = 0, out: list = None) -> list:
    """Fallback recursive search for deeply nested fields when a user specifies a partial path or leaf key."""
    if out is None:
        out = []
    if obj is None or depth > MAX_DEPTH or not target_parts or len(out) >= MAX_STRINGS:
        return out

    if isinstance(obj, str):
        coerced = _try_coerce_structured(obj)
        if coerced is not None:
            obj = coerced
        else:
            return out

    if isinstance(obj, dict):
        # Check if target_parts resolves directly from this dict node
        direct = _get_deep_parts(obj, target_parts, depth)
        if not _is_empty_val(direct):
            if isinstance(direct, list):
                out.extend(direct)
            else:
                out.append(direct)
        for k, v in obj.items():
            if len(out) >= MAX_STRINGS:
                break
            if isinstance(v, (dict, list, str)):
                _search_deep_by_suffix(v, target_parts, depth + 1, out)
    elif isinstance(obj, list):
        for item in obj:
            if len(out) >= MAX_STRINGS:
                break
            if isinstance(item, (dict, list, str)):
                _search_deep_by_suffix(item, target_parts, depth + 1, out)

    return out


def _is_empty_val(v) -> bool:
    if v is None:
        return True
    if isinstance(v, str) and v == "":
        return True
    if isinstance(v, (list, dict)) and len(v) == 0:
        return True
    return False


def _merge_resolved_values(results: list):
    non_empty = [r for r in results if not _is_empty_val(r)]
    if not non_empty:
        return None
    if len(non_empty) == 1:
        return non_empty[0]
    merged = []
    for r in non_empty:
        if isinstance(r, list):
            merged.extend(r)
        else:
            merged.append(r)
    return merged


def _gather_observables(ctx: dict) -> list:
    obs = []
    for src in (ctx.get("observables"), _get_deep(ctx.get("rawOCSF") or {}, "observables")):
        if isinstance(src, str):
            src = _try_coerce_structured(src)
        if isinstance(src, list):
            for item in src:
                if isinstance(item, dict):
                    obs.append(item)
    return obs


def _resolve_field(ctx: dict, field: str):
    whole_tok = "$" + "whole"
    clean_field = (field or "").strip()
    if not clean_field or clean_field.lower() in ("*", whole_tok, "all", "any", "_raw"):
        all_strs = []
        _collect_all_strings(ctx, all_strs)
        return all_strs

    parts = _split_field_path(clean_field)
    if not parts:
        all_strs = []
        _collect_all_strings(ctx, all_strs)
        return all_strs

    # Strip leading entity wrapper prefix if present (e.g. "incident.title" -> "title")
    wrapper_prefixes = ("incident", "vulnerability", "vuln", "asset", "infrastructure", "package", "software", "user", "entity", "item")
    if len(parts) > 1 and parts[0].lower() in wrapper_prefixes and parts[0] not in ctx:
        parts = parts[1:]
        clean_field = ".".join(parts)

    candidates = []

    # 1. Special handling for observables.*
    if parts[0].lower() == "observables" and len(parts) >= 2:
        obs_list = _gather_observables(ctx)
        sub_key = parts[1].lower()
        rest_parts = parts[2:]
        type_matches = OBSERVABLE_TYPE_ALIASES.get(sub_key, {sub_key})
        vals = []
        for o in obs_list:
            o_type = str(o.get("type") or o.get("type_id") or "").lower().strip()
            if o_type in type_matches or _norm_key(o_type) in {_norm_key(t) for t in type_matches}:
                if rest_parts:
                    v = _get_deep_parts(o, rest_parts)
                else:
                    v = o.get("value") if o.get("value") is not None else (o.get("name") or o.get("data"))
                if not _is_empty_val(v):
                    vals.append(v)
        if vals:
            candidates.append(vals)
        # Also allow normal property traversal on observables (e.g. observables.value, observables[0].value)
        prop_val = _get_deep_parts(obs_list, parts[1:])
        if not _is_empty_val(prop_val):
            candidates.append(prop_val)

    # 2. Special handling for stakeholders.*
    if parts[0].lower() == "stakeholders" and len(parts) >= 2:
        stk_list = ctx.get("stakeholders") or _get_deep(ctx.get("rawOCSF") or {}, "stakeholders") or []
        if isinstance(stk_list, list):
            prop_val = _get_deep_parts(stk_list, parts[1:])
            if not _is_empty_val(prop_val):
                candidates.append(prop_val)

    # 3. Explicit rawOCSF.* prefix
    raw_ocsf = ctx.get("rawOCSF")
    if isinstance(raw_ocsf, str):
        raw_ocsf = _try_coerce_structured(raw_ocsf)
    if not isinstance(raw_ocsf, dict):
        raw_ocsf = {}

    if parts[0].lower() in ("rawocsf", "raw_ocsf") and len(parts) > 1:
        v = _get_deep_parts(raw_ocsf, parts[1:])
        if not _is_empty_val(v):
            candidates.append(v)

    # 4. Direct & deep lookup on ctx
    direct_ctx = _get_deep_parts(ctx, parts)
    if not _is_empty_val(direct_ctx):
        candidates.append(direct_ctx)

    # 5. Lookup inside rawOCSF, customFields, custom_attributes, and unmapped
    if parts[0].lower() not in ("rawocsf", "raw_ocsf"):
        ocsf_val = _get_deep_parts(raw_ocsf, parts)
        if not _is_empty_val(ocsf_val):
            candidates.append(ocsf_val)

    for cf_key in ("customFields", "custom_fields"):
        cf = ctx.get(cf_key)
        if isinstance(cf, str):
            cf = _try_coerce_structured(cf)
        if isinstance(cf, dict):
            sub_parts = parts[1:] if parts[0].lower() in ("customfields", "custom_fields") and len(parts) > 1 else parts
            cf_val = _get_deep_parts(cf, sub_parts)
            if not _is_empty_val(cf_val):
                candidates.append(cf_val)

    custom_attrs = _get_deep_parts(raw_ocsf, ["metadata", "extensions", "custom_attributes"])
    if isinstance(custom_attrs, dict):
        sub_parts = parts[1:] if parts[0].lower() in ("custom_attributes", "customattributes") and len(parts) > 1 else parts
        ca_val = _get_deep_parts(custom_attrs, sub_parts)
        if not _is_empty_val(ca_val):
            candidates.append(ca_val)

    unmapped = raw_ocsf.get("unmapped")
    if isinstance(unmapped, dict):
        sub_parts = parts[1:] if parts[0].lower() == "unmapped" and len(parts) > 1 else parts
        um_val = _get_deep_parts(unmapped, sub_parts)
        if not _is_empty_val(um_val):
            candidates.append(um_val)

    # 6. Well-known semantic field aliases across entity types
    leaf_low = clean_field.lower()
    if leaf_low in ("message", "description", "desc", "details", "summary"):
        for k in ("description", "message", "summary", "details"):
            v = ctx.get(k) or raw_ocsf.get(k) or _get_deep_parts(raw_ocsf, ["finding_info", "desc"])
            if not _is_empty_val(v):
                candidates.append(v)
    elif leaf_low in ("title", "name"):
        for v in (
            ctx.get("title"),
            ctx.get("name"),
            _get_deep_parts(raw_ocsf, ["finding_info", "title"]),
            ctx.get("hostname"),
            ctx.get("username"),
            ctx.get("email"),
            ctx.get("cve"),
            ctx.get("purl"),
            ctx.get("id"),
        ):
            if not _is_empty_val(v):
                candidates.append(v)
    elif leaf_low == "severity":
        for v in (
            ctx.get("severity"),
            _get_deep_parts(ctx, ["database_specific", "severity"]),
            raw_ocsf.get("severity"),
        ):
            if not _is_empty_val(v):
                candidates.append(v)
    elif leaf_low in ("assignee", "assigned_to", "owner"):
        for k in ("assignee", "assigned_to", "owner"):
            v = ctx.get(k) or raw_ocsf.get(k)
            if not _is_empty_val(v):
                candidates.append(v)
    elif leaf_low in ("labels", "tags", "types", "type"):
        for k in ("labels", "tags", "types", "type"):
            v = ctx.get(k) or raw_ocsf.get(k)
            if not _is_empty_val(v):
                candidates.append(v)
    elif leaf_low in ("source", "source_tool", "product", "vendor"):
        for v in (
            ctx.get("source"),
            ctx.get("source_tool"),
            ctx.get("product"),
            ctx.get("vendor"),
            _get_deep_parts(raw_ocsf, ["metadata", "product", "name"]),
            _get_deep_parts(raw_ocsf, ["metadata", "product", "vendor_name"]),
        ):
            if not _is_empty_val(v):
                candidates.append(v)

    merged = _merge_resolved_values(candidates)
    if merged is not None:
        return merged

    # 7. Deep recursive suffix fallback (finds very nested fields anywhere in ctx or decoded JSON blobs)
    deep_matches = _search_deep_by_suffix(ctx, parts)
    return _merge_resolved_values(deep_matches)


def _as_string_array(v):
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    if isinstance(v, list):
        out = []
        for it in v:
            out.extend(_as_string_array(it))
        return out
    if isinstance(v, dict):
        out = []
        _collect_all_strings(v, out)
        return out
    if isinstance(v, bool):
        return ["true" if v else "false"]
    if isinstance(v, float) and v.is_integer():
        return [str(int(v))]
    return [str(v)]


def _normalize_operator(op: str) -> str:
    s = str(op or "").strip().lower()
    if s in ("==", "=", "is", "equal", "equals", "exact"):
        return "equals"
    if s in ("!=", "!==", "is_not", "is not", "not_equal", "not_equals", "notequals", "notequal", "does_not_equal", "does not equal"):
        return "not_equals"
    if s in ("contains", "contain", "includes", "include", "has"):
        return "contains"
    if s in ("not_contains", "not contains", "notcontains", "does_not_contain", "does not contain", "excludes", "exclude"):
        return "not_contains"
    if s in ("startswith", "starts_with", "starts with", "start_with", "start with", "prefix"):
        return "startsWith"
    if s in ("endswith", "ends_with", "ends with", "end_with", "end with", "suffix"):
        return "endsWith"
    if s in ("regex", "matches_regex", "matches regex", "match_regex", "match regex", "matchesregex", "match", "matches", "re", "pattern"):
        return "regex"
    if s in ("exists", "is_set", "is set", "not_empty", "not empty", "is_not_empty", "is not empty", "present"):
        return "exists"
    if s in ("not_exists", "not exists", "notexists", "does_not_exist", "does not exist", "is_empty", "is empty", "empty", "missing"):
        return "not_exists"
    if s in ("in", "one_of", "one of", "oneof"):
        return "in"
    if s in (">", "gt", "greater_than", "greater than", "larger_than", "larger than"):
        return "gt"
    if s in (">=", "gte", "greater_or_equal", "at_least"):
        return "gte"
    if s in ("<", "lt", "less_than", "less than", "smaller_than", "smaller than"):
        return "lt"
    if s in ("<=", "lte", "less_or_equal", "at_most"):
        return "lte"
    return s


def _compare_numeric_or_str(haystacks: list, needle: str, op_norm: str) -> bool:
    if not needle:
        return False
    try:
        n_val = float(needle)
        for h in haystacks:
            try:
                h_val = float(h.strip())
                if op_norm == "gt" and h_val > n_val:
                    return True
                if op_norm == "gte" and h_val >= n_val:
                    return True
                if op_norm == "lt" and h_val < n_val:
                    return True
                if op_norm == "lte" and h_val <= n_val:
                    return True
            except ValueError:
                continue
        return False
    except ValueError:
        for h in haystacks:
            if op_norm == "gt" and h > needle:
                return True
            if op_norm == "gte" and h >= needle:
                return True
            if op_norm == "lt" and h < needle:
                return True
            if op_norm == "lte" and h <= needle:
                return True
        return False


def evaluate_condition_detailed(ctx: dict, condition: dict) -> dict:
    field = condition.get("field") or condition.get("key") or ""
    raw_op = condition.get("op") or condition.get("operator") or "contains"
    op = _normalize_operator(raw_op)
    value = condition.get("value")

    raw = _resolve_field(ctx, field)
    raw_strings = _as_string_array(raw)
    expanded_strings = _with_all_decodes(raw_strings)

    needle_str = "" if value is None else str(value)
    if "demo:" not in needle_str.lower():
        expanded_strings = [re.sub(r"^demo:\s+", "", s, flags=re.IGNORECASE) for s in expanded_strings]
    haystacks = [s.lower() for s in expanded_strings]
    needle_variants = [s.lower() for s in _with_all_decodes([needle_str])] if needle_str else [""]
    needle = needle_str.lower()

    is_matched = False
    if op == "exists":
        is_matched = len(haystacks) > 0 and any(len(s.strip()) > 0 for s in haystacks)
    elif op == "not_exists":
        is_matched = len(haystacks) == 0 or all(len(s.strip()) == 0 for s in haystacks)
    elif op == "equals":
        is_matched = any(s == n or s.strip() == n.strip() for s in haystacks for n in needle_variants)
    elif op == "not_equals":
        is_matched = len(haystacks) == 0 or not any(s == n or s.strip() == n.strip() for s in haystacks for n in needle_variants)
    elif op == "contains":
        is_matched = len(needle) > 0 and any(n in s for s in haystacks for n in needle_variants if n)
    elif op == "not_contains":
        is_matched = len(needle) > 0 and not any(n in s for s in haystacks for n in needle_variants if n)
    elif op == "startsWith":
        is_matched = len(needle) > 0 and any(s.startswith(n) or s.strip().startswith(n.strip()) for s in haystacks for n in needle_variants if n)
    elif op == "endsWith":
        is_matched = len(needle) > 0 and any(s.endswith(n) or s.strip().endswith(n.strip()) for s in haystacks for n in needle_variants if n)
    elif op == "in":
        items = [p.strip().lower() for p in re.split(r"[,;|]", needle_str) if p.strip()]
        expanded_items = [s.lower() for s in _with_all_decodes(items)]
        is_matched = len(expanded_items) > 0 and any(s == it or s.strip() == it for s in haystacks for it in expanded_items)
    elif op in ("gt", "gte", "lt", "lte"):
        is_matched = _compare_numeric_or_str(haystacks, needle.strip(), op)
    elif op == "regex":
        if needle_str:
            for pat in _with_all_decodes([needle_str]):
                try:
                    re_c = re.compile(pat, re.IGNORECASE)
                    if any(re_c.search(s) is not None for s in expanded_strings):
                        is_matched = True
                        break
                except re.error:
                    continue

    # Include both raw and decoded values in preview_actuals so it is clear when decoding occurred
    preview_actuals = [s[:200] for s in expanded_strings[:10]]
    return {
        "field": field,
        "op": raw_op,
        "expected": value,
        "expected_value": value,
        "actual_values": preview_actuals,
        "matched": is_matched,
    }


def evaluate_condition(ctx: dict, condition: dict) -> bool:
    return evaluate_condition_detailed(ctx, condition)["matched"]


def _get_group_children(n: dict) -> list:
    if not isinstance(n, dict):
        return []
    for k in ("children", "conditions", "rules", "groups"):
        ch = n.get(k)
        if isinstance(ch, list):
            return ch
    return []


def _is_group(n) -> bool:
    if not isinstance(n, dict):
        return False
    kind = str(n.get("kind") or n.get("type") or "").lower()
    if kind == "group":
        return True
    if kind == "condition":
        return False
    return any(isinstance(n.get(k), list) for k in ("children", "conditions", "rules", "groups"))


def _is_configured_condition(n: dict) -> bool:
    if not isinstance(n, dict):
        return False
    raw_op = n.get("op") or n.get("operator") or "contains"
    op = _normalize_operator(raw_op)
    if op in ("exists", "not_exists"):
        return bool(str(n.get("field") or n.get("key") or "").strip())
    val = n.get("value")
    if val is None:
        return False
    if isinstance(val, str) and val.strip() == "":
        return False
    return True


def _is_leaf(n) -> bool:
    if not isinstance(n, dict) or _is_group(n):
        return False
    kind = str(n.get("kind") or n.get("type") or "").lower()
    if kind == "condition":
        return _is_configured_condition(n)
    if not (n.get("field") or n.get("key") or n.get("op") or n.get("operator")):
        return False
    return _is_configured_condition(n)


def _is_and_group(node: dict) -> bool:
    raw = str(
        node.get("op")
        or node.get("operator")
        or node.get("matchMode")
        or node.get("logicalOp")
        or node.get("logic")
        or "and"
    ).strip().lower()
    if raw in ("or", "any", "match_any", "match any", "||"):
        return False
    return True


def evaluate_tree(node: dict, ctx: dict, depth: int = 0) -> bool:
    if depth > 16 or not isinstance(node, dict):
        return False
    if _is_leaf(node):
        return evaluate_condition(
            ctx,
            {
                "field": node.get("field") or node.get("key") or "",
                "op": node.get("op") or node.get("operator") or "contains",
                "value": node.get("value"),
            },
        )
    if not _is_group(node):
        return False
    children = [c for c in _get_group_children(node) if _is_leaf(c) or (_is_group(c) and len(_collect_leaves(c)) > 0)]
    if not children:
        return False
    if _is_and_group(node):
        return all(evaluate_tree(c, ctx, depth + 1) for c in children)
    return any(evaluate_tree(c, ctx, depth + 1) for c in children)


def _collect_leaves(node, depth: int = 0) -> list:
    if depth > 16 or not isinstance(node, dict):
        return []
    if _is_leaf(node):
        return [node]
    if not _is_group(node):
        return []
    out = []
    for c in _get_group_children(node):
        out.extend(_collect_leaves(c, depth + 1))
    return out


def _build_groups(rule):
    conditions = rule.get("conditions") or []
    has_or_flag = any(isinstance(c, dict) and c.get("or") for c in conditions)
    if not has_or_flag:
        match_mode = str(rule.get("matchMode") or rule.get("op") or "all").strip().lower()
        if match_mode in ("any", "or", "match_any", "match any"):
            return [list(conditions)]
        return [[c] for c in conditions]
    groups = []
    for c in conditions:
        if isinstance(c, dict) and c.get("or") and groups:
            groups[-1].append(c)
        else:
            groups.append([c])
    return groups


def filter_relevant_rules_for_category(rules, target_category: str = "__TARGET_CATEGORY__") -> list:
    active = [
        r for r in rules
        if isinstance(r, dict)
        and r.get("enabled", True) is not False
        and _categories_match(_resolve_rule_category(r), target_category)
    ]
    active.sort(key=lambda r: r.get("priority", 100))
    return active


def inspect_and_evaluate_rules(ctx: dict, rules, target_category: str = "__TARGET_CATEGORY__", incident_ref: dict = None) -> tuple:
    incident_info = incident_ref or {}
    rules_checked = []
    rules_skipped = []
    matches = []

    sorted_rules = [r for r in rules if isinstance(r, dict)]
    sorted_rules.sort(key=lambda r: r.get("priority", 100))

    for rule in sorted_rules:
        rule_id = str(rule.get("id") or "")
        rule_name = str(rule.get("name") or "Unnamed rule")
        rule_priority = rule.get("priority", 100)
        rule_enabled = rule.get("enabled", True) is not False
        rule_cat = _resolve_rule_category(rule)
        if not rule.get("entityCategory"):
            rule["entityCategory"] = rule_cat
        cat_matches = _categories_match(rule_cat, target_category)

        if not rule_enabled:
            rules_skipped.append({
                "rule_id": rule_id,
                "rule_name": rule_name,
                "priority": rule_priority,
                "enabled": False,
                "entity_category": rule_cat,
                "checked": False,
                "matched": False,
                "should_trigger": False,
                "status": "skipped_disabled",
                "reason": "Rule is disabled",
            })
            continue

        if not cat_matches:
            rules_skipped.append({
                "rule_id": rule_id,
                "rule_name": rule_name,
                "priority": rule_priority,
                "enabled": True,
                "entity_category": rule_cat,
                "checked": False,
                "matched": False,
                "should_trigger": False,
                "status": "skipped_category_mismatch",
                "reason": f"Rule targets category '{rule_cat}', incoming entity is '{target_category}'",
            })
            continue

        evaluated_conditions = []
        matched_conditions = []
        failed_conditions = []
        rule_matched = False
        reason = ""

        tree = rule.get("conditionTree")
        if _is_group(tree):
            leaves = _collect_leaves(tree)
            for leaf in leaves:
                detail = evaluate_condition_detailed(
                    ctx,
                    {
                        "field": leaf.get("field", ""),
                        "op": leaf.get("op", ""),
                        "value": leaf.get("value"),
                    },
                )
                evaluated_conditions.append(detail)
                if detail["matched"]:
                    matched_conditions.append(detail)
                else:
                    failed_conditions.append(detail)

            if not leaves:
                rule_matched = False
                reason = "Rule condition tree has no conditions configured"
            else:
                rule_matched = evaluate_tree(tree, ctx)
                if rule_matched:
                    reason = f"Matched {len(matched_conditions)} of {len(evaluated_conditions)} condition(s) in condition tree"
                else:
                    reason = f"Did not match condition tree ({len(failed_conditions)} of {len(evaluated_conditions)} condition(s) failed)"
        else:
            raw_conds = rule.get("conditions") or []
            conds = [c for c in raw_conds if _is_leaf(c) or (_is_group(c) and len(_collect_leaves(c)) > 0)]
            if not conds:
                rule_matched = False
                reason = "Rule has no conditions configured"
            else:
                groups = _build_groups({"conditions": conds, "matchMode": rule.get("matchMode"), "op": rule.get("op")})
                all_passed = True
                for g in groups:
                    group_matched_any = False
                    for c in g:
                        if _is_group(c):
                            for leaf in _collect_leaves(c):
                                detail = evaluate_condition_detailed(ctx, leaf)
                                evaluated_conditions.append(detail)
                                if detail["matched"]:
                                    matched_conditions.append(detail)
                                else:
                                    failed_conditions.append(detail)
                            if evaluate_tree(c, ctx):
                                group_matched_any = True
                        else:
                            detail = evaluate_condition_detailed(ctx, c)
                            evaluated_conditions.append(detail)
                            if detail["matched"]:
                                matched_conditions.append(detail)
                                group_matched_any = True
                            else:
                                failed_conditions.append(detail)
                    if not group_matched_any:
                        all_passed = False
                rule_matched = all_passed
                if rule_matched:
                    reason = f"Matched {len(matched_conditions)} condition(s)"
                else:
                    reason = f"Did not match ({len(failed_conditions)} of {len(evaluated_conditions)} condition(s) failed)"

        checked_entry = {
            "rule_id": rule_id,
            "rule_name": rule_name,
            "priority": rule_priority,
            "enabled": True,
            "entity_category": rule_cat,
            "checked": True,
            "matched": rule_matched,
            "should_trigger": rule_matched,
            "status": "matched" if rule_matched else "not_matched",
            "reason": reason,
            "incident": incident_info,
            "evaluated_conditions": evaluated_conditions,
            "matched_conditions": matched_conditions,
            "failed_conditions": failed_conditions,
            "configured_actions": rule.get("actions") or [],
        }
        rules_checked.append(checked_entry)

        if rule_matched:
            matches.append({
                "rule": rule,
                "rule_id": rule_id,
                "rule_name": rule_name,
                "should_trigger": True,
                "incident": incident_info,
                "matched": matched_conditions,
                "evaluated_conditions": evaluated_conditions,
            })

    return rules_checked, rules_skipped, matches


def _parse_input_safely(raw, default=None):
    if raw is None:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if not s or s.startswith("$"):
            return default
        try:
            val = json.loads(s)
            if isinstance(val, str):
                try:
                    val = json.loads(val)
                except Exception:
                    pass
            return val
        except Exception:
            return default
    return default


def _extract_rules(raw_rules_input):
    parsed = _parse_input_safely(raw_rules_input, default=[])
    if isinstance(parsed, dict):
        if "values" in parsed and isinstance(parsed["values"], list):
            parsed = parsed["values"]
        elif "message" in parsed:
            msg = _parse_input_safely(parsed["message"], default=[])
            if isinstance(msg, list):
                parsed = msg
            elif isinstance(msg, dict) and isinstance(msg.get("values"), list):
                parsed = msg["values"]
            elif isinstance(msg, dict):
                parsed = [msg]
        elif "value" in parsed:
            val = parsed["value"]
            if isinstance(val, str):
                val = _parse_input_safely(val, default=[])
            if isinstance(val, list):
                parsed = val
            elif isinstance(val, dict):
                parsed = [val]
        elif "data" in parsed and isinstance(parsed["data"], list):
            parsed = parsed["data"]
        else:
            parsed = [parsed]

    rules = []
    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, str):
                item = _parse_input_safely(item)
            if not isinstance(item, dict):
                continue
            if "value" in item and len(item) <= 4 and ("key" in item or "id" in item):
                inner = item["value"]
                if isinstance(inner, str):
                    inner = _parse_input_safely(inner)
                if isinstance(inner, dict):
                    item = inner
            resolved_cat = _resolve_rule_category(item)
            item["entityCategory"] = resolved_cat
            rules.append(item)
    return rules


def _infer_category_from_entity(entity: dict, fallback: str) -> str:
    if not isinstance(entity, dict):
        return normalize_category(fallback) or "shuffle-security_incidents"
    explicit = entity.get("entityCategory") or entity.get("category_name")
    if isinstance(explicit, str) and explicit.strip():
        return normalize_category(explicit)
    if entity.get("cve") or entity.get("vuln_id") or entity.get("osv_id") or isinstance(entity.get("affected"), list):
        return "shuffle-security_vulns"
    if entity.get("purl") or entity.get("ecosystem") or entity.get("package_manager"):
        return "shuffle-security_packages"
    if entity.get("vendor") and entity.get("version") and not entity.get("finding_uid"):
        return "shuffle-security_software"
    if entity.get("username") or (entity.get("email") and entity.get("role") and not entity.get("finding_uid")):
        return "shuffle-security_users"
    if entity.get("hostname") and entity.get("ip") and not entity.get("finding_uid"):
        return "shuffle-security_assets"
    return normalize_category(fallback) or "shuffle-security_incidents"


def _get_shuffle_full_execution():
    if "self" not in locals() and "self" not in globals():
        return None
    if getattr(self, "standalone", False) or getattr(self, "authorization", "") == "standalone":
        return None
    fe = getattr(self, "full_execution", None)
    if isinstance(fe, str) and fe.strip():
        try:
            fe = json.loads(fe)
        except Exception:
            fe = None
    return fe if isinstance(fe, dict) else None


def _get_shuffle_action_result(full_exec, label_name):
    if not isinstance(full_exec, dict):
        return None
    results = full_exec.get("results")
    if not isinstance(results, list):
        return None
    target = label_name.replace(" ", "_").lower()
    fallback = None
    for res in results:
        if not isinstance(res, dict):
            continue
        act = res.get("action")
        if not isinstance(act, dict):
            continue
        lbl = str(act.get("label") or "").replace(" ", "_").lower()
        if lbl == target:
            if res.get("status") == "SUCCESS":
                return res.get("result")
            if fallback is None:
                fallback = res.get("result")
    return fallback


# ── Validation Entrypoint ──────────────────────────────────────────────────

_full_exec = _get_shuffle_full_execution()
_fe_exec_arg = _full_exec.get("execution_argument") if isinstance(_full_exec, dict) else None
raw_exec = _fe_exec_arg if _fe_exec_arg not in (None, "") else r"""$exec"""
raw_datastore_key = r"""$exec.shuffle_datastore.key"""
raw_datastore_cat = r"""$exec.shuffle_datastore.category"""

cur_exec = _parse_input_safely(raw_exec, default={})
datastore_meta = {}
if isinstance(cur_exec, dict):
    if isinstance(cur_exec.get("shuffle_datastore"), dict):
        datastore_meta = cur_exec.pop("shuffle_datastore", {})
    if isinstance(cur_exec.get("value"), dict) and ("key" in cur_exec or "category" in cur_exec or "routing_validation" in cur_exec):
        if not datastore_meta.get("key") and cur_exec.get("key"):
            datastore_meta["key"] = cur_exec.get("key")
        if not datastore_meta.get("category") and cur_exec.get("category"):
            datastore_meta["category"] = cur_exec.get("category")
        if not datastore_meta.get("org_id") and cur_exec.get("org_id"):
            datastore_meta["org_id"] = cur_exec.get("org_id")
        cur_exec = cur_exec["value"]
    for wrapper_key in ("incident", "vulnerability", "vuln", "asset", "infrastructure", "package", "software", "user", "entity", "item"):
        if wrapper_key in cur_exec and isinstance(cur_exec[wrapper_key], dict) and len(cur_exec) == 1:
            cur_exec = cur_exec[wrapper_key]
            break

if not isinstance(cur_exec, dict) or not cur_exec:
    print(json.dumps({
        "success": False,
        "matched": False,
        "matched_count": 0,
        "reason": "No valid entity data found in execution argument",
        "matches": [],
    }))
    exit()

default_target_category = "__TARGET_CATEGORY__"
item_key = raw_datastore_key.strip() if isinstance(raw_datastore_key, str) else ""
if not item_key or item_key.startswith("$"):
    item_key = str(datastore_meta.get("key") or "").strip()
if not item_key or item_key.startswith("$"):
    item_key = (
        cur_exec.get("finding_uid")
        or cur_exec.get("id")
        or cur_exec.get("key")
        or cur_exec.get("cve")
        or cur_exec.get("purl")
        or cur_exec.get("hostname")
        or cur_exec.get("username")
        or cur_exec.get("email")
        or cur_exec.get("name")
        or ""
    )

item_cat = normalize_category(raw_datastore_cat)
if not item_cat:
    item_cat = normalize_category(datastore_meta.get("category"))
if not item_cat:
    item_cat = _infer_category_from_entity(cur_exec, default_target_category)

item_title = (
    cur_exec.get("title")
    or cur_exec.get("name")
    or cur_exec.get("cve")
    or cur_exec.get("hostname")
    or cur_exec.get("username")
    or cur_exec.get("email")
    or cur_exec.get("purl")
    or cur_exec.get("id")
    or ""
)
incident_ref = {
    "key": item_key,
    "id": cur_exec.get("finding_uid") or cur_exec.get("id") or item_key,
    "finding_uid": cur_exec.get("finding_uid") or "",
    "title": item_title,
    "category": item_cat,
    "severity": cur_exec.get("severity") or "",
    "status": cur_exec.get("status") or "",
}

_fe_rules = _get_shuffle_action_result(_full_exec, "get_all_rules_from_the_system")
raw_rules_input = _fe_rules if _fe_rules not in (None, "") else r"""$get_all_rules_from_the_system"""
rules = _extract_rules(raw_rules_input)

if not rules:
    print(json.dumps({
        "matched": False,
        "category": item_cat,
        "key": item_key,
        "matched_rules": [],
        "unmatched_rules": [],
        "reason": "No routing rules found in shuffle-security_routing",
        "matches": [],
    }))
    exit()

ctx = dict(cur_exec)
ctx["category"] = item_cat
if not ctx.get("title"):
    ctx["title"] = item_title
if not ctx.get("description"):
    ctx["description"] = (
        cur_exec.get("message")
        or cur_exec.get("summary")
        or cur_exec.get("details")
        or ""
    )
if not ctx.get("rawOCSF") and isinstance(cur_exec.get("rawOCSF"), dict):
    ctx["rawOCSF"] = cur_exec["rawOCSF"]

rules_checked, rules_skipped, matches = inspect_and_evaluate_rules(ctx, rules, item_cat, incident_ref)

def _summarize_cond(c):
    if not isinstance(c, dict):
        return str(c)
    f = c.get("field") or ""
    op = c.get("op") or ""
    exp = c.get("expected")
    act = c.get("actual_values")
    act_str = act[0] if isinstance(act, list) and len(act) == 1 else act
    return f"{f} {op} {json.dumps(exp)} (actual: {json.dumps(act_str)})"

matched_summary = []
unmatched_summary = []
for rc in rules_checked:
    entry = {
        "rule_id": rc.get("rule_id") or "",
        "rule_name": rc.get("rule_name") or "",
        "priority": rc.get("priority", 100),
    }
    if rc.get("matched"):
        entry["matched_on"] = [_summarize_cond(c) for c in (rc.get("matched_conditions") or [])]
        matched_summary.append(entry)
    else:
        failed = [_summarize_cond(c) for c in (rc.get("failed_conditions") or [])]
        entry["reason"] = "; ".join(failed) if failed else (rc.get("reason") or "Did not match")
        unmatched_summary.append(entry)

for rs in rules_skipped:
    unmatched_summary.append({
        "rule_id": rs.get("rule_id") or "",
        "rule_name": rs.get("rule_name") or "",
        "priority": rs.get("priority", 100),
        "reason": rs.get("reason") or "Skipped",
    })

print(json.dumps({
    "matched": len(matches) > 0,
    "category": item_cat,
    "key": item_key,
    "matched_rules": matched_summary,
    "unmatched_rules": unmatched_summary,
    "matches": matches,
}))`

	return strings.ReplaceAll(script, "__TARGET_CATEGORY__", targetCategory)
}

func getRoutingExecutionScript(targetCategory string) string {
	if targetCategory == "" {
		targetCategory = "shuffle-security_incidents"
	}

	script := `# \${skip_liquid}\$
import json
import os
import re
import time

# ── Action application helpers ─────────────────────────────────────────────

BASELINE_CATEGORIES = {
    "incidents": "shuffle-security_incidents",
    "incident": "shuffle-security_incidents",
    "cases": "shuffle-security_incidents",
    "case": "shuffle-security_incidents",
    "case_management": "shuffle-security_incidents",
    "vulns": "shuffle-security_vulns",
    "vuln": "shuffle-security_vulns",
    "vulnerabilities": "shuffle-security_vulns",
    "vulnerability": "shuffle-security_vulns",
    "infrastructure": "shuffle-security_infrastructure",
    "infra": "shuffle-security_infrastructure",
    "assets": "shuffle-security_assets",
    "asset": "shuffle-security_assets",
    "hosts": "shuffle-security_assets",
    "endpoints": "shuffle-security_assets",
    "packages": "shuffle-security_packages",
    "package": "shuffle-security_packages",
    "dependencies": "shuffle-security_packages",
    "software": "shuffle-security_software",
    "apps": "shuffle-security_software",
    "applications": "shuffle-security_software",
    "users": "shuffle-security_users",
    "user": "shuffle-security_users",
    "identities": "shuffle-security_users",
}


def normalize_category(cat) -> str:
    if not cat or not isinstance(cat, str):
        return ""
    s = cat.strip()
    if not s or s.startswith("$"):
        return ""
    low = s.lower()
    if low.startswith("shuffle-security_"):
        suffix = low[len("shuffle-security_"):]
        if suffix in BASELINE_CATEGORIES:
            return BASELINE_CATEGORIES[suffix]
        return s
    if low in BASELINE_CATEGORIES:
        return BASELINE_CATEGORIES[low]
    return s


def normalize_severity(v):
    if not v:
        return None
    s = str(v).strip().lower()
    mapping = {
        "1": "Informational", "info": "Informational", "informational": "Informational",
        "2": "Low", "low": "Low",
        "3": "Medium", "medium": "Medium", "med": "Medium",
        "4": "High", "high": "High",
        "5": "Critical", "critical": "Critical", "crit": "Critical",
    }
    return mapping.get(s, str(v).capitalize())


def normalize_status(v):
    if not v:
        return None
    s = str(v).strip().lower()
    mapping = {
        "new": "New", "open": "New",
        "in_progress": "In Progress", "in progress": "In Progress", "investigating": "In Progress",
        "on_hold": "On Hold", "on hold": "On Hold",
        "resolved": "Resolved",
        "closed": "Closed",
    }
    return mapping.get(s, str(v).capitalize())


def parse_action_value(val):
    if val is None:
        return ""
    if isinstance(val, (int, float, bool, list, dict)):
        return val
    s = str(val).strip()
    if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
        try:
            return json.loads(s)
        except Exception:
            pass
    return s


def _split_path(path: str) -> list:
    if not path or not isinstance(path, str):
        return []
    s = path.strip()
    if s.startswith("$."):
        s = s[2:]
    elif s.startswith("$"):
        s = s[1:]
    normalized = re.sub(r"\[['\"]?([^'\"\]]+)['\"]?\]", r".\1", s)
    return [p for p in normalized.split(".") if p != ""]


def get_deep(d, path):
    parts = _split_path(path) if isinstance(path, str) else list(path or [])
    cur = d
    for p in parts:
        if isinstance(cur, dict):
            if p not in cur:
                return None
            cur = cur[p]
        elif isinstance(cur, list) and p.isdigit():
            idx = int(p)
            if 0 <= idx < len(cur):
                cur = cur[idx]
            else:
                return None
        else:
            return None
    return cur


def set_deep(d, path, value):
    parts = _split_path(path) if isinstance(path, str) else list(path or [])
    if not parts or not isinstance(d, dict):
        return
    cur = d
    for i, p in enumerate(parts[:-1]):
        next_p = parts[i + 1]
        if isinstance(cur, dict):
            if p not in cur or not isinstance(cur[p], (dict, list)):
                cur[p] = [] if next_p.isdigit() else {}
            cur = cur[p]
        elif isinstance(cur, list) and p.isdigit():
            idx = int(p)
            while len(cur) <= idx:
                cur.append({} if not next_p.isdigit() else [])
            if not isinstance(cur[idx], (dict, list)):
                cur[idx] = {} if not next_p.isdigit() else []
            cur = cur[idx]
        else:
            return
    last = parts[-1]
    if isinstance(cur, dict):
        cur[last] = value
    elif isinstance(cur, list) and last.isdigit():
        idx = int(last)
        while len(cur) <= idx:
            cur.append(None)
        cur[idx] = value


def _parse_input_safely(raw, default=None):
    if raw is None:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if not s or s.startswith("$"):
            return default
        try:
            val = json.loads(s)
            if isinstance(val, str):
                try:
                    val = json.loads(val)
                except Exception:
                    pass
            return val
        except Exception:
            return default
    return default


def _infer_category_from_entity(entity: dict, fallback: str) -> str:
    if not isinstance(entity, dict):
        return normalize_category(fallback) or "shuffle-security_incidents"
    explicit = entity.get("entityCategory") or entity.get("category_name")
    if isinstance(explicit, str) and explicit.strip():
        return normalize_category(explicit)
    if entity.get("cve") or entity.get("vuln_id") or entity.get("osv_id") or isinstance(entity.get("affected"), list):
        return "shuffle-security_vulns"
    if entity.get("purl") or entity.get("ecosystem") or entity.get("package_manager"):
        return "shuffle-security_packages"
    if entity.get("vendor") and entity.get("version") and not entity.get("finding_uid"):
        return "shuffle-security_software"
    if entity.get("username") or (entity.get("email") and entity.get("role") and not entity.get("finding_uid")):
        return "shuffle-security_users"
    if entity.get("hostname") and entity.get("ip") and not entity.get("finding_uid"):
        return "shuffle-security_assets"
    return normalize_category(fallback) or "shuffle-security_incidents"


def _summarize_cond(c):
    if isinstance(c, str):
        return c
    if not isinstance(c, dict):
        return str(c)
    f = c.get("field") or ""
    op = c.get("op") or ""
    exp = c.get("expected")
    act = c.get("actual_values")
    act_str = act[0] if isinstance(act, list) and len(act) == 1 else act
    return f"{f} {op} {json.dumps(exp)} (actual: {json.dumps(act_str)})"


def _rule_priority(match_item):
    if not isinstance(match_item, dict):
        return 100
    rule = match_item.get("rule")
    raw_p = rule.get("priority", 100) if isinstance(rule, dict) else match_item.get("priority", 100)
    try:
        return int(raw_p)
    except Exception:
        return 100


def _get_shuffle_full_execution():
    if "self" not in locals() and "self" not in globals():
        return None
    if getattr(self, "standalone", False) or getattr(self, "authorization", "") == "standalone":
        return None
    fe = getattr(self, "full_execution", None)
    if isinstance(fe, str) and fe.strip():
        try:
            fe = json.loads(fe)
        except Exception:
            fe = None
    return fe if isinstance(fe, dict) else None


def _get_shuffle_action_result(full_exec, label_name):
    if not isinstance(full_exec, dict):
        return None
    results = full_exec.get("results")
    if not isinstance(results, list):
        return None
    target = label_name.replace(" ", "_").lower()
    fallback = None
    for res in results:
        if not isinstance(res, dict):
            continue
        act = res.get("action")
        if not isinstance(act, dict):
            continue
        lbl = str(act.get("label") or "").replace(" ", "_").lower()
        if lbl == target:
            if res.get("status") == "SUCCESS":
                return res.get("result")
            if fallback is None:
                fallback = res.get("result")
    return fallback


# ── Execution Entrypoint ───────────────────────────────────────────────────

_full_exec = _get_shuffle_full_execution()
_fe_exec_arg = _full_exec.get("execution_argument") if isinstance(_full_exec, dict) else None
_fe_validation = _get_shuffle_action_result(_full_exec, "find_relevant_rules_for_category")
raw_exec = _fe_exec_arg if _fe_exec_arg not in (None, "") else r"""$exec"""
raw_datastore_key = r"""$exec.shuffle_datastore.key"""
raw_datastore_cat = r"""$exec.shuffle_datastore.category"""
raw_datastore_org = r"""$exec.shuffle_datastore.org_id"""
raw_validation = _fe_validation if _fe_validation not in (None, "") else r"""$find_relevant_rules_for_category"""

cur_exec = _parse_input_safely(raw_exec, default={})
datastore_meta = {}
if isinstance(cur_exec, dict):
    if isinstance(cur_exec.get("shuffle_datastore"), dict):
        datastore_meta = cur_exec.pop("shuffle_datastore", {})
    if isinstance(cur_exec.get("value"), dict) and ("key" in cur_exec or "category" in cur_exec or "routing_validation" in cur_exec):
        if not datastore_meta.get("key") and cur_exec.get("key"):
            datastore_meta["key"] = cur_exec.get("key")
        if not datastore_meta.get("category") and cur_exec.get("category"):
            datastore_meta["category"] = cur_exec.get("category")
        if not datastore_meta.get("org_id") and cur_exec.get("org_id"):
            datastore_meta["org_id"] = cur_exec.get("org_id")
        cur_exec = cur_exec["value"]
    for wrapper_key in ("incident", "vulnerability", "vuln", "asset", "infrastructure", "package", "software", "user", "entity", "item"):
        if wrapper_key in cur_exec and isinstance(cur_exec[wrapper_key], dict) and len(cur_exec) == 1:
            cur_exec = cur_exec[wrapper_key]
            break

source_org_id = str(datastore_meta.get("org_id") or "").strip()
if not source_org_id or source_org_id.startswith("$"):
    if isinstance(raw_datastore_org, str) and not raw_datastore_org.strip().startswith("$"):
        source_org_id = raw_datastore_org.strip()
if not source_org_id and isinstance(cur_exec, dict):
    source_org_id = str(cur_exec.get("org_id") or "").strip()

if not isinstance(cur_exec, dict) or not cur_exec:
    print(json.dumps({
        "matched": False,
        "matched_rules": [],
        "unmatched_rules": [],
        "modified_fields": {},
        "what_happened": ["No valid entity data found in execution argument"],
        "db_updated": False,
        "move_to_org": False,
        "target_org_id": "",
        "stats_key": "routing_rules_matched",
        "stats_value": 0,
    }))
    exit()

validation_res = _parse_input_safely(raw_validation, default={})
if isinstance(validation_res, dict) and "message" in validation_res:
    inner_msg = _parse_input_safely(validation_res.get("message"), default=None)
    if isinstance(inner_msg, dict):
        validation_res = inner_msg
if not isinstance(validation_res, dict):
    validation_res = {}

matches = validation_res.get("matches") or []
if not isinstance(matches, list):
    matches = []

unmatched_rules = validation_res.get("unmatched_rules") or []
if not isinstance(unmatched_rules, list):
    unmatched_rules = []

default_target_category = "__TARGET_CATEGORY__"
item_key = str(validation_res.get("key") or "").strip()
if not item_key or item_key.startswith("$"):
    item_key = raw_datastore_key.strip() if isinstance(raw_datastore_key, str) else ""
if not item_key or item_key.startswith("$"):
    item_key = str(datastore_meta.get("key") or "").strip()
if not item_key or item_key.startswith("$"):
    item_key = (
        cur_exec.get("finding_uid")
        or cur_exec.get("id")
        or cur_exec.get("key")
        or cur_exec.get("cve")
        or cur_exec.get("purl")
        or cur_exec.get("hostname")
        or cur_exec.get("username")
        or cur_exec.get("email")
        or cur_exec.get("name")
        or ""
    )

item_cat = normalize_category(validation_res.get("category"))
if not item_cat:
    item_cat = normalize_category(raw_datastore_cat)
if not item_cat:
    item_cat = normalize_category(datastore_meta.get("category"))
if not item_cat:
    item_cat = _infer_category_from_entity(cur_exec, default_target_category)

if not matches:
    print(json.dumps({
        "matched": False,
        "matched_rules": [],
        "unmatched_rules": unmatched_rules,
        "modified_fields": {},
        "what_happened": ["No rules matched"],
        "db_updated": False,
        "move_to_org": False,
        "target_org_id": "",
        "stats_key": "routing_rules_matched",
        "stats_value": 0,
    }))
    exit()

# Sort all matched rules strictly by priority ascending before running any actions
matches_sorted = sorted(matches, key=_rule_priority)

now_ms = int(time.time() * 1000)
changed = False
prev_status = str(cur_exec.get("status") or "").lower()

modified_fields = {}
what_happened = []
rule_reports = {}
rule_order = []

def record_field_change(field_name, old_val, new_val, rule_name):
    if field_name not in modified_fields:
        modified_fields[field_name] = {
            "from": old_val,
            "to": new_val,
            "by_rule": rule_name,
        }
    else:
        modified_fields[field_name]["to"] = new_val
        prev_by = modified_fields[field_name]["by_rule"]
        if rule_name not in str(prev_by):
            modified_fields[field_name]["by_rule"] = f"{prev_by} -> {rule_name}"

# Prepare per-rule report entries in priority order
for idx, m in enumerate(matches_sorted):
    rule = m.get("rule") if isinstance(m, dict) else None
    if not isinstance(rule, dict):
        continue
    rule_id = str(rule.get("id") or m.get("rule_id") or f"rule_{idx}")
    rule_name = str(rule.get("name") or m.get("rule_name") or "Routing rule")
    rule_priority = _rule_priority(m)
    rk = f"{idx}:{rule_id}:{rule_name}"
    rule_order.append((rk, m, rule, rule_id, rule_name, rule_priority))
    rule_reports[rk] = {
        "rule_id": rule_id,
        "rule_name": rule_name,
        "priority": rule_priority,
        "matched_on": [_summarize_cond(c) for c in (m.get("matched") or [])],
        "did": [],
    }

# ── PHASE 1: Apply all field & metadata modifications in priority order ────
FIELD_ACTION_TYPES = {
    "set_severity",
    "set_status",
    "set_priority",
    "add_label",
    "assign_to",
    "set_field",
    "add_comment",
}

for rk, m, rule, rule_id, rule_name, rule_priority in rule_order:
    actions = rule.get("actions") or []
    for action in actions:
        if not isinstance(action, dict):
            continue
        atype = action.get("type")
        if atype not in FIELD_ACTION_TYPES:
            continue

        if atype == "set_severity":
            sev = normalize_severity(action.get("value"))
            prev_val = cur_exec.get("severity")
            if sev and prev_val != sev:
                cur_exec["severity"] = sev
                changed = True
                record_field_change("severity", prev_val, sev, rule_name)
                msg = f"severity: '{prev_val}' -> '{sev}'"
                rule_reports[rk]["did"].append(msg)
                what_happened.append(f"[{rule_name}] {msg}")
            else:
                rule_reports[rk]["did"].append(f"severity already '{prev_val}' (no change)")

        elif atype == "set_status":
            st = normalize_status(action.get("value"))
            prev_val = cur_exec.get("status")
            if st and prev_val != st:
                cur_exec["status"] = st
                changed = True
                record_field_change("status", prev_val, st, rule_name)
                msg = f"status: '{prev_val}' -> '{st}'"
                rule_reports[rk]["did"].append(msg)
                what_happened.append(f"[{rule_name}] {msg}")
            else:
                rule_reports[rk]["did"].append(f"status already '{prev_val}' (no change)")

        elif atype == "set_priority":
            pri = str(action.get("value") or "").strip()
            prev_val = cur_exec.get("priority")
            if pri and prev_val != pri:
                cur_exec["priority"] = pri
                cur_exec.setdefault("rawOCSF", {})["priority"] = pri
                changed = True
                record_field_change("priority", prev_val, pri, rule_name)
                msg = f"priority: '{prev_val}' -> '{pri}'"
                rule_reports[rk]["did"].append(msg)
                what_happened.append(f"[{rule_name}] {msg}")
            else:
                rule_reports[rk]["did"].append(f"priority already '{prev_val}' (no change)")

        elif atype == "add_label":
            lbl = str(action.get("value") or "").strip()
            cur_labels = list(cur_exec.get("labels") or [])
            if lbl and lbl not in cur_labels:
                prev_labels = list(cur_labels)
                cur_labels.append(lbl)
                cur_exec["labels"] = cur_labels
                changed = True
                record_field_change("labels", prev_labels, list(cur_labels), rule_name)
                msg = f"added label '{lbl}'"
                rule_reports[rk]["did"].append(msg)
                what_happened.append(f"[{rule_name}] {msg}")
            else:
                rule_reports[rk]["did"].append(f"label '{lbl}' already present (no change)")

        elif atype == "assign_to":
            ass = str(action.get("value") or "").strip()
            prev_val = cur_exec.get("assignee")
            if ass and prev_val != ass:
                cur_exec["assignee"] = ass
                changed = True
                record_field_change("assignee", prev_val, ass, rule_name)
                msg = f"assignee: '{prev_val}' -> '{ass}'"
                rule_reports[rk]["did"].append(msg)
                what_happened.append(f"[{rule_name}] {msg}")
            else:
                rule_reports[rk]["did"].append(f"assignee already '{prev_val}' (no change)")

        elif atype == "add_comment":
            txt = str(action.get("value") or "").strip()
            if txt:
                cur_act = cur_exec.get("activity")
                if not isinstance(cur_act, list):
                    cur_act = []
                    cur_exec["activity"] = cur_act
                already = any(it.get("type") == "comment" and it.get("content", "").strip() == txt for it in cur_act if isinstance(it, dict))
                if not already:
                    cur_act.append({
                        "id": f"routing-comment-{now_ms}-{len(cur_act)}",
                        "type": "comment",
                        "user": "Automated Routing Rules",
                        "timestamp": now_ms,
                        "content": txt,
                        "details": {"source": "incident_routing_rule", "rule": rule_name},
                        "attachments": [],
                        "ai_handled": True,
                    })
                    changed = True
                    record_field_change("activity", "existing activity", f"added comment: {txt}", rule_name)
                    msg = f"added comment: '{txt}'"
                    rule_reports[rk]["did"].append(msg)
                    what_happened.append(f"[{rule_name}] {msg}")
                else:
                    rule_reports[rk]["did"].append("comment already present (no change)")

        elif atype in ("set_field", "update_field", "set"):
            raw_field = str(action.get("field") or action.get("key") or action.get("path") or action.get("target_field") or "").strip()
            if raw_field:
                field = re.sub(r"^[$]\.?exec\.?", "", raw_field, flags=re.IGNORECASE)
                field = re.sub(r"^[$]\.?", "", field).lstrip(".").strip()
                first_part = _split_path(field)[0].lower() if _split_path(field) else ""
                if first_part in ("incident", "vulnerability", "vuln", "asset", "infrastructure", "package", "software", "user", "entity", "item") and "." in field and first_part not in cur_exec:
                    field = field.split(".", 1)[1].strip()

                def _resolve_dynamic_ref(ref_path):
                    p = re.sub(r"^[$]\.?exec\.?", "", str(ref_path or "").strip(), flags=re.IGNORECASE)
                    p = re.sub(r"^[$]\.?", "", p).lstrip(".").strip()
                    if not p:
                        return None
                    v = get_deep(cur_exec, p)
                    if v is None and isinstance(cur_exec.get("rawOCSF"), dict):
                        v = get_deep(cur_exec.get("rawOCSF"), p)
                    if v is None and isinstance(cur_exec.get("customFields"), dict):
                        v = get_deep(cur_exec.get("customFields"), p)
                    return v

                raw_action_val = action.get("value")
                if isinstance(raw_action_val, str):
                    s_val = raw_action_val.strip()
                    m_single = re.match(r"^\{\{\s*([^}]+?)\s*\}\}$", s_val)
                    if m_single:
                        resolved_ref = _resolve_dynamic_ref(m_single.group(1))
                        if resolved_ref is not None:
                            raw_action_val = resolved_ref
                    elif re.match(r"^([$]\.?exec\.|[$]\.|\.)[A-Za-z0-9_.\[\]'\"]+$", s_val, flags=re.IGNORECASE):
                        resolved_ref = _resolve_dynamic_ref(s_val)
                        if resolved_ref is not None:
                            raw_action_val = resolved_ref
                    elif "{{" in raw_action_val and "}}" in raw_action_val:
                        def _interp_match(m):
                            rv = _resolve_dynamic_ref(m.group(1))
                            if rv is None:
                                return ""
                            if isinstance(rv, (dict, list)):
                                return json.dumps(rv)
                            return str(rv)
                        raw_action_val = re.sub(r"\{\{\s*([^}]+?)\s*\}\}", _interp_match, raw_action_val)

                val = parse_action_value(raw_action_val)
                canonical = field[len("rawOCSF."):] if field.startswith("rawOCSF.") else field
                if canonical == "title":
                    prev_val = cur_exec.get("title")
                    new_val = str(val)
                    cur_exec["title"] = new_val
                    target_field = "title"
                elif canonical in ("description", "desc", "message"):
                    prev_val = cur_exec.get("description") or cur_exec.get("message")
                    new_val = str(val)
                    cur_exec["message"] = new_val
                    cur_exec["description"] = new_val
                    target_field = "description"
                elif canonical == "severity":
                    prev_val = cur_exec.get("severity")
                    new_val = normalize_severity(val) or prev_val
                    if new_val:
                        cur_exec["severity"] = new_val
                    target_field = "severity"
                elif canonical == "status":
                    prev_val = cur_exec.get("status")
                    new_val = normalize_status(val) or prev_val
                    if new_val:
                        cur_exec["status"] = new_val
                    target_field = "status"
                elif canonical == "assignee":
                    prev_val = cur_exec.get("assignee")
                    new_val = str(val)
                    cur_exec["assignee"] = new_val
                    target_field = "assignee"
                elif canonical == "priority":
                    prev_val = cur_exec.get("priority")
                    new_val = str(val)
                    cur_exec["priority"] = new_val
                    cur_exec.setdefault("rawOCSF", {})["priority"] = new_val
                    target_field = "priority"
                elif canonical in ("labels", "types"):
                    items = val if isinstance(val, list) else [val]
                    cur_labels = list(cur_exec.get("labels") or [])
                    prev_val = list(cur_labels)
                    for item in items:
                        lbl = str(item).strip()
                        if lbl and lbl not in cur_labels:
                            cur_labels.append(lbl)
                    cur_exec["labels"] = cur_labels
                    new_val = list(cur_labels)
                    target_field = "labels"
                elif field.startswith("rawOCSF."):
                    subpath = field[len("rawOCSF."):]
                    prev_val = get_deep(cur_exec.get("rawOCSF") or {}, subpath)
                    new_val = val
                    set_deep(cur_exec.setdefault("rawOCSF", {}), subpath, val)
                    target_field = field
                elif field.startswith("customFields.") or field.startswith("custom_fields."):
                    cf = cur_exec.setdefault("customFields", {})
                    clean_k = re.sub(r"^(customFields\.|custom_fields\.)", "", field)
                    prev_val = cf.get(clean_k) if clean_k in cf else get_deep(cf, clean_k)
                    new_val = val
                    if "." in clean_k or "[" in clean_k:
                        set_deep(cf, clean_k, val)
                    else:
                        cf[clean_k] = val
                    target_field = f"customFields.{clean_k}"
                elif "." in field or "[" in field:
                    top_key = _split_path(field)[0] if _split_path(field) else ""
                    raw_ocsf = cur_exec.get("rawOCSF")
                    if top_key and top_key in cur_exec:
                        prev_val = get_deep(cur_exec, field)
                        set_deep(cur_exec, field, val)
                        if isinstance(raw_ocsf, dict) and top_key in raw_ocsf:
                            set_deep(raw_ocsf, field, val)
                        target_field = field
                    elif isinstance(raw_ocsf, dict) and top_key and top_key in raw_ocsf:
                        prev_val = get_deep(raw_ocsf, field)
                        set_deep(raw_ocsf, field, val)
                        target_field = f"rawOCSF.{field}"
                    else:
                        prev_val = get_deep(cur_exec, field)
                        set_deep(cur_exec, field, val)
                        target_field = field
                    new_val = val
                else:
                    prev_val = cur_exec.get(field)
                    new_val = val
                    cur_exec[field] = val
                    target_field = field

                if prev_val != new_val:
                    changed = True
                    record_field_change(target_field, prev_val, new_val, rule_name)
                    msg = f"{target_field}: '{prev_val}' -> '{new_val}'"
                    rule_reports[rk]["did"].append(msg)
                    what_happened.append(f"[{rule_name}] {msg}")
                else:
                    rule_reports[rk]["did"].append(f"{target_field} already '{prev_val}' (no change)")

# Auto-resolve audit comment after all status changes have been evaluated
resolving = {"resolved", "closed"}
now_status = str(cur_exec.get("status") or "").lower()
if prev_status not in resolving and now_status in resolving:
    status_lbl = "Resolved" if now_status == "resolved" else "Closed"
    note = f"{status_lbl} automatically by routing rule."
    cur_act = cur_exec.get("activity")
    if not isinstance(cur_act, list):
        cur_act = []
        cur_exec["activity"] = cur_act
    cur_act.append({
        "id": f"routing-autoresolve-{now_ms}-{len(cur_act)}",
        "type": "comment",
        "user": "Automated Routing Rules",
        "timestamp": now_ms,
        "content": note,
        "details": {"source": "incident_routing_rule", "auto_resolved": True},
        "attachments": [],
        "ai_handled": True,
    })
    changed = True
    what_happened.append(f"Added auto-{now_status} activity note")

# ── PHASE 2: Apply forwarding / move / agent / notification actions in priority order ─────
move_to_org = False
target_org_id = ""
target_region = ""
target_region_url = ""
notifications_sent = []
scripts_run = []
agent_runs = []

SHUFFLE_CANONICAL_REGIONS = {
    "uk": "uk",
    "gb": "uk",
    "eu": "uk",
    "default": "uk",
    "europe-west2": "uk",
    "frankfurt": "frankfurt",
    "eu-2": "frankfurt",
    "eu2": "frankfurt",
    "europe-west3": "frankfurt",
    "california": "california",
    "us": "california",
    "us-west2": "california",
    "ca": "ca",
    "northamerica-northeast1": "ca",
    "au": "au",
    "aus": "au",
    "australia": "au",
    "australia-southeast1": "au",
    "shuffle-australia-southeast1": "au",
}

def _detect_cloud_domain_family(candidate_url):
    u = str(candidate_url or "").strip().lower()
    if not u:
        return ""
    host = u.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    if host == "shuffle.security" or host.endswith(".shuffle.security") or host == "security.shuffler.io":
        return "shuffle.security"
    if host == "shuffler.io" or host.endswith(".shuffler.io"):
        return "shuffler.io"
    return ""

def normalize_cloud_region(raw_url, raw_reg, current_url=None):
    reg_raw = str(raw_reg or "").strip().lower()
    reg = SHUFFLE_CANONICAL_REGIONS.get(reg_raw, reg_raw)
    url = str(raw_url or "").strip().rstrip("/")

    explicit_uk_sub = False
    url_domain_family = ""
    if url:
        low = url.lower()
        host = low.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        if host.endswith(".shuffle.security"):
            url_domain_family = "shuffle.security"
            sub = host[:-len(".shuffle.security")]
            if sub in ("", "www"):
                sub = "uk"
            reg = reg or SHUFFLE_CANONICAL_REGIONS.get(sub, sub)
        elif host in ("shuffle.security", "security.shuffler.io"):
            url_domain_family = "shuffle.security"
            reg = reg or "uk"
        elif host.endswith(".shuffler.io"):
            url_domain_family = "shuffler.io"
            sub = host[:-len(".shuffler.io")]
            if sub == "uk":
                explicit_uk_sub = True
            if sub in ("", "www"):
                sub = "uk"
            reg = reg or SHUFFLE_CANONICAL_REGIONS.get(sub, sub)
        elif host == "shuffler.io":
            url_domain_family = "shuffler.io"
            reg = reg or "uk"

    active_domain_family = _detect_cloud_domain_family(current_url)
    if not active_domain_family and ("self" in locals() or "self" in globals()):
        active_domain_family = _detect_cloud_domain_family(getattr(self, "url", ""))
    if not active_domain_family:
        active_domain_family = _detect_cloud_domain_family(os.environ.get("SHUFFLE_CLOUD_DOMAIN") or os.environ.get("BASE_URL") or "")
    if not active_domain_family:
        active_domain_family = url_domain_family

    if reg and (active_domain_family or not url):
        canonical_reg = SHUFFLE_CANONICAL_REGIONS.get(reg, reg)
        reg = canonical_reg
        domain_family = active_domain_family or "shuffler.io"
        if domain_family == "shuffle.security":
            sub = canonical_reg if canonical_reg else "uk"
            url = f"https://{sub}.shuffle.security"
        else:
            if canonical_reg in ("", "uk"):
                url = "https://uk.shuffler.io" if explicit_uk_sub else "https://shuffler.io"
            else:
                url = f"https://{canonical_reg}.shuffler.io"

    if not url and ("self" in locals() or "self" in globals()):
        fallback_url = str(getattr(self, "url", "") or "").strip().rstrip("/")
        if fallback_url:
            url = fallback_url
    return reg, url

for rk, m, rule, rule_id, rule_name, rule_priority in rule_order:
    actions = rule.get("actions") or []
    for action in actions:
        if not isinstance(action, dict):
            continue
        atype = action.get("type")
        if atype in FIELD_ACTION_TYPES:
            continue

        if atype in ("suggest_move", "move"):
            target_org = str(action.get("targetOrgId") or "").strip()
            target_org_name = str(action.get("targetOrgName") or "").strip()
            raw_region_url = action.get("targetRegionUrl") or action.get("region_url") or ""
            raw_region = action.get("targetRegion") or action.get("region") or ""
            resolved_reg, resolved_reg_url = normalize_cloud_region(raw_region_url, raw_region)
            if target_org:
                def _ensure_dict(parent, k):
                    v = parent.get(k)
                    if isinstance(v, dict):
                        return v
                    if isinstance(v, str) and v.strip().startswith("{"):
                        try:
                            pv = json.loads(v)
                            if isinstance(pv, dict):
                                parent[k] = pv
                                return pv
                        except Exception:
                            pass
                    d = {}
                    parent[k] = d
                    return d

                had_raw_ocsf = isinstance(cur_exec.get("rawOCSF"), dict)
                raw_ocsf = _ensure_dict(cur_exec, "rawOCSF")
                meta = _ensure_dict(raw_ocsf, "metadata")
                ext = _ensure_dict(meta, "extensions")
                custom_attrs = _ensure_dict(ext, "custom_attributes")

                raw_prev = custom_attrs.get("_tenants") if isinstance(custom_attrs.get("_tenants"), list) else (cur_exec.get("_tenants") if isinstance(cur_exec.get("_tenants"), list) else [])
                prev_tenants = [t for t in raw_prev if isinstance(t, str) and t != target_org]
                raw_rem = custom_attrs.get("_tenants_removed") if isinstance(custom_attrs.get("_tenants_removed"), list) else (cur_exec.get("_tenants_removed") if isinstance(cur_exec.get("_tenants_removed"), list) else [])
                removed_tenants = list(raw_rem)
                for pt in prev_tenants:
                    if pt not in removed_tenants:
                        removed_tenants.append(pt)
                if source_org_id and source_org_id != target_org and source_org_id not in removed_tenants:
                    removed_tenants.append(source_org_id)
                custom_attrs["_tenants"] = [target_org]
                custom_attrs["_tenants_removed"] = removed_tenants
                custom_attrs["_tenants_updated_at"] = now_ms
                if not had_raw_ocsf:
                    cur_exec["_tenants"] = [target_org]
                    cur_exec["_tenants_removed"] = removed_tenants

                suggs = custom_attrs.get("routing_suggestions")
                if not isinstance(suggs, list):
                    suggs = []
                    custom_attrs["routing_suggestions"] = suggs
                already = any(s.get("ruleId") == rule_id and s.get("status") in ("pending", "moved") for s in suggs if isinstance(s, dict))
                target_label = target_org_name or target_org
                if not already:
                    sugg_entry = {
                        "ruleId": rule_id,
                        "ruleName": rule_name,
                        "targetOrgId": target_org,
                        "targetOrgName": target_org_name,
                        "reason": action.get("reason", ""),
                        "suggestedTs": now_ms,
                        "status": "moved",
                    }
                    if resolved_reg:
                        sugg_entry["targetRegion"] = resolved_reg
                        sugg_entry["region"] = resolved_reg
                    if resolved_reg_url:
                        sugg_entry["targetRegionUrl"] = resolved_reg_url
                        sugg_entry["region_url"] = resolved_reg_url
                    suggs.append(sugg_entry)
                move_to_org = True
                target_org_id = target_org
                target_region = resolved_reg
                target_region_url = resolved_reg_url
                changed = True
                record_field_change("target_org_id", source_org_id or "current", target_label, rule_name)
                reg_suffix = f" [region: {resolved_reg}]" if resolved_reg else ""
                msg = f"move/forward to org '{target_label}' ({target_org}){reg_suffix}"
                rule_reports[rk]["did"].append(msg)
                what_happened.append(f"[{rule_name}] {msg}")

        elif atype == "run_agent":
            prompt = str(action.get("value") or action.get("prompt") or "").strip()
            if prompt:
                base_url = ""
                auth_token = ""
                exec_id = ""
                if "self" in locals() or "self" in globals():
                    base_url = str(getattr(self, "url", "") or getattr(self, "base_url", "") or "").strip().rstrip("/")
                    auth_token = str(getattr(self, "authorization", "") or "").strip()
                    exec_id = str(getattr(self, "current_execution_id", "") or "").strip()
                if not base_url:
                    base_url = str(os.environ.get("BASE_URL") or os.environ.get("SHUFFLE_BACKEND_URL") or "").strip().rstrip("/")
                if not auth_token:
                    auth_token = str(os.environ.get("AUTHORIZATION") or "").strip()
                if not exec_id:
                    exec_id = str(os.environ.get("EXECUTIONID") or "").strip()

                agent_exec_id = ""
                agent_auth = ""
                agent_resp_data = {}
                agent_ok = False
                agent_err = ""

                if base_url and exec_id and auth_token:
                    agent_url = f"{base_url}/api/v1/agent?execution_id={exec_id}&authorization={auth_token}"
                    agent_headers = {"Content-Type": "application/json"}
                    if source_org_id:
                        agent_headers["Org-Id"] = str(source_org_id)
                    agent_params = {
                        "input": {
                            "text": f"TASK: {prompt}\n\nKey: {item_key}\nCategory: {item_cat}\n\nRAW DATA:\n{json.dumps(cur_exec)}",
                        },
                    }
                    tool_name = str(action.get("tool_name") or action.get("toolName") or action.get("apps") or "").strip()
                    if tool_name:
                        agent_params["tool_name"] = tool_name
                    tmpl = str(action.get("template") or "").strip()
                    if tmpl:
                        agent_params["template"] = tmpl
                    try:
                        import requests as _req
                        resp = _req.post(
                            agent_url,
                            headers=agent_headers,
                            json={"method": "tools/call", "params": agent_params},
                            timeout=20,
                            verify=False,
                        )
                        try:
                            agent_resp_data = resp.json()
                        except Exception:
                            agent_resp_data = {"raw": resp.text}
                        agent_ok = 200 <= resp.status_code < 300 and agent_resp_data.get("success", True)
                        agent_exec_id = str(agent_resp_data.get("execution_id") or agent_resp_data.get("id") or "").strip()
                        agent_auth = str(agent_resp_data.get("authorization") or "").strip()
                        if not agent_ok:
                            agent_err = str(agent_resp_data.get("reason") or agent_resp_data.get("error") or agent_resp_data.get("raw") or f"HTTP {resp.status_code}")
                    except Exception as e:
                        agent_err = str(e)
                else:
                    agent_err = "missing execution_id, authorization, or base_url"

                agent_runs.append({
                    "rule_id": rule_id,
                    "rule_name": rule_name,
                    "success": bool(agent_ok),
                    "execution_id": agent_exec_id,
                    "authorization": agent_auth,
                    "response": agent_resp_data,
                    **({"error": agent_err} if agent_err else {}),
                })

                cur_act = cur_exec.get("activity")
                if not isinstance(cur_act, list):
                    cur_act = []
                    cur_exec["activity"] = cur_act
                content = f"@AIAgent {prompt}"
                already = any(it.get("type") == "comment" and it.get("content", "").strip().startswith(f"@AIAgent {prompt}") for it in cur_act if isinstance(it, dict))
                if not already:
                    act_entry = {
                        "id": f"routing-agent-{now_ms}-{len(cur_act)}",
                        "type": "comment",
                        "user": "Automated Routing Rules",
                        "timestamp": now_ms,
                        "content": content,
                        "details": {"source": "incident_routing_rule", "rule": rule_name, "run_agent": True},
                        "attachments": [],
                        "ai_handled": bool(agent_ok and agent_exec_id),
                    }
                    if agent_exec_id:
                        act_entry["execution_id"] = agent_exec_id
                    if agent_auth:
                        act_entry["authorization"] = agent_auth
                    cur_act.append(act_entry)
                    changed = True
                    record_field_change("agent_prompt", "none", prompt, rule_name)
                    if agent_ok and agent_exec_id:
                        msg = f"started @AIAgent ({agent_exec_id}): '{prompt}'"
                    elif agent_ok:
                        msg = f"queued @AIAgent: '{prompt}'"
                    else:
                        msg = f"queued @AIAgent: '{prompt}' (direct run note: {agent_err})"
                    rule_reports[rk]["did"].append(msg)
                    what_happened.append(f"[{rule_name}] {msg}")
                else:
                    rule_reports[rk]["did"].append("@AIAgent prompt already queued (no change)")

        elif atype in ("notify_device", "notify_devices", "send_notification", "send_device_notification", "device_notification", "page_device", "pager"):
            def _split_list(v):
                if v is None:
                    return []
                if isinstance(v, list):
                    return [str(x).strip() for x in v if str(x).strip()]
                s = str(v).strip()
                if not s:
                    return []
                if s.startswith("[") and s.endswith("]"):
                    try:
                        parsed = json.loads(s)
                        if isinstance(parsed, list):
                            return [str(x).strip() for x in parsed if str(x).strip()]
                    except Exception:
                        pass
                return [p.strip() for p in re.split(r"[,;\n]+", s) if p.strip()]

            cfg = dict(action)
            raw_val = action.get("value")
            if isinstance(raw_val, str) and raw_val.strip().startswith("{") and raw_val.strip().endswith("}"):
                try:
                    parsed_val = json.loads(raw_val.strip())
                    if isinstance(parsed_val, dict):
                        for k, v in parsed_val.items():
                            cfg.setdefault(k, v)
                except Exception:
                    pass
            elif isinstance(raw_val, dict):
                for k, v in raw_val.items():
                    cfg.setdefault(k, v)

            target_tokens = _split_list(
                cfg.get("target_tokens")
                or cfg.get("targetTokens")
                or cfg.get("device_tokens")
                or cfg.get("deviceTokens")
                or cfg.get("devices")
                or cfg.get("tokens")
                or cfg.get("target_token")
                or cfg.get("targetToken")
            )
            target_user_ids = _split_list(
                cfg.get("user_ids")
                or cfg.get("userIds")
                or cfg.get("user_id")
                or cfg.get("userId")
                or cfg.get("users")
            )

            notif_type = str(cfg.get("notification_type") or cfg.get("notificationType") or "critical").strip().lower()
            if notif_type not in ("critical", "agent_request", "general"):
                notif_type = "critical"

            entity_title = str(cur_exec.get("title") or cur_exec.get("name") or cur_exec.get("cve") or item_key or "Routing Rule Alert").strip()
            notif_title = str(cfg.get("title") or f"[{rule_name}] {entity_title}").strip()
            val_msg = raw_val.strip() if isinstance(raw_val, str) and not raw_val.strip().startswith("{") else ""
            notif_body = str(
                cfg.get("body")
                or cfg.get("message")
                or val_msg
                or cur_exec.get("description")
                or cur_exec.get("message")
                or f"Matched routing rule: {rule_name}"
            ).strip()

            base_url = ""
            auth_token = ""
            exec_id = ""
            if "self" in locals() or "self" in globals():
                base_url = str(getattr(self, "url", "") or getattr(self, "base_url", "") or "").strip().rstrip("/")
                auth_token = str(getattr(self, "authorization", "") or "").strip()
                exec_id = str(getattr(self, "current_execution_id", "") or "").strip()
            if not base_url:
                base_url = str(os.environ.get("BASE_URL") or os.environ.get("SHUFFLE_BACKEND_URL") or "").strip().rstrip("/")
            if not auth_token:
                auth_token = str(os.environ.get("AUTHORIZATION") or "").strip()
            if not exec_id:
                exec_id = str(os.environ.get("EXECUTIONID") or "").strip()

            if not base_url:
                msg = "device notification skipped: missing Shuffle backend URL"
                rule_reports[rk]["did"].append(msg)
                what_happened.append(f"[{rule_name}] {msg}")
            elif not target_tokens and not target_user_ids:
                msg = "device notification skipped: no target_tokens or user_ids configured"
                rule_reports[rk]["did"].append(msg)
                what_happened.append(f"[{rule_name}] {msg}")
            else:
                pager_url = f"{base_url}/api/v1/functions/pager"
                req_headers = {"Content-Type": "application/json"}
                if auth_token:
                    req_headers["Authorization"] = f"Bearer {auth_token}"

                dispatches = []
                if target_tokens and not target_user_ids:
                    dispatches.append({"target_tokens": target_tokens})
                elif target_user_ids and not target_tokens:
                    for uid in target_user_ids:
                        dispatches.append({"user_id": uid})
                else:
                    for uid in target_user_ids:
                        dispatches.append({"user_id": uid, "target_tokens": target_tokens})

                for target_spec in dispatches:
                    payload = {
                        "type": notif_type,
                        "title": notif_title,
                        "body": notif_body,
                        "description": str(cur_exec.get("description") or cur_exec.get("message") or notif_body),
                        "source": "routing_rule",
                        "origin": "pager",
                        "severity": str(cur_exec.get("severity") or "").lower(),
                        "incident_id": str(item_key or ""),
                        "org_id": str(source_org_id or ""),
                        "execution_id": exec_id,
                    }
                    payload.update(target_spec)
                    try:
                        import requests as _req
                        resp = _req.post(pager_url, headers=req_headers, json=payload, timeout=15, verify=False)
                        resp_data = {}
                        try:
                            resp_data = resp.json()
                        except Exception:
                            resp_data = {"raw": resp.text}
                        ok = 200 <= resp.status_code < 300 and resp_data.get("success", True)
                        notifications_sent.append({
                            "rule_id": rule_id,
                            "rule_name": rule_name,
                            "success": bool(ok),
                            "status_code": resp.status_code,
                            "target": target_spec,
                            "response": resp_data,
                        })
                        if ok:
                            cnt = resp_data.get("dispatched_to", len(target_spec.get("target_tokens") or [1]))
                            msg = f"sent {notif_type} device notification to {cnt} device(s)"
                        else:
                            err_txt = resp_data.get("error") or resp_data.get("raw") or f"HTTP {resp.status_code}"
                            msg = f"device notification failed ({err_txt})"
                        rule_reports[rk]["did"].append(msg)
                        what_happened.append(f"[{rule_name}] {msg}")
                    except Exception as e:
                        notifications_sent.append({
                            "rule_id": rule_id,
                            "rule_name": rule_name,
                            "success": False,
                            "target": target_spec,
                            "error": str(e),
                        })
                        msg = f"device notification error: {str(e)}"
                        rule_reports[rk]["did"].append(msg)
                        what_happened.append(f"[{rule_name}] {msg}")

        elif atype in ("run_script", "run_python", "execute_python", "custom_script", "python_script"):
            user_code = str(action.get("code") or action.get("script") or action.get("value") or "").strip()
            file_id = str(action.get("file_id") or action.get("fileId") or "").strip()
            if not user_code and file_id:
                code_to_run = file_id
            elif user_code:
                import base64 as _b64
                _ctx_b64 = _b64.b64encode(json.dumps({
                    "entity": cur_exec,
                    "key": item_key,
                    "category": item_cat,
                    "org_id": source_org_id,
                    "rule": {"id": rule_id, "name": rule_name, "priority": rule_priority},
                }).encode("utf-8")).decode("ascii")
                code_to_run = (
                    "# \\${skip_liquid}\\$\n"
                    "import base64, json\n"
                    f"_routing_ctx = json.loads(base64.b64decode('{_ctx_b64}').decode('utf-8'))\n"
                    "entity = _routing_ctx['entity']\n"
                    "item_key = _routing_ctx['key']\n"
                    "item_cat = _routing_ctx['category']\n"
                    "org_id = _routing_ctx['org_id']\n"
                    "rule = _routing_ctx['rule']\n"
                    + user_code
                )
            else:
                code_to_run = ""

            if not code_to_run:
                msg = "run_script skipped: no script code or file_id configured"
                rule_reports[rk]["did"].append(msg)
                what_happened.append(f"[{rule_name}] {msg}")
            elif "shuffle" not in locals() and "shuffle" not in globals() or shuffle is None:
                msg = "run_script skipped: shuffle.run() client not available"
                rule_reports[rk]["did"].append(msg)
                what_happened.append(f"[{rule_name}] {msg}")
            else:
                try:
                    script_res = shuffle.run(
                        app="Shuffle Tools",
                        action="execute_python",
                        org_id=source_org_id,
                        params={"code": code_to_run},
                    )
                    ok = not (isinstance(script_res, dict) and script_res.get("success") is False)
                    scripts_run.append({
                        "rule_id": rule_id,
                        "rule_name": rule_name,
                        "success": ok,
                        "result": script_res,
                    })
                    msg = "executed custom Python script via shuffle.run(Shuffle Tools/execute_python)" if ok else f"custom Python script failed: {script_res}"
                    rule_reports[rk]["did"].append(msg)
                    what_happened.append(f"[{rule_name}] {msg}")
                except Exception as e:
                    scripts_run.append({
                        "rule_id": rule_id,
                        "rule_name": rule_name,
                        "success": False,
                        "error": str(e),
                    })
                    msg = f"custom Python script error: {str(e)}"
                    rule_reports[rk]["did"].append(msg)
                    what_happened.append(f"[{rule_name}] {msg}")

# ── PHASE 3: Persist final entity state once at the very end ───────────────
db_updated = False
if changed and item_key and item_cat:
    try:
        if "self" in locals() or "self" in globals():
            res = self.set_key(item_key, json.dumps(cur_exec), category=item_cat)
            db_updated = isinstance(res, dict) and res.get("success", False)
            if db_updated:
                what_happened.append(f"Updated '{item_key}' in datastore category '{item_cat}'")
            else:
                what_happened.append(f"Attempted datastore update for '{item_key}' in '{item_cat}', but set_key returned {res}")
    except Exception as e:
        what_happened.append(f"Datastore update failed for '{item_key}': {str(e)}")
elif not changed:
    what_happened.append("Rules matched, but all target fields already had the configured values (no changes needed)")

output_payload = {
    "matched": len(rule_order) > 0,
    "matched_rules": [rule_reports[rk] for rk, _, _, _, _, _ in rule_order],
    "unmatched_rules": unmatched_rules,
    "modified_fields": modified_fields,
    "what_happened": what_happened,
    "db_updated": db_updated,
    "move_to_org": move_to_org,
    "target_org_id": target_org_id,
    "target_region": target_region,
    "target_region_url": target_region_url,
    "notifications_sent": notifications_sent,
    "scripts_run": scripts_run,
    "agent_runs": agent_runs,
    "stats_key": f"routing_rule_{rule_order[0][3]}" if len(rule_order) > 0 else "routing_rules_matched",
    "stats_value": 1 if len(rule_order) > 0 else 0,
}
if move_to_org:
    output_payload["key"] = item_key
    output_payload["category"] = item_cat
    output_payload["updated_value"] = cur_exec

print(json.dumps(output_payload))`

	return strings.ReplaceAll(script, "__TARGET_CATEGORY__", targetCategory)
}
