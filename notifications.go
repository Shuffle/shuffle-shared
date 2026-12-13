package shuffle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/ioutil"
	"log"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"firebase.google.com/go/v4/messaging"
	uuid "github.com/satori/go.uuid"
)

const (
	NotificationTypeCritical     string = "critical"
	NotificationTypeAgentRequest string = "agent_request"
	NotificationTypeGeneral      string = "general"
)

func ResolveNotificationPushType(reqType, severity, origin string) string {
	t := strings.ToLower(strings.TrimSpace(reqType))
	sev := strings.ToLower(strings.TrimSpace(severity))
	orig := strings.ToLower(strings.TrimSpace(origin))

	if t == NotificationTypeCritical || t == "pager" || sev == "critical" || orig == "pager" || orig == "critical" || orig == "siren" {
		return NotificationTypeCritical
	}

	if t == NotificationTypeAgentRequest || t == "agent" || orig == "agent" || orig == "agent_request" || orig == "hitl" || orig == "approval" || orig == "user_input" {
		return NotificationTypeAgentRequest
	}

	if t == NotificationTypeGeneral {
		return NotificationTypeGeneral
	}

	if t != "" {
		return t
	}

	return NotificationTypeGeneral
}

func IsDeviceOrgAllowedForType(device Device, pushType string, orgId string) bool {
	orgId = strings.TrimSpace(orgId)
	if len(orgId) == 0 {
		return true
	}

	resolvedType := ResolveNotificationPushType(pushType, "", "")
	var allowedOrgs []string
	var disabledOrgs []string

	switch resolvedType {
	case NotificationTypeCritical:
		allowedOrgs = device.Preferences.CriticalPagerOrgs
		disabledOrgs = device.Preferences.CriticalPagerDisabledOrgs
	case NotificationTypeAgentRequest:
		allowedOrgs = device.Preferences.AgentRequestsOrgs
		disabledOrgs = device.Preferences.AgentRequestsDisabledOrgs
	default:
		allowedOrgs = device.Preferences.GeneralAlertsOrgs
		disabledOrgs = device.Preferences.GeneralAlertsDisabledOrgs
	}

	for _, disabled := range disabledOrgs {
		if strings.TrimSpace(disabled) == orgId {
			return false
		}
	}

	if len(allowedOrgs) > 0 && len(disabledOrgs) == 0 {
		for _, allowed := range allowedOrgs {
			if strings.TrimSpace(allowed) == orgId {
				return true
			}
		}
		return false
	}

	// By default, all tenants are selected
	return true
}

func IsDeviceEnabledForTypeAndOrg(device Device, pushType string, orgId string) bool {
	if project.Environment == "cloud" {
		if gceProject := strings.TrimSpace(os.Getenv("SHUFFLE_GCEPROJECT")); len(gceProject) > 0 {
			if devRegion := strings.TrimSpace(device.Region); len(devRegion) > 0 && !strings.EqualFold(devRegion, gceProject) {
				return false
			}
		}
	}

	resolvedType := ResolveNotificationPushType(pushType, "", "")
	enabled := false
	switch resolvedType {
	case NotificationTypeCritical:
		enabled = device.Preferences.CriticalPager
	case NotificationTypeAgentRequest:
		enabled = device.Preferences.AgentRequests
	default:
		enabled = device.Preferences.GeneralAlerts
	}
	if !enabled {
		return false
	}

	return IsDeviceOrgAllowedForType(device, resolvedType, orgId)
}

func GetUserDeviceTokensForTypeAndOrg(user User, pushType string, orgId string) []string {
	resolvedType := ResolveNotificationPushType(pushType, "", "")
	tokens := make([]string, 0, len(user.Devices))
	seen := make(map[string]bool, len(user.Devices))

	for _, device := range user.Devices {
		tok := strings.TrimSpace(device.Token)
		if tok == "" || seen[tok] {
			continue
		}

		if IsDeviceEnabledForTypeAndOrg(device, resolvedType, orgId) {
			seen[tok] = true
			tokens = append(tokens, tok)
		}
	}

	return tokens
}

func GetUserDeviceTokensForType(user User, pushType string) []string {
	return GetUserDeviceTokensForTypeAndOrg(user, pushType, "")
}

func FilterDeviceTokensForTypeAndOrg(user *User, tokens []string, pushType string, orgId string) []string {
	orgId = strings.TrimSpace(orgId)
	if user == nil || len(orgId) == 0 || len(tokens) == 0 {
		return tokens
	}

	deviceByToken := make(map[string]Device, len(user.Devices))
	for _, dev := range user.Devices {
		t := strings.TrimSpace(dev.Token)
		if t != "" {
			deviceByToken[t] = dev
		}
	}

	filtered := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		t := strings.TrimSpace(tok)
		if t == "" {
			continue
		}
		if dev, exists := deviceByToken[t]; exists {
			if !IsDeviceOrgAllowedForType(dev, pushType, orgId) {
				continue
			}
		}
		filtered = append(filtered, t)
	}
	return filtered
}

func AuthorizeUserNotificationTarget(ctx context.Context, caller User, orgId string, targetUserId string) (*User, error) {
	targetUserId = strings.TrimSpace(targetUserId)
	if len(targetUserId) == 0 {
		return nil, errors.New("No target user_id provided")
	}

	targetUser, err := GetUser(ctx, targetUserId)
	if err != nil || targetUser == nil || len(targetUser.Id) == 0 {
		return nil, errors.New("Target user not found")
	}

	if caller.SupportAccess || (len(caller.Id) > 0 && caller.Id == targetUserId) {
		return targetUser, nil
	}

	orgId = strings.TrimSpace(orgId)
	if len(orgId) == 0 {
		orgId = strings.TrimSpace(caller.ActiveOrg.Id)
	}
	if len(orgId) == 0 {
		return nil, errors.New("Organization context is required to notify another user")
	}

	org, err := GetOrg(ctx, orgId)
	if err != nil || org == nil || len(org.Id) == 0 {
		return nil, errors.New("Failed getting organization for notification authorization")
	}

	callerAuthorized := caller.ActiveOrg.Id == orgId || strings.HasPrefix(caller.Username, "execution ")
	targetAuthorized := targetUser.ActiveOrg.Id == orgId
	for _, orgUser := range org.Users {
		if len(caller.Id) > 0 && orgUser.Id == caller.Id {
			callerAuthorized = true
		}
		if orgUser.Id == targetUserId {
			targetAuthorized = true
		}
	}
	if !targetAuthorized {
		for _, userOrgId := range targetUser.Orgs {
			if userOrgId == orgId {
				targetAuthorized = true
				break
			}
		}
	}

	if !callerAuthorized {
		return nil, errors.New("Caller does not have access to this organization")
	}
	if !targetAuthorized {
		return nil, errors.New("User is not a member of this organization")
	}

	return targetUser, nil
}

func AuthorizeTargetTokensForCaller(ctx context.Context, caller User, orgId string, targetUser *User, tokens []string) error {
	if caller.SupportAccess || len(tokens) == 0 {
		return nil
	}

	allowed := make(map[string]bool)
	addDevices := func(devices []Device) {
		for _, dev := range devices {
			t := strings.TrimSpace(dev.Token)
			if t != "" {
				allowed[t] = true
			}
		}
	}

	addDevices(caller.Devices)
	if len(caller.Id) > 0 {
		if freshCaller, err := GetUser(ctx, caller.Id); err == nil && freshCaller != nil {
			addDevices(freshCaller.Devices)
		}
	}
	if targetUser != nil {
		addDevices(targetUser.Devices)
	}

	allMatched := func() bool {
		for _, tok := range tokens {
			t := strings.TrimSpace(tok)
			if t != "" && !allowed[t] {
				return false
			}
		}
		return true
	}

	if allMatched() {
		return nil
	}

	orgId = strings.TrimSpace(orgId)
	if len(orgId) == 0 {
		orgId = strings.TrimSpace(caller.ActiveOrg.Id)
	}

	if len(orgId) > 0 && caller.Role != "org-reader" {
		if org, err := GetOrg(ctx, orgId); err == nil && org != nil {
			for _, orgUser := range org.Users {
				if len(orgUser.Id) > 0 {
					if fullMember, err := GetUser(ctx, orgUser.Id); err == nil && fullMember != nil {
						addDevices(fullMember.Devices)
						if allMatched() {
							return nil
						}
					}
				}
			}
		}
	}

	if !allMatched() {
		return errors.New("Forbidden: one or more target device tokens do not belong to an authorized user in your organization")
	}

	return nil
}

func userBelongsToOrg(ctx context.Context, user User, orgId string) bool {
	orgId = strings.TrimSpace(orgId)
	if len(orgId) == 0 {
		return true
	}
	if user.SupportAccess || strings.TrimSpace(user.ActiveOrg.Id) == orgId {
		return true
	}
	for _, userOrgId := range user.Orgs {
		if strings.TrimSpace(userOrgId) == orgId {
			return true
		}
	}
	if org, err := GetOrg(ctx, orgId); err == nil && org != nil {
		for _, orgUser := range org.Users {
			if len(user.Id) > 0 && orgUser.Id == user.Id {
				return true
			}
		}
	}
	return false
}

func ResolveTargetUserFromTokens(ctx context.Context, caller User, orgId string, tokens []string) *User {
	tokenSet := make(map[string]bool, len(tokens))
	for _, tok := range tokens {
		t := strings.TrimSpace(tok)
		if t != "" {
			tokenSet[t] = true
		}
	}
	if len(tokenSet) == 0 {
		return nil
	}

	hasMatchingDevice := func(u User) bool {
		for _, dev := range u.Devices {
			if tokenSet[strings.TrimSpace(dev.Token)] {
				return true
			}
		}
		return false
	}

	if len(caller.Id) > 0 {
		if freshCaller, err := GetUser(ctx, caller.Id); err == nil && freshCaller != nil && hasMatchingDevice(*freshCaller) {
			return freshCaller
		}
		if hasMatchingDevice(caller) {
			callerCopy := caller
			return &callerCopy
		}
	}

	orgId = strings.TrimSpace(orgId)
	if len(orgId) == 0 {
		orgId = strings.TrimSpace(caller.ActiveOrg.Id)
	}
	if len(orgId) > 0 {
		if org, err := GetOrg(ctx, orgId); err == nil && org != nil {
			for _, orgUser := range org.Users {
				if len(orgUser.Id) > 0 {
					if fullMember, err := GetUser(ctx, orgUser.Id); err == nil && fullMember != nil && hasMatchingDevice(*fullMember) {
						return fullMember
					}
				}
			}
		}
	}

	return nil
}

func mergeNotificationTags(existing []string, additions ...string) []string {
	out := make([]string, 0, len(existing)+len(additions))
	seen := make(map[string]bool, len(existing)+len(additions))
	for _, tag := range existing {
		t := strings.TrimSpace(tag)
		if t == "" || strings.HasPrefix(t, "devices:") {
			continue
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	for _, tag := range additions {
		t := strings.TrimSpace(tag)
		if t == "" {
			continue
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func RecordPagerNotification(ctx context.Context, req NotificationRequest, targetUser User, successCount int, totalTargets int) (Notification, error) {
	userId := strings.TrimSpace(targetUser.Id)
	if len(userId) == 0 {
		return Notification{}, errors.New("no target user ID to record pager notification")
	}

	orgId := strings.TrimSpace(req.OrgID)
	if len(orgId) == 0 {
		if len(strings.TrimSpace(targetUser.ActiveOrg.Id)) > 0 {
			orgId = strings.TrimSpace(targetUser.ActiveOrg.Id)
		} else if len(targetUser.Orgs) > 0 {
			orgId = strings.TrimSpace(targetUser.Orgs[0])
		}
	}

	orgName := ""
	if len(orgId) > 0 {
		if targetUser.ActiveOrg.Id == orgId && len(targetUser.ActiveOrg.Name) > 0 {
			orgName = targetUser.ActiveOrg.Name
		} else if org, err := GetOrg(ctx, orgId); err == nil && org != nil {
			orgName = org.Name
		}
	}

	pushType := ResolveNotificationPushType(req.Type, req.Severity, req.Origin)
	severity := strings.TrimSpace(req.Severity)
	if len(severity) == 0 {
		if pushType == NotificationTypeCritical {
			severity = "critical"
		} else if pushType == NotificationTypeAgentRequest {
			severity = "high"
		} else {
			severity = "info"
		}
	}

	origin := strings.TrimSpace(req.Origin)
	if len(origin) == 0 || strings.EqualFold(origin, "personal") {
		origin = "pager"
	}

	description := strings.TrimSpace(req.Description)
	if len(description) == 0 {
		description = strings.TrimSpace(req.Body)
	}
	if len(description) == 0 && len(strings.TrimSpace(req.Source)) > 0 {
		description = fmt.Sprintf("Pager notification from %s", strings.TrimSpace(req.Source))
	}

	referenceUrl := strings.TrimSpace(req.ReferenceURL)
	if len(referenceUrl) == 0 && len(strings.TrimSpace(req.IncidentID)) > 0 {
		referenceUrl = fmt.Sprintf("/incidents/%s", strings.TrimSpace(req.IncidentID))
	}

	bucketDesc := fmt.Sprintf("Pager (%s) delivered to %d/%d device(s)", pushType, successCount, totalTargets)
	tags := mergeNotificationTags(nil, "pager", fmt.Sprintf("push:%s", pushType), fmt.Sprintf("devices:%d/%d", successCount, totalTargets))
	isRead := false
	modifiedBy := "pager_push"

	notifications, _ := GetUserNotifications(ctx, userId)
	now := int64(time.Now().Unix())
	for _, existing := range notifications {
		if existing.UserId != userId {
			continue
		}
		if existing.Title == req.Title && existing.Description == description {
			existing.Personal = true
			existing.UserId = userId
			if len(orgId) > 0 {
				existing.OrgId = orgId
			}
			if len(orgName) > 0 {
				existing.OrgName = orgName
			}
			existing.Amount += 1
			existing.UpdatedAt = now
			existing.Read = isRead
			if len(modifiedBy) > 0 {
				existing.ModifiedBy = modifiedBy
			}
			existing.Severity = severity
			existing.Origin = origin
			existing.BucketDescription = bucketDesc
			existing.Tags = mergeNotificationTags(existing.Tags, tags...)
			if len(referenceUrl) > 0 {
				existing.ReferenceUrl = referenceUrl
			}
			if len(req.ExecutionID) > 0 {
				existing.ExecutionId = req.ExecutionID
			}
			if len(req.WorkflowID) > 0 {
				existing.WorkflowId = req.WorkflowID
			}
			if len(req.Action) > 0 {
				existing.ActionName = req.Action
			}
			if existing.Ignored {
				existing.Read = true
			}
			err := SetNotification(ctx, existing)
			return existing, err
		}
	}

	notifId := strings.TrimSpace(req.NotificationID)
	if len(notifId) == 0 {
		notifId = uuid.NewV4().String()
	}

	newNotif := Notification{
		Id:                notifId,
		Title:             req.Title,
		Description:       description,
		OrgId:             orgId,
		OrgName:           orgName,
		UserId:            userId,
		Tags:              tags,
		BucketDescription: bucketDesc,
		Amount:            1,
		ReferenceUrl:      referenceUrl,
		Dismissable:       true,
		Personal:          true,
		Read:              isRead,
		ModifiedBy:        modifiedBy,
		CreatedAt:         now,
		UpdatedAt:         now,
		ExecutionId:       req.ExecutionID,
		WorkflowId:        req.WorkflowID,
		ActionName:        req.Action,
		Severity:          severity,
		Origin:            origin,
	}

	err := SetNotification(ctx, newNotif)
	return newNotif, err
}

func DispatchFCMPushNotification(ctx context.Context, req NotificationRequest, targetUser *User) ([]TokenResult, int, error) {
	if project.Environment != "cloud" {
		return nil, 0, errors.New("FCM push notifications are only supported in cloud environment")
	}

	pushType := ResolveNotificationPushType(req.Type, req.Severity, req.Origin)
	if pushType != NotificationTypeCritical && pushType != NotificationTypeAgentRequest && pushType != NotificationTypeGeneral {
		return nil, 0, fmt.Errorf("Unsupported notification type: %s. Use 'critical', 'agent_request', or 'general'", req.Type)
	}
	req.Type = pushType

	rawTokens := req.TargetTokens
	if len(rawTokens) == 0 && strings.TrimSpace(req.TargetToken) != "" {
		rawTokens = []string{strings.TrimSpace(req.TargetToken)}
	}

	validTokens := make([]string, 0, len(rawTokens))
	seenTokens := make(map[string]bool, len(rawTokens))
	for _, tok := range rawTokens {
		t := strings.TrimSpace(tok)
		if t != "" && !seenTokens[t] {
			seenTokens[t] = true
			validTokens = append(validTokens, t)
		}
	}

	if len(validTokens) > 0 && targetUser != nil && len(strings.TrimSpace(req.OrgID)) > 0 {
		validTokens = FilterDeviceTokensForTypeAndOrg(targetUser, validTokens, pushType, req.OrgID)
	}

	if len(validTokens) == 0 && targetUser != nil {
		validTokens = GetUserDeviceTokensForTypeAndOrg(*targetUser, pushType, req.OrgID)
	}

	if len(validTokens) == 0 {
		return nil, 0, errors.New("No registered target device tokens enabled for this notification type")
	}

	client, err := GetFCMClient(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("FCM configuration error: %w", err)
	}

	multicastMsg := &messaging.MulticastMessage{
		Tokens: validTokens,
	}

	switch pushType {
	case NotificationTypeCritical:
		if strings.TrimSpace(req.Source) == "" {
			req.Source = "Shuffle Security"
		}
		if strings.TrimSpace(req.Severity) == "" {
			req.Severity = "critical"
		}

		bodyText := req.Body
		if bodyText == "" && req.Description != "" {
			bodyText = req.Description
		}
		if bodyText == "" {
			bodyText = fmt.Sprintf("Incoming emergency on-call page from %s. Tap to respond.", req.Source)
		}

		multicastMsg.Data = map[string]string{
			"type":           "pager_alert",
			"title":          fmt.Sprintf("CRITICAL ALERT: %s", req.Title),
			"body":           bodyText,
			"notificationId": req.NotificationID,
			"incidentId":     req.IncidentID,
			"executionId":    req.ExecutionID,
			"workflowId":     req.WorkflowID,
			"referenceUrl":   req.ReferenceURL,
			"orgId":          req.OrgID,
			"severity":       req.Severity,
			"source":         req.Source,
			"timestamp":      fmt.Sprintf("%d", time.Now().UnixMilli()),
		}
		multicastMsg.Android = &messaging.AndroidConfig{
			Priority: "high",
		}
		multicastMsg.APNS = &messaging.APNSConfig{
			Headers: map[string]string{
				"apns-priority":  "10",
				"apns-push-type": "alert",
			},
			Payload: &messaging.APNSPayload{
				Aps: &messaging.Aps{
					CriticalSound: &messaging.CriticalSound{
						Critical: true,
						Name:     "default",
						Volume:   1.0,
					},
				},
			},
		}

	case NotificationTypeAgentRequest:
		bodyText := req.Body
		if bodyText == "" && req.Description != "" {
			bodyText = req.Description
		}
		if bodyText == "" {
			bodyText = "AI Agent requires your review or input to proceed."
		}

		multicastMsg.Notification = &messaging.Notification{
			Title: req.Title,
			Body:  bodyText,
		}
		multicastMsg.Data = map[string]string{
			"type":           "agent_request",
			"title":          req.Title,
			"action":         req.Action,
			"notificationId": req.NotificationID,
			"executionId":    req.ExecutionID,
			"workflowId":     req.WorkflowID,
			"incidentId":     req.IncidentID,
			"referenceUrl":   req.ReferenceURL,
			"orgId":          req.OrgID,
			"timestamp":      fmt.Sprintf("%d", time.Now().UnixMilli()),
		}
		multicastMsg.Android = &messaging.AndroidConfig{
			Priority: "normal",
			Notification: &messaging.AndroidNotification{
				ChannelID: "agent_notifications",
				Sound:     "default",
				Priority:  messaging.PriorityDefault,
			},
		}
		multicastMsg.APNS = &messaging.APNSConfig{
			Payload: &messaging.APNSPayload{
				Aps: &messaging.Aps{
					Sound: "default",
				},
			},
		}

	default:
		bodyText := req.Body
		if bodyText == "" && req.Description != "" {
			bodyText = req.Description
		}
		if bodyText == "" {
			bodyText = "You have a new update from Shuffle Security."
		}

		multicastMsg.Notification = &messaging.Notification{
			Title: req.Title,
			Body:  bodyText,
		}
		multicastMsg.Data = map[string]string{
			"type":           "general_notification",
			"title":          req.Title,
			"notificationId": req.NotificationID,
			"referenceUrl":   req.ReferenceURL,
			"executionId":    req.ExecutionID,
			"workflowId":     req.WorkflowID,
			"orgId":          req.OrgID,
			"timestamp":      fmt.Sprintf("%d", time.Now().UnixMilli()),
		}
		multicastMsg.Android = &messaging.AndroidConfig{
			Priority: "normal",
			Notification: &messaging.AndroidNotification{
				ChannelID: "general_notifications",
				Sound:     "default",
				Priority:  messaging.PriorityLow,
			},
		}
		multicastMsg.APNS = &messaging.APNSConfig{
			Payload: &messaging.APNSPayload{
				Aps: &messaging.Aps{
					Sound: "default",
				},
			},
		}
	}

	sendCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	batchResp, err := client.SendEachForMulticast(sendCtx, multicastMsg)
	if err != nil {
		return nil, 0, fmt.Errorf("FCM delivery failed: %w", err)
	}

	results := make([]TokenResult, 0, len(batchResp.Responses))
	unregisteredTokens := make(map[string]bool)

	deviceIDByToken := make(map[string]string)
	if targetUser != nil {
		for _, dev := range targetUser.Devices {
			if tok := strings.TrimSpace(dev.Token); tok != "" && strings.TrimSpace(dev.ID) != "" {
				deviceIDByToken[tok] = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(dev.ID), " ", "_"))
			}
		}
	}
	statOrgID := strings.TrimSpace(req.OrgID)

	for idx, r := range batchResp.Responses {
		tok := validTokens[idx]
		tokenMasked := tok
		if len(tok) > 12 {
			tokenMasked = tok[:6] + "..." + tok[len(tok)-4:]
		}

		if r.Success {
			log.Printf("[INFO] FCM Success | Token: %s | MessageID: %s", tokenMasked, r.MessageID)
			results = append(results, TokenResult{
				Token:     tokenMasked,
				Success:   true,
				MessageID: r.MessageID,
			})

			if len(statOrgID) > 0 {
				devID := deviceIDByToken[tok]
				go func(orgId, deviceId, nType string) {
					bgCtx := context.Background()
					IncrementCache(bgCtx, orgId, "device_notifications")
					IncrementCache(bgCtx, orgId, fmt.Sprintf("device_notifications_%s", nType))
					if len(deviceId) > 0 {
						IncrementCache(bgCtx, orgId, fmt.Sprintf("device_notification_%s_%s", deviceId, nType))
					}
				}(statOrgID, devID, pushType)
			}
		} else {
			isUnregistered := messaging.IsUnregistered(r.Error)
			isSenderMismatch := messaging.IsSenderIDMismatch(r.Error)
			isInvalidArgument := messaging.IsInvalidArgument(r.Error)

			log.Printf("[ERROR] FCM Delivery Failed | Token: %s | Err: %v | Unregistered: %t | MismatchedSender: %t | InvalidArg: %t",
				tokenMasked, r.Error, isUnregistered, isSenderMismatch, isInvalidArgument)

			if isUnregistered {
				unregisteredTokens[tok] = true
			}

			errMsg := "unknown error"
			if r.Error != nil {
				errMsg = r.Error.Error()
			}

			results = append(results, TokenResult{
				Token:          tokenMasked,
				Success:        false,
				Error:          errMsg,
				IsUnregistered: isUnregistered,
			})
		}
	}

	if len(unregisteredTokens) > 0 && targetUser != nil && len(targetUser.Id) > 0 {
		updated := false
		now := time.Now().Unix()
		for i := range targetUser.Devices {
			if unregisteredTokens[strings.TrimSpace(targetUser.Devices[i].Token)] {
				targetUser.Devices[i].Token = ""
				targetUser.Devices[i].EditedAt = now
				updated = true
			}
		}
		if updated {
			if setErr := SetUser(ctx, targetUser, true); setErr != nil {
				log.Printf("[WARNING] Failed pruning unregistered FCM token(s) for user %s: %v", targetUser.Id, setErr)
			}
		}
	}

	return results, batchResp.SuccessCount, nil
}

func getNotificationDedupCacheKey(orgId, userId, title, description, referenceUrl string) string {
	raw := fmt.Sprintf("%s_%s_%s_%s_%s", strings.TrimSpace(orgId), strings.TrimSpace(userId), strings.TrimSpace(title), strings.TrimSpace(description), strings.TrimSpace(referenceUrl))
	sum := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("notification_dedup_%s", hex.EncodeToString(sum[:]))
}

// Standalone to make it work many places
func markNotificationRead(ctx context.Context, notification *Notification) error {
	if notification == nil {
		return errors.New("notification is nil")
	}

	notification.Read = true
	err := SetNotification(ctx, *notification)
	if err != nil {
		return err
	}

	DeleteCache(ctx, getNotificationDedupCacheKey(notification.OrgId, notification.UserId, notification.Title, notification.Description, notification.ReferenceUrl))
	DeleteCache(ctx, getNotificationDedupCacheKey("", notification.UserId, notification.Title, notification.Description, notification.ReferenceUrl))
	if len(notification.UserId) > 0 {
		DeleteCache(ctx, getNotificationDedupCacheKey(notification.OrgId, "", notification.Title, notification.Description, notification.ReferenceUrl))
	}

	return nil
}

func HandleMarkAsRead(resp http.ResponseWriter, request *http.Request) {
	cors := HandleCors(resp, request)
	if cors {
		return
	}

	var fileId string
	location := strings.Split(request.URL.String(), "/")
	if len(location) > 1 && location[1] == "api" {
		if len(location) <= 4 {
			log.Printf("Path too short: %d", len(location))
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false}`))
			return
		}

		fileId = location[4]
	}

	if len(fileId) != 36 {
		log.Printf("[WARNING] Bad format for fileId in notification %s", fileId)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false, "reason": "Badly formatted ID"}`))
		return
	}

	// 1. Check user directly
	// 2. Check workflow execution authorization
	user, err := HandleApiAuthentication(resp, request)
	if err != nil {
		log.Printf("[INFO] INITIAL Api authentication failed in notification mark: %s", err)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false}`))
		return
	}

	ctx := GetContext(request)
	notification, err := GetNotification(ctx, fileId)
	if err != nil || notification == nil {
		log.Printf("[WARNING] Failed getting notification %s for user %s: %s", fileId, user.Id, err)
		resp.WriteHeader(500)
		resp.Write([]byte(`{"success": false, "reason": "Bad userId or notification doesn't exist"}`))
		return
	}

	if notification.Personal {
		if notification.UserId != user.Id {
			log.Printf("[WARNING] Bad user for notification. %s (wanted) vs %s", notification.UserId, user.Id)
			resp.WriteHeader(403)
			resp.Write([]byte(`{"success": false, "reason": "Bad userId or notification doesn't exist"}`))
			return
		}
	} else if notification.OrgId != user.ActiveOrg.Id {
		log.Printf("[WARNING] Bad org for notification. %s (wanted) vs %s", notification.OrgId, user.ActiveOrg.Id)
		resp.WriteHeader(403)
		resp.Write([]byte(`{"success": false, "reason": "Bad userId or notification doesn't exist"}`))
		return
	}

	notification.ModifiedBy = user.Username
	notification.ReadHistory = append(notification.ReadHistory, NotificationReadEntry{
		UserId:    user.Id,
		Timestamp: time.Now().Unix(),
	})

	// Look for the "disabled" query in the url
	if request.URL.Query().Get("disabled") == "true" {
		notification.Ignored = true

		//log.Printf("[AUDIT] Marked %s as ignored by user %s (%s)", notification.Id, user.Username, user.Id)
	} else if request.URL.Query().Get("disabled") == "false" {
		notification.Ignored = false
	}

	err = markNotificationRead(ctx, notification)
	if err != nil {
		log.Printf("[WARNING] Failed updating notification %s (%s) to read: %s", notification.Title, notification.Id, err)
		resp.WriteHeader(500)
		resp.Write([]byte(`{"success": false, "reason": "Failed to mark it as read"}`))
		return
	}

	log.Printf("[AUDIT] Marked %s as read by user %s (%s)", notification.Id, user.Username, user.Id)

	resp.WriteHeader(200)
	resp.Write([]byte(`{"success": true}`))

	return
}

// HandleGetNotification returns a single notification's status (including read state).
// Supports both user API authentication and workflow execution bearer authentication.
func HandleGetNotification(resp http.ResponseWriter, request *http.Request) {
	cors := HandleCors(resp, request)
	if cors {
		return
	}
	resp.Header().Set("Content-Type", "application/json")

	var notifId string
	location := strings.Split(strings.Split(request.URL.String(), "?")[0], "/")
	if len(location) > 4 && location[1] == "api" {
		notifId = location[4]
	}
	if len(notifId) != 36 {
		resp.WriteHeader(400)
		resp.Write([]byte(`{"success": false, "reason": "Badly formatted ID"}`))
		return
	}

	ctx := GetContext(request)
	var authUser User
	var execOrgId string
	isExecAuth := false

	user, err := HandleApiAuthentication(resp, request)
	if err != nil {
		execId := strings.TrimSpace(request.URL.Query().Get("execution_id"))
		if len(execId) == 0 {
			execId = strings.TrimSpace(request.Header.Get("X-Execution-Id"))
		}
		if len(execId) == 0 {
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false, "reason": "Unauthorized"}`))
			return
		}
		exec, execErr := GetWorkflowExecution(ctx, execId)
		if execErr != nil || exec == nil {
			resp.WriteHeader(401)
			resp.Write([]byte(`{"success": false, "reason": "Invalid execution_id"}`))
			return
		}
		authHeader := strings.TrimSpace(request.Header.Get("Authorization"))
		authParts := strings.SplitN(authHeader, " ", 2)
		if len(authParts) != 2 || authParts[0] != "Bearer" || len(strings.TrimSpace(exec.Authorization)) == 0 || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(authParts[1])), []byte(exec.Authorization)) != 1 {
			resp.WriteHeader(403)
			resp.Write([]byte(`{"success": false, "reason": "Forbidden"}`))
			return
		}
		isExecAuth = true
		execOrgId = strings.TrimSpace(exec.ExecutionOrg)
		if len(execOrgId) == 0 {
			execOrgId = strings.TrimSpace(exec.OrgId)
		}
		if len(execOrgId) == 0 {
			execOrgId = strings.TrimSpace(exec.Workflow.OrgId)
		}
	} else {
		authUser = user
	}

	notification, err := GetNotification(ctx, notifId)
	if err != nil || notification == nil {
		resp.WriteHeader(404)
		resp.Write([]byte(`{"success": false, "reason": "Notification not found"}`))
		return
	}

	if isExecAuth {
		if len(execOrgId) == 0 || len(notification.OrgId) == 0 || notification.OrgId != execOrgId {
			resp.WriteHeader(403)
			resp.Write([]byte(`{"success": false, "reason": "Forbidden"}`))
			return
		}
	} else if notification.Personal {
		if len(authUser.Id) == 0 || notification.UserId != authUser.Id {
			resp.WriteHeader(403)
			resp.Write([]byte(`{"success": false, "reason": "Forbidden"}`))
			return
		}
	} else if len(authUser.ActiveOrg.Id) == 0 || notification.OrgId != authUser.ActiveOrg.Id {
		resp.WriteHeader(403)
		resp.Write([]byte(`{"success": false, "reason": "Forbidden"}`))
		return
	}

	respBytes, _ := json.Marshal(map[string]interface{}{
		"success":      true,
		"read":         notification.Read,
		"read_history": notification.ReadHistory,
		"notification": notification,
	})
	resp.WriteHeader(200)
	resp.Write(respBytes)
}

func isPersonalNotificationRequest(request *http.Request) bool {
	if strings.EqualFold(request.URL.Query().Get("personal"), "true") {
		return true
	}
	if strings.EqualFold(request.URL.Query().Get("type"), "personal") {
		return true
	}
	if strings.EqualFold(request.URL.Query().Get("origin"), "personal") {
		return true
	}
	return false
}

func HandleClearNotifications(resp http.ResponseWriter, request *http.Request) {
	cors := HandleCors(resp, request)
	if cors {
		return
	}

	// 1. Check user directly
	// 2. Check workflow execution authorization
	user, err := HandleApiAuthentication(resp, request)
	if err != nil {
		log.Printf("[INFO] INITIAL Api authentication failed in notification list: %s", err)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false}`))
		return
	}

	/*
		if user.Role != "admin" {
			log.Printf("[AUTH] User isn't admin")
			resp.WriteHeader(401)
			resp.Write([]byte(fmt.Sprintf(`{"success": false, "reason": "Need to be admin to list files"}`)))
			return
		}
	*/

	ctx := GetContext(request)
	personal := isPersonalNotificationRequest(request)

	var notifications []Notification
	if personal {
		notifications, err = GetUserNotifications(ctx, user.Id)
	} else {
		notifications, err = GetOrgNotifications(ctx, user.ActiveOrg.Id)
	}
	if err != nil && len(notifications) == 0 {
		log.Printf("[ERROR] Failed to get notifications (clear): %s", err)
		resp.WriteHeader(500)
		resp.Write([]byte(fmt.Sprintf(`{"success": false, "reason": "Error getting notifications."}`)))
		return
	}

	var markErr error
	for _, notification := range notifications {
		if personal {
			if notification.UserId != user.Id {
				continue
			}
		} else {
			if notification.Personal {
				continue
			}
		}

		if notification.Read {
			continue
		}

		notification.ModifiedBy = user.Username
	notification.ReadHistory = append(notification.ReadHistory, NotificationReadEntry{
		UserId:    user.Id,
		Timestamp: time.Now().Unix(),
	})
		err = markNotificationRead(ctx, &notification)
		if err != nil {
			log.Printf("[WARNING] Failed updating notification %s (%s) to read (clear): %s", notification.Title, notification.Id, err)
			markErr = err
			continue
		}
	}

	if markErr != nil {
		resp.WriteHeader(500)
		resp.Write([]byte(`{"success": false, "reason": "Failed to clear notifications"}`))
		return
	}

	log.Printf("[AUDIT] Cleared %d notifications for user %s (%s) in org %s (%s)", len(notifications), user.Username, user.Id, user.ActiveOrg.Name, user.ActiveOrg.Id)

	resp.WriteHeader(200)
	resp.Write([]byte(`{"success": true}`))
}

func HandleGetNotifications(resp http.ResponseWriter, request *http.Request) {
	cors := HandleCors(resp, request)
	if cors {
		return
	}

	// 1. Check user directly
	// 2. Check workflow execution authorization
	user, err := HandleApiAuthentication(resp, request)
	if err != nil {
		log.Printf("[INFO] INITIAL Api authentication failed in notification list: %s", err)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false}`))
		return
	}

	/*
		if user.Role != "admin" {
			log.Printf("[AUTH] User isn't admin")
			resp.WriteHeader(401)
			resp.Write([]byte(fmt.Sprintf(`{"success": false, "reason": "Need to be admin to list files"}`)))
			return
		}
	*/

	// Should be made org-wide instead? Right now, it's cross org
	ctx := GetContext(request)
	personal := isPersonalNotificationRequest(request)

	var notifications []Notification
	if personal {
		if len(user.Id) > 0 {
			notifications, err = GetUserNotifications(ctx, user.Id)
		}
	} else {
		notifications, err = GetOrgNotifications(ctx, user.ActiveOrg.Id)
	}
	if err != nil && len(notifications) == 0 {
		log.Printf("[ERROR] Failed to get notifications: %s", err)
		resp.WriteHeader(500)
		resp.Write([]byte(fmt.Sprintf(`{"success": false, "reason": "Error getting notifications."}`)))
		return
	}

	curType := ""
	typeList, typeOk := request.URL.Query()["origin"]
	if typeOk && len(typeList) > 0 {
		curType = typeList[0]
	} else {
		typeList, typeOk = request.URL.Query()["type"]
		if typeOk && len(typeList) > 0 {
			curType = typeList[0]
		}
	}
	if strings.EqualFold(curType, "personal") {
		curType = ""
	}

	severity := ""
	severityList, severityOk := request.URL.Query()["severity"]
	if severityOk && len(severityList) > 0 {
		severity = strings.ToLower(severityList[0])
	}

	status := ""
	statusList, statusOk := request.URL.Query()["status"]
	if statusOk && len(statusList) > 0 {
		status = strings.ToLower(statusList[0])
	}

	//log.Printf("[AUDIT] Got %d notifications for org %s (%s)", len(notifications), user.ActiveOrg.Name, user.ActiveOrg.Id)

	newNotifications := []Notification{}
	for _, notification := range notifications {
		// Check how long ago?
		if notification.Read {
			if status == "unread" || status == "open" {
				continue
			}
		}

		if personal {
			if len(user.Id) == 0 || notification.UserId != user.Id {
				continue
			}
			notification.Personal = true
		} else {
			if notification.Personal {
				continue
			}
		}

		if len(severity) > 0 && !strings.EqualFold(notification.Severity, severity) {
			continue
		}

		if len(curType) > 0 && !strings.EqualFold(curType, notification.Origin) {
			continue
		}

		//notification.OrgId = ""
		newNotifications = append(newNotifications, notification)
	}

	sort.Slice(newNotifications[:], func(i, j int) bool {
		return newNotifications[i].UpdatedAt > newNotifications[j].UpdatedAt
	})

	notificationResponse := NotificationResponse{
		Success:       true,
		Notifications: newNotifications,
	}

	//log.Printf("[DEBUG] Got %d notifications for user %s", len(notifications), user.Id)
	newBody, err := json.Marshal(notificationResponse)
	if err != nil {
		log.Printf("[ERROR] Failed marshaling files: %s", err)
		resp.WriteHeader(500)
		resp.Write([]byte(`{"success": false, "reason": "Failed to marshal files"}`))
		return
	}

	resp.WriteHeader(200)
	resp.Write([]byte(newBody))
}

// how to make sure that the notification workflow bucket always empties itself:
// call sendToNotificationWorkflow with the first cached notification
func sendToNotificationWorkflow(ctx context.Context, notification Notification, userApikey, workflowId string, relieveNotifications bool, authOrg Org) error {
	/*
		// FIXME: Was used for disabling it before due to possible issues with infinite loops.
		if project.Environment != "onprem" {
			log.Printf("[DEBUG] Skipping notification workflow send for workflow %s as workflows are disabled for cloud for now.", workflowId)
			return nil
		}
	*/

	if len(workflowId) < 10 {
		return nil
	}

	if notification.Personal {
		log.Printf("[DEBUG] Skipping notification workflow send for personal notification %s", notification.Id)
		return nil
	}

	if notification.Ignored {
		log.Printf("[DEBUG] Skipping notification workflow send for notification %s as it's ignored. WorkflowId: %#v", notification.Id, workflowId)
		return nil
	}

	workflow, err := GetWorkflow(ctx, workflowId)
	if err != nil {
		log.Printf("[ERROR] Failed getting workflow %s: %s", workflowId, err)
	} else if workflow != nil && workflow.ExecutingOrg.Id != "" && workflow.ExecutingOrg.Id != authOrg.Id {
		executionOrg, err := GetOrg(ctx, workflow.ExecutingOrg.Id)
		if err != nil {
			log.Printf("[ERROR] Failed getting execution org %s: %s", workflow.ExecutingOrg.Id, err)
		} else if executionOrg != nil {
			authOrg = *executionOrg
		}
	}

	//log.Printf("[DEBUG] Sending notification to workflow with id: %#v", workflowId)

	cachedNotifications := NotificationCached{}
	// caclulate hash of notification title + workflow id
	unHashed := fmt.Sprintf("%s_%s", notification.Description, workflowId)

	// Calculate SHA-256 hash
	hasher := sha256.New()
	hasher.Write([]byte(unHashed))
	hashBytes := hasher.Sum(nil)

	// Convert the hash to a hexadecimal string
	cacheKey := hex.EncodeToString(hashBytes)

	cacheData := []byte{}

	// check if cache exists
	cache, err := GetCache(ctx, cacheKey)
	if err != nil {
		/*
			log.Printf("[ERROR] Failed getting cached notifications %s for notification %s: %s. Assuming no notifications are found!",
				cacheKey,
				notification.Id,
				err,
			)
		*/
		cacheData = []byte{}
	} else {
		cacheData = []byte(cache.([]uint8))
	}

	bucketingMinutes := os.Getenv("SHUFFLE_NOTIFICATION_BUCKETING_MINUTES")
	if len(bucketingMinutes) == 0 {
		bucketingMinutes = "2"
	}

	// convert to int
	bucketingMinutesInt, err := strconv.ParseInt(bucketingMinutes, 10, 32)
	if err != nil {
		log.Printf("[ERROR] Failed converting bucketing minutes to int: %s. Defaulting to 10 minutes!", err)
		bucketingMinutesInt = 2
	}

	// converting to int32
	bucketingTime := int32(bucketingMinutesInt)
	if !relieveNotifications {
		// worry about the 1440 minutes as timeout later
		if len(cacheData) == 0 {
			timeNow := int64(time.Now().Unix())
			// save to cache and send notification
			cachedNotification := NotificationCached{
				NotificationId:            notification.Id,
				OriginalNotification:      notification.Id,
				LastNotificationAttempted: notification.Id,
				WorkflowId:                workflowId,
				LastUpdated:               timeNow,
				FirstUpdated:              timeNow,
				Amount:                    1,
			}

			// marshal cachedNotifications
			cacheData, err := json.Marshal(cachedNotification)
			if err != nil {
				log.Printf("[ERROR] Failed marshaling cached notifications for notification %s: %s", notification.Id, err)
				return err
			}

			err = SetCache(ctx, cacheKey, cacheData, 1440)
			if err != nil {
				log.Printf("[ERROR] Failed saving cached notifications %s for notification %s: %s (0)",
					cacheKey,
					notification.Id,
					err,
				)
				return err
			}

			notification.BucketDescription = fmt.Sprintf("First notification for %s workflow %s. If more notifications are sent within %d minutes, they will be added to the next notification in %d minutes",
				notification.Id,
				workflowId,
				bucketingMinutesInt,
				bucketingMinutesInt,
			)
		} else {
			// unmarshal cached data
			err := json.Unmarshal(cacheData, &cachedNotifications)
			if err != nil {
				log.Printf("[ERROR] Failed unmarshaling cached notifications: %s", err)
				return err
			}

			// check cachedNotifications.cachedNotifications
			//log.Printf("[DEBUG] Found %d cached notifications for %s workflow %s",
			//	cachedNotifications.Amount,
			//	cachedNotifications.NotificationId,
			//	workflowId,
			//)

			cachedNotifications.Amount += 1
			cachedNotifications.LastUpdated = int64(time.Now().Unix())
			cachedNotifications.LastNotificationAttempted = notification.Id

			// marshal cachedNotifications
			cacheData, err := json.Marshal(cachedNotifications)
			if err != nil {
				log.Printf("[ERROR] Failed marshaling cached notifications for notification %s: %s", notification.Id, err)
				return err
			}

			totalTimeElapsed := int64((cachedNotifications.LastUpdated - cachedNotifications.FirstUpdated) / 60)

			//log.Printf("[DEBUG] Time elapsed since first notification: %d for notification %s", totalTimeElapsed, notification.Id)

			err = SetCache(ctx, cacheKey, cacheData, 1440)
			if err != nil {
				log.Printf("[ERROR] Failed saving cached notifications %s for notification %s: %s (1)",
					cacheKey,
					notification.Id,
					err,
				)
				return err
			}

			// Literally only starts on the 2nd, not otherwise
			if cachedNotifications.Amount == 2 {
				//log.Printf("[DEBUG] Starting timer for %d minutes for relieving notificaions through %s notification", bucketingTime, notification.Id)
				timeAfter := time.Duration(bucketingTime) * time.Minute
				time.AfterFunc(timeAfter, func() {
					// Read from cache again
					cache, err := GetCache(ctx, cacheKey)
					if err != nil {
						log.Printf("[ERROR] Failed getting cached notifications %s for notification %s: %s. Assuming no notifications are found. that shouldn't happen.",
							cacheKey,
							notification.Id,
							err,
						)
					}

					// Test if it's a string or uint8
					var cacheData []byte
					tmpString, ok := cache.(string)
					if !ok {
						tmpUint8, ok := cache.([]uint8)
						if !ok {
							log.Printf("[ERROR] Failed setting cache data for notification %s. Cache casting failed", notification.Id)
							return
						} else {
							cacheData = []byte(tmpUint8)
						}
					} else {
						cacheData = []byte(tmpString)
					}

					// unmarshal cached data
					var newCachedNotifications NotificationCached
					err = json.Unmarshal(cacheData, &newCachedNotifications)
					if err != nil {
						log.Printf("[ERROR] Failed unmarshaling cached notifications for notification %s: %s", notification.Id, err)
						return
					}
					notification.BucketDescription = fmt.Sprintf("Accumilated %d notifications in %d minutes. (Bucketing time: %d)",
						newCachedNotifications.Amount-1,
						totalTimeElapsed,
						bucketingMinutesInt,
					)
					_ = sendToNotificationWorkflow(ctx, notification, userApikey, workflowId, true, authOrg)
					err = DeleteCache(ctx, cacheKey)
					if err != nil {
						log.Printf("[ERROR] Failed deleting cached notifications %s for notification %s: %s. Assuming everything is okay and moving on",
							cacheKey,
							notification.Id,
							err,
						)
					}
				})
				return errors.New(
					"Notification with id " + notification.Id + " was the second bucketed notification. " +
						"It is responsible for relieving the bucket. " +
						"We have its cache stored at: " + cacheKey,
				)
			}
			return errors.New("Notification with id" + notification.Id + " won't be sent and is bucketed. We have its cache stored at: " + cacheKey)
		}
	}

	if strings.Contains(strings.ToLower(notification.ReferenceUrl), strings.ToLower(workflowId)) {
		return errors.New("Same workflow ID as notification ID. Stopped for infinite loop")
	}

	if debug { 
		log.Printf("[DEBUG] Should send notifications to workflow %s", workflowId)
	}

	backendUrl := os.Getenv("BASE_URL")
	if project.Environment == "cloud" {
		// Doesn't work multi-region
		backendUrl = "https://shuffler.io"
	}

	// Callback to itself onprem.
	if len(backendUrl) == 0 {
		backendUrl = "http://localhost:5001"
	}

	if len(os.Getenv("SHUFFLE_CLOUDRUN_URL")) > 0 {
		backendUrl = os.Getenv("SHUFFLE_CLOUDRUN_URL")
	}

	// The /workflows/{id}/execute endpoint accepts ExecutionRequest in the body.
	// If we send notification.ExecutionId, it can be interpreted as the execution
	// ID for the new run and overwrite the original failing execution.
	payloadNotification := notification
	payloadNotification.ExecutionId = ""

	b, err := json.Marshal(payloadNotification)
	if err != nil {
		log.Printf("[DEBUG] Failed marshaling notification: %s", err)
		return err
	}

	executionUrl := fmt.Sprintf("%s/api/v1/workflows/%s/execute", backendUrl, workflowId)
	client := GetExternalClient(executionUrl)

	// Set timeout to 30 sec
	client.Timeout = 10 * time.Second
	req, err := http.NewRequest(
		"POST",
		executionUrl,
		bytes.NewBuffer(b),
	)

	req.Header.Add("Authorization", fmt.Sprintf(`Bearer %s`, userApikey))
	req.Header.Add("Org-Id", authOrg.Id)
	newresp, err := client.Do(req)
	if err != nil {
		return err
	}

	defer newresp.Body.Close()
	respBody, err := ioutil.ReadAll(newresp.Body)
	if err != nil {
		return err
	}

	_ = respBody

	//log.Printf("[DEBUG] Finished notification request to %s with status %d. Data: %s", executionUrl, newresp.StatusCode, string(respBody))
	if newresp.StatusCode != 200 {
		log.Printf("[DEBUG] Finished notification request to %s with status %d. If status is not 200, an error is created.", executionUrl, newresp.StatusCode)
		return errors.New(fmt.Sprintf("Got status code %d when sending notification for org %s", newresp.StatusCode, notification.OrgId))
	}

	return nil
}

func forwardNotificationRequest(ctx context.Context, title, description, referenceUrl, orgId string) error {
	if !strings.Contains(referenceUrl, "execution_id") && !strings.Contains(referenceUrl, "detection") {
		log.Printf("[DEBUG] Notification doesn't contain execution ID and detection. Skipping (1)")
		return nil
	}

	// Find execution id
	executionId := ""
	userApikey := ""
	if strings.Contains(referenceUrl, "execution_id") {
		executionId = strings.Split(referenceUrl, "execution_id=")[1]
		if len(executionId) == 0 {
			log.Printf("[DEBUG] Notification doesn't contain execution ID. Skipping (2)")
			return nil
		}

		if strings.Contains(executionId, "&") {
			executionId = strings.Split(executionId, "&")[0]
		}

		// Get the execution
		exec, err := GetWorkflowExecution(ctx, executionId)
		if err != nil {
			log.Printf("[DEBUG] Failed getting execution from notification %s: %s", executionId, err)
			return err
		}

		userApikey = exec.Authorization
	}

	if len(userApikey) == 0 {
		auth := os.Getenv("AUTH")
		if len(auth) > 0 {
			userApikey = auth
		}
	}

	notification := Notification{
		Title:        title,
		Description:  description,
		ReferenceUrl: referenceUrl,
		OrgId:        orgId,

		ExecutionId: executionId,
	}

	b, err := json.Marshal(notification)
	if err != nil {
		log.Printf("[DEBUG] Failed marshaling notification: %s", err)
		return err
	}

	backendUrl := os.Getenv("BASE_URL")
	if len(os.Getenv("SHUFFLE_CLOUDRUN_URL")) > 0 {
		backendUrl = os.Getenv("SHUFFLE_CLOUDRUN_URL")
	}

	if len(backendUrl) == 0 {
		log.Printf("[ERROR] No backend URL set for notification forwarding")
		return errors.New("No backend URL set for notification")
	}

	notificationUrl := fmt.Sprintf("%s/api/v1/notifications", backendUrl)
	client := GetExternalClient(notificationUrl)
	//client := &http.Client{
	//	Timeout: 5 * time.Second,
	//}

	req, err := http.NewRequest(
		"POST",
		notificationUrl,
		bytes.NewBuffer(b),
	)

	// Environment auth if possible.
	req.Header.Add("Authorization", fmt.Sprintf(`Bearer %s`, userApikey))
	envName := os.Getenv("ENVIRONMENT_NAME")
	req.Header.Add("Org-Id", notification.OrgId)
	if len(envName) > 0 {
		req.Header.Add("ENVIRONMENT_NAME", envName)
	}

	newresp, err := client.Do(req)
	if err != nil {
		log.Printf("[ERROR] Failed sending notification to backend: %s", err)
		return err
	}

	defer newresp.Body.Close()
	respBody, err := ioutil.ReadAll(newresp.Body)
	if err != nil {
		log.Printf("[ERROR] Failed reading response body from backend: %s", err)
		return err
	}

	log.Printf("[DEBUG] Finished notification request to %s with status %d. Data: %s", notificationUrl, newresp.StatusCode, string(respBody))
	return nil
}

func getNotificationReferenceParam(referenceUrl, key string) string {
	if len(referenceUrl) == 0 || len(key) == 0 {
		return ""
	}

	parsedUrl, err := url.Parse(referenceUrl)
	if err == nil {
		value := parsedUrl.Query().Get(key)
		if len(value) > 0 {
			return value
		}
	}

	prefix := fmt.Sprintf("%s=", key)
	if !strings.Contains(referenceUrl, prefix) {
		return ""
	}

	value := strings.Split(referenceUrl, prefix)[1]
	if strings.Contains(value, "&") {
		value = strings.Split(value, "&")[0]
	}

	return value
}

func getFailureReasonFromResult(result, description string) string {
	if len(result) == 0 {
		return description
	}

	resultCheck := ResultChecker{}
	err := json.Unmarshal([]byte(result), &resultCheck)
	if err == nil && len(resultCheck.Reason) > 0 {
		return resultCheck.Reason
	}

	genericResult := map[string]interface{}{}
	err = json.Unmarshal([]byte(result), &genericResult)
	if err == nil {
		reason, ok := genericResult["reason"].(string)
		if ok && len(reason) > 0 {
			return reason
		}

		errorValue, ok := genericResult["error"].(string)
		if ok && len(errorValue) > 0 {
			return errorValue
		}
	}

	return description
}

func enrichNotificationFailureContext(ctx context.Context, referenceUrl, description string, orgIds ...string) NotificationFailureContext {
	enriched := NotificationFailureContext{}
	enriched.ExecutionId = getNotificationReferenceParam(referenceUrl, "execution_id")
	enriched.NodeId = getNotificationReferenceParam(referenceUrl, "node")

	if len(enriched.ExecutionId) == 0 {
		return enriched
	}

	workflowExecution, err := GetWorkflowExecution(ctx, enriched.ExecutionId)
	if err != nil || workflowExecution == nil {
		log.Printf("[DEBUG] Failed loading execution %s for notification enrichment: %s", enriched.ExecutionId, err)
		return enriched
	}

	if len(orgIds) > 0 && len(strings.TrimSpace(orgIds[0])) > 0 {
		expectedOrg := strings.TrimSpace(orgIds[0])
		execOrg := strings.TrimSpace(workflowExecution.ExecutionOrg)
		wfOrg := strings.TrimSpace(workflowExecution.OrgId)
		innerWfOrg := strings.TrimSpace(workflowExecution.Workflow.OrgId)
		if (len(execOrg) > 0 || len(wfOrg) > 0 || len(innerWfOrg) > 0) &&
			execOrg != expectedOrg && wfOrg != expectedOrg && innerWfOrg != expectedOrg {
			return NotificationFailureContext{}
		}
	}

	enriched.WorkflowId = workflowExecution.WorkflowId
	if len(workflowExecution.Workflow.ID) > 0 {
		enriched.WorkflowId = workflowExecution.Workflow.ID
	}

	if len(enriched.NodeId) == 0 {
		enriched.NodeId = workflowExecution.LastNode
	}

	if len(enriched.NodeId) == 0 {
		enriched.FailureReason = description
		return enriched
	}

	action := GetAction(*workflowExecution, enriched.NodeId, "")
	if len(action.ID) > 0 {
		enriched.NodeLabel = action.Label
		enriched.ActionName = action.Name
		enriched.AppName = action.AppName
	}

	_, actionResult := GetActionResult(ctx, *workflowExecution, enriched.NodeId)
	if len(actionResult.Action.ID) > 0 {
		enriched.NodeStatus = actionResult.Status

		if len(enriched.NodeLabel) == 0 {
			enriched.NodeLabel = actionResult.Action.Label
		}

		if len(enriched.ActionName) == 0 {
			enriched.ActionName = actionResult.Action.Name
		}

		if len(enriched.AppName) == 0 {
			enriched.AppName = actionResult.Action.AppName
		}

		enriched.FailureReason = getFailureReasonFromResult(actionResult.Result, description)
	}

	if len(enriched.FailureReason) == 0 {
		enriched.FailureReason = description
	}

	if len(enriched.FailureReason) > 2000 {
		enriched.FailureReason = enriched.FailureReason[:2000]
	}

	return enriched
}

// New fields:
// Severities = LOW/MEDIUM/HIGH/CRITICAL
// Origin = the source location
func CreateOrgNotification(ctx context.Context, title, description, referenceUrl, orgId string, adminsOnly bool, severity string, origin string) error {
	if standalone {
		return nil
	}

	if len(orgId) == 0 {
		log.Printf("[ERROR] No org ID provided to create notification '%s'", title)
		return errors.New("no org ID provided")
	}

	// Since we use a static workflow name, this should be effective.
	if strings.Contains(title, "Ops Dashboard Workflow") {
		log.Printf("[INFO] Skipping create notification for health check workflow")
		return errors.New("health check workflow detected")
	}

	if project.Environment == "" {

		auth := os.Getenv("AUTH")
		org := os.Getenv("ORG")
		environment := os.Getenv("ENVIRONMENT_NAME")
		if len(auth) == 0 || len(org) == 0 || len(environment) == 0 {
			log.Printf("[ERROR] Not generating notification, as no project.Environment has been detected: %#v. This should not happen in Orborus. ENV: %s, AUTH: %d, ORG: %d", project.Environment, environment, len(auth), len(org))
			return nil
		}

		// Overriding it for Orborus to ensure we have a way to manage
		project.Environment = "worker"
	}

	//log.Printf("[DEBUG] Creating org notification! %s. Env: %s", orgId, project.Environment)

	// Deduplicate identical notification requests (same org + title + description + referenceUrl) within 1 minute
	dedupCacheKey := getNotificationDedupCacheKey(orgId, "", title, description, referenceUrl)
	if _, err := GetCache(ctx, dedupCacheKey); err == nil {
		return nil
	}

	// FIXME: Send a request to the backend here from worker when optimized
	if project.Environment == "worker" {
		log.Printf("[DEBUG] Creating backend notification for org %s", orgId)
		if err := forwardNotificationRequest(ctx, title, description, referenceUrl, orgId); err == nil {
			_ = SetCache(ctx, dedupCacheKey, []byte("1"), 1)
		}
		return nil
	}

	//log.Printf("[DEBUG] Creating notification for org '%s'", orgId)
	notifications, err := GetOrgNotifications(ctx, orgId)
	if err != nil {
		log.Printf("[ERROR] Failed getting org notifications for %s: %s", orgId, err)
	}

	matchingNotifications := []Notification{}
	for _, notification := range notifications {
		if notification.Personal {
			continue
		}

		// notification.Title == title &&
		//log.Printf("%s vs %s", notification.ReferenceUrl, referenceUrl)
		if notification.Title == title && notification.Description == description {
			matchingNotifications = append(matchingNotifications, notification)
		}
	}

	org, err := GetOrg(ctx, orgId)
	if err != nil || org == nil {
		if err == nil {
			err = errors.New("org not found")
		}
		log.Printf("[WARNING] Error getting org %s in createOrgNotification: %s", orgId, err)
		return err
	}

	enrichedFailureContext := enrichNotificationFailureContext(ctx, referenceUrl, description, orgId)

	generatedId := uuid.NewV4().String()
	mainNotification := Notification{
		Title:             title,
		Description:       description,
		Id:                generatedId,
		OrgId:             orgId,
		OrgName:           org.Name,
		UserId:            "",
		Tags:              []string{},
		Amount:            1,
		ReferenceUrl:      referenceUrl,
		OrgNotificationId: "",
		Dismissable:       true,
		Personal:          false,
		Read:              false,
		CreatedAt:         int64(time.Now().Unix()),
		UpdatedAt:         int64(time.Now().Unix()),
		ExecutionId:       enrichedFailureContext.ExecutionId,
		WorkflowId:        enrichedFailureContext.WorkflowId,
		NodeId:            enrichedFailureContext.NodeId,
		NodeLabel:         enrichedFailureContext.NodeLabel,
		ActionName:        enrichedFailureContext.ActionName,
		AppName:           enrichedFailureContext.AppName,
		NodeStatus:        enrichedFailureContext.NodeStatus,
		FailureReason:     enrichedFailureContext.FailureReason,
		Severity:          severity,
		Origin:            origin,
	}

	selectedApikey := ""

	authOrg := org
	if org.Defaults.NotificationWorkflow == "parent" && org.CreatorOrg != "" {
		parentOrg, err := GetOrg(ctx, org.CreatorOrg)
		if err != nil {
			log.Printf("[ERROR] Failed to get required parent org %s: %s", org.CreatorOrg, err)
			return err
		}
		if parentOrg == nil {
			log.Printf("[ERROR] Required parent org %s not found", org.CreatorOrg)
			return errors.New("parent org not found")
		}
		authOrg = parentOrg
		org.Defaults.NotificationWorkflow = parentOrg.Defaults.NotificationWorkflow
	}

	for _, user := range authOrg.Users {
		if user.Role == "org-reader" || user.Id == "" {
			continue
		}

		foundUser, err := GetUser(ctx, user.Id)
		if err != nil || foundUser == nil {
			continue
		}

		apiKey := foundUser.ApiKey

		// if user has no API key, generate one
		if apiKey == "" {
			generatedUser, genErr := GenerateApikey(ctx, *foundUser)
			if genErr != nil {
				log.Printf("[ERROR] Failed to auto-generate API key for user %s: %s", foundUser.Username, genErr)
				continue
			}
			apiKey = generatedUser.ApiKey
		}

		selectedApikey = apiKey
		break
	}

	if len(matchingNotifications) > 0 {
		// FIXME: This may have bugs for old workflows with new users (not being rediscovered)
		if project.Environment != "cloud" {
			log.Printf("[INFO] Reopening notification with title %#v for users in org %s", title, orgId)
		}

		usersHandled := []string{}
		// Make sure to only reopen one per user
		for _, notification := range matchingNotifications {
			if ArrayContains(usersHandled, notification.UserId) {
				//log.Printf("[DEBUG] Skipping notification %s for user %s as it's already been handled", notification.Title, notification.UserId)

				continue
			}

			//if notification.Read == false {
			//	log.Printf("[DEBUG] Incrementing notification %s for user %s as it's NOT been read", notification.Title, notification.UserId)
			//	notification.Amount += 1
			//	usersHandled = append(usersHandled, notification.UserId)
			//	continue
			//}

			notification.Amount += 1
			notification.Read = false
			notification.ReferenceUrl = referenceUrl
			notification.ExecutionId = mainNotification.ExecutionId
			notification.WorkflowId = mainNotification.WorkflowId
			notification.NodeId = mainNotification.NodeId
			notification.NodeLabel = mainNotification.NodeLabel
			notification.ActionName = mainNotification.ActionName
			notification.AppName = mainNotification.AppName
			notification.NodeStatus = mainNotification.NodeStatus
			notification.FailureReason = mainNotification.FailureReason

			// Added ignore as someone could want to never see a specific alert again due to e.g. expecting a 404 on purpose
			if notification.Ignored {
				notification.Read = true

				mainNotification.Ignored = true
			}

			err = SetNotification(ctx, notification)
			if err != nil {
				log.Printf("[WARNING] Failed to reopen notification %s for user %s", notification.Title, notification.UserId)
			} else {
				//log.Printf("[INFO] Reopened and incremented notification %s for %s", notification.Title, notification.UserId)
				mainNotification.Id = notification.Id
				mainNotification.Amount = notification.Amount
				usersHandled = append(usersHandled, notification.UserId)
			}
		}

		if len(usersHandled) == 0 && err != nil {
			return err
		}

		if setCacheErr := SetCache(ctx, dedupCacheKey, []byte("1"), 1); setCacheErr != nil {
			log.Printf("[ERROR] Failed saving cached notification %s: %s", dedupCacheKey, setCacheErr)
		}

		if mainNotification.Ignored {
			log.Printf("[INFO] Ignored notification %s for %s", mainNotification.Title, mainNotification.UserId)
		} else {
			authOrgValue := *authOrg
			go func() {
				err = sendToNotificationWorkflow(ctx, mainNotification, selectedApikey, org.Defaults.NotificationWorkflow, false, authOrgValue)
				if err != nil {
					if !strings.Contains(err.Error(), "cache stored") && !strings.Contains(err.Error(), "Same workflow") {
						log.Printf("[ERROR] Failed sending notification to workflowId %s for reference %s (2): %s", org.Defaults.NotificationWorkflow, mainNotification.Id, err)
					}
				}
			}()
		}

		return nil
	} else {
		//log.Printf("[INFO] New notification with title %#v is being made for users in org %s", title, orgId)

		// Only gonna load this after
		// All the other personal ones are kind of irrelevant
		err = SetNotification(ctx, mainNotification)
		if err != nil {
			log.Printf("[ERROR] Failed making org notification with title %#v for org %s", title, orgId)
			return err
		}

		if setCacheErr := SetCache(ctx, dedupCacheKey, []byte("1"), 1); setCacheErr != nil {
			log.Printf("[ERROR] Failed saving cached notification %s: %s", dedupCacheKey, setCacheErr)
		}

		// 1. Find users in org
		// 2. Make notification for each of them
		// 3. Make reference to org notification

		//NotificationWorkflow   string `json:"notification_workflow" datastore:"notification_workflow"`

		if len(org.Defaults.NotificationWorkflow) > 0 {
			if len(selectedApikey) == 0 {
				log.Printf("[ERROR] No API key available to trigger notification workflow for org %s to workflow %s", org.Id, org.Defaults.NotificationWorkflow)
				return errors.New("no API key available for notification workflow")
			}

			workflow, err := GetWorkflow(ctx, org.Defaults.NotificationWorkflow)
			if err != nil || workflow == nil || len(workflow.ID) == 0 {
				if err == nil {
					err = errors.New("notification workflow not found")
				}
				log.Printf("[WARNING] Failed getting notification workflow with ID '%s': %s", org.Defaults.NotificationWorkflow, err)
				return err
			}

			if workflow.OrgId != mainNotification.OrgId {
				log.Printf("[WARNING] Can't access workflow '%s' (notification create) with org %s (%s): %#v", workflow.ID, mainNotification.OrgName, mainNotification.OrgId, workflow.Org)

				// Get parent org if it exists and check too
				if len(org.ManagerOrgs) > 0 {
					parentOrg, err := GetOrg(ctx, org.ManagerOrgs[0].Id)
					if err != nil || parentOrg == nil {
						if err == nil {
							err = errors.New("parent org not found")
						}
						log.Printf("[WARNING] Error getting parent org %s in createOrgNotification (2): %s", orgId, err)
						return err
					}

					if org.Defaults.NotificationWorkflow != parentOrg.Defaults.NotificationWorkflow {
						return errors.New(fmt.Sprintf("Org %s does not have access to workflow with ID %s", mainNotification.OrgId, workflow.ID))
					} else {
						log.Printf("[DEBUG] Running with parent orgs' notification workflow")
					}
				} else {
					return errors.New(fmt.Sprintf("Org %s does not have access to workflow with ID %s", mainNotification.OrgId, workflow.ID))
				}
			}

			authOrgValue := *authOrg
			go func() {
				err = sendToNotificationWorkflow(ctx, mainNotification, selectedApikey, org.Defaults.NotificationWorkflow, false, authOrgValue)
				if err != nil {
					log.Printf("[ERROR] Failed sending notification to workflowId %s for reference %s: %s", org.Defaults.NotificationWorkflow, mainNotification.Id, err)
				}
			}()
		}
	}

	return nil
}

func CreatePersonalNotification(ctx context.Context, title, description, referenceUrl, userId, orgId, severity, origin string) error {
	if standalone {
		return nil
	}

	userId = strings.TrimSpace(userId)
	if len(userId) == 0 {
		log.Printf("[ERROR] No user ID provided to create personal notification '%s'", title)
		return errors.New("no user ID provided")
	}

	dedupCacheKey := getNotificationDedupCacheKey(orgId, userId, title, description, referenceUrl)
	if _, err := GetCache(ctx, dedupCacheKey); err == nil {
		return nil
	}

	targetUser, userErr := GetUser(ctx, userId)
	if userErr != nil {
		log.Printf("[WARNING] Failed getting target user %s in CreatePersonalNotification: %s", userId, userErr)
	}

	orgId = strings.TrimSpace(orgId)
	if len(orgId) == 0 && userErr == nil && targetUser != nil {
		if len(strings.TrimSpace(targetUser.ActiveOrg.Id)) > 0 {
			orgId = strings.TrimSpace(targetUser.ActiveOrg.Id)
		} else if len(targetUser.Orgs) > 0 {
			orgId = strings.TrimSpace(targetUser.Orgs[0])
		}
		dedupCacheKey = getNotificationDedupCacheKey(orgId, userId, title, description, referenceUrl)
		if _, err := GetCache(ctx, dedupCacheKey); err == nil {
			return nil
		}
	}

	notifications, err := GetUserNotifications(ctx, userId)
	if err != nil {
		log.Printf("[ERROR] Failed getting user notifications for %s: %s", userId, err)
	}

	matchingNotifications := []Notification{}
	for _, notification := range notifications {
		if notification.UserId != userId {
			continue
		}

		if notification.Title == title && notification.Description == description {
			matchingNotifications = append(matchingNotifications, notification)
		}
	}

	orgName := ""
	if len(orgId) > 0 {
		if userErr == nil && targetUser != nil && targetUser.ActiveOrg.Id == orgId && len(targetUser.ActiveOrg.Name) > 0 {
			orgName = targetUser.ActiveOrg.Name
		} else {
			org, err := GetOrg(ctx, orgId)
			if err == nil && org != nil {
				orgName = org.Name
			}
		}
	}

	enrichedFailureContext := enrichNotificationFailureContext(ctx, referenceUrl, description, orgId)

	generatedId := uuid.NewV4().String()
	now := int64(time.Now().Unix())
	mainNotification := Notification{
		Title:             title,
		Description:       description,
		Id:                generatedId,
		OrgId:             orgId,
		OrgName:           orgName,
		UserId:            userId,
		Tags:              []string{},
		Amount:            1,
		ReferenceUrl:      referenceUrl,
		OrgNotificationId: "",
		Dismissable:       true,
		Personal:          true,
		Read:              false,
		CreatedAt:         now,
		UpdatedAt:         now,
		ExecutionId:       enrichedFailureContext.ExecutionId,
		WorkflowId:        enrichedFailureContext.WorkflowId,
		NodeId:            enrichedFailureContext.NodeId,
		NodeLabel:         enrichedFailureContext.NodeLabel,
		ActionName:        enrichedFailureContext.ActionName,
		AppName:           enrichedFailureContext.AppName,
		NodeStatus:        enrichedFailureContext.NodeStatus,
		FailureReason:     enrichedFailureContext.FailureReason,
		Severity:          severity,
		Origin:            origin,
	}

	wasRead := false
	isIgnored := false
	effectiveSeverity := mainNotification.Severity
	effectiveOrigin := mainNotification.Origin
	savedNotification := mainNotification

	if len(matchingNotifications) > 0 {
		notification := matchingNotifications[0]
		wasRead = notification.Read
		notification.Personal = true
		notification.UserId = userId
		if len(orgId) > 0 {
			notification.OrgId = orgId
		}
		if len(orgName) > 0 {
			notification.OrgName = orgName
		}
		notification.Amount += 1
		notification.Read = false
		notification.UpdatedAt = now
		notification.ReferenceUrl = referenceUrl
		notification.ExecutionId = mainNotification.ExecutionId
		notification.WorkflowId = mainNotification.WorkflowId
		notification.NodeId = mainNotification.NodeId
		notification.NodeLabel = mainNotification.NodeLabel
		notification.ActionName = mainNotification.ActionName
		notification.AppName = mainNotification.AppName
		notification.NodeStatus = mainNotification.NodeStatus
		notification.FailureReason = mainNotification.FailureReason
		if len(severity) > 0 {
			notification.Severity = severity
		}
		if len(origin) > 0 {
			notification.Origin = origin
		}
		effectiveSeverity = notification.Severity
		effectiveOrigin = notification.Origin
		if strings.EqualFold(effectiveOrigin, "pager") || strings.EqualFold(effectiveSeverity, "critical") {
			notification.Tags = mergeNotificationTags(notification.Tags, "pager")
		}
		if notification.Ignored {
			notification.Read = true
			isIgnored = true
		}

		err = SetNotification(ctx, notification)
		if err != nil {
			log.Printf("[WARNING] Failed to reopen personal notification %s for user %s: %s", notification.Title, userId, err)
			return err
		}
		savedNotification = notification
	} else {
		if strings.EqualFold(effectiveOrigin, "pager") || strings.EqualFold(effectiveSeverity, "critical") {
			mainNotification.Tags = mergeNotificationTags(mainNotification.Tags, "pager")
		}
		err = SetNotification(ctx, mainNotification)
		if err != nil {
			log.Printf("[ERROR] Failed making personal notification with title %#v for user %s: %s", title, userId, err)
			return err
		}
		savedNotification = mainNotification
	}

	if setCacheErr := SetCache(ctx, dedupCacheKey, []byte("1"), 1); setCacheErr != nil {
		log.Printf("[ERROR] Failed saving cached personal notification %s: %s", dedupCacheKey, setCacheErr)
	}

	pushType := ResolveNotificationPushType("", effectiveSeverity, effectiveOrigin)
	shouldPush := len(matchingNotifications) == 0 || wasRead || pushType == NotificationTypeCritical

	if shouldPush && !isIgnored && userErr == nil && targetUser != nil && len(targetUser.Devices) > 0 && userBelongsToOrg(ctx, *targetUser, orgId) {
		tokens := GetUserDeviceTokensForTypeAndOrg(*targetUser, pushType, orgId)
		if len(tokens) > 0 {
			sourceName := orgName
			if len(strings.TrimSpace(sourceName)) == 0 {
				sourceName = "Shuffle Security"
			}
			pushReq := NotificationRequest{
				Type:           pushType,
				Title:          title,
				Body:           description,
				Description:    description,
				Source:         sourceName,
				Origin:         effectiveOrigin,
				UserID:         userId,
				OrgID:          orgId,
				NotificationID: savedNotification.Id,
				TargetTokens:   tokens,
				Severity:       effectiveSeverity,
				ExecutionID:    mainNotification.ExecutionId,
				WorkflowID:     mainNotification.WorkflowId,
				Action:         mainNotification.ActionName,
				ReferenceURL:   referenceUrl,
			}
			targetCopy := *targetUser
			notifCopy := savedNotification
			if project.Environment == "cloud" {
				go func(u User, req NotificationRequest, n Notification) {
					bgCtx := context.Background()
					_, successCount, pushErr := DispatchFCMPushNotification(bgCtx, req, &u)
					if pushErr != nil {
						log.Printf("[WARNING] Failed dispatching personal push notification '%s' to user %s: %v", req.Title, u.Id, pushErr)
						return
					}
					if successCount > 0 {
						n.Read = true
						n.ModifiedBy = "device_push"
						if len(strings.TrimSpace(n.Origin)) == 0 || strings.EqualFold(n.Origin, "personal") {
							n.Origin = "pager"
						}
						n.Tags = mergeNotificationTags(n.Tags, "pager", fmt.Sprintf("push:%s", req.Type), fmt.Sprintf("devices:%d/%d", successCount, len(req.TargetTokens)))
						n.BucketDescription = fmt.Sprintf("Pager (%s) delivered to %d/%d device(s)", req.Type, successCount, len(req.TargetTokens))
						if setErr := SetNotification(bgCtx, n); setErr != nil {
							log.Printf("[WARNING] Failed marking pushed personal notification %s as read for user %s: %v", n.Id, u.Id, setErr)
						}
					}
				}(targetCopy, pushReq, notifCopy)
			} else if org, orgErr := GetOrg(ctx, orgId); orgErr == nil && org != nil && org.CloudSyncActive && len(strings.TrimSpace(org.SyncConfig.Apikey)) > 0 {
				go func(req NotificationRequest, n Notification, syncOrgId, syncApikey string) {
					bgCtx := context.Background()
					reqBytes, marshalErr := json.Marshal(req)
					if marshalErr != nil {
						return
					}
					syncJob := CloudSyncJob{
						Type:          "notification",
						Action:        "dispatch",
						OrgId:         syncOrgId,
						PrimaryItemId: req.UserID,
						SecondaryItem: string(reqBytes),
					}
					if syncErr := executeCloudAction(syncJob, syncApikey); syncErr != nil {
						log.Printf("[WARNING] Failed forwarding push notification '%s' via Cloud Sync for user %s: %v", req.Title, req.UserID, syncErr)
						return
					}
					n.Read = true
					n.ModifiedBy = "device_push"
					if len(strings.TrimSpace(n.Origin)) == 0 || strings.EqualFold(n.Origin, "personal") {
						n.Origin = "pager"
					}
					n.Tags = mergeNotificationTags(n.Tags, "pager", fmt.Sprintf("push:%s", req.Type), "cloud_sync")
					if setErr := SetNotification(bgCtx, n); setErr != nil {
						log.Printf("[WARNING] Failed marking forwarded push notification %s as read for user %s: %v", n.Id, req.UserID, setErr)
					}
				}(pushReq, notifCopy, org.Id, strings.TrimSpace(org.SyncConfig.Apikey))
			} else {
				log.Printf("[DEBUG] Skipping device push notification for user %s: Cloud Sync is not active for org %s", userId, orgId)
			}
		}
	}

	return nil
}

func HandleCreateNotification(resp http.ResponseWriter, request *http.Request) {
	cors := HandleCors(resp, request)
	if cors {
		return
	}

	// Unmarshal body to the Notification struct
	// Done first so we can use the data for auth
	body, err := ioutil.ReadAll(request.Body)
	if err != nil {
		log.Printf("[ERROR] Failed reading body in create notification api: %s", err)
		resp.WriteHeader(500)
		resp.Write([]byte(`{"success": false}`))
		return
	}

	//log.Printf("[DEBUG] Creating notification based on: %s", string(body))

	notification := Notification{}
	err = json.Unmarshal(body, &notification)
	if err != nil {
		log.Printf("[ERROR] Failed unmarshaling body in create notification api: %s", err)
		resp.WriteHeader(500)
		resp.Write([]byte(`{"success": false}`))
		return
	}

	// 1. Check user directly
	// 2. Check workflow execution authorization
	skipUserCheck := false
	orgId := ""
	ctx := GetContext(request)
	user, err := HandleApiAuthentication(resp, request)
	if err != nil {
		log.Printf("[AUDIT] INITIAL Api authentication failed in Create notification api: %s", err)

		// Environmentauth
		// Why don't we have a function for this?
		newOrgId := request.Header.Get("Org-Id")
		environment := request.Header.Get("ENVIRONMENT_NAME")
		apikey := request.Header.Get("Authorization")
		if len(newOrgId) > 0 {
			orgId = newOrgId
		}

		// Doesn't work ENV never have the auth
		if len(orgId) > 0 && len(environment) > 0 && len(apikey) > 0 && false {
			authHeaderParts := strings.Split(apikey, " ")
			if len(authHeaderParts) != 2 {
				log.Printf("[WARNING] Invalid authorization header in create notification api")
				resp.WriteHeader(401)
				resp.Write([]byte(`{"success": false}`))
				return
			}

			if authHeaderParts[0] != "Bearer" {
				log.Printf("[WARNING] Invalid authorization header in create notification api")
				resp.WriteHeader(401)
				resp.Write([]byte(`{"success": false}`))
				return
			}

			authKey := authHeaderParts[1]
			environments, err := GetEnvironments(ctx, orgId)
			if err != nil {
				resp.WriteHeader(400)
				resp.Write([]byte(`{"success": false, "reason": "Failed getting environments"}`))
				return
			}

			found := false
			for _, env := range environments {
				if env.Name == environment && env.Auth == authKey {
					found = true
					break
				}
			}

			if !found {
				log.Printf("[AUDIT] Invalid authorization header in create notification api for Orborus request")
				resp.WriteHeader(403)
				resp.Write([]byte(`{"success": false, "reason": "Invalid authorization config for Environment auth"}`))
				return
			}

			log.Printf("[AUDIT] Environment auth successful for environment %s", environment)

		} else {
			// Allows for execution authorization
			if len(notification.ExecutionId) == 0 {
				log.Printf("[INFO][%s] User tried to create notification without an execution ID present. OrgId: %s", notification.ExecutionId, orgId)
				resp.WriteHeader(403)
				resp.Write([]byte(`{"success": false}`))
				return
			}

			exec, err := GetWorkflowExecution(ctx, notification.ExecutionId)
			if err != nil || exec == nil {
				log.Printf("[ERROR] Failed getting execution %s in create notification api: %s", notification.ExecutionId, err)
				resp.WriteHeader(400)
				resp.Write([]byte(`{"success": false}`))
				return
			}

			// Check if user has access. Parse out authorization header with "Bearer X"
			authHeader := request.Header.Get("Authorization")
			if len(authHeader) == 0 {
				log.Printf("[INFO] No authorization header in create notification api")
				resp.WriteHeader(401)
				resp.Write([]byte(`{"success": false}`))
				return
			}

			authHeaderParts := strings.Split(authHeader, " ")
			if len(authHeaderParts) != 2 {
				log.Printf("[INFO] Invalid authorization header in create notification api")
				resp.WriteHeader(401)
				resp.Write([]byte(`{"success": false}`))
				return
			}

			if authHeaderParts[0] != "Bearer" {
				log.Printf("[INFO] Invalid authorization header in create notification api")
				resp.WriteHeader(401)
				resp.Write([]byte(`{"success": false}`))
				return
			}

			// Check if user has access to execution
			if len(strings.TrimSpace(exec.Authorization)) == 0 || subtle.ConstantTimeCompare([]byte(authHeaderParts[1]), []byte(exec.Authorization)) != 1 {
				log.Printf("[INFO] User tried to create notification for execution %s without authorization", exec.ExecutionId)
				resp.WriteHeader(403)
				resp.Write([]byte(`{"success": false}`))
				return
			}

			// Check if exec org id is same
			if exec.OrgId != notification.OrgId {
				log.Printf("[WARNING] User tried to create notification for execution %s with org id %s, but notification org id is %s", exec.ExecutionId, exec.OrgId, notification.OrgId)
			}

			skipUserCheck = true
			user.Role = "admin"
			user.Username = fmt.Sprintf("execution %s", exec.ExecutionId)

			if len(exec.ExecutionOrg) > 0 {
				orgId = exec.ExecutionOrg
			}

			if len(orgId) == 0 && len(exec.OrgId) > 0 {
				orgId = exec.OrgId
			}

			if len(orgId) == 0 && len(exec.Workflow.OrgId) > 0 {
				orgId = exec.Workflow.OrgId
			}

			if len(orgId) == 0 {
				log.Printf("[ERROR] No org id found in create notification api from worker(?)")
				resp.WriteHeader(400)
				resp.Write([]byte(`{"success": false}`))
				return
			}
		}

		user.ActiveOrg.Id = orgId
		notification.OrgId = orgId
	}

	isPersonal := notification.Personal || isPersonalNotificationRequest(request) || strings.EqualFold(notification.Origin, "personal")

	if user.Role == "org-reader" && !(isPersonal && (len(notification.UserId) == 0 || notification.UserId == user.Id)) {
		log.Printf("[INFO] User %s (%s) tried to create a notification without being admin", user.Username, user.Id)
		resp.WriteHeader(401)
		resp.Write([]byte(`{"success": false}`))
		return
	}

	// Goes in here if it's a manual user making the request
	if !skipUserCheck {
		orgId = strings.TrimSpace(user.ActiveOrg.Id)

		requestedOrgId := strings.TrimSpace(notification.OrgId)
		if len(requestedOrgId) == 0 {
			requestedOrgId = strings.TrimSpace(request.Header.Get("Org-Id"))
		}

		if len(requestedOrgId) > 0 && requestedOrgId != orgId {
			orgId = requestedOrgId

			// Check if user has access
			org, err := GetOrg(ctx, orgId)
			if err != nil || org == nil {
				log.Printf("[ERROR] Failed getting org %s in create notification api: %s", orgId, err)
				resp.WriteHeader(500)
				resp.Write([]byte(`{"success": false}`))
				return
			}

			found := user.SupportAccess
			for _, orgUser := range org.Users {
				if orgUser.Id == user.Id {
					found = true
					break
				}
			}

			if !found {
				log.Printf("[ERROR] User %s does not have access to org %s in create notification api", user.Id, orgId)
				resp.WriteHeader(403)
				resp.Write([]byte(`{"success": false}`))
				return
			}
		}

		if len(orgId) == 0 && len(user.Orgs) > 0 {
			orgId = strings.TrimSpace(user.Orgs[0])
		}
		notification.OrgId = orgId
	}

	if isPersonal {
		targetUserId := strings.TrimSpace(notification.UserId)
		if len(targetUserId) == 0 {
			targetUserId = user.Id
		}

		if len(targetUserId) == 0 {
			log.Printf("[ERROR] No user ID provided for personal notification in create notification api")
			resp.WriteHeader(400)
			resp.Write([]byte(`{"success": false, "reason": "No user_id provided for personal notification"}`))
			return
		}

		// When notifying another user, verify the target user exists and belongs to the authorized org
		if targetUserId != user.Id {
			if _, authErr := AuthorizeUserNotificationTarget(ctx, user, orgId, targetUserId); authErr != nil {
				log.Printf("[WARNING] Unauthorized personal notification target %s by %s (%s) in org %s: %v", targetUserId, user.Username, user.Id, orgId, authErr)
				if strings.Contains(strings.ToLower(authErr.Error()), "not found") {
					resp.WriteHeader(400)
				} else {
					resp.WriteHeader(403)
				}
				resp.Write([]byte(fmt.Sprintf(`{"success": false, "reason": "%s"}`, authErr.Error())))
				return
			}
		}

		log.Printf("[DEBUG] User '%s' (%s) is creating personal notification '%s' for user '%s' in org '%s'", user.Username, user.Id, notification.Title, targetUserId, orgId)
		err = CreatePersonalNotification(
			ctx,
			notification.Title,
			notification.Description,
			notification.ReferenceUrl,
			targetUserId,
			orgId,
			notification.Severity,
			notification.Origin,
		)
	} else {
		log.Printf("[DEBUG] User '%s' (%s) in org '%s' (%s) is creating notification '%s'", user.Username, user.Id, user.ActiveOrg.Name, orgId, notification.Title)
		err = CreateOrgNotification(
			ctx,
			notification.Title,
			notification.Description,
			notification.ReferenceUrl,
			orgId,
			false,
			notification.Severity,
			notification.Origin,
		)
	}

	if err != nil {
		log.Printf("[ERROR] Failed creating notification in create notification api: %s", err)
		resp.WriteHeader(500)
		resp.Write([]byte(`{"success": false, "reason": "Failed creating notification"}`))
		return
	}

	resp.WriteHeader(200)
	resp.Write([]byte(`{"success": true}`))
}
