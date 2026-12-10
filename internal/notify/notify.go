package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/containrrr/shoutrrr"
	"github.com/diepeterpan/cairnwall/internal/crypto"
	"github.com/diepeterpan/cairnwall/internal/store"
	"github.com/diepeterpan/cairnwall/internal/store/db"
)

type ChannelConfig struct {
	URL string `json:"url"` // Shoutrrr URL or Apprise API URL
}

type QuietHours struct {
	Enabled   bool `json:"enabled"`
	StartHour int  `json:"start_hour"` // 0-23 UTC/local
	EndHour   int  `json:"end_hour"`   // 0-23
}

var severityRank = map[string]int{
	"info":     1,
	"low":      2,
	"medium":   3,
	"high":     4,
	"critical": 5,
}

type Router struct {
	store  *store.Store
	cipher *crypto.Cipher
}

func NewRouter(st *store.Store, c *crypto.Cipher) *Router {
	return &Router{store: st, cipher: c}
}

func (r *Router) SendTest(ctx context.Context, channelID string) error {
	ch, err := r.store.Queries.GetAlertChannel(ctx, channelID)
	if err != nil {
		return err
	}
	raw, err := r.cipher.Decrypt(ch.ConfigEnc)
	if err != nil {
		return err
	}
	var cfg ChannelConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	return deliverAlert(ch.ChannelType, cfg.URL, "info", "Test Notification", "Alert Channel", "This is a test notification from Cairnwall. Your alert channel is configured and working.")
}

func DeliverTestURL(channelType, url string) error {
	return deliverAlert(channelType, url, "info", "Test Notification", "Alert Channel", "This is a test notification from Cairnwall. Your alert channel is configured and working.")
}

func (r *Router) DispatchFinding(ctx context.Context, fingerprint, severity, title, target, detail string) {
	rules, err := r.store.Queries.ListAlertRules(ctx)
	if err != nil {
		return
	}
	now := time.Now()
	for _, rule := range rules {
		if rule.Enabled != 1 {
			continue
		}
		if severityRank[severity] < severityRank[rule.MinSeverity] {
			continue
		}
		if severity != "critical" && inQuietHours(rule.QuietHoursJson, now) {
			continue
		}
		if rule.CooldownSec > 0 {
			if del, err := r.store.Queries.GetAlertDelivery(ctx, db.GetAlertDeliveryParams{
				Fingerprint: fingerprint,
				ChannelID:   rule.ChannelID,
			}); err == nil {
				if last, err := time.Parse(time.RFC3339Nano, del.LastSentAt); err == nil {
					if now.UTC().Sub(last) < time.Duration(rule.CooldownSec)*time.Second {
						continue
					}
				}
			}
		}

		raw, err := r.cipher.Decrypt(rule.ConfigEnc)
		if err != nil {
			continue
		}
		var cfg ChannelConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			continue
		}
		if err := deliverAlert(rule.ChannelType, cfg.URL, severity, title, target, detail); err == nil {
			_ = r.store.Queries.UpsertAlertDelivery(ctx, db.UpsertAlertDeliveryParams{
				Fingerprint: fingerprint,
				ChannelID:   rule.ChannelID,
				LastSentAt:  now.UTC().Format(time.RFC3339Nano),
			})
		}
	}
}

func deliverAlert(channelType, targetURL, severity, title, target, detail string) error {
	if channelType != "apprise" && isSMTPURL(targetURL) {
		smtpURL := prepareSMTPTarget(targetURL, severity, title)
		htmlBody := FormatEmailHTML(severity, title, target, detail, time.Now().UTC())
		return shoutrrr.Send(smtpURL, htmlBody)
	}
	header := "Cairnwall Security Alert"
	if strings.EqualFold(severity, "info") {
		header = "Cairnwall Test Alert"
	}
	msg := fmt.Sprintf("[%s] %s\nTarget: %s\n%s", strings.ToUpper(severity), title, target, detail)
	return deliver(channelType, targetURL, header, msg)
}

func deliver(channelType, targetURL, title, message string) error {
	if channelType == "apprise" {
		payload, _ := json.Marshal(map[string]string{
			"title": title,
			"body":  message,
		})
		resp, err := http.Post(targetURL, "application/json", bytes.NewReader(payload))
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("apprise returned HTTP %d", resp.StatusCode)
		}
		return nil
	}
	return shoutrrr.Send(targetURL, title+"\n"+message)
}

func inQuietHours(raw string, now time.Time) bool {
	if raw == "" {
		return false
	}
	var qh QuietHours
	if err := json.Unmarshal([]byte(raw), &qh); err != nil || !qh.Enabled {
		return false
	}
	h := now.Hour()
	if qh.StartHour <= qh.EndHour {
		return h >= qh.StartHour && h < qh.EndHour
	}
	return h >= qh.StartHour || h < qh.EndHour
}
