package notify

import (
	"fmt"
	"html"
	"net/url"
	"strings"
	"time"
)

const cairnwallLogoBase64 = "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"

func severityBadgeColors(sev string) (bg, fg, label string) {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "#fee2e2", "#991b1b", "CRITICAL"
	case "high":
		return "#ffedd5", "#9a3412", "HIGH"
	case "medium":
		return "#fef3c7", "#92400e", "MEDIUM"
	case "low":
		return "#e2e8f0", "#334155", "LOW"
	default:
		return "#d1fae5", "#065f46", "INFO"
	}
}

func splitNodeAndTitle(title string) (node, cleanTitle string) {
	t := strings.TrimSpace(title)
	if strings.HasPrefix(t, "[") {
		if idx := strings.Index(t, "] "); idx > 1 {
			return t[1:idx], strings.TrimSpace(t[idx+2:])
		}
	}
	return "local", t
}

// FormatEmailHTML renders a branded, table-based HTML security alert email with the Cairnwall logo.
func FormatEmailHTML(severity, title, target, detail string, at time.Time) string {
	bg, fg, sevLabel := severityBadgeColors(severity)
	node, cleanTitle := splitNodeAndTitle(title)
	if strings.TrimSpace(target) == "" {
		target = "—"
	}
	if strings.TrimSpace(detail) == "" {
		detail = "No additional details provided."
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	timeStr := at.UTC().Format("2006-01-02 15:04:05 UTC")

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Cairnwall Security Alert</title></head>
<body style="margin:0;padding:24px;background-color:#f5f5f4;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1c1917;">
  <table role="presentation" width="100%%" cellspacing="0" cellpadding="0" style="max-width:640px;margin:0 auto;background-color:#ffffff;border:1px solid #e7e5e4;border-radius:12px;overflow:hidden;">
    <tr>
      <td style="padding:20px 24px;background-color:#0f172a;color:#f8fafc;">
        <table role="presentation" width="100%%" cellspacing="0" cellpadding="0">
          <tr>
            <td width="48" valign="middle">
              <img src="data:image/png;base64,%s" width="40" height="40" alt="Cairnwall" style="display:block;border-radius:8px;">
            </td>
            <td valign="middle" style="padding-left:12px;">
              <div style="font-size:18px;font-weight:700;letter-spacing:-0.01em;color:#ffffff;">Cairnwall</div>
              <div style="font-size:12px;color:#94a3b8;">Host Security Management</div>
            </td>
            <td align="right" valign="middle">
              <span style="display:inline-block;padding:4px 10px;border-radius:9999px;background-color:%s;color:%s;font-size:11px;font-weight:700;letter-spacing:0.04em;">%s</span>
            </td>
          </tr>
        </table>
      </td>
    </tr>
    <tr>
      <td style="padding:24px;">
        <h2 style="margin:0 0 16px 0;font-size:16px;font-weight:600;color:#0f172a;">%s</h2>
        <table role="presentation" width="100%%" cellspacing="0" cellpadding="0" style="border-collapse:collapse;border:1px solid #e7e5e4;border-radius:8px;font-size:13px;">
          <tr>
            <td width="120" style="padding:10px 12px;background-color:#fafaf9;border-bottom:1px solid #e7e5e4;font-weight:600;color:#57534e;">Severity</td>
            <td style="padding:10px 12px;border-bottom:1px solid #e7e5e4;"><span style="display:inline-block;padding:2px 8px;border-radius:6px;background-color:%s;color:%s;font-size:11px;font-weight:700;">%s</span></td>
          </tr>
          <tr>
            <td width="120" style="padding:10px 12px;background-color:#fafaf9;border-bottom:1px solid #e7e5e4;font-weight:600;color:#57534e;">Host / Node</td>
            <td style="padding:10px 12px;border-bottom:1px solid #e7e5e4;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#1c1917;">%s</td>
          </tr>
          <tr>
            <td width="120" style="padding:10px 12px;background-color:#fafaf9;border-bottom:1px solid #e7e5e4;font-weight:600;color:#57534e;">Target</td>
            <td style="padding:10px 12px;border-bottom:1px solid #e7e5e4;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all;color:#1c1917;">%s</td>
          </tr>
          <tr>
            <td width="120" style="padding:10px 12px;background-color:#fafaf9;border-bottom:1px solid #e7e5e4;font-weight:600;color:#57534e;">Time</td>
            <td style="padding:10px 12px;border-bottom:1px solid #e7e5e4;color:#44403c;">%s</td>
          </tr>
          <tr>
            <td width="120" valign="top" style="padding:10px 12px;background-color:#fafaf9;font-weight:600;color:#57534e;">Details</td>
            <td style="padding:10px 12px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;white-space:pre-wrap;word-break:break-word;color:#292524;">%s</td>
          </tr>
        </table>
      </td>
    </tr>
    <tr>
      <td style="padding:14px 24px;background-color:#fafaf9;border-top:1px solid #e7e5e4;font-size:11px;color:#78716c;">
        Sent by Cairnwall · Quiet hours &amp; alert deduplication active
      </td>
    </tr>
  </table>
</body>
</html>`,
		cairnwallLogoBase64,
		bg, fg, sevLabel,
		html.EscapeString(cleanTitle),
		bg, fg, sevLabel,
		html.EscapeString(node),
		html.EscapeString(target),
		html.EscapeString(timeStr),
		html.EscapeString(detail),
	)
}

func isSMTPURL(targetURL string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(targetURL)), "smtp://")
}

func prepareSMTPTarget(rawURL, severity, title string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set("usehtml", "Yes")
	if q.Get("fromname") == "" {
		q.Set("fromname", "Cairnwall")
	}
	_, _, sevLabel := severityBadgeColors(severity)
	q.Set("subject", fmt.Sprintf("[Cairnwall] [%s] %s", sevLabel, strings.TrimSpace(title)))
	u.RawQuery = q.Encode()
	return u.String()
}
