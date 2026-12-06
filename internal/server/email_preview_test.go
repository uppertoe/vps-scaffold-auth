package server

import (
	"context"
	"encoding/json"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// emailSample is one email the gateway sends, built with sample data.
type emailSample struct {
	Name      string
	Preheader string
	Msg       email.Message
}

// emailSamples builds every email the gateway sends, with sample data, on a
// server whose brand and apps look like a real deployment's.
func emailSamples(t *testing.T) []emailSample {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(path, []byte(testAppRolesWithPaths), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, _ := testServerNoStaff(t, func(c *config.Config) {
		c.AppRolesFile = path
		c.BrandName = "Example Anaesthesia"
		c.AdminEmails = []string{"admin@example.com", "boss@example.com"}
	})
	now := time.Date(2026, 12, 7, 15, 4, 0, 0, srv.loc)
	srv.now = func() time.Time { return now }
	const who, admin = "jo.citizen@example.com", "admin@example.com"

	var out []emailSample
	add := func(name string, m email.Message) {
		out = append(out, emailSample{Name: name, Msg: m})
	}
	add("code", srv.buildCodeEmailAt(context.Background(), who, "482913", srv.publicOrigin(), "Safari on iPhone", now))
	add("passkey-added", srv.passkeyAddedEmail(who, "a Mac", now))
	add("passkey-removed", srv.passkeyRemovedEmail(who, "an iPhone", now))
	add("passkeys-removed-by-admin", srv.passkeysRemovedByAdminEmail(who, now))
	add("new-browser-code", srv.newBrowserEmail(who, "Chrome on Windows", false, now))
	add("new-browser-passkey", srv.newBrowserEmail(who, "Safari on iPhone", true, now))
	add("sessions-others-ended", srv.ownSessionsEndedEmail(who, nil, true, "Safari on iPhone", now))
	add("session-ended", srv.ownSessionsEndedEmail(who, []store.Session{{Device: "Firefox on Windows"}}, false, "Safari on iPhone", now))
	add("account-deleted", srv.accountDeletedEmail(who, now))
	add("authenticator-set-up", srv.authenticatorSetUpEmail(admin, now))
	add("alert-daily-ceiling", srv.codeAlertEmail(admin, who, codeAlertDaily, now))
	add("alert-code-destroyed", srv.codeAlertEmail(admin, who, codeAlertBurned, now))
	add("alert-daily-wrong", srv.codeAlertEmail(admin, who, codeAlertDailyWrong, now))
	add("alert-overflow", srv.codeAlertOverflowEmail(admin, now))
	add("alert-site-paused", srv.sitePausedEmail(admin, now))
	add("access-changed", srv.accessChangedEmail("boss@example.com", admin, "Access to Fellowship enquiries has changed.", []string{
		"Administrator · Give · jo.citizen@example.com, until 31 January 2027",
		"User · Take away · Staff list",
	}, now))
	for i, m := range srv.reminderEmails(store.RoleAssignment{App: "enquiries", Role: "admin", Kind: store.AssignPerson, Ref: who, Until: now.Add(5 * 24 * time.Hour), CreatedBy: admin}) {
		add([]string{"reminder-person", "reminder-admin"}[i], m)
	}
	add("invitation", srv.invitationEmail(store.Invitation{
		Email: "k.lee@metro.example", App: "enquiries", Role: "admin", CreatedBy: admin,
		Message: "Hi Kim, this is for the 2027 fellowship round.\nThe first meeting is on Monday.",
		Until:   time.Date(2027, 2, 1, 0, 0, 0, 0, srv.loc), ExpiresAt: now.Add(7 * 24 * time.Hour),
	}, "sampletoken"))

	// The card's use is emailed from the breakglass package; its text is
	// tested there, and its HTML comes from the function the server gives it.
	ev := breakglass.UseEvent{Label: "Theatre 4 trolley", Outcome: store.OutcomeGranted, ClientIP: "10.20.30.40",
		UserAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", Time: now}
	facts := []breakglass.Fact{{Label: "Location", Value: ev.Label}, {Label: "Outcome", Value: ev.Outcome}, {Label: "Client IP", Value: ev.ClientIP},
		{Label: "User agent", Value: ev.UserAgent}, {Label: "Time", Value: ev.Time.UTC().Format(time.RFC3339)}}
	subject := "Break-glass used: " + ev.Label
	add("break-glass-used", email.Message{To: admin, Subject: subject, HTML: srv.breakGlassUseHTML(srv.publicOrigin())(subject, "A break-glass code was used.", facts, now)})

	rePre := regexp.MustCompile(`<div style="display:none;[^"]*">([^<]*?)(?:&#8203;)+</div>`)
	for i := range out {
		if m := rePre.FindStringSubmatch(out[i].Msg.HTML); m != nil {
			out[i].Preheader = html.UnescapeString(m[1])
		}
	}
	return out
}

var (
	reTags   = regexp.MustCompile(`(?s)<style.*?</style>|<!--.*?-->|<[^>]+>`)
	reSpaces = regexp.MustCompile(`\s+`)
	reURL    = regexp.MustCompile(`https://\S+`)
)

// visibleText is an email's HTML as the reader sees it: tags dropped,
// entities decoded and white space collapsed.
func visibleText(h string) string {
	return reSpaces.ReplaceAllString(html.UnescapeString(reTags.ReplaceAllString(h, " ")), " ")
}

// Every email shares the code email's design: the initials mark and brand
// row, no remote image, a hidden preheader, the same card width and dark
// mode, every link a button to the gateway, and every sentence of the plain
// text shown in the HTML, in the same order.
func TestEveryEmailSharesTheDesign(t *testing.T) {
	for _, s := range emailSamples(t) {
		h := s.Msg.HTML
		for _, want := range []string{
			`<meta name="color-scheme" content="light dark">`, "@media (prefers-color-scheme:dark)",
			"max-width:480px", `class="em"`, ">EA</td>", ">Example Anaesthesia</td>", `<div style="display:none;`,
		} {
			if !strings.Contains(h, want) {
				t.Errorf("%s: the HTML lacks %q", s.Name, want)
			}
		}
		if strings.Contains(h, "<img") || strings.Contains(h, "url(") {
			t.Errorf("%s: the HTML loads a remote image", s.Name)
		}
		if s.Preheader == "" {
			t.Errorf("%s: no preheader", s.Name)
		}
		if s.Msg.Text == "" {
			if s.Name != "break-glass-used" {
				t.Errorf("%s: no plain text", s.Name)
			}
			continue
		}
		// Each line of the plain text, its address aside, is in the HTML,
		// in order.
		seen, rest := visibleText(h), 0
		for _, line := range strings.Split(s.Msg.Text, "\n") {
			line = strings.TrimSpace(strings.TrimPrefix(reURL.ReplaceAllString(line, ""), "- "))
			line = strings.TrimSuffix(line, ":")
			if line == "" || line == "482913" {
				continue
			}
			i := strings.Index(seen[rest:], line)
			if i < 0 {
				t.Errorf("%s: the HTML lacks, or misplaces, %q", s.Name, line)
				continue
			}
			rest += i + len(line)
		}
		for _, u := range reURL.FindAllString(s.Msg.Text, -1) {
			if !strings.Contains(h, `href="`+html.EscapeString(u)+`"`) {
				t.Errorf("%s: no button to %s", s.Name, u)
			}
		}
	}
}

// TestWriteEmailPreviews writes every email, as HTML and plain text, with an
// index, to EMAIL_PREVIEW_DIR, for the owner to review the design. It is
// skipped without the variable.
func TestWriteEmailPreviews(t *testing.T) {
	dir := os.Getenv("EMAIL_PREVIEW_DIR")
	if dir == "" {
		t.Skip("set EMAIL_PREVIEW_DIR to write the previews")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	type entry struct {
		File      string `json:"file"`
		Text      string `json:"text,omitempty"`
		Subject   string `json:"subject"`
		Preheader string `json:"preheader"`
	}
	var index []entry
	for _, s := range emailSamples(t) {
		e := entry{File: s.Name + ".html", Subject: s.Msg.Subject, Preheader: s.Preheader}
		if err := os.WriteFile(filepath.Join(dir, e.File), []byte(s.Msg.HTML), 0o644); err != nil {
			t.Fatal(err)
		}
		if s.Msg.Text != "" {
			e.Text = s.Name + ".txt"
			if err := os.WriteFile(filepath.Join(dir, e.Text), []byte(s.Msg.Text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		index = append(index, e)
	}
	b, err := json.MarshalIndent(index, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}
