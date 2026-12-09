package server

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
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
	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// emailSample is one email the gateway sends, built with sample data.
type emailSample struct {
	Name      string
	Preheader string
	Msg       email.Message
}

// emailSamples builds every email the gateway sends, with sample data, on a
// server whose brand and apps look like a real deployment's. The list is kept
// by hand; TestEveryEmailIsSampled fails when a function that builds an
// email, or a subject for the other administrators, is not in it.
func emailSamples(t *testing.T) []emailSample {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(path, []byte(testAppRolesWithPaths), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, _ := testServerNoStaff(t, func(c *config.Config) {
		c.AppRolesFile = path
		c.BrandName = "Example Anaesthesia"
		c.OTPMaxTotalAttempts = 10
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
	add("alert-daily-ceiling", srv.codeAlertEmail(admin, srv.publicOrigin(), who, codeAlertDaily, now))
	add("alert-code-destroyed", srv.codeAlertEmail(admin, srv.publicOrigin(), who, codeAlertBurned, now))
	add("alert-daily-wrong", srv.codeAlertEmail(admin, srv.publicOrigin(), who, codeAlertDailyWrong, now))
	add("alert-overflow", srv.codeAlertOverflowEmail(admin, srv.publicOrigin(), now))
	add("alert-site-paused", srv.sitePausedEmail(admin, srv.publicOrigin(), now))
	// A restore with the ledger reaching back, and one without it.
	add("restore-detected", srv.restoreEmail(admin,
		restoreguard.Verdict{Restored: true, Known: true, BackupAt: now.Add(-50 * time.Minute)}, time.Time{},
		store.Voided{Codes: 2, Invitations: 1}, restoreguard.Replayed{Entries: 4, CardsLost: 1, Authenticators: 1}, now))
	add("restore-detected-rebuilt", srv.restoreEmail(admin,
		restoreguard.Verdict{Restored: true, Known: true, Partial: true, ReachesTo: now.Add(-20 * time.Minute), BackupAt: now.Add(-70 * time.Minute)}, time.Time{},
		store.Voided{}, restoreguard.Replayed{Entries: 2, UpTo: 2}, now))
	add("restore-detected-no-record", srv.restoreEmail(admin,
		restoreguard.Verdict{Restored: true}, now.Add(-26*time.Hour), store.Voided{}, restoreguard.Replayed{}, now))
	add("access-changed", srv.accessChangedEmail("boss@example.com", admin, fmt.Sprintf(msgChangeSubject, "Fellowship enquiries"), []string{
		"Administrator · Give · jo.citizen@example.com, until 31 January 2027",
		"User · Take away · Staff list",
	}, now))
	// Every subject the other administrators are emailed under
	// (emailOtherAdmins), each with a line of the kind its caller writes.
	// TestEveryEmailIsSampled fails when a caller uses a subject not listed.
	change := func(name, subject string, lines ...string) {
		add("admin-change-"+name, srv.accessChangedEmail("boss@example.com", admin, subject, lines, now))
	}
	change("card-created", fmt.Sprintf(msgCardCreatedSubj, "Fellowship enquiries"), "Theatre 4 trolley · opens Fellowship enquiries · User · enquiries.example.com/")
	change("card-withdrawn", fmt.Sprintf(msgCardWithdrawSub, "Theatre 4 trolley"), "Theatre 4 trolley · withdrawn")
	change("card-replaced", fmt.Sprintf(msgCardReplaceSubj, "Theatre 4 trolley"), "Theatre 4 trolley · replaced, and the printed card no longer works")
	change("domains", fmt.Sprintf(msgDomainSubject, "Metro staff"), fmt.Sprintf(msgDomainAdded, "metro.example"), fmt.Sprintf(msgDomainGroupGone, "@metro.example"))
	change("design", fmt.Sprintf(msgDesignSubject, "Standard"), "Standard · a new design, which no card uses yet")
	change("address-form", fmt.Sprintf(msgAddressFormSubject, "Metro staff"), fmt.Sprintf(msgAddressFormLine, addressFormLabel("first.last")))
	change("session-one", fmt.Sprintf(msgSessSubjectOne, who), fmt.Sprintf(msgSessLineOne, who, "Safari on iPhone"))
	change("session-person", fmt.Sprintf(msgSessSubjectPerson, who), fmt.Sprintf(msgSessLinePerson, who))
	change("session-all", msgSessSubjectAll, fmt.Sprintf(msgSessLineAll, 12))
	change("teams", fmt.Sprintf(msgTeamChangeSubject, "Fellowship enquiries"), fmt.Sprintf(msgTeamLineAddedTill, "jo.citizen@example.com", "north", "31 January 2027"))
	change("totp-code", fmt.Sprintf(msgTOTPCodeSubject, "boss@example.com"), fmt.Sprintf(msgTOTPCodeLine, "boss@example.com", "8 December 2026 at 3:04 pm"))
	change("totp-enrol", fmt.Sprintf(msgTOTPEnrolSubject, "boss@example.com"), fmt.Sprintf(msgTOTPEnrolLineOwn, "boss@example.com"))
	change("totp-replace", fmt.Sprintf(msgTOTPReplaceSubject, "boss@example.com"), fmt.Sprintf(msgTOTPReplaceLine, "boss@example.com"))
	change("totp-remove", fmt.Sprintf(msgTOTPRemoveSubject, "boss@example.com"), fmt.Sprintf(msgTOTPRemoveLine, "boss@example.com"))
	change("reader", fmt.Sprintf(msgReaderSubject, "Coordinators"), fmt.Sprintf(msgReaderApproveLine, "enquiries", "coordinators"))
	change("reader-clear", msgReaderClearSubject, fmt.Sprintf(msgReaderClearLine, "enquiries", "coordinators"))
	for i, m := range srv.reminderEmails(store.RoleAssignment{App: "enquiries", Role: "admin", Kind: store.AssignPerson, Ref: who, Until: now.Add(5 * 24 * time.Hour), CreatedBy: admin}) {
		add([]string{"reminder-person", "reminder-admin"}[i], m)
	}
	srv.cfg.AccessReviewUnused, srv.cfg.AccessReviewNotice = 180*24*time.Hour, 14*24*time.Hour
	unused := store.RoleAssignment{App: "enquiries", Role: "admin", Kind: store.AssignPerson, Ref: who, How: store.AssignedByAdmin}
	add("unused-notice", srv.unusedNoticeEmail(unused, now.Add(-166*24*time.Hour), now.Add(14*24*time.Hour), now))
	mustAssign(t, srv, unused)
	mustAssign(t, srv, store.RoleAssignment{App: "enquiries", Role: "user", Kind: store.AssignPerson, Ref: "k.lee@metro.example", How: store.AssignedByAdmin})
	if err := srv.store.ApplyRoleChanges(context.Background(), nil, nil, []store.AdminEvent{{Actor: actorAccessReview, Action: store.AdminActionRoleTake,
		Target: "enquiries:user", Detail: "person r.old@example.com", CreatedAt: now.Add(-2 * 24 * time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	summary, err := srv.accessSummaryEmail(context.Background(), admin, []reviewGrant{{a: unused, removeOn: now.Add(14 * 24 * time.Hour)}}, now)
	if err != nil {
		t.Fatal(err)
	}
	add("access-summary", summary)
	add("invitation", srv.invitationEmail(store.Invitation{
		Email: "k.lee@metro.example", App: "enquiries", Role: "admin", CreatedBy: admin,
		Message: "Hi Kim, this is for the 2027 fellowship round.\nThe first meeting is on Monday.",
		Until:   time.Date(2027, 2, 1, 0, 0, 0, 0, srv.loc), ExpiresAt: now.Add(7 * 24 * time.Hour),
	}, "sampletoken"))

	// The card's use is emailed from the breakglass package, with the email
	// the server writes for it.
	ev := breakglass.UseEvent{Label: "Theatre 4 trolley", Outcome: store.OutcomeGranted, ClientIP: "10.20.30.40",
		UserAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", Time: now}
	subject, text, body := srv.breakGlassUseEmail(srv.publicOrigin())(ev)
	add("break-glass-used", email.Message{To: admin, Subject: subject, Text: text, HTML: body})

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
			"max-width:480px", `<td class="em" width="30" height="30"`, ">EA</td>", ">Example Anaesthesia</td>", `<div style="display:none;`,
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
		// A button is the anchor the template draws for one (the brand mark
		// is a cell of the same class, not an anchor): one for each address
		// in the plain text, and none in the account-deleted notice.
		buttons := strings.Count(h, `<a class="em" href="`)
		if want := len(reURL.FindAllString(s.Msg.Text, -1)); buttons != want {
			t.Errorf("%s: %d buttons, want %d", s.Name, buttons, want)
		}
		if s.Name == "account-deleted" && buttons != 0 {
			t.Errorf("account-deleted: %d buttons, want none", buttons)
		}
		if s.Msg.Text == "" {
			t.Errorf("%s: no plain text", s.Name)
			continue
		}
		// Each line of the plain text, its address aside, is in the HTML,
		// in order.
		seen, rest := visibleText(h), 0
		// The invitation's plain text has a link below; its HTML, a button.
		text := strings.ReplaceAll(s.Msg.Text, msgInviteHow, msgInviteHowButton)
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(strings.TrimPrefix(reURL.ReplaceAllString(line, ""), "- "))
			line = strings.TrimSuffix(line, ":")
			if line == "" || line == "482913" {
				continue
			}
			i := strings.Index(seen[rest:], line)
			if i < 0 {
				// A fact's line, "Label: value", is two cells of a grid.
				line = strings.Replace(line, ": ", " ", 1)
				i = strings.Index(seen[rest:], line)
			}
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

// sampledBuilders are the functions that return an email, each sampled in
// emailSamples directly or through the builder named.
var sampledBuilders = map[string]string{
	"buildCodeEmailAt": "code", "passkeyAddedEmail": "passkey-added", "passkeyRemovedEmail": "passkey-removed",
	"passkeyNotice": "passkey-added", "passkeysRemovedByAdminEmail": "passkeys-removed-by-admin",
	"newBrowserEmail": "new-browser-code", "ownSessionsEndedEmail": "session-ended", "accountDeletedEmail": "account-deleted",
	"authenticatorSetUpEmail": "authenticator-set-up", "personalNotice": "passkey-added",
	"codeAlertEmail": "alert-daily-ceiling", "codeAlertOverflowEmail": "alert-overflow", "sitePausedEmail": "alert-site-paused",
	"adminAlert": "alert-overflow", "accessChangedEmail": "access-changed", "reminderEmails": "reminder-person",
	"invitationEmail":   "invitation",
	"unusedNoticeEmail": "unused-notice", "accessSummaryEmail": "access-summary", "breakGlassUseEmail": "break-glass-used",
	"restoreEmail": "restore-detected",
}

// sampledChangeSubjects are the subjects emailOtherAdmins is called with,
// each sampled in emailSamples.
var sampledChangeSubjects = map[string]bool{
	"msgChangeSubject": true, "msgTeamChangeSubject": true, "msgCardCreatedSubj": true, "msgCardWithdrawSub": true, "msgCardReplaceSubj": true,
	"msgDomainSubject": true, "msgDesignSubject": true, "msgAddressFormSubject": true, "msgSessSubjectOne": true,
	"msgSessSubjectPerson": true, "msgSessSubjectAll": true, "msgTOTPCodeSubject": true, "msgTOTPEnrolSubject": true,
	"msgTOTPReplaceSubject": true, "msgTOTPRemoveSubject": true, "msgReaderSubject": true, "msgReaderClearSubject": true,
}

// Every function in the package that builds an email, and every subject the
// other administrators are emailed under, is in emailSamples, so the design
// test and the previews see it.
func TestEveryEmailIsSampled(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	isMessage := func(e ast.Expr) bool {
		if a, ok := e.(*ast.ArrayType); ok {
			e = a.Elt
		}
		if f, ok := e.(*ast.FuncType); ok && f.Results != nil {
			for _, r := range f.Results.List {
				if id, ok := r.Type.(*ast.Ident); ok && id.Name == "string" && len(f.Results.List) == 1 && len(r.Names) == 3 {
					return true // breakGlassUseEmail's (subject, text, html string)
				}
			}
		}
		sel, ok := e.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "Message" && fmt.Sprint(sel.X) == "email"
	}
	names := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncDecl:
				if n.Type.Results != nil {
					for _, r := range n.Type.Results.List {
						if isMessage(r.Type) {
							names[n.Name.Name] = true
						}
					}
				}
			case *ast.CallExpr:
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "emailOtherAdmins" && len(n.Args) == 3 {
					subject := ""
					ast.Inspect(n.Args[1], func(m ast.Node) bool {
						if id, ok := m.(*ast.Ident); ok && subject == "" && strings.HasPrefix(id.Name, "msg") {
							subject = id.Name
						}
						return subject == ""
					})
					if !sampledChangeSubjects[subject] {
						t.Errorf("%s: emailOtherAdmins with subject %q is not in emailSamples", fset.Position(n.Pos()), subject)
					}
				}
			}
			return true
		})
	}
	for n := range names {
		if _, ok := sampledBuilders[n]; !ok {
			t.Errorf("%s builds an email but is not in emailSamples (sampledBuilders)", n)
		}
	}
	for n := range sampledBuilders {
		if !names[n] {
			t.Errorf("sampledBuilders lists %s, which no longer builds an email", n)
		}
	}
}

// renderNoticeHTML escapes every value it is given: a list row, a fact, a
// note, a button's label and address, the heading and the preheader.
func TestNoticeHTMLEscapesEveryValue(t *testing.T) {
	srv, _ := testServer(t)
	const bad = `<i>"&`
	h := srv.renderNoticeHTML(bad, bad, []emailBlock{
		para(bad), muted(bad), {Kind: blockNote, Text: bad},
		{Kind: blockList, Items: []string{"row " + bad}},
		{Kind: blockFacts, Facts: []emailFact{{Label: "label " + bad, Value: "value " + bad}}},
		button(bad, "label "+bad, `https://auth.example.com/x?a=<b>&c="d"`),
	}, time.Now())
	if strings.Contains(h, "<i>") || strings.Contains(h, "a=<b>") || strings.Contains(h, `c="d"`) {
		t.Fatalf("an unescaped value in the HTML:\n%s", h)
	}
	for _, want := range []string{
		">row &lt;i&gt;&#34;&amp;</td>", ">label &lt;i&gt;&#34;&amp;</td>", ">value &lt;i&gt;&#34;&amp;</td>",
		`href="https://auth.example.com/x?a=&lt;b&gt;&amp;c=&#34;d&#34;"`, ">label &lt;i&gt;&#34;&amp;</a>",
		"<title>&lt;i&gt;&#34;&amp;</title>",
	} {
		if !strings.Contains(h, want) {
			t.Errorf("the HTML lacks %q", want)
		}
	}
}
