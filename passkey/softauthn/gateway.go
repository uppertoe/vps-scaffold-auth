package softauthn

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
)

// User agents the gateway tells apart: a phone is offered a passkey after an
// emailed code and on Your passkeys; a computer adds one only when asked.
const (
	PhoneUserAgent    = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
	ComputerUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

// Gateway drives the gateway's passkey ceremonies over HTTP as its pages'
// script does: it reads the challenge from the page, answers it with an
// Authenticator, and posts the result with the page's own fields and the
// headers a same-origin form post sends.
type Gateway struct {
	// Origin is the gateway's origin, AUTH_PUBLIC_URL, such as
	// https://auth.example.org.
	Origin string
	// Client carries the cookies; it must have a Jar and must not follow
	// redirects (NewClient makes one).
	Client *http.Client
	// UserAgent defaults to PhoneUserAgent.
	UserAgent string
	// RPID, when set, is the relying-party ID SignIn expects: a sign-in page
	// that names another (data-rpid) is refused, so a credential is never
	// used for a host it was not registered with.
	RPID string
}

// NewClient makes a client with a cookie jar that does not follow
// redirects, for Gateway.
func NewClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// SetCookie puts a cookie, given as name=value, into the client's jar for
// the gateway's origin, such as the session cookie of a browser that has
// signed in.
func (g *Gateway) SetCookie(nameValue string) error {
	name, value, ok := strings.Cut(strings.TrimSpace(nameValue), "=")
	if !ok || name == "" {
		return errors.New("softauthn: a cookie is name=value")
	}
	u, err := url.Parse(g.Origin)
	if err != nil {
		return err
	}
	g.Client.Jar.SetCookies(u, []*http.Cookie{{Name: name, Value: value, Path: "/"}})
	return nil
}

// Page is a gateway page as Gateway read it.
type Page struct {
	Status int
	Body   string
	Header http.Header
}

func (g *Gateway) do(ctx context.Context, method, path string, form url.Values) (Page, error) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(g.Origin, "/")+path, body)
	if err != nil {
		return Page{}, err
	}
	ua := g.UserAgent
	if ua == "" {
		ua = PhoneUserAgent
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", strings.TrimRight(g.Origin, "/"))
		req.Header.Set("Sec-Fetch-Mode", "navigate")
	}
	res, err := g.Client.Do(req)
	if err != nil {
		return Page{}, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return Page{}, err
	}
	return Page{Status: res.StatusCode, Body: string(b), Header: res.Header}, nil
}

var (
	reFormTag = regexp.MustCompile(`(?s)<form[^>]*\bid="([^"]+)"[^>]*>.*?</form>`)
	reAttr    = regexp.MustCompile(`\bdata-([a-z]+)="([^"]*)"`)
	reHidden  = regexp.MustCompile(`<input type="hidden" name="([^"]+)"(?: value="([^"]*)")?`)
)

// ceremonyForm is one of a page's passkey forms: its data- attributes and
// its hidden fields.
type ceremonyForm struct {
	data   map[string]string
	fields url.Values
}

func findForm(page, id string) (ceremonyForm, bool) {
	for _, m := range reFormTag.FindAllStringSubmatch(page, -1) {
		if m[1] != id {
			continue
		}
		f := ceremonyForm{data: map[string]string{}, fields: url.Values{}}
		tag, _, _ := strings.Cut(m[0], ">")
		for _, a := range reAttr.FindAllStringSubmatch(tag, -1) {
			f.data[a[1]] = html.UnescapeString(a[2])
		}
		for _, h := range reHidden.FindAllStringSubmatch(m[0], -1) {
			f.fields.Set(h[1], html.UnescapeString(h[2]))
		}
		return f, true
	}
	return ceremonyForm{}, false
}

func (f ceremonyForm) bytes(name string) ([]byte, error) {
	v, ok := f.data[name]
	if !ok || v == "" {
		return nil, fmt.Errorf("softauthn: the page's form has no data-%s", name)
	}
	return base64.RawURLEncoding.DecodeString(v)
}

// Register adds a passkey from the page that offers one: the offer after an
// emailed code on a phone, or Your passkeys. It posts the registration to
// /passkeys/register and returns the gateway's answer, which is 200 when the
// passkey has been added.
func (g *Gateway) Register(ctx context.Context, a *Authenticator, page string) (rpID string, res Page, err error) {
	f, ok := findForm(page, "passkey-register")
	if !ok {
		return "", Page{}, errors.New("softauthn: the page offers no passkey to add; a person must have signed in within 15 minutes, and an administrator may need /passkeys/confirm first")
	}
	challenge, err := f.bytes("challenge")
	if err != nil {
		return "", Page{}, err
	}
	handle, err := f.bytes("userid")
	if err != nil {
		return "", Page{}, err
	}
	rpID = f.data["rpid"]
	reg := a.Register(rpID, strings.TrimRight(g.Origin, "/"), challenge, handle)
	form := f.fields
	for k, v := range reg.Form() {
		form[k] = v
	}
	res, err = g.do(ctx, http.MethodPost, "/passkeys/register", form)
	if err == nil && res.Status != http.StatusOK {
		err = fmt.Errorf("softauthn: the gateway refused the passkey: %d", res.Status)
	}
	return rpID, res, err
}

// RegisterHere opens Your passkeys with the client's session and adds a
// passkey there. A computer adds one with computer set, which asks for the
// page as a computer does ("?add=computer").
func (g *Gateway) RegisterHere(ctx context.Context, a *Authenticator, computer bool) (rpID string, err error) {
	path := "/passkeys"
	if computer {
		path += "?add=computer"
	}
	page, err := g.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return "", err
	}
	if page.Status != http.StatusOK {
		return "", fmt.Errorf("softauthn: Your passkeys answered %d; is the session cookie current?", page.Status)
	}
	rpID, _, err = g.Register(ctx, a, page.Body)
	return rpID, err
}

// SignIn opens the sign-in page for rd (the gateway's default when empty),
// answers its passkey challenge and posts the assertion to /passkey/login.
// It returns the cookies the gateway set on success, the session among them.
func (g *Gateway) SignIn(ctx context.Context, a *Authenticator, rd string) ([]*http.Cookie, error) {
	path := "/login"
	if rd != "" {
		path += "?rd=" + url.QueryEscape(rd)
	}
	page, err := g.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	f, ok := findForm(page.Body, "passkey-login")
	if !ok {
		return nil, fmt.Errorf("softauthn: the sign-in page (%d) offers no passkey; is PASSKEYS_ENABLED set?", page.Status)
	}
	challenge, err := f.bytes("challenge")
	if err != nil {
		return nil, err
	}
	if g.RPID != "" && f.data["rpid"] != g.RPID {
		return nil, fmt.Errorf("softauthn: the sign-in page names the relying party %q, but the credential was registered with %q", f.data["rpid"], g.RPID)
	}
	as := a.SignIn(f.data["rpid"], strings.TrimRight(g.Origin, "/"), challenge)
	form := f.fields
	for k, v := range as.Form() {
		form[k] = v
	}
	res, err := g.do(ctx, http.MethodPost, "/passkey/login", form)
	if err != nil {
		return nil, err
	}
	if res.Status != http.StatusFound {
		return nil, fmt.Errorf("softauthn: the gateway refused the passkey: %d", res.Status)
	}
	return (&http.Response{Header: res.Header}).Cookies(), nil
}
