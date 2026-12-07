package server

// Stateful, model-based testing of sessions and credentials (G81 to G85 in
// docs/security-assumptions.md).
//
// A run is a long random sequence of real actions against a gateway in this
// process: requests made by several people's browsers through the gateway's
// own handler, administrators' actions through the admin pages, the clock
// moving, the role data becoming unreadable and readable again, the gateway
// restarting on the same database, and a backup being taken and restored. The
// test keeps a reference model of what each action should have done, and
// checks the invariants after every action:
//
//   - a session that was ended, revoked, cut off or that has expired is never
//     accepted again, including by a copy of its cookie and after a restart;
//   - an emailed code, a passkey assertion (its challenge), a withdrawn or
//     replaced card's token and an invitation are each used at most once;
//   - a role or list membership that has been removed no longer admits once
//     its window has passed (none for a list, roleCacheTTL for a role changed
//     in the database, outageCeiling while the role data cannot be read);
//   - /verify never admits anyone to an app the model says they lack;
//   - the admin tier is held only after the authenticator step, within
//     adminStepMaxAge;
//   - an action the gateway refuses changes nothing;
//   - the signed assertion always matches the identity headers beside it.
//
// The only exception the model allows is the one restoring a backup makes:
// everything the database holds goes back to the backup, revocations
// included. The model goes back with it, and the run counts what was revived
// (see stateful_restore_test.go, which shows each item on its own).
//
// The seed is logged; STATEFUL_SEED reruns one seed, STATEFUL_SEEDS and
// STATEFUL_ACTIONS set how many runs and how long each is (the defaults keep
// the ordinary test fast). FuzzStatefulSessions drives the same actions from
// the fuzzer's bytes.

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/breakglass"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/email"
	"github.com/uppertoe/vps-scaffold-auth/internal/otp"
	"github.com/uppertoe/vps-scaffold-auth/internal/passkey/passkeytest"
	"github.com/uppertoe/vps-scaffold-auth/internal/proclog/proclogtest"
	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
	"github.com/uppertoe/vps-scaffold-auth/internal/session"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
	"github.com/uppertoe/vps-scaffold-auth/internal/totp"
)

// The settings of the gateway under test.
const (
	sfTTL      = time.Hour
	sfRenew    = 30 * time.Minute
	sfRemember = 24 * time.Hour
	sfMaxAge   = 72 * time.Hour
	sfCardTTL  = 4 * time.Hour
)

// The windows the register states (G61, G72, G82 and the admin step), written
// out rather than read from the gateway's constants, so that a change to a
// constant is a change the model notices.
const (
	sfRoleWindow   = 15 * time.Second // roleCacheTTL
	sfCeiling      = 15 * time.Minute // outageCeiling
	sfStepMaxAge   = 12 * time.Hour   // adminStepMaxAge
	sfFreshness    = 15 * time.Minute // passkeyFreshness
	sfReplayWindow = 90 * time.Second // totpReplayWindow
	sfLockout      = 15 * time.Minute // totpLockoutWindow
)

// The apps: rota is staff's (the domain group), ward is the list's, clinic is
// given to people one by one, apply is open to guests, and theatre is opened
// only by the card.
const sfManifest = "rota\tuser\tUser\trota.{$DOMAIN}\n" +
	"ward\tuser\tUser\tward.{$DOMAIN}\n" +
	"clinic\tuser\tUser\tclinic.{$DOMAIN}\n" +
	"apply\tuser\tUser\tapply.{$DOMAIN}\n" +
	"theatre\tuser\tUser\ttheatre.{$DOMAIN}\n"

var sfApps = []string{"rota", "ward", "clinic", "apply", "theatre"}

const (
	sfList      = "ward-list"
	sfCardLabel = "Theatre trolley"
)

// sfPerson is someone who signs in.
type sfPerson struct {
	email   string
	kind    string // the session kind their sign-in gives
	staff   bool   // at the staff domain, so rota admits them
	admin   bool   // in ADMIN_EMAILS
	rd      string // where their sign-in is headed
	secrets []string
}

// sfBrowser is one browser, with its cookies. A kiosk belongs to nobody and
// only scans the card.
type sfBrowser struct {
	name  string
	who   *sfPerson
	phone bool
	c     *client
	flow  string // the address its code step is for
	csrf  []sfCSRF
}

type sfCSRF struct{ value, session string }

func (b *sfBrowser) hdr(extra map[string]string) map[string]string {
	h := map[string]string{"User-Agent": desktopUA}
	if b.phone {
		h["User-Agent"] = iphoneUA
	}
	for k, v := range extra {
		h[k] = v
	}
	return h
}

func (b *sfBrowser) token() string {
	if ck := b.c.cookies[session.SessionCookie]; ck != nil {
		return ck.Value
	}
	return ""
}

// sfSession is the model's view of one session token.
type sfSession struct {
	token    string
	who      string // the address, or the card's principal
	kind     string
	card     int64
	passkey  int64
	signedIn time.Time
	ttl      time.Duration
	// touched is the last request that carried the token: the session's
	// expiry is no later than touched+ttl. floor is a time the session is
	// live until at least.
	touched, floor time.Time
	step           time.Time
	totp           bool
	dead           bool
	why            string
	born           int
	revived        bool // ended, then brought back by restoring a backup
}

type sfCode struct {
	hash, plain string
	exp         time.Time
	used        bool
	wrong       int
}

type sfPasskey struct {
	id      int64
	email   string
	auth    *passkeytest.Authenticator
	removed bool
}

type sfCard struct {
	id        int64
	token     string
	old       []string
	withdrawn bool
}

// sfGrant is a role or a list membership, and when it last changed.
type sfGrant struct {
	held    bool
	changed time.Time
}

type sfInvite struct {
	id         int64
	email      string
	token      string
	accepted   bool
	acceptedAt time.Time
	withdrawn  bool // withdrawn by a restore (G87)
}

// sfRemoval is a removal the gateway records outside the backups (G87):
// the action that made it, and what it does to a state taken back to a
// backup.
type sfRemoval struct {
	step  int
	apply func(*sfState)
}

// removed notes a removal the gateway records, made by this action.
func (w *sfWorld) removed(apply func(*sfState)) {
	w.removals = append(w.removals, sfRemoval{step: w.step, apply: apply})
}

// sfAssertion is a passkey sign-in as it was sent, kept to be sent again.
type sfAssertion struct {
	jar  map[string]*http.Cookie
	form url.Values
	used int // the action that used it
}

// sfState is everything the model holds that lives in the database, which a
// restore takes back to the backup.
type sfState struct {
	sessions map[string]*sfSession
	codes    map[string]*sfCode
	passkeys map[int64]*sfPasskey
	cards    map[int64]*sfCard
	clinic   map[string]*sfGrant
	ward     map[string]*sfGrant
	totp     map[string]string
	invites  []*sfInvite
	// totpTries are the authenticator attempts counted towards the lockout
	// (ReserveTOTPAttempt), by address.
	totpTries map[string][]time.Time
	// totpStep is each address's last accepted authenticator step, kept
	// beside its secret (totp_secrets.last_step, G6): a code of a step at or
	// below it is refused, after a restart too.
	totpStep map[string]int64
}

func (s *sfState) clone() *sfState {
	c := &sfState{
		sessions: map[string]*sfSession{}, codes: map[string]*sfCode{}, passkeys: map[int64]*sfPasskey{},
		cards: map[int64]*sfCard{}, clinic: map[string]*sfGrant{}, ward: map[string]*sfGrant{},
		totp: map[string]string{}, totpTries: map[string][]time.Time{}, totpStep: map[string]int64{},
	}
	for k, v := range s.sessions {
		x := *v
		c.sessions[k] = &x
	}
	for k, v := range s.codes {
		x := *v
		c.codes[k] = &x
	}
	for k, v := range s.passkeys {
		x := *v
		c.passkeys[k] = &x
	}
	for k, v := range s.cards {
		x := *v
		x.old = slices.Clone(v.old)
		c.cards[k] = &x
	}
	for k, v := range s.clinic {
		x := *v
		c.clinic[k] = &x
	}
	for k, v := range s.ward {
		x := *v
		c.ward[k] = &x
	}
	for k, v := range s.totp {
		c.totp[k] = v
	}
	for k, v := range s.totpStep {
		c.totpStep[k] = v
	}
	for k, v := range s.totpTries {
		c.totpTries[k] = slices.Clone(v)
	}
	for _, v := range s.invites {
		x := *v
		c.invites = append(c.invites, &x)
	}
	return c
}

// sfSource chooses each action: a seeded math/rand, or the fuzzer's bytes.
type sfSource interface {
	intn(n int) int
	exhausted() bool
}

type sfRand struct{ r *rand.Rand }

func (s sfRand) intn(n int) int  { return s.r.Intn(n) }
func (s sfRand) exhausted() bool { return false }

type sfBytes struct {
	b []byte
	i int
}

func (s *sfBytes) intn(n int) int {
	if s.i >= len(s.b) {
		return 0
	}
	v := int(s.b[s.i])
	s.i++
	return v % n
}

func (s *sfBytes) exhausted() bool { return s.i >= len(s.b) }

// sfStore is the gateway's store, with the role data reads made to fail
// during an outage (as readsFailStore does), and every code the gateway
// saves reported to the model, since the code itself only reaches the email.
type sfStore struct {
	store.Store
	failing atomic.Bool
	saved   func(email, hash string, exp time.Time, replace bool)
}

func (f *sfStore) ListRoleAssignments(ctx context.Context, app string) ([]store.RoleAssignment, error) {
	if f.failing.Load() {
		return nil, errUnreachable
	}
	return f.Store.ListRoleAssignments(ctx, app)
}

func (f *sfStore) ListGroupDomains(ctx context.Context) (map[string][]string, error) {
	if f.failing.Load() {
		return nil, errUnreachable
	}
	return f.Store.ListGroupDomains(ctx)
}

func (f *sfStore) ListBreakGlassCodes(ctx context.Context) ([]store.BreakGlassCode, error) {
	if f.failing.Load() {
		return nil, errUnreachable
	}
	return f.Store.ListBreakGlassCodes(ctx)
}

func (f *sfStore) ListInvitations(ctx context.Context) ([]store.Invitation, error) {
	if f.failing.Load() {
		return nil, errUnreachable
	}
	return f.Store.ListInvitations(ctx)
}

func (f *sfStore) ListGroups(ctx context.Context) ([]store.Group, error) {
	if f.failing.Load() {
		return nil, errUnreachable
	}
	return f.Store.ListGroups(ctx)
}

func (f *sfStore) SaveCode(ctx context.Context, email, codeHash string, expiresAt time.Time) error {
	err := f.Store.SaveCode(ctx, email, codeHash, expiresAt)
	if err == nil && f.saved != nil {
		f.saved(email, codeHash, expiresAt, true)
	}
	return err
}

func (f *sfStore) EnsureCode(ctx context.Context, email, codeHash string, expiresAt time.Time) error {
	err := f.Store.EnsureCode(ctx, email, codeHash, expiresAt)
	if err == nil && f.saved != nil {
		f.saved(email, codeHash, expiresAt, false)
	}
	return err
}

// sfMail records every message the gateway sends.
type sfMail struct {
	mu   sync.Mutex
	msgs []email.Message
	read int
}

func (m *sfMail) Send(_ context.Context, msg email.Message) error {
	m.mu.Lock()
	m.msgs = append(m.msgs, msg)
	m.mu.Unlock()
	return nil
}

func (m *sfMail) unread() []email.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := slices.Clone(m.msgs[m.read:])
	m.read = len(m.msgs)
	return out
}

// sfWorld is one run: the gateway, its database, the people and their
// browsers, and the model.
type sfWorld struct {
	t      testing.TB
	src    sfSource
	label  string
	dir    string
	dbPath string
	cfg    *config.Config
	sql    *store.SQLite
	st     *sfStore
	// g is the restore guard (G87), over its own directory, which a
	// restore leaves alone.
	g        *restoreguard.Guard
	guardDir string
	// removals are the removals the gateway records outside the backups,
	// each with the action that made it, so that a restore can make again
	// those made after the backup, as the gateway does.
	removals []sfRemoval
	srv      *Server
	mail     *sfMail
	clock    atomic.Int64
	handler  http.Handler

	people   map[string]*sfPerson
	browsers []*sfBrowser
	kiosks   []*sfBrowser

	m          *sfState
	outage     bool
	outageFrom time.Time
	// totpUsed is the gateway's replay guard as the model sees it: the
	// authenticator codes used, by address and code, with the time. It is
	// kept in memory, so a restart empties it.
	totpUsed   map[string]time.Time
	assertions []*sfAssertion

	snap     *sfState
	snapAt   int
	snapPath string
	restored int

	step    int
	trace   []string
	stats   map[string]int
	revived []string
	broken  string
}

func (w *sfWorld) now() time.Time { return time.Unix(0, w.clock.Load()) }

func (w *sfWorld) advance(d time.Duration) {
	if d < 0 {
		w.t.Fatalf("%s: the run's clock was asked to go back %s", w.label, -d)
	}
	w.clock.Add(int64(d))
}

// fail records the first broken invariant; the run stops at the end of the
// action.
func (w *sfWorld) fail(format string, args ...any) {
	if w.broken == "" {
		w.broken = fmt.Sprintf(format, args...)
	}
}

func (w *sfWorld) note(format string, args ...any) {
	w.trace = append(w.trace, fmt.Sprintf("%4d %s ", w.step, w.now().Format("02 15:04:05"))+fmt.Sprintf(format, args...))
}

func (w *sfWorld) count(what string) { w.stats[what]++ }

func sfConfig(dir string) (*config.Config, error) {
	manifest := filepath.Join(dir, "app-roles.tsv")
	if err := os.WriteFile(manifest, []byte(sfManifest), 0o600); err != nil {
		return nil, err
	}
	seed, _ := hexSeed()
	many := config.RateLimit{Count: 1_000_000, Window: time.Minute}
	return &config.Config{
		PublicURL:                "https://auth.example.com",
		Domain:                   "example.com",
		DefaultRedirect:          "https://rota.example.com/",
		AdminEmails:              []string{"admin@example.com", "ada@example.com"},
		SessionSecret:            []byte("0123456789abcdef0123456789abcdef"),
		DataEncryptionKey:        testDataKey,
		CookieDomain:             ".example.com",
		CookieInsecure:           true,
		SessionTTL:               sfTTL,
		SessionRenew:             sfRenew,
		SessionRememberTTL:       sfRemember,
		SessionMaxAge:            sfMaxAge,
		OTPTTL:                   10 * time.Minute,
		OTPLength:                6,
		OTPMaxAttempts:           5,
		OTPMaxTotalAttempts:      12,
		OTPMaxDailyWrong:         1_000_000,
		OTPMaxDailyWrongSite:     1_000_000,
		OTPResendCooldown:        config.OTPResendCooldown,
		EmailBackend:             "log",
		EmailFrom:                "auth@example.com",
		TOTPEnabled:              true,
		PasskeysEnabled:          true,
		SigningKey:               seed,
		AppRolesFile:             manifest,
		RateLimitPerEmail:        many,
		RateLimitPerIP:           many,
		RateLimitSendsPerIP:      many,
		RateLimitPerEmailCeiling: many,
		RateLimitPerEmailDaily:   many,
		RateLimitWrongCodesPerIP: many,
		RateLimitBreakGlassPerIP: many,
		BreakGlassSessionTTL:     sfCardTTL,
	}, nil
}

func hexSeed() ([]byte, error) {
	out := make([]byte, 32)
	for i := range out {
		v, err := strconv.ParseUint(testSigningSeed[2*i:2*i+2], 16, 8)
		if err != nil {
			return nil, err
		}
		out[i] = byte(v)
	}
	return out, nil
}

// newWorld builds the gateway and its people, with every grant in the
// database before the first action.
func newWorld(t testing.TB, src sfSource, label string) *sfWorld {
	t.Helper()
	proclogtest.Into(t, io.Discard)
	// A directory of its own, outside t.TempDir: a fuzz input's TempDir is
	// named after "seed#0", and the store opens its file as a URI, where "#"
	// would cut the path short.
	dir, err := os.MkdirTemp("", "stateful")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	cfg, err := sfConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	w := &sfWorld{
		t: t, src: src, label: label, dir: dir, dbPath: filepath.Join(dir, "auth.db"), cfg: cfg,
		mail: &sfMail{}, people: map[string]*sfPerson{}, totpUsed: map[string]time.Time{},
		stats: map[string]int{},
		m: &sfState{
			sessions: map[string]*sfSession{}, codes: map[string]*sfCode{}, passkeys: map[int64]*sfPasskey{},
			cards: map[int64]*sfCard{}, clinic: map[string]*sfGrant{}, ward: map[string]*sfGrant{},
			totp: map[string]string{}, totpTries: map[string][]time.Time{}, totpStep: map[string]int64{},
		},
	}
	w.clock.Store(time.Now().Truncate(time.Second).UnixNano())
	w.guardDir = filepath.Join(dir, "guard")
	if err := os.Mkdir(w.guardDir, 0o700); err != nil {
		t.Fatal(err)
	}
	w.handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { w.srv.Handler().ServeHTTP(rw, r) })
	if w.sql, err = store.OpenSQLite(w.dbPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.sql.Close() })
	w.st = w.wrap(w.sql)
	w.start()

	for _, p := range []*sfPerson{
		{email: "amy@example.com", staff: true, rd: "https://rota.example.com/"},
		{email: "admin@example.com", staff: true, admin: true, rd: "https://rota.example.com/"},
		{email: "ada@example.com", staff: true, admin: true, rd: "https://rota.example.com/"},
		{email: "mo@partner.org", kind: session.KindMember, rd: "https://clinic.example.com/"},
		{email: "gus@guest.net", kind: session.KindGuest, rd: "https://apply.example.com/"},
		{email: "ivy@partner.org", kind: session.KindMember, rd: "https://clinic.example.com/"},
	} {
		w.people[p.email] = p
	}
	for _, b := range []struct {
		name, who string
		phone     bool
	}{
		{"amy-phone", "amy@example.com", true}, {"amy-laptop", "amy@example.com", false},
		{"admin-laptop", "admin@example.com", false}, {"admin-phone", "admin@example.com", true},
		{"ada-laptop", "ada@example.com", false},
		{"mo-phone", "mo@partner.org", true}, {"mo-laptop", "mo@partner.org", false},
		{"gus-phone", "gus@guest.net", true}, {"gus-laptop", "gus@guest.net", false},
		{"ivy-phone", "ivy@partner.org", true},
	} {
		w.browsers = append(w.browsers, &sfBrowser{name: b.name, who: w.people[b.who], phone: b.phone, c: newClient(t, w.handler)})
	}
	for i := 1; i <= 2; i++ {
		w.kiosks = append(w.kiosks, &sfBrowser{name: "kiosk-" + strconv.Itoa(i), c: newClient(t, w.handler)})
	}
	w.seed()
	return w
}

func (w *sfWorld) wrap(sq *store.SQLite) *sfStore {
	return &sfStore{Store: sq, saved: w.codeSaved}
}

// start builds a gateway on the store, as a start of the process would, on
// the run's clock.
func (w *sfWorld) start() {
	// The gateway's start (main): the store wrapped by the restore guard,
	// and a restore answered before anything is served.
	w.g = restoreguard.Open(w.guardDir, w.sql, w.now)
	srv, err := New(w.cfg, w.g.Wrap(w.st), w.mail)
	if err != nil {
		w.t.Fatalf("%s: start: %v", w.label, err)
	}
	srv.now = w.now
	srv.guestsReleasedAt = time.Time{}
	// New loads the sessions at the wall clock's time; the run's clock is
	// ahead of it, so they are loaded again at the run's time, as a start at
	// that time would.
	if srv.live, err = loadSessions(context.Background(), w.st, w.now()); err != nil {
		w.t.Fatalf("%s: sessions: %v", w.label, err)
	}
	w.srv = srv
	if err := srv.GuardRestores(context.Background(), w.g); err != nil {
		w.t.Fatalf("%s: restore guard: %v", w.label, err)
	}
}

// seed puts the grants and credentials in the database.
func (w *sfWorld) seed() {
	ctx := context.Background()

	must := func(err error) {
		if err != nil {
			_, file, line, _ := runtime.Caller(1)
			w.t.Fatalf("%s: seed (%s:%d): %v", w.label, filepath.Base(file), line, err)
		}
	}
	now := w.now()
	must(w.sql.CreateGroupOfKind(ctx, "staff", "", store.GroupKindDomain))
	must(w.sql.AddGroupDomain(ctx, "staff", "example.com"))
	must(addRoleAssignment(ctx, w.sql, store.RoleAssignment{App: "rota", Role: "user", Kind: store.AssignDomainGroup, Ref: "staff"}))
	must(w.sql.CreateGroup(ctx, sfList, ""))
	_, err := w.sql.AddGroupMembers(ctx, sfList, []string{"amy@example.com", "mo@partner.org"})
	must(err)
	must(addRoleAssignment(ctx, w.sql, store.RoleAssignment{App: "ward", Role: "user", Kind: store.AssignList, Ref: sfList}))
	for _, e := range []string{"mo@partner.org", "amy@example.com"} {
		must(addRoleAssignment(ctx, w.sql, store.RoleAssignment{App: "clinic", Role: "user", Kind: store.AssignPerson, Ref: e, How: store.AssignedByAdmin, CreatedBy: "admin@example.com", CreatedAt: now}))
		w.m.clinic[e] = &sfGrant{held: true}
	}
	for _, e := range []string{"amy@example.com", "mo@partner.org"} {
		w.m.ward[e] = &sfGrant{held: true}
	}
	must(addRoleAssignment(ctx, w.sql, store.RoleAssignment{App: "apply", Role: "user", Kind: store.AssignGuests}))

	token, err := breakglass.GenerateToken()
	must(err)
	enc, err := w.srv.secrets.Seal(token)
	must(err)
	id, err := w.sql.CreateBreakGlassCode(ctx, store.BreakGlassCode{Label: sfCardLabel, App: "theatre", Role: "user", TokenEnc: enc, TokenHash: otp.Hash(token)})
	must(err)
	w.m.cards[id] = &sfCard{id: id, token: token}

	for _, e := range []string{"admin@example.com", "ada@example.com"} {
		w.enrol(e)
	}

	inv := "invite-" + strconv.FormatInt(now.UnixNano(), 36)
	ids, err := w.sql.CreateInvitations(ctx, []store.Invitation{{
		Email: "ivy@partner.org", App: "clinic", Role: "user", TokenHash: otp.Hash(inv),
		CreatedBy: "admin@example.com", CreatedAt: now, SentAt: now, ExpiresAt: now.Add(30 * 24 * time.Hour),
	}}, nil)
	must(err)
	w.m.invites = append(w.m.invites, &sfInvite{id: ids[0], email: "ivy@partner.org", token: inv})
	w.srv.forgetRoles()
}

// enrol gives an administrator a new authenticator, as the setup at the
// admin door would.
func (w *sfWorld) enrol(addr string) {
	en, err := totp.Enroll("example.com", addr)
	if err != nil {
		w.t.Fatal(err)
	}
	sealed, err := w.srv.secrets.Seal(en.Secret)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := w.sql.SetTOTPSecret(context.Background(), addr, sealed); err != nil {
		w.t.Fatal(err)
	}
	w.m.totp[addr] = en.Secret
	w.m.totpStep[addr] = 0 // SetTOTPSecret starts a new secret from no step
	p := w.people[addr]
	p.secrets = append(p.secrets, en.Secret)
}

// codeSaved is the store telling the model a code was saved: a new one
// replaces whatever the address had; EnsureCode only fills an empty place.
func (w *sfWorld) codeSaved(addr, hash string, exp time.Time, replace bool) {
	cur := w.m.codes[addr]
	if !replace && cur != nil && !cur.used && w.now().Unix() <= cur.exp.Unix() {
		return
	}
	w.m.codes[addr] = &sfCode{hash: hash, exp: exp}
}

// settle waits for every email the gateway has started to send, then reads
// the codes in them.
func (w *sfWorld) settle() {
	srv := w.srv
	for deadline := time.Now().Add(5 * time.Second); len(srv.mailSlots)+len(srv.noticeSlots) > 0; {
		if time.Now().After(deadline) {
			w.fail("emails still being sent after 5 seconds")
			return
		}
		time.Sleep(100 * time.Microsecond)
	}
	for _, msg := range w.mail.unread() {
		if msg.OTPCode == "" {
			continue
		}
		cur := w.m.codes[msg.To]
		if cur == nil || cur.hash != srv.hashCode(msg.OTPCode) {
			// A code emailed that is not the one saved last.
			w.fail("a code was emailed to %s that is not the address's current code", msg.To)
			continue
		}
		cur.plain = msg.OTPCode
	}
}

// --- Requests ---

// do sends a request from b and keeps the model's view of the token it
// carried up to date: any request that carries a session may renew it.
func (w *sfWorld) do(b *sfBrowser, method, path string, form url.Values, extra map[string]string) *httptest.ResponseRecorder {
	before := b.token()
	var rec *httptest.ResponseRecorder
	if method == http.MethodGet {
		rec = b.c.get(path, b.hdr(extra))
	} else {
		rec = b.c.postWith(path, form, b.hdr(extra))
	}
	if s := w.m.sessions[before]; s != nil && !w.definitelyDead(s) {
		s.touched = w.now()
	}
	w.settle()
	return rec
}

func guardHeaders(app string) map[string]string {
	return map[string]string{"X-Auth-App": app, "X-Forwarded-Host": app + ".example.com", "X-Forwarded-Uri": "/", "X-Forwarded-Proto": "https"}
}

var reCSRF = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func csrfIn(body string) string {
	if m := reCSRF.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	return ""
}

func dataAttr(body, name string) []byte {
	m := regexp.MustCompile(`data-` + name + `="([^"]*)"`).FindStringSubmatch(body)
	if m == nil {
		return nil
	}
	b, err := base64.RawURLEncoding.DecodeString(m[1])
	if err != nil {
		return nil
	}
	return b
}

// --- The model's judgements ---

func (w *sfWorld) definitelyDead(s *sfSession) bool {
	now := w.now()
	return s.dead || !now.Before(s.touched.Add(s.ttl)) || now.Sub(s.signedIn) > sfMaxAge
}

// mustLive reports whether the model is sure the gateway still holds the
// session: not ended, well inside its expiry and its maximum age, and kept
// by someone whose access cannot have been withdrawn.
func (w *sfWorld) mustLive(s *sfSession) bool {
	now := w.now()
	if w.definitelyDead(s) || !now.Add(time.Second).Before(s.floor) || now.Sub(s.signedIn) >= sfMaxAge-time.Second {
		return false
	}
	if s.kind == session.KindBreakGlass {
		c := w.m.cards[s.card]
		return c != nil && !c.withdrawn
	}
	// A member's session ends once they hold no role, which the model
	// does not follow to the second.
	return s.kind != session.KindMember
}

// mustDeny reports whether the model says s holds no role in app.
func (w *sfWorld) mustDeny(s *sfSession, app string) bool {
	if s.kind == session.KindBreakGlass {
		return app != "theatre"
	}
	p := w.people[s.who]
	switch app {
	case "theatre":
		return true
	case "rota":
		return p == nil || !p.staff
	case "ward":
		g := w.m.ward[s.who]
		return g == nil || !g.held
	case "clinic":
		g := w.m.clinic[s.who]
		if g == nil {
			return true
		}
		if g.held {
			return false
		}
		since := w.now().Sub(g.changed)
		// A role taken away in the database reaches /verify within
		// sfRoleWindow while the role data can be read, and within
		// sfCeiling of the last good read while it cannot.
		return (since > sfRoleWindow+time.Second && !w.outage) || since > sfCeiling+sfRoleWindow+time.Second
	}
	return false
}

func (w *sfWorld) adminTier(s *sfSession) bool {
	p := w.people[s.who]
	return s != nil && p != nil && p.admin && s.kind == "" && s.totp && !s.step.IsZero() &&
		w.now().Sub(s.step) <= sfStepMaxAge
}

// recent is recentSignIn as the model sees it; ok is false within a second
// of the window's edge, where the model does not judge.
func (w *sfWorld) recent(s *sfSession) (recent, ok bool) {
	now := w.now()
	within := func(at time.Time) (bool, bool) {
		if at.IsZero() {
			return false, true
		}
		d := now.Sub(at)
		if d < 0 {
			return false, true
		}
		if d > sfFreshness-time.Second && d <= sfFreshness+time.Second {
			return false, false
		}
		return d <= sfFreshness, true
	}
	r1, ok1 := within(s.signedIn)
	r2, ok2 := false, true
	if s.kind == "" && s.totp {
		r2, ok2 = within(s.step)
	}
	return r1 || r2, ok1 && ok2
}

// kill ends a session in the model.
func (w *sfWorld) kill(s *sfSession, why string) {
	if s != nil && !s.dead {
		s.dead, s.why = true, why
		w.note("  ended %s's session %s: %s", s.who, s.token[:6], why)
	}
}

func (w *sfWorld) killWhere(why string, match func(*sfSession) bool) {
	for _, s := range w.m.sessions {
		if !s.dead && match(s) {
			w.kill(s, why)
		}
	}
}

// learn takes the token b holds after an action. A new token must be one the
// action may issue, as allow decides from the row the gateway holds for it;
// the browser's previous session is then replaced.
func (w *sfWorld) learn(b *sfBrowser, before string, what string, allow func(x *store.Session, prev *sfSession) error) *sfSession {
	after := b.token()
	if after == "" || after == before {
		return nil
	}
	if w.m.sessions[after] != nil {
		w.fail("%s: %s was given a token it had been given before", what, b.name)
		return nil
	}
	x := w.row(after)
	if x == nil {
		w.fail("%s: %s was given a session cookie that names no session", what, b.name)
		return nil
	}
	prev := w.m.sessions[before]
	if allow == nil {
		w.fail("%s: %s was signed in (%s, %s) by an action that signs nobody in", what, b.name, x.Email, x.Kind)
	} else if err := allow(x, prev); err != nil {
		w.fail("%s: %s: %v", what, b.name, err)
	}
	s := &sfSession{
		token: after, who: x.Email, kind: x.Kind, card: x.Card, passkey: x.Passkey,
		signedIn: x.SignedIn, ttl: x.TTL, touched: w.now(), floor: x.Expires, totp: x.TOTP, born: w.step,
	}
	if x.Step != 0 {
		s.step = time.Unix(x.Step, 0)
	}
	w.m.sessions[after] = s
	w.note("  %s: %s holds %s's session %s (kind %q, passkey %d, card %d)", what, b.name, x.Email, after[:6], x.Kind, x.Passkey, x.Card)
	if prev != nil {
		w.kill(prev, "replaced by a new session in the same browser")
	}
	w.count("issued " + what)
	return s
}

// row is the session row the gateway holds in memory for a token.
func (w *sfWorld) row(token string) *store.Session {
	l := w.srv.live
	l.mu.RLock()
	defer l.mu.RUnlock()
	x := l.byHash[string(session.TokenHash(token))]
	if x == nil {
		return nil
	}
	cp := *x
	return &cp
}

// --- /verify ---

type sfAnswer int

const (
	sfAdmitted sfAnswer = iota
	sfDenied
	sfSignIn
	sfUnavailable
)

// verify asks /verify for app with c's cookies, the session they carry being
// tok, and checks the answer against the model.
func (w *sfWorld) verify(c *client, ua string, tok, app, what string) sfAnswer {
	h := guardHeaders(app)
	h["User-Agent"] = ua
	rec := c.get("/verify", h)
	w.settle()
	loc := rec.Header().Get("Location")
	var ans sfAnswer
	switch {
	case rec.Code == http.StatusOK:
		ans = sfAdmitted
	case rec.Code == http.StatusFound && strings.Contains(loc, "/denied?"):
		ans = sfDenied
	case rec.Code == http.StatusFound && strings.Contains(loc, "/login?"):
		ans = sfSignIn
	case rec.Code == http.StatusServiceUnavailable:
		ans = sfUnavailable
	default:
		w.fail("%s: /verify for %s answered %d to %q", what, app, rec.Code, loc)
		return sfSignIn
	}
	now := w.now()
	s := w.m.sessions[tok]
	if ans == sfUnavailable && !w.outage {
		w.fail("%s: /verify answered 503 while the database could be read", what)
	}
	if s == nil {
		if ans == sfAdmitted || ans == sfDenied {
			w.fail("%s: /verify accepted a cookie that names no session the model knows", what)
		}
		return ans
	}
	dead := w.definitelyDead(s)
	if (ans == sfAdmitted || ans == sfDenied) && dead {
		why := s.why
		if why == "" {
			why = "expired"
		}
		w.fail("%s: /verify accepted %s's session (%s) after it ended: %s", what, s.who, s.token[:8], why)
	}
	if ans == sfSignIn && w.mustLive(s) {
		w.fail("%s: /verify sent %s's live session to sign in", what, s.who)
	}
	if w.outage && !now.Before(w.outageFrom.Add(sfCeiling)) && (ans == sfAdmitted || ans == sfDenied) {
		w.fail("%s: /verify decided from the role data in memory %s after reads began to fail", what, now.Sub(w.outageFrom))
	}
	switch ans {
	case sfAdmitted:
		w.count("verify admitted")
		if w.mustDeny(s, app) {
			w.fail("%s: /verify admitted %s (%s) to %s, which the model says they lack", what, s.who, s.kind, app)
		}
		if got := rec.Header().Get("Remote-User"); got != s.who {
			w.fail("%s: /verify admitted %s's session as %q", what, s.who, got)
		}
		if err := w.checkAssertion(rec, app); err != nil {
			w.fail("%s: the signed assertion: %v", what, err)
		}
	case sfDenied:
		w.count("verify denied")
	}
	if s.revived && (ans == sfAdmitted || ans == sfDenied) {
		w.count("an ended session accepted again after a restore")
	}
	switch ans {
	case sfSignIn:
		if !dead {
			w.kill(s, "ended by the gateway at /verify")
		}
	}
	if ans == sfAdmitted || ans == sfDenied {
		s.touched = now
		if s.kind != session.KindBreakGlass {
			if f := now.Add(s.ttl - sfRenew); f.After(s.floor) {
				s.floor = f
			}
		}
		if x := w.row(tok); x != nil && strings.Contains(","+x.Groups+",", ",admin,") && !w.adminTier(s) {
			w.fail("%s: %s's session holds the admin tier without a fresh admin step", what, s.who)
		}
	} else if ans == sfUnavailable && !dead {
		s.touched = now
	}
	return ans
}

// checkAssertion checks Remote-Assertion as an app would: the signature with
// the published key, and every claim against the header beside it.
func (w *sfWorld) checkAssertion(rec *httptest.ResponseRecorder, app string) error {
	res := rec.Result()
	toks := res.Header.Values("Remote-Assertion")
	if len(toks) != 1 {
		return fmt.Errorf("%d assertions", len(toks))
	}
	parts := strings.Split(toks[0], ".")
	if len(parts) != 3 {
		return fmt.Errorf("%d parts", len(parts))
	}
	pub, _ := base64.RawURLEncoding.DecodeString(testSigningX)
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return fmt.Errorf("the signature does not verify")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	c := map[string]any{}
	if err := json.Unmarshal(raw, &c); err != nil {
		return err
	}
	want := map[string]any{
		"iss": "https://auth.example.com", "aud": app,
		"sub": res.Header.Get("Remote-User"), "roles": res.Header.Get("Remote-Roles"), "reader": res.Header.Get("Remote-Reader"),
		"iat": float64(w.now().Unix()), "exp": float64(w.now().Unix() + 60),
	}
	for k, v := range want {
		if c[k] != v {
			return fmt.Errorf("claim %s = %v, header says %v", k, c[k], v)
		}
	}
	if res.Header.Get("Remote-Email") != res.Header.Get("Remote-User") {
		return fmt.Errorf("Remote-Email %q differs from Remote-User %q", res.Header.Get("Remote-Email"), res.Header.Get("Remote-User"))
	}
	return nil
}

// --- The state an action must not change when it is refused ---

func (w *sfWorld) digest() string {
	ctx := context.Background()
	var b strings.Builder
	rows, err := w.sql.ListSessions(ctx, time.Unix(0, 0))
	if err != nil {
		return "sessions: " + err.Error()
	}
	ids := make([]int64, 0, len(rows))
	for _, x := range rows {
		ids = append(ids, x.ID)
	}
	slices.Sort(ids)
	fmt.Fprintf(&b, "sessions %v\n", ids)
	emails := make([]string, 0, len(w.people))
	for e := range w.people {
		emails = append(emails, e)
	}
	sort.Strings(emails)
	for _, e := range emails {
		pks, _ := w.sql.ListPasskeys(ctx, e)
		groups, _ := w.sql.GroupMembershipsOf(ctx, e)
		sealed, has, _ := w.sql.GetTOTPSecret(ctx, e)
		fmt.Fprintf(&b, "%s passkeys %d groups %v totp %v %s\n", e, len(pks), groups, has, sealed)
	}
	cards, _ := w.sql.ListBreakGlassCodes(ctx)
	for _, c := range cards {
		fmt.Fprintf(&b, "card %d %s %s\n", c.ID, c.Status, c.TokenHash)
	}
	as, _ := w.sql.ListRoleAssignments(ctx, "")
	for _, a := range as {
		fmt.Fprintf(&b, "role %s %s %s %s\n", a.App, a.Role, a.Kind, a.Ref)
	}
	invs, _ := w.sql.ListInvitations(ctx)
	for _, v := range invs {
		fmt.Fprintf(&b, "invite %d %v %v\n", v.ID, v.AcceptedAt.Unix(), v.WithdrawnAt.Unix())
	}
	return b.String()
}

// --- Actions ---

type sfAction struct {
	name   string
	weight int
	run    func(w *sfWorld)
}

func (w *sfWorld) pick(n int) int { return w.src.intn(n) }

func (w *sfWorld) anyBrowser() *sfBrowser { return w.browsers[w.pick(len(w.browsers))] }

func (w *sfWorld) browserOf(match func(*sfBrowser) bool) *sfBrowser {
	var out []*sfBrowser
	for _, b := range w.browsers {
		if match(b) {
			out = append(out, b)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out[w.pick(len(out))]
}

func (w *sfWorld) adminBrowser() *sfBrowser {
	// Mostly an administrator's browser; sometimes anyone's, whose admin
	// action must be refused.
	if w.pick(5) == 0 {
		return w.anyBrowser()
	}
	return w.browserOf(func(b *sfBrowser) bool { return b.who.admin })
}

func (w *sfWorld) anyPerson() *sfPerson {
	emails := make([]string, 0, len(w.people))
	for e := range w.people {
		emails = append(emails, e)
	}
	sort.Strings(emails)
	return w.people[emails[w.pick(len(emails))]]
}

var sfActions = []sfAction{
	{"sign in with a code", 12, (*sfWorld).actSignInWithCode},
	{"an administrator signs in and passes the step", 6, (*sfWorld).actAdminSignIn},
	{"request a code", 6, (*sfWorld).actRequestCode},
	{"enter the code", 6, func(w *sfWorld) { w.actEnterCode(true) }},
	{"enter a wrong code", 3, func(w *sfWorld) { w.actEnterCode(false) }},
	{"send a new code", 3, (*sfWorld).actResend},
	{"enter a used code", 2, (*sfWorld).actUsedCode},
	{"register a passkey", 3, (*sfWorld).actRegisterPasskey},
	{"add a passkey and sign in with it", 4, (*sfWorld).actPasskeyJourney},
	{"a code outlives a second request", 2, (*sfWorld).actCodeOutlivesRequest},
	{"sign in with a passkey", 5, (*sfWorld).actPasskeySignIn},
	{"send a passkey assertion again", 2, (*sfWorld).actReplayAssertion},
	{"verify", 22, (*sfWorld).actVerify},
	{"present a copied cookie", 8, (*sfWorld).actReplayCookie},
	{"sign out", 3, (*sfWorld).actSignOut},
	{"sign out everywhere", 2, (*sfWorld).actSignOutEverywhere},
	{"sign out every other device", 2, (*sfWorld).actEndOthers},
	{"admin step", 6, (*sfWorld).actStepUp},
	{"admin: end a person's sessions", 2, (*sfWorld).actAdminEndPerson},
	{"admin: end everyone's sessions", 1, (*sfWorld).actAdminEndAll},
	{"admin: remove passkeys", 2, (*sfWorld).actAdminRemovePasskeys},
	{"admin: withdraw the card", 1, (*sfWorld).actAdminWithdrawCard},
	{"admin: replace the card", 1, (*sfWorld).actAdminReplaceCard},
	{"admin: remove an authenticator", 1, (*sfWorld).actAdminRemoveTOTP},
	{"admin: replace own authenticator", 1, (*sfWorld).actAdminReplaceTOTP},
	{"admin: replace own authenticator while signed in twice", 1, (*sfWorld).actReplaceTOTPSignedInTwice},
	{"admin: a role taken away, checked across its window", 2, (*sfWorld).actRoleWindow},
	{"a session kept busy past its maximum age", 1, (*sfWorld).actBusyPastMaxAge},
	{"admin: add to the list", 2, func(w *sfWorld) { w.actAdminList(true) }},
	{"admin: remove from the list", 2, func(w *sfWorld) { w.actAdminList(false) }},
	{"admin: post with an old form token", 1, (*sfWorld).actAdminStaleToken},
	{"give or take a role in the database", 3, (*sfWorld).actRoleChange},
	{"set up an authenticator", 1, (*sfWorld).actEnrol},
	{"delete a guest account", 2, (*sfWorld).actDeleteGuest},
	{"scan the card", 4, (*sfWorld).actScanCard},
	{"accept the invitation", 2, (*sfWorld).actAcceptInvite},
	{"clock: a few seconds", 8, func(w *sfWorld) {
		w.actClock([]time.Duration{time.Second, 5 * time.Second, 16 * time.Second, 61 * time.Second})
	}},
	{"clock: minutes", 5, func(w *sfWorld) {
		w.actClock([]time.Duration{4 * time.Minute, 11 * time.Minute, 16 * time.Minute, 31 * time.Minute})
	}},
	{"clock: past a window", 2, func(w *sfWorld) {
		w.actClock([]time.Duration{sfTTL + time.Minute, sfStepMaxAge + time.Minute, sfRemember + time.Minute, sfMaxAge + time.Minute})
	}},
	{"role data reads fail or recover", 2, (*sfWorld).actOutage},
	{"restart", 1, (*sfWorld).actRestart},
	{"take a backup", 1, (*sfWorld).actSnapshot},
	{"restore the backup", 1, (*sfWorld).actRestore},
}

var sfWeightTotal = func() int {
	n := 0
	for _, a := range sfActions {
		n += a.weight
	}
	return n
}()

func (w *sfWorld) next() sfAction {
	n := w.pick(sfWeightTotal)
	for _, a := range sfActions {
		if n < a.weight {
			return a
		}
		n -= a.weight
	}
	return sfActions[0]
}

// run performs up to n actions, checking after each, and fails the test
// with the run's trace at the first broken invariant.
func (w *sfWorld) run(n int) {
	for w.step = 1; w.step <= n && !w.src.exhausted(); w.step++ {
		a := w.next()
		w.count("action " + a.name)
		w.note("%s", a.name)
		a.run(w)
		w.checkAll()
		if w.broken != "" {
			tail := w.trace
			if len(tail) > 60 {
				tail = tail[len(tail)-60:]
			}
			w.t.Fatalf("%s: action %d (%s) broke an invariant: %s\n\nthe last actions:\n%s", w.label, w.step, a.name, w.broken, strings.Join(tail, "\n"))
		}
	}
}

// checkAll checks what must hold after every action: every token the model
// says has ended is refused, by a browser that still holds it and by a copy
// of it, and every browser's current session is answered as the model says.
func (w *sfWorld) checkAll() {
	w.syncInvite()
	// The browsers' own sessions, at one app each.
	for _, b := range append(slices.Clone(w.browsers), w.kiosks...) {
		tok := b.token()
		if tok == "" {
			continue
		}
		app := sfApps[w.pick(len(sfApps))]
		before := b.token()
		w.verify(b.c, b.hdr(nil)["User-Agent"], tok, app, "check "+b.name)
		if b.token() != before && b.token() != "" {
			w.fail("check %s: /verify gave the browser a new token", b.name)
		}
	}
	// A copy of each ended token: none may be accepted.
	for _, s := range w.m.sessions {
		if !s.dead {
			continue
		}
		c := newClient(w.t, w.handler)
		c.cookies[session.SessionCookie] = &http.Cookie{Name: session.SessionCookie, Value: s.token}
		w.verify(c, desktopUA, s.token, sfApps[w.pick(len(sfApps))], "a copy of an ended token")
	}
}

// --- Sign-in with an emailed code ---

func (w *sfWorld) actRequestCode() { w.requestCode(w.anyBrowser()) }

// actSignInWithCode is the whole of an ordinary sign-in: a code requested
// and entered on the same browser.
func (w *sfWorld) actSignInWithCode() {
	b := w.anyBrowser()
	w.requestCode(b)
	if cur := w.m.codes[b.who.email]; b.flow != "" && cur != nil && cur.plain != "" {
		w.enterCode(b, b.flow, cur.plain, cur)
	}
}

// actAdminSignIn is an administrator signing in, if they are not, and
// passing the admin step.
func (w *sfWorld) actAdminSignIn() {
	b := w.browserOf(func(b *sfBrowser) bool { return b.who.admin })
	if s := w.m.sessions[b.token()]; s == nil || w.definitelyDead(s) {
		w.requestCode(b)
		if cur := w.m.codes[b.who.email]; b.flow != "" && cur != nil && cur.plain != "" {
			w.enterCode(b, b.flow, cur.plain, cur)
		}
	}
	w.stepUp(b)
}

func (w *sfWorld) actAdminSignInOn(b *sfBrowser) {
	if s := w.m.sessions[b.token()]; s == nil || w.definitelyDead(s) {
		w.requestCode(b)
		if cur := w.m.codes[b.who.email]; b.flow != "" && cur != nil && cur.plain != "" {
			w.enterCode(b, b.flow, cur.plain, cur)
		}
	}
	w.stepUp(b)
}

func (w *sfWorld) requestCode(b *sfBrowser) {
	form := url.Values{"email": {b.who.email}, "rd": {b.who.rd}}
	if w.pick(3) == 0 {
		form.Set("remember", "1")
	}
	before := b.token()
	rec := w.do(b, http.MethodPost, "/request", form, nil)
	if rec.Code == http.StatusOK {
		b.flow = b.who.email
	}
	w.learn(b, before, "request a code", nil)
}

func (w *sfWorld) actEnterCode(right bool) {
	b := w.browserOf(func(b *sfBrowser) bool { return b.flow != "" })
	if b == nil {
		return
	}
	addr := b.flow
	cur := w.m.codes[addr]
	code := fmt.Sprintf("%06d", w.pick(1_000_000))
	if right {
		if cur == nil || cur.plain == "" {
			w.count("skip: no code known")
			return
		}
		code = cur.plain
	} else if cur != nil && code == cur.plain {
		code = fmt.Sprintf("%06d", (w.pick(999_999)+1+atoiOr(cur.plain))%1_000_000)
	}
	w.enterCode(b, addr, code, cur)
}

// kindFits reports whether a person's session may be of kind: staff sign in
// as staff, and anyone else as a member (holding a role) or a guest.
func (w *sfWorld) kindFits(addr, kind string) bool {
	if w.people[addr].staff {
		return kind == ""
	}
	return kind == session.KindMember || kind == session.KindGuest
}

func atoiOr(s string) int { n, _ := strconv.Atoi(s); return n }

// enterCode posts code at b's code step for addr, cur being the model's view
// of the address's code before the post.
func (w *sfWorld) enterCode(b *sfBrowser, addr, code string, cur *sfCode) {
	var was sfCode
	if cur != nil {
		was = *cur
	}
	now := w.now()
	before := b.token()
	w.do(b, http.MethodPost, "/verify-code", url.Values{"code": {code}, "rd": {b.who.rd}}, nil)
	usable := cur != nil && !was.used && was.plain == code && now.Unix() <= was.exp.Unix() &&
		was.wrong < w.cfg.OTPMaxAttempts && was.wrong < w.cfg.OTPMaxTotalAttempts
	s := w.learn(b, before, "a code", func(x *store.Session, _ *sfSession) error {
		switch {
		case !usable && cur != nil && was.used && was.plain == code:
			return fmt.Errorf("the code for %s was accepted a second time", addr)
		case !usable && cur != nil && was.plain == code && now.Unix() > was.exp.Unix():
			return fmt.Errorf("the code for %s was accepted after it expired", addr)
		case !usable:
			return fmt.Errorf("a code for %s was accepted that the model holds no use for (current %v)", addr, cur != nil)
		case x.Email != addr:
			return fmt.Errorf("a code for %s signed in %s", addr, x.Email)
		case x.Passkey != 0 || x.Card != 0:
			return fmt.Errorf("a code sign-in carries a passkey or a card")
		case !w.kindFits(addr, x.Kind):
			return fmt.Errorf("%s signed in as kind %q", addr, x.Kind)
		}
		return nil
	})
	if cur == nil {
		return
	}
	// The database says whether the code is still there: used, burned and
	// expired codes are deleted.
	if has, err := w.sql.HasRecentCode(context.Background(), addr, time.Unix(1, 0)); err == nil && !has {
		cur.used = true
	}
	if s != nil {
		cur.used = true
		b.flow = ""
	} else if code != was.plain {
		cur.wrong++
	}
}

func (w *sfWorld) actResend() {
	b := w.browserOf(func(b *sfBrowser) bool { return b.flow != "" })
	if b == nil {
		return
	}
	before := b.token()
	w.do(b, http.MethodPost, "/resend-code", url.Values{}, nil)
	w.learn(b, before, "send a new code", nil)
}

// actUsedCode enters, on another browser, a code that has already signed
// someone in.
func (w *sfWorld) actUsedCode() {
	var addrs []string
	for a, c := range w.m.codes {
		if c.used && c.plain != "" {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		return
	}
	sort.Strings(addrs)
	addr := addrs[w.pick(len(addrs))]
	b := w.browserOf(func(b *sfBrowser) bool { return b.who.email == addr })
	before := b.token()
	rec := w.do(b, http.MethodPost, "/request", url.Values{"email": {addr}, "rd": {b.who.rd}}, nil)
	if rec.Code != http.StatusOK {
		w.learn(b, before, "request a code", nil)
		return
	}
	b.flow = addr
	cur := w.m.codes[addr]
	if !cur.used {
		// The request saved a new code; the old one is gone all the same.
		old := &sfCode{used: true}
		w.enterCode(b, addr, w.lastPlain(addr), old)
		return
	}
	w.enterCode(b, addr, cur.plain, cur)
}

// lastPlain is the most recent code emailed to addr before its current one.
func (w *sfWorld) lastPlain(addr string) string {
	w.mail.mu.Lock()
	defer w.mail.mu.Unlock()
	cur := w.m.codes[addr]
	for i := len(w.mail.msgs) - 1; i >= 0; i-- {
		m := w.mail.msgs[i]
		if m.To == addr && m.OTPCode != "" && (cur == nil || m.OTPCode != cur.plain) {
			return m.OTPCode
		}
	}
	return "000000"
}

// --- Passkeys ---

func (w *sfWorld) actRegisterPasskey() {
	if b := w.browserOf(func(b *sfBrowser) bool { return b.phone && b.token() != "" }); b != nil {
		w.registerOn(b)
	}
}

func (w *sfWorld) registerOn(b *sfBrowser) {
	before := b.token()
	page := w.do(b, http.MethodGet, "/passkeys", nil, nil).Body.String()
	challenge, userID := dataAttr(page, "challenge"), dataAttr(page, "userid")
	if challenge == nil || userID == nil {
		w.learn(b, before, "the passkeys page", nil)
		return
	}
	ctx := context.Background()
	had, _ := w.sql.ListPasskeys(ctx, b.who.email)
	a := passkeytest.New()
	reg := a.Register(pkRPID, pkOrigin, challenge, userID)
	rec := w.do(b, http.MethodPost, "/passkeys/register", url.Values{
		"id": {enc(reg.CredentialID)}, "clientDataJSON": {enc(reg.ClientDataJSON)}, "authenticatorData": {enc(reg.AuthenticatorData)},
		"publicKey": {enc(reg.PublicKey)}, "publicKeyAlg": {strconv.Itoa(reg.PublicKeyAlg)},
	}, nil)
	w.learn(b, before, "register a passkey", nil)
	have, _ := w.sql.ListPasskeys(ctx, b.who.email)
	for _, p := range have {
		if !slices.ContainsFunc(had, func(q store.Passkey) bool { return q.ID == p.ID }) {
			s := w.m.sessions[before]
			if s == nil || w.definitelyDead(s) {
				w.fail("a passkey was added for %s by a browser with no live session", b.who.email)
			}
			w.m.passkeys[p.ID] = &sfPasskey{id: p.ID, email: b.who.email, auth: a}
			w.count("passkey registered")
		}
	}
	_ = rec
}

// actPasskeyJourney is a person on a phone signing in with a code if they
// are not signed in, adding a passkey, and signing in with it.
func (w *sfWorld) actPasskeyJourney() {
	b := w.browserOf(func(b *sfBrowser) bool { return b.phone })
	if s := w.m.sessions[b.token()]; s == nil || w.definitelyDead(s) {
		w.requestCode(b)
		if cur := w.m.codes[b.who.email]; b.flow != "" && cur != nil && cur.plain != "" {
			w.enterCode(b, b.flow, cur.plain, cur)
		}
	}
	w.registerOn(b)
	w.passkeySignIn(b)
}

// actCodeOutlivesRequest is a code asked for again within the cooldown on a
// second browser, so that browser's code step outlasts the code, then
// entered there once the code has expired: it must be refused.
func (w *sfWorld) actCodeOutlivesRequest() {
	p := w.anyPerson()
	var bs []*sfBrowser
	for _, b := range w.browsers {
		if b.who == p {
			bs = append(bs, b)
		}
	}
	first, second := bs[0], bs[len(bs)-1]
	w.requestCode(first)
	w.advance(30 * time.Second)
	w.requestCode(second)
	cur := w.m.codes[p.email]
	if second.flow == "" || cur == nil || cur.plain == "" || !cur.exp.After(w.now()) {
		return
	}
	w.advance(cur.exp.Sub(w.now()) + 5*time.Second)
	w.note("clock to 5s past the code's expiry")
	w.enterCode(second, p.email, cur.plain, cur)
}

func (w *sfWorld) actPasskeySignIn() {
	w.passkeySignIn(w.browserOf(func(b *sfBrowser) bool { return b.phone }))
}

func (w *sfWorld) passkeySignIn(b *sfBrowser) {
	var mine []*sfPasskey
	for _, p := range w.m.passkeys {
		if p.email == b.who.email {
			mine = append(mine, p)
		}
	}
	if len(mine) == 0 {
		return
	}
	sort.Slice(mine, func(i, j int) bool { return mine[i].id < mine[j].id })
	p := mine[w.pick(len(mine))]
	before := b.token()
	page := w.do(b, http.MethodGet, "/login?rd="+url.QueryEscape(b.who.rd), nil, nil).Body.String()
	challenge := dataAttr(page, "challenge")
	if challenge == nil {
		w.learn(b, before, "the sign-in page", nil)
		return
	}
	as := p.auth.SignIn(pkRPID, pkOrigin, challenge)
	form := url.Values{
		"id": {enc(as.CredentialID)}, "clientDataJSON": {enc(as.ClientDataJSON)}, "authenticatorData": {enc(as.AuthenticatorData)},
		"signature": {enc(as.Signature)}, "userHandle": {enc(as.UserHandle)}, "rd": {b.who.rd},
	}
	jar := map[string]*http.Cookie{}
	for k, v := range b.c.cookies {
		cp := *v
		jar[k] = &cp
	}
	removed := p.removed
	w.do(b, http.MethodPost, "/passkey/login", form, nil)
	s := w.learn(b, before, "a passkey", func(x *store.Session, _ *sfSession) error {
		switch {
		case removed:
			return fmt.Errorf("a removed passkey of %s signed in", p.email)
		case x.Email != p.email || x.Passkey != p.id:
			return fmt.Errorf("passkey %d of %s signed in %s with passkey %d", p.id, p.email, x.Email, x.Passkey)
		}
		return nil
	})
	if s != nil {
		w.assertions = append(w.assertions, &sfAssertion{jar: jar, form: form, used: w.step})
	}
}

// actReplayAssertion sends a passkey sign-in that has already signed someone
// in again: from the browser as it was when it was sent, and from a browser
// that has just been given a new challenge.
func (w *sfWorld) actReplayAssertion() {
	if len(w.assertions) == 0 {
		return
	}
	a := w.assertions[w.pick(len(w.assertions))]
	c := newClient(w.t, w.handler)
	for k, v := range a.jar {
		cp := *v
		c.cookies[k] = &cp
	}
	if w.pick(2) == 0 {
		c.get("/login", map[string]string{"User-Agent": iphoneUA})
	}
	before := ""
	if ck := c.cookies[session.SessionCookie]; ck != nil {
		before = ck.Value
	}
	c.postWith("/passkey/login", a.form, map[string]string{"User-Agent": iphoneUA})
	w.settle()
	b := &sfBrowser{name: "a replayed assertion", c: c, phone: true}
	revivable := w.snap != nil && a.used > w.snapAt && w.restored > 0
	var allow func(*store.Session, *sfSession) error
	if revivable {
		allow = func(*store.Session, *sfSession) error {
			w.revive("a passkey assertion used after the backup was accepted again")
			return nil
		}
	}
	w.learn(b, before, "a replayed assertion", allow)
}

// --- Verify and copied cookies ---

func (w *sfWorld) actVerify() {
	b := append(slices.Clone(w.browsers), w.kiosks...)[w.pick(len(w.browsers)+len(w.kiosks))]
	tok := b.token()
	if tok == "" {
		return
	}
	w.verify(b.c, b.hdr(nil)["User-Agent"], tok, sfApps[w.pick(len(sfApps))], "verify "+b.name)
}

func (w *sfWorld) actReplayCookie() {
	toks := make([]string, 0, len(w.m.sessions))
	for t := range w.m.sessions {
		toks = append(toks, t)
	}
	if len(toks) == 0 {
		return
	}
	sort.Strings(toks)
	tok := toks[w.pick(len(toks))]
	c := newClient(w.t, w.handler)
	c.cookies[session.SessionCookie] = &http.Cookie{Name: session.SessionCookie, Value: tok}
	w.verify(c, desktopUA, tok, sfApps[w.pick(len(sfApps))], "a copied cookie")
}

// --- Signing out ---

func (w *sfWorld) actSignOut() {
	b := append(slices.Clone(w.browsers), w.kiosks...)[w.pick(len(w.browsers)+len(w.kiosks))]
	tok := b.token()
	if tok == "" {
		return
	}
	w.do(b, http.MethodPost, "/logout", url.Values{}, nil)
	if s := w.m.sessions[tok]; s != nil {
		w.kill(s, "signed out")
	}
	if b.token() != "" {
		w.fail("signing out left %s a session cookie", b.name)
	}
}

func (w *sfWorld) actSignOutEverywhere() {
	b := w.browserOf(func(b *sfBrowser) bool { return b.token() != "" })
	if b == nil {
		return
	}
	tok := b.token()
	s := w.m.sessions[tok]
	if s == nil {
		return
	}
	fresh, sure := w.recent(s)
	if !sure {
		return
	}
	live := !w.definitelyDead(s)
	w.do(b, http.MethodPost, "/logout", url.Values{"everywhere": {"1"}}, nil)
	w.kill(s, "signed out")
	if live && fresh && s.kind != session.KindBreakGlass {
		who := s.who
		w.killWhere("signed out everywhere", func(x *sfSession) bool { return x.who == who && x.kind != session.KindBreakGlass })
	}
	if b.token() != "" {
		w.fail("signing out everywhere left %s a session cookie", b.name)
	}
}

func (w *sfWorld) actEndOthers() {
	b := w.browserOf(func(b *sfBrowser) bool { return b.token() != "" })
	if b == nil {
		return
	}
	tok := b.token()
	page := w.do(b, http.MethodGet, "/sessions", nil, nil)
	csrf := csrfIn(page.Body.String())
	s := w.m.sessions[tok]
	if s == nil || csrf == "" || b.token() != tok {
		w.learn(b, tok, "the sessions page", nil)
		return
	}
	fresh, sure := w.recent(s)
	if !sure {
		return
	}
	digest := w.digest()
	w.do(b, http.MethodPost, "/sessions/end-others", url.Values{"csrf": {csrf}}, nil)
	got := w.learn(b, tok, "sign out every other device", func(x *store.Session, prev *sfSession) error {
		if !fresh {
			return fmt.Errorf("a stale session signed out every other device")
		}
		if x.Email != s.who || !x.SignedIn.Equal(s.signedIn) {
			return fmt.Errorf("the new token is %s's, signed in %v, not %s's of %v", x.Email, x.SignedIn, s.who, s.signedIn)
		}
		return nil
	})
	if got == nil {
		if fresh && !w.definitelyDead(s) {
			w.fail("a fresh session did not sign out every other device")
		}
		if d := w.digest(); d != digest {
			w.fail("a refused sign-out of every other device changed the database:\n%s", diffLines(digest, d))
		}
		return
	}
	who := s.who
	w.killWhere("signed out by another device", func(x *sfSession) bool {
		return x != got && x.who == who && x.kind != session.KindBreakGlass
	})
}

// --- The admin step ---

func (w *sfWorld) actStepUp() {
	b := w.browserOf(func(b *sfBrowser) bool { return b.who.admin || w.pick(4) == 0 })
	if b != nil {
		w.stepUp(b)
	}
}

// pickCode is the first authenticator code for secret, in step order, among
// the three a code can be accepted at now, that the gateway has not used:
// not in its memory guard and, for the stored secret, of a step beyond the
// last one accepted. code is empty when there is none.
func (w *sfWorld) pickCode(addr, secret string, stored bool) (code string, step int64) {
	for _, off := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		at := time.Now().Add(off)
		c, err := totp.GenerateCode(secret, at)
		if err != nil {
			w.t.Fatal(err)
		}
		st := at.Unix() / 30
		if stored && st <= w.m.totpStep[addr] {
			continue
		}
		if used, ok := w.totpUsed[addr+"|"+c]; ok && w.now().Sub(used) <= sfReplayWindow {
			continue
		}
		return c, st
	}
	return "", 0
}

func (w *sfWorld) stepUp(b *sfBrowser) {
	tok := b.token()
	page := w.do(b, http.MethodGet, "/totp?rd="+url.QueryEscape("https://auth.example.com/admin/"), nil, nil)
	csrf := csrfIn(page.Body.String())
	if csrf == "" || b.token() != tok {
		w.count(fmt.Sprintf("skip: admin door answered %d", page.Code))
		w.learn(b, tok, "the admin door", nil)
		return
	}
	s := w.m.sessions[tok]
	secrets := b.who.secrets
	if len(secrets) == 0 {
		return
	}
	secret := secrets[len(secrets)-1]
	if w.pick(4) == 0 {
		secret = secrets[w.pick(len(secrets))]
	}
	code, step := w.pickCode(b.who.email, secret, true)
	if code == "" {
		return
	}
	now := w.now()
	addr := b.who.email
	tries := w.m.totpTries[addr][:0:0]
	for _, at := range w.m.totpTries[addr] {
		if now.Sub(at) < sfLockout {
			tries = append(tries, at)
		}
	}
	right := secret == w.m.totp[addr] && b.who.admin
	at, reused := w.totpUsed[addr+"|"+code]
	reused = reused && now.Sub(at) <= sfReplayWindow
	behind := step <= w.m.totpStep[addr]
	w.do(b, http.MethodPost, "/totp", url.Values{"code": {code}, "rd": {"https://auth.example.com/admin/"}, "csrf": {csrf}}, nil)
	got := w.learn(b, tok, "the admin step", func(x *store.Session, _ *sfSession) error {
		switch {
		case s == nil || w.definitelyDead(s):
			return fmt.Errorf("the admin step started a session from one that had ended")
		case !right:
			return fmt.Errorf("the admin step was passed by %s with an authenticator that is not theirs now", addr)
		case reused:
			return fmt.Errorf("an authenticator code of %s was used twice within %s", addr, sfReplayWindow)
		case behind:
			return fmt.Errorf("an authenticator code of %s at step %d passed, at or below the last step accepted, %d", addr, step, w.m.totpStep[addr])
		case len(tries) >= w.cfg.OTPMaxAttempts:
			return fmt.Errorf("the admin step was passed by %s while locked out", addr)
		case x.Email != addr || !x.TOTP || x.Step != now.Unix() || !x.SignedIn.Equal(s.signedIn):
			return fmt.Errorf("the admin step gave %s a session of %s, step %d", addr, x.Email, x.Step)
		}
		return nil
	})
	if s != nil && !w.definitelyDead(s) && b.who.admin {
		tries = append(tries, now)
	}
	if got != nil {
		w.totpUsed[addr+"|"+code] = now
		w.m.totpStep[addr] = step
		w.count("admin step passed")
		tries = nil
	}
	w.m.totpTries[addr] = tries
}

// --- Administrators' actions ---

// adminPost is one administrator's action: the form token from page, then
// the post. ok reports whether the gateway did it. When it did, the browser
// must have held the admin tier; when it did not, nothing may have changed.
// The browser's session may be given a new token (everyone signed out, a
// new authenticator); rotate says whether that may happen.
func (w *sfWorld) adminPost(b *sfBrowser, page, path string, form url.Values, rotate bool) (ok bool, actor *sfSession, got *sfSession) {
	tok := b.token()
	actor = w.m.sessions[tok]
	tier := actor != nil && !w.definitelyDead(actor) && w.adminTier(actor)
	rec := w.do(b, http.MethodGet, page, nil, nil)
	if rec.Code == http.StatusOK && !tier {
		who := "nobody"
		if actor != nil {
			who = actor.who
		}
		w.fail("an admin page answered 200 to %s's browser %s without the admin tier", who, b.name)
	}
	if b.token() != tok {
		// requireAdmin may renew the session, never replace it.
		w.learn(b, tok, "an admin page", nil)
		return false, actor, nil
	}
	csrf := csrfIn(rec.Body.String())
	fresh := csrf != ""
	if fresh {
		b.csrf = append(b.csrf, sfCSRF{value: csrf, session: tok})
	} else if len(b.csrf) > 0 {
		csrf = b.csrf[w.pick(len(b.csrf))].value
	}
	form.Set("csrf", csrf)
	digest := w.digest()
	res := w.do(b, http.MethodPost, path, form, nil)
	loc := res.Header().Get("Location")
	ok = (res.Code == http.StatusFound || res.Code == http.StatusSeeOther) &&
		!strings.Contains(loc, "/login") && !strings.Contains(loc, "/totp?") && !strings.Contains(loc, "/denied")
	if ok && !tier {
		w.fail("%s was done by %s without the admin tier", path, b.name)
	}
	if rotate {
		got = w.learn(b, tok, path, func(x *store.Session, prev *sfSession) error {
			if !ok || prev == nil || x.Email != prev.who || !x.SignedIn.Equal(prev.signedIn) {
				return fmt.Errorf("%s gave a token that does not carry on the administrator's session", path)
			}
			return nil
		})
	} else {
		w.learn(b, tok, path, nil)
	}
	if !ok {
		if d := w.digest(); d != digest {
			w.fail("%s was refused (%d to %q) but changed the database:\n%s", path, res.Code, loc, diffLines(digest, d))
		}
		if tier && fresh && !w.outage {
			w.fail("%s was refused (%d to %q) for an administrator holding the tier", path, res.Code, loc)
		}
		return false, actor, nil
	}
	w.count("admin did " + path)
	return true, actor, got
}

func (w *sfWorld) actAdminEndPerson() {
	b := w.adminBrowser()
	target := w.anyPerson().email
	if ok, _, _ := w.adminPost(b, "/admin/access?email="+url.QueryEscape(target), "/admin/sessions/end", url.Values{"email": {target}}, false); ok {
		w.killWhere("ended by an administrator", func(x *sfSession) bool { return x.who == target && x.kind != session.KindBreakGlass })
	}
}

func (w *sfWorld) actAdminEndAll() {
	b := w.adminBrowser()
	ok, actor, got := w.adminPost(b, "/admin/sessions?confirm=everyone", "/admin/sessions/end-all", url.Values{}, true)
	if !ok {
		return
	}
	w.killWhere("everyone signed out by an administrator", func(x *sfSession) bool { return x != got && x != actor })
	if got == nil {
		w.fail("signing everyone out did not give the administrator's session a new token")
	}
}

func (w *sfWorld) actAdminRemovePasskeys() {
	b := w.adminBrowser()
	target := w.anyPerson().email
	var withPasskeys []string
	for _, x := range w.m.sessions {
		if x.passkey != 0 && !w.definitelyDead(x) && !slices.Contains(withPasskeys, x.who) {
			withPasskeys = append(withPasskeys, x.who)
		}
	}
	sort.Strings(withPasskeys)
	if len(withPasskeys) > 0 && w.pick(3) > 0 {
		target = withPasskeys[w.pick(len(withPasskeys))]
	}
	if ok, _, _ := w.adminPost(b, "/admin/access?email="+url.QueryEscape(target), "/admin/passkeys/remove", url.Values{"email": {target}}, false); ok {
		w.killWhere("passkeys removed", func(x *sfSession) bool { return x.who == target && x.passkey != 0 })
		for _, p := range w.m.passkeys {
			if p.email == target {
				p.removed = true
				id := p.id
				w.removed(func(b *sfState) {
					if q := b.passkeys[id]; q != nil {
						q.removed = true
					}
				})
			}
		}
	}
}

func (w *sfWorld) theCard() *sfCard {
	for _, c := range w.m.cards {
		return c
	}
	return nil
}

func (w *sfWorld) actAdminWithdrawCard() {
	c := w.theCard()
	b := w.adminBrowser()
	path := "/admin/break/" + strconv.FormatInt(c.id, 10)
	if ok, _, _ := w.adminPost(b, path, path+"/revoke", url.Values{}, false); ok {
		w.killWhere("card withdrawn", func(x *sfSession) bool { return x.card == c.id && x.kind == session.KindBreakGlass })
		c.withdrawn = true
		// The replay withdraws the card that holds this token.
		id, tok := c.id, c.token
		w.removed(func(b *sfState) {
			if b.cards[id].token == tok {
				b.cards[id].withdrawn = true
			}
		})
	}
}

func (w *sfWorld) actAdminReplaceCard() {
	c := w.theCard()
	b := w.adminBrowser()
	path := "/admin/break/" + strconv.FormatInt(c.id, 10)
	if ok, _, _ := w.adminPost(b, path, path+"/remint", url.Values{}, false); !ok {
		return
	}
	row, found, err := w.sql.GetBreakGlassCode(context.Background(), c.id)
	if err != nil || !found {
		w.fail("the card is gone after it was replaced: %v", err)
		return
	}
	if row.TokenHash == otp.Hash(c.token) {
		// A withdrawn card is not replaced.
		if !c.withdrawn {
			w.fail("replacing an active card kept its token")
		}
		return
	}
	token, err := w.srv.secrets.Open(row.TokenEnc)
	if err != nil {
		w.fail("the replaced card's token cannot be opened: %v", err)
		return
	}
	w.killWhere("card replaced", func(x *sfSession) bool { return x.card == c.id && x.kind == session.KindBreakGlass })
	// Restored to before this, the card holds the replaced token and the
	// new one is lost, so the replay withdraws it.
	id, tok := c.id, c.token
	w.removed(func(b *sfState) {
		if b.cards[id].token == tok {
			b.cards[id].withdrawn = true
		}
	})
	c.old = append(c.old, c.token)
	c.token = token
}

func (w *sfWorld) actAdminRemoveTOTP() {
	b := w.adminBrowser()
	target := []string{"admin@example.com", "ada@example.com"}[w.pick(2)]
	if ok, _, _ := w.adminPost(b, "/admin/totp", "/admin/totp/remove", url.Values{"email": {target}}, false); ok {
		w.killWhere("authenticator removed", func(x *sfSession) bool { return x.who == target && x.kind != session.KindBreakGlass })
		old := w.m.totp[target]
		w.m.totp[target] = ""
		delete(w.m.totpStep, target)
		if old != "" {
			// Only the secret removed, never a newer one.
			w.removed(func(b *sfState) {
				if b.totp[target] == old {
					b.totp[target] = ""
				}
			})
		}
	}
}

// actAdminReplaceTOTP replaces the acting administrator's own authenticator:
// the current code, then the new key's first code.
func (w *sfWorld) actAdminReplaceTOTP() {
	b := w.adminBrowser()
	if w.pick(3) > 0 {
		// Mostly an administrator with a second session that passed the
		// step, which the new authenticator must end.
		for _, c := range w.browsers {
			o := w.browserOf(func(o *sfBrowser) bool { return o != c && o.who == c.who })
			s, t := w.m.sessions[c.token()], (*sfSession)(nil)
			if o != nil {
				t = w.m.sessions[o.token()]
			}
			if c.who.admin && s != nil && t != nil && w.adminTier(s) && t.totp && !w.definitelyDead(s) && !w.definitelyDead(t) {
				b = c
				break
			}
		}
	}
	w.replaceTOTPOn(b)
}

func (w *sfWorld) replaceTOTPOn(b *sfBrowser) {
	addr := b.who.email
	cur := w.m.totp[addr]
	if cur == "" || !b.who.admin {
		return
	}
	code, step := w.pickCode(addr, cur, true)
	if code == "" {
		return
	}
	ok, actor, _ := w.adminPost(b, "/admin/totp", "/admin/totp/own", url.Values{"code": {code}}, false)
	if !ok {
		return
	}
	w.totpUsed[addr+"|"+code] = w.now()
	w.m.totpStep[addr] = step
	tok := b.token()
	page := w.do(b, http.MethodGet, "/admin/totp", nil, nil).Body.String()
	m := reSetupKey.FindStringSubmatch(page)
	csrf := csrfIn(page)
	if m == nil || csrf == "" {
		w.fail("no new key on the authenticator page after the current code was accepted")
		return
	}
	secret := strings.ReplaceAll(m[1], " ", "")
	next, nextStep := w.pickCode(addr, secret, false)
	if next == "" {
		return
	}
	digest := w.digest()
	res := w.do(b, http.MethodPost, "/admin/totp/own/confirm", url.Values{"csrf": {csrf}, "code": {next}}, nil)
	got := w.learn(b, tok, "a new authenticator", func(x *store.Session, prev *sfSession) error {
		if prev == nil || x.Email != addr || !x.TOTP || x.Step != w.now().Unix() {
			return fmt.Errorf("the new authenticator gave a session that is not the administrator's own with a new step")
		}
		return nil
	})
	if got == nil {
		if d := w.digest(); d != digest && res.Code != http.StatusFound {
			w.fail("a refused new authenticator changed the database:\n%s", diffLines(digest, d))
		}
		return
	}
	w.totpUsed[addr+"|"+next] = w.now()
	// The new secret is saved with its confirming code's step.
	w.m.totpStep[addr] = nextStep
	w.killWhere("authenticator replaced", func(x *sfSession) bool {
		if x != got && x != actor && x.who == addr && x.kind == "" && x.totp {
			w.count("authenticator replaced: another stepped session ended")
			return true
		}
		return false
	})
	old := w.m.totp[addr]
	w.m.totp[addr] = secret
	w.people[addr].secrets = append(w.people[addr].secrets, secret)
	if old != "" {
		w.removed(func(b *sfState) {
			if b.totp[addr] == old {
				b.totp[addr] = ""
			}
		})
	}
	w.count("authenticator replaced")
}

// actReplaceTOTPSignedInTwice is an administrator who has passed the step on
// both their browsers replacing the authenticator from one: the other
// session must end.
func (w *sfWorld) actReplaceTOTPSignedInTwice() {
	laptop, phone := w.browsers[2], w.browsers[3] // admin-laptop, admin-phone
	for _, b := range []*sfBrowser{phone, laptop} {
		if s := w.m.sessions[b.token()]; s == nil || !w.adminTier(s) || w.definitelyDead(s) {
			w.actAdminSignInOn(b)
		}
		w.advance(2 * time.Minute)
	}
	s := w.m.sessions[laptop.token()]
	if s == nil || !w.adminTier(s) {
		return
	}
	w.replaceTOTPOn(laptop)
}

// actRoleWindow takes clinic's role from someone signed in, in the
// database, and asks /verify again just inside and just past sfRoleWindow.
func (w *sfWorld) actRoleWindow() {
	if w.outage {
		return
	}
	b := w.browserOf(func(b *sfBrowser) bool {
		s := w.m.sessions[b.token()]
		g := w.m.clinic[b.who.email]
		return s != nil && !w.definitelyDead(s) && g != nil && g.held
	})
	if b == nil {
		return
	}
	g := w.m.clinic[b.who.email]
	w.verify(b.c, b.hdr(nil)["User-Agent"], b.token(), "clinic", "before the role is taken")
	if err := removeRoleAssignment(context.Background(), w.sql, "clinic", "user", store.AssignPerson, b.who.email); err != nil {
		w.fail("taking clinic's role from %s: %v", b.who.email, err)
		return
	}
	g.held, g.changed = false, w.now()
	w.note("clinic role for %s held=false", b.who.email)
	w.advance(sfRoleWindow - 5*time.Second)
	w.verify(b.c, b.hdr(nil)["User-Agent"], b.token(), "clinic", "inside the role cache's window")
	w.advance(10 * time.Second)
	w.verify(b.c, b.hdr(nil)["User-Agent"], b.token(), "clinic", "past the role cache's window")
}

// actBusyPastMaxAge keeps a session in use, renewing it, until it is past
// SESSION_MAX_AGE from its sign-in.
func (w *sfWorld) actBusyPastMaxAge() {
	b := w.browserOf(func(b *sfBrowser) bool {
		s := w.m.sessions[b.token()]
		return s != nil && !w.definitelyDead(s)
	})
	if b == nil || w.outage {
		return
	}
	s := w.m.sessions[b.token()]
	for w.now().Sub(s.signedIn) <= sfMaxAge && !w.definitelyDead(s) {
		w.advance(sfRenew + 10*time.Minute)
		w.verify(b.c, b.hdr(nil)["User-Agent"], s.token, "apply", "kept busy")
		if w.broken != "" {
			return
		}
	}
	w.verify(b.c, b.hdr(nil)["User-Agent"], s.token, "apply", "past the maximum age")
	w.note("kept %s's session busy to %s after sign-in", s.who, w.now().Sub(s.signedIn))
}

func (w *sfWorld) actAdminList(add bool) {
	b := w.adminBrowser()
	target := []string{"amy@example.com", "mo@partner.org", "ivy@partner.org"}[w.pick(3)]
	// An address is added from the confirmation page, which names it.
	path, form := "/admin/groups/"+sfList+"/members/confirm", url.Values{"add": {target}}
	if !add {
		path, form = "/admin/groups/"+sfList+"/members/delete", url.Values{"email": {target}}
	}
	ok, _, _ := w.adminPost(b, "/admin/groups/"+sfList, path, form, false)
	if !ok {
		return
	}
	groups, err := w.sql.GroupMembershipsOf(context.Background(), target)
	if err != nil {
		w.fail("reading %s's lists: %v", target, err)
		return
	}
	in := slices.Contains(groups, sfList)
	if !add && in {
		w.fail("%s is still on the list after being removed", target)
	}
	g := w.m.ward[target]
	if g == nil {
		g = &sfGrant{}
		w.m.ward[target] = g
	}
	if g.held != in {
		g.held, g.changed = in, w.now()
	}
	if !add {
		w.removed(func(b *sfState) {
			if g := b.ward[target]; g != nil {
				g.held = false
			}
		})
	}
}

// actAdminStaleToken posts an administrator's action with a form token from
// one of the browser's earlier sessions, which must be refused.
func (w *sfWorld) actAdminStaleToken() {
	b := w.browserOf(func(b *sfBrowser) bool { return len(b.csrf) > 0 })
	if b == nil {
		return
	}
	tok := b.token()
	var stale []sfCSRF
	for _, c := range b.csrf {
		if c.session != tok {
			stale = append(stale, c)
		}
	}
	if len(stale) == 0 {
		return
	}
	c := stale[w.pick(len(stale))]
	target := w.anyPerson().email
	digest := w.digest()
	res := w.do(b, http.MethodPost, "/admin/sessions/end", url.Values{"csrf": {c.value}, "email": {target}}, nil)
	w.learn(b, tok, "a post with an old form token", nil)
	if res.Code == http.StatusFound && strings.Contains(res.Header().Get("Location"), "sessions_ended") {
		w.fail("an admin post with a form token from an earlier session was done")
	}
	if d := w.digest(); d != digest {
		w.fail("an admin post with a form token from an earlier session changed the database:\n%s", diffLines(digest, d))
	}
}

// actRoleChange gives or takes clinic's role in the database, as another
// gateway process or a hand edit would: nothing tells the role cache.
func (w *sfWorld) actRoleChange() {
	target := []string{"amy@example.com", "mo@partner.org", "gus@guest.net"}[w.pick(3)]
	ctx := context.Background()
	g := w.m.clinic[target]
	if g == nil {
		g = &sfGrant{}
		w.m.clinic[target] = g
	}
	var err error
	if g.held {
		err = removeRoleAssignment(ctx, w.sql, "clinic", "user", store.AssignPerson, target)
	} else {
		err = addRoleAssignment(ctx, w.sql, store.RoleAssignment{App: "clinic", Role: "user", Kind: store.AssignPerson, Ref: target, How: store.AssignedByAdmin, CreatedBy: "admin@example.com", CreatedAt: w.now()})
	}
	if err != nil {
		w.fail("changing clinic's role for %s: %v", target, err)
		return
	}
	g.held, g.changed = !g.held, w.now()
	w.note("clinic role for %s held=%v", target, g.held)
}

func (w *sfWorld) actEnrol() {
	for _, addr := range []string{"admin@example.com", "ada@example.com"} {
		if w.m.totp[addr] == "" {
			w.enrol(addr)
			return
		}
	}
}

// --- Guests ---

func (w *sfWorld) actDeleteGuest() {
	b := w.browserOf(func(b *sfBrowser) bool { return b.who.email == "gus@guest.net" && b.token() != "" })
	if b == nil {
		return
	}
	tok := b.token()
	page := w.do(b, http.MethodGet, "/account/delete", nil, nil)
	csrf := csrfIn(page.Body.String())
	s := w.m.sessions[tok]
	if csrf == "" || s == nil || b.token() != tok {
		w.learn(b, tok, "the deletion page", nil)
		return
	}
	fresh, sure := w.recent(s)
	if !sure {
		return
	}
	digest := w.digest()
	res := w.do(b, http.MethodPost, "/account/delete", url.Values{"csrf": {csrf}}, nil)
	w.learn(b, tok, "delete a guest account", nil)
	if res.Code != http.StatusOK {
		if fresh && !w.definitelyDead(s) {
			w.fail("a fresh guest could not delete their account: %d", res.Code)
		}
		if d := w.digest(); d != digest {
			w.fail("a refused account deletion changed the database:\n%s", diffLines(digest, d))
		}
		return
	}
	if !fresh {
		w.fail("a guest whose sign-in was not recent deleted their account")
	}
	w.killWhere("guest account deleted", func(x *sfSession) bool { return x.who == "gus@guest.net" })
	for _, p := range w.m.passkeys {
		if p.email == "gus@guest.net" {
			p.removed = true
		}
	}
	w.removed(func(b *sfState) {
		for _, p := range b.passkeys {
			if p.email == "gus@guest.net" {
				p.removed = true
			}
		}
		if g := b.ward["gus@guest.net"]; g != nil {
			g.held = false
		}
	})
	if c := w.m.codes["gus@guest.net"]; c != nil {
		c.used = true
	}
	w.count("guest account deleted")
}

// --- The card ---

func (w *sfWorld) actScanCard() {
	c := w.theCard()
	k := w.kiosks[w.pick(len(w.kiosks))]
	token, current := c.token, true
	if len(c.old) > 0 && w.pick(3) == 0 {
		token, current = c.old[w.pick(len(c.old))], false
	}
	withdrawn := c.withdrawn
	before := k.token()
	rec := k.c.get("/break/"+token, k.hdr(nil))
	if rec.Code == http.StatusOK {
		k.c.postWith("/break", url.Values{"token": {token}}, k.hdr(nil))
	}
	if s := w.m.sessions[before]; s != nil && !w.definitelyDead(s) {
		s.touched = w.now()
	}
	w.settle()
	w.learn(k, before, "the card", func(x *store.Session, _ *sfSession) error {
		switch {
		case !current:
			return fmt.Errorf("a replaced card's old token granted a session")
		case withdrawn:
			return fmt.Errorf("a withdrawn card granted a session")
		case x.Kind != session.KindBreakGlass || x.Card != c.id:
			return fmt.Errorf("the card gave a session of kind %q for card %d", x.Kind, x.Card)
		}
		return nil
	})
}

// --- The invitation ---

func (w *sfWorld) actAcceptInvite() {
	inv := w.m.invites[0]
	b := w.browserOf(func(b *sfBrowser) bool { return b.who.email == inv.email })
	before := b.token()
	w.do(b, http.MethodGet, "/invite/"+inv.token, nil, nil)
	saved := w.m.codes[inv.email]
	rec := w.do(b, http.MethodPost, "/invite/send", url.Values{"token": {inv.token}}, nil)
	cur := w.m.codes[inv.email]
	if inv.accepted && cur != saved {
		w.fail("an accepted invitation sent a new code")
	}
	if inv.withdrawn && cur != saved {
		w.fail("an invitation withdrawn by a restore sent a new code")
	}
	if rec.Code != http.StatusOK || cur == nil || cur == saved || cur.plain == "" {
		w.learn(b, before, "the invitation's page", nil)
		return
	}
	b.flow = inv.email
	was := inv.accepted
	w.do(b, http.MethodPost, "/verify-code", url.Values{"code": {cur.plain}}, nil)
	s := w.learn(b, before, "an invitation", func(x *store.Session, _ *sfSession) error {
		if was {
			return fmt.Errorf("an accepted invitation signed someone in again")
		}
		if inv.withdrawn {
			return fmt.Errorf("an invitation withdrawn by a restore signed someone in")
		}
		if x.Email != inv.email {
			return fmt.Errorf("the invitation signed in %s", x.Email)
		}
		return nil
	})
	if has, err := w.sql.HasRecentCode(context.Background(), inv.email, time.Unix(1, 0)); err == nil && !has {
		cur.used = true
	}
	if s != nil {
		cur.used = true
		b.flow = ""
	}
}

// syncInvite follows the invitation in the database: once accepted, it gives
// clinic's role, and it is never accepted again.
func (w *sfWorld) syncInvite() {
	invs, err := w.sql.ListInvitations(context.Background())
	if err != nil {
		w.fail("reading the invitations: %v", err)
		return
	}
	for _, v := range invs {
		for _, inv := range w.m.invites {
			if inv.id != v.ID || v.AcceptedAt.IsZero() {
				continue
			}
			if inv.accepted && !v.AcceptedAt.Equal(inv.acceptedAt) {
				w.fail("the invitation to %s was accepted a second time", inv.email)
			}
			if !inv.accepted {
				inv.accepted, inv.acceptedAt = true, v.AcceptedAt
				g := w.m.clinic[inv.email]
				if g == nil {
					g = &sfGrant{}
					w.m.clinic[inv.email] = g
				}
				g.held, g.changed = true, w.now()
				w.count("invitation accepted")
				w.note("  the invitation to %s was accepted", inv.email)
			}
		}
	}
}

// --- Time, outages, restarts and backups ---

func (w *sfWorld) actClock(steps []time.Duration) {
	d := steps[w.pick(len(steps))]
	w.advance(d)
	w.note("clock +%s", d)
}

func (w *sfWorld) actOutage() {
	w.outage = !w.outage
	w.st.failing.Store(w.outage)
	if w.outage {
		w.outageFrom = w.now()
		w.count("outage began")
	}
	w.note("role data reads failing=%v", w.outage)
}

func (w *sfWorld) actRestart() {
	w.stopGateway()
	w.start()
	// The authenticator replay guard is held in memory.
	w.totpUsed = map[string]time.Time{}
	w.count("restart")
}

// stopGateway is an orderly stop: the restore guard moves its generation on.
func (w *sfWorld) stopGateway() {
	if err := w.g.Advance(context.Background()); err != nil {
		w.fail("the restore guard at a stop: %v", err)
	}
}

// actSnapshot takes a backup of the live database, as a nightly copy would:
// SQLite's VACUUM INTO, through a connection of its own.
func (w *sfWorld) actSnapshot() {
	path := filepath.Join(w.dir, fmt.Sprintf("backup-%d.db", w.step))
	db, err := sql.Open("sqlite", "file:"+w.dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		w.t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`VACUUM INTO ?`, path); err != nil {
		w.t.Fatalf("backup: %v", err)
	}
	w.snap, w.snapAt, w.snapPath = w.m.clone(), w.step, path
	w.count("backup taken")
}

// actRestore stops the gateway, puts the backup in the database's place and
// starts the gateway on it. The model goes back to the backup too; every
// session or credential that had ended and comes back is counted.
func (w *sfWorld) actRestore() {
	if w.snap == nil {
		return
	}
	w.stopGateway()
	if err := w.sql.Close(); err != nil {
		w.t.Fatal(err)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		os.Remove(w.dbPath + suffix)
	}
	data, err := os.ReadFile(w.snapPath)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(w.dbPath, data, 0o600); err != nil {
		w.t.Fatal(err)
	}
	if w.sql, err = store.OpenSQLite(w.dbPath); err != nil {
		w.t.Fatal(err)
	}
	failing := w.outage
	w.st = w.wrap(w.sql)
	w.st.failing.Store(failing)
	w.start()
	// The run's clock stands still between actions; a real start takes more
	// than an instant, so a sign-in is never in the same instant as the
	// restore's cutoff.
	w.advance(time.Second)
	w.totpUsed = map[string]time.Time{}

	back := w.snap.clone()
	// What was made after the backup is lost with it.
	for tok, s := range w.m.sessions {
		if back.sessions[tok] == nil {
			cp := *s
			cp.dead, cp.why = true, "not in the restored database"
			back.sessions[tok] = &cp
		}
	}
	for id, p := range w.m.passkeys {
		if back.passkeys[id] == nil {
			cp := *p
			cp.removed = true
			back.passkeys[id] = &cp
		}
	}
	for id, c := range w.m.cards {
		old := back.cards[id]
		if old.token != c.token {
			// The tokens issued after the backup are lost with it.
			for _, t := range append(c.old, c.token) {
				if t != old.token && !slices.Contains(old.old, t) {
					old.old = append(old.old, t)
				}
			}
		}
	}
	// The gateway finds the restore at its start (G87): everyone is signed
	// out, every code and open invitation is made unusable, and the removals
	// recorded since the backup are made again.
	for _, s := range back.sessions {
		if !s.dead {
			s.dead, s.why = true, "signed out by the restore"
		}
	}
	for _, c := range back.codes {
		c.used = true
	}
	for _, v := range back.invites {
		if !v.accepted {
			v.withdrawn = true
		}
	}
	for _, r := range w.removals {
		if r.step > w.snapAt {
			r.apply(back)
		}
	}
	if ev, err := w.sql.ListAdminEvents(context.Background(), 1, 0); err != nil || len(ev) != 1 || ev[0].Action != store.AdminActionRestoreDetected {
		w.fail("the restore was not detected: %v %+v", err, ev)
	}
	// A role taken away by hand in the database (actRoleChange) is not
	// recorded, so the restore brings it back, and the model with it.
	for addr, g := range w.m.clinic {
		if old := back.clinic[addr]; old != nil && old.held && !g.held {
			w.count("a role taken away by hand, back after a restore")
		}
	}
	// A role restored is held again from the restore, which /verify reads
	// at once (a new process has no copy).
	for _, g := range back.clinic {
		g.changed = w.now()
	}
	for _, g := range back.ward {
		g.changed = w.now()
	}
	w.m = back
	w.restored++
	w.count("backup restored")
}

// revive is a revocation brought back by a restore, which the restore guard
// (G87) prevents: it fails the run.
func (w *sfWorld) revive(what string) {
	w.revived = append(w.revived, what)
	w.count("revived by a restore")
	w.fail("revived by the restore: %s", what)
}

// diffLines shows the lines of two digests that differ.
func diffLines(a, b string) string {
	as, bs := strings.Split(a, "\n"), strings.Split(b, "\n")
	var out []string
	for _, l := range as {
		if !slices.Contains(bs, l) {
			out = append(out, "- "+l)
		}
	}
	for _, l := range bs {
		if !slices.Contains(as, l) {
			out = append(out, "+ "+l)
		}
	}
	return strings.Join(out, "\n")
}

// --- Entry points ---

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

// TestStatefulSessions runs seeded random sequences of actions against the
// gateway, checking the model's invariants after each. STATEFUL_SEED reruns
// one seed; STATEFUL_SEEDS and STATEFUL_ACTIONS lengthen the run, and
// STATEFUL_BASE fixes the first of the seeds.
func TestStatefulSessions(t *testing.T) {
	seeds, actions := envInt("STATEFUL_SEEDS", 4), envInt("STATEFUL_ACTIONS", 200)
	if testing.Short() {
		seeds = 1
	}
	var list []int64
	if v := os.Getenv("STATEFUL_SEED"); v != "" {
		s, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			t.Fatalf("STATEFUL_SEED=%q: %v", v, err)
		}
		list = []int64{s}
	} else {
		base := time.Now().UnixNano()
		if v, err := strconv.ParseInt(os.Getenv("STATEFUL_BASE"), 10, 64); err == nil {
			base = v
		}
		for i := 0; i < seeds; i++ {
			list = append(list, base+int64(i))
		}
	}
	total := map[string]int{}
	var revived []string
	for _, seed := range list {
		label := fmt.Sprintf("seed %d (rerun with STATEFUL_SEED=%d)", seed, seed)
		t.Logf("%s, %d actions", label, actions)
		w := newWorld(t, sfRand{rand.New(rand.NewSource(seed))}, label)
		w.run(actions)
		for k, v := range w.stats {
			total[k] += v
		}
		revived = append(revived, w.revived...)
	}
	keys := make([]string, 0, len(total))
	for k := range total {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var lines []string
	for _, k := range keys {
		lines = append(lines, fmt.Sprintf("%6d  %s", total[k], k))
	}
	t.Logf("coverage:\n%s", strings.Join(lines, "\n"))
	if len(revived) > 0 {
		t.Errorf("revived by a restore (G84, G87): %d, for example %q", len(revived), revived[0])
	}
}

// FuzzStatefulSessions drives the same actions from the fuzzer's bytes: each
// byte chooses an action or one of its choices, so the fuzzer can steer the
// sequence. A run stops after 200 actions or when the bytes run out.
func FuzzStatefulSessions(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte("\x00\x05\x01\x00\x10\x20\x30\x40\x50\x60\x70\x80\x90\xa0"),
		[]byte("request a code, enter it, verify, sign out everywhere and replay"),
		[]byte{0, 3, 1, 3, 40, 2, 99, 120, 7, 7, 7, 150, 151, 152, 153, 160, 170, 180, 190, 200, 210, 220},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		w := newWorld(t, &sfBytes{b: data}, "fuzz input")
		w.run(envInt("STATEFUL_ACTIONS", 200))
	})
}
