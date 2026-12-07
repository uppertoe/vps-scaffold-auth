//go:build demo

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/demo"
	"github.com/uppertoe/vps-scaffold-auth/internal/restoreguard"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

const (
	personasToken     = "the-front-desk-token-0123456789abcdef"
	personasNextToken = "the-next-front-desk-token-fedcba9876543210"
	frontDesk         = "172.30.0.5:40000"
	personasRoleMap   = "member\tcaffeine\tuser\nvolunteer\tcaffeine\tuser\nvolunteer\tenquiries\tuser\nadmin\tcaffeine\tadmin\n"
)

func hashOf(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// demoPersonaSettings gives cfg the personas API's settings, with the role
// map roleMap.
func demoPersonaSettings(t *testing.T, c *config.Config, roleMap string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "persona-roles.tsv")
	if err := os.WriteFile(path, []byte(roleMap), 0o600); err != nil {
		t.Fatal(err)
	}
	c.DemoPersonaRolesFile = path
	c.DemoPersonasSubnet = netip.MustParsePrefix("172.30.0.0/24")
	c.DemoPersonasTokenHashes = []string{hashOf(personasToken)}
	c.DemoWorkspaceMaxAge = 2 * time.Hour
	c.DemoMaxWorkspaces = 30
}

// personasWorld is a demonstration server with its personas API, over the
// raw store and a restore guard with no directory.
type personasWorld struct {
	srv    *Server
	sender *captureSender
	st     *store.SQLite
	p      *Personas
	h      http.Handler
}

func newPersonasWorld(t *testing.T) *personasWorld {
	t.Helper()
	srv, sender := rolesServer(t, "")
	withSigner(t, srv)
	demoPersonaSettings(t, srv.cfg, personasRoleMap)
	st, ok := srv.store.(*store.SQLite)
	if !ok {
		t.Fatalf("the test server's store is %T", srv.store)
	}
	p, err := srv.NewPersonas(st, restoreguard.Open("", st, time.Now))
	if err != nil {
		t.Fatal(err)
	}
	return &personasWorld{srv: srv, sender: sender, st: st, p: p, h: p.Handler()}
}

// call makes one request to the personas API from the Front desk, with the
// bearer token tok ("" for none).
func (w *personasWorld) call(method, path, tok string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.RemoteAddr = frontDesk
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, req)
	return rec
}

func (w *personasWorld) create(t *testing.T) workspaceJSON {
	t.Helper()
	rec := w.call(http.MethodPost, "/v1/demo/workspaces", personasToken)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	var v workspaceJSON
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// P1, P16: the listener answers only the Front desk's network and the
// bearer token in the Authorization header, current or next.
func TestPersonasAPIRefusesWithoutTheToken(t *testing.T) {
	w := newPersonasWorld(t)
	ok := func(r *http.Request) int {
		rec := httptest.NewRecorder()
		w.h.ServeHTTP(rec, r)
		return rec.Code
	}
	base := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/v1/demo/workspaces", nil)
		r.RemoteAddr = frontDesk
		r.Header.Set("Authorization", "Bearer "+personasToken)
		return r
	}
	if code := ok(base()); code != http.StatusCreated {
		t.Fatalf("the good request: %d", code)
	}
	cases := map[string]func(*http.Request){
		"no token":           func(r *http.Request) { r.Header.Del("Authorization") },
		"a wrong token":      func(r *http.Request) { r.Header.Set("Authorization", "Bearer wrong") },
		"an empty token":     func(r *http.Request) { r.Header.Set("Authorization", "Bearer ") },
		"the hash as token":  func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+hashOf(personasToken)) },
		"basic":              func(r *http.Request) { r.Header.Set("Authorization", "Basic "+personasToken) },
		"lower-case bearer":  func(r *http.Request) { r.Header.Set("Authorization", "bearer "+personasToken) },
		"two headers":        func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+personasToken) },
		"a token prefix":     func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+personasToken[:10]) },
		"Caddy's network":    func(r *http.Request) { r.RemoteAddr = "172.18.0.3:5000" },
		"loopback":           func(r *http.Request) { r.RemoteAddr = "127.0.0.1:5000" },
		"a public address":   func(r *http.Request) { r.RemoteAddr = "203.0.113.9:5000" },
		"a forwarded header": func(r *http.Request) { r.RemoteAddr = "172.18.0.3:5000"; r.Header.Set("X-Forwarded-For", "172.30.0.5") },
		"the token in the query": func(r *http.Request) {
			r.Header.Del("Authorization")
			r.URL.RawQuery = "token=" + personasToken
		},
		"any query": func(r *http.Request) { r.URL.RawQuery = "x=1" },
		"the token in a cookie": func(r *http.Request) {
			r.Header.Del("Authorization")
			r.AddCookie(&http.Cookie{Name: "token", Value: personasToken})
		},
		"any cookie": func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "a", Value: "b"}) },
		"a body": func(r *http.Request) {
			r.Body = http.NoBody
			r.ContentLength = int64(len(personasToken))
		},
	}
	for name, change := range cases {
		r := base()
		change(r)
		if code := ok(r); code != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, code)
		}
	}
	// The next token during a rotation.
	w.srv.cfg.DemoPersonasTokenHashes = append(w.srv.cfg.DemoPersonasTokenHashes, hashOf(personasNextToken))
	p, err := w.srv.NewPersonas(w.st, restoreguard.Open("", w.st, time.Now))
	if err != nil {
		t.Fatal(err)
	}
	w.h = p.Handler()
	for _, tok := range []string{personasToken, personasNextToken} {
		if rec := w.call(http.MethodPost, "/v1/demo/workspaces", tok); rec.Code != http.StatusCreated {
			t.Errorf("token during rotation: %d", rec.Code)
		}
	}
}

// P1, P12: the API is on no other listener: the public handler and the
// members handler answer its paths as unknown.
func TestPersonasAPIIsOnlyOnItsListener(t *testing.T) {
	w := newPersonasWorld(t)
	ws := w.create(t)
	paths := []string{"/v1/demo/workspaces", "/v1/demo/workspaces/" + ws.ID, "/v1/demo/workspaces/" + ws.ID + "/revoke"}
	answersAsUnknown(t, "public listener", w.srv.Handler(), paths)
	answersAsUnknown(t, "members listener", w.srv.MembersHandler(), paths)
}

// P2, P3: an unknown, malformed or guessed ID is one 404; a workspace shows
// only its own personas, never a code.
func TestPersonasWorkspaceIDs(t *testing.T) {
	w := newPersonasWorld(t)
	a, b := w.create(t), w.create(t)
	if !demo.ValidWorkspaceID(a.ID) || a.ID == b.ID || len(a.Personas) != 3 {
		t.Fatalf("workspaces %+v %+v", a, b)
	}
	unknown := w.call(http.MethodGet, "/v1/demo/workspaces/"+demo.NewWorkspaceID(), personasToken)
	for _, id := range []string{"wnotreal", "x", "../" + a.ID, a.ID + "x", strings.ToUpper(a.ID), "w" + strings.Repeat("a", 26), "%00"} {
		for _, m := range []string{http.MethodGet, http.MethodPost} {
			path := "/v1/demo/workspaces/" + id
			if m == http.MethodPost {
				path += "/revoke"
			}
			rec := w.call(m, path, personasToken)
			if rec.Code != unknown.Code || rec.Body.String() != unknown.Body.String() {
				t.Errorf("%s %s: %d %s, an unknown ID %d %s", m, id, rec.Code, rec.Body, unknown.Code, unknown.Body)
			}
		}
	}
	rec := w.call(http.MethodGet, "/v1/demo/workspaces/"+a.ID, personasToken)
	var got workspaceJSON
	json.Unmarshal(rec.Body.Bytes(), &got)
	for _, p := range got.Personas {
		for _, q := range b.Personas {
			if p.UID == q.UID || p.Address == q.Address {
				t.Fatal("workspace A shows B's persona")
			}
		}
	}
	if strings.Contains(rec.Body.String(), "code") {
		t.Errorf("a workspace's state mentions a code: %s", rec.Body)
	}
}

// P4, P5: the three personas, their names, uids and addresses, and their
// roles: person assignments ending with the workspace, as the role map says.
func TestPersonasAreMade(t *testing.T) {
	w := newPersonasWorld(t)
	ws := w.create(t)
	want := []string{"Alex Morgan", "Jamie Chen", "Taylor Reid"}
	as, err := w.st.ListRoleAssignments(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	expires, _ := time.Parse(time.RFC3339, ws.Expires)
	for i, p := range ws.Personas {
		if p.Name != want[i] || !demo.ValidPersonaID(p.UID) || !demo.ValidAddress(p.Address) {
			t.Errorf("persona %d: %+v", i, p)
		}
		first := strings.ToLower(strings.Fields(want[i])[0])
		if !strings.HasPrefix(p.Address, first+".") {
			t.Errorf("address %s is not %s's", p.Address, want[i])
		}
		var roles []string
		for _, a := range as {
			if a.Ref == p.Address {
				if a.Kind != store.AssignPerson || !a.Until.Equal(expires) {
					t.Errorf("%s holds %+v", p.Name, a)
				}
				roles = append(roles, a.App+":"+a.Role)
			}
		}
		wantRoles := map[string]string{"Alex Morgan": "caffeine:user", "Jamie Chen": "caffeine:user enquiries:user", "Taylor Reid": "caffeine:admin"}[p.Name]
		if strings.Join(roles, " ") != wantRoles {
			t.Errorf("%s holds %v, want %s", p.Name, roles, wantRoles)
		}
	}
}

// P4: a collision with a live or a retired address draws again; one that
// never stops colliding makes nothing at all.
func TestPersonaAddressCollisions(t *testing.T) {
	w := newPersonasWorld(t)
	first := w.create(t)
	if rec := w.call(http.MethodPost, "/v1/demo/workspaces/"+first.ID+"/revoke", personasToken); rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	live := w.create(t)
	ctx := context.Background()
	// The first draw of each persona collides (with a retired address, then
	// a live one); the next is fresh.
	draws := map[string]int{}
	w.p.newAddress = func(p demo.Persona) string {
		draws[p.Key]++
		switch draws[p.Key] {
		case 1:
			return first.Personas[0].Address
		case 2:
			return live.Personas[0].Address
		}
		return demo.NewAddress(p)
	}
	ws, err := w.p.Create(ctx)
	if err != nil {
		t.Fatalf("collisions were not drawn again: %v", err)
	}
	for _, p := range ws.Personas {
		if p.Address == first.Personas[0].Address || p.Address == live.Personas[0].Address {
			t.Fatal("an issued address was issued again")
		}
	}
	// Always colliding: nothing is made.
	before := countWorkspaces(t, w.st)
	w.p.newAddress = func(demo.Persona) string { return first.Personas[0].Address }
	if _, err := w.p.Create(ctx); err == nil {
		t.Fatal("a workspace was made from a retired address")
	}
	// An address of the wrong form is never stored.
	w.p.newAddress = func(demo.Persona) string { return "boss@example.com" }
	if _, err := w.p.Create(ctx); err == nil {
		t.Fatal("a workspace was made with an address outside the grammar")
	}
	if after := countWorkspaces(t, w.st); after != before {
		t.Errorf("refused creations left %d workspaces", after-before)
	}
}

func countWorkspaces(t *testing.T, st *store.SQLite) int {
	t.Helper()
	ids, err := st.ExpiredDemoWorkspaces(context.Background(), time.Now().Add(1000*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return len(ids)
}

// P5: a role map naming an undeclared app or role, a card role, or a key
// that is not a persona, refuses the API.
func TestPersonaRoleMapIsChecked(t *testing.T) {
	for name, m := range map[string]string{
		"an undeclared app":   "member\tnosuch\tuser\nvolunteer\tcaffeine\tuser\nadmin\tcaffeine\tadmin\n",
		"an undeclared role":  "member\tcaffeine\towner\nvolunteer\tcaffeine\tuser\nadmin\tcaffeine\tadmin\n",
		"a card role":         "member\tcaffeine\tuser\nvolunteer\tcaffeine\tuser\nadmin\tcaffeine\temergency\n",
		"not a persona":       "boss\tcaffeine\tadmin\nmember\tcaffeine\tuser\nvolunteer\tcaffeine\tuser\nadmin\tcaffeine\tadmin\n",
		"a persona with none": "member\tcaffeine\tuser\nvolunteer\tcaffeine\tuser\n",
	} {
		srv, _ := rolesServerWithManifest(t, testAppRoles+"caffeine\temergency\tEmergency\tcaffeine.{$DOMAIN}\n@card-role\tcaffeine\temergency\n")
		demoPersonaSettings(t, srv.cfg, m)
		st := srv.store.(*store.SQLite)
		if _, err := srv.NewPersonas(st, restoreguard.Open("", st, time.Now)); err == nil {
			t.Errorf("%s: the role map was accepted", name)
		}
	}
}

func rolesServerWithManifest(t *testing.T, manifest string) (*Server, *captureSender) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app-roles.tsv")
	if err := os.WriteFile(path, []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	return testServerWith(t, func(c *config.Config) { c.AppRolesFile = path })
}

// P6, P15: revocation ends the personas' sessions, refuses a code requested
// before it, deletes codes and roles, keeps tombstones, leaves another
// workspace alone, and is idempotent. Each persona session carries its
// workspace as its tenant, and B's notes are unchanged by A's revocation.
func TestPersonasRevocation(t *testing.T) {
	w := newPersonasWorld(t)
	ctx := context.Background()
	a, b := w.create(t), w.create(t)
	alexA, alexB := a.Personas[0].Address, b.Personas[0].Address
	ca, cb := newClient(t, w.srv.Handler()), newClient(t, w.srv.Handler())
	loginAs(t, ca, w.sender, alexA, nil)
	loginAs(t, cb, w.sender, alexB, nil)
	// As a demonstration sign-in will: each session belongs to its
	// workspace.
	for _, x := range w.srv.live.byID {
		switch x.Email {
		case alexA:
			x.Tenant = a.ID
		case alexB:
			x.Tenant = b.ID
		}
	}
	tenantOf := func(c *client) string {
		rec := c.get("/verify", roleGuard("caffeine", ""))
		if rec.Code != http.StatusOK {
			return ""
		}
		var m map[string]any
		parts := strings.Split(rec.Result().Header.Get("Remote-Assertion"), ".")
		raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
		json.Unmarshal(raw, &m)
		s, _ := m["tenant"].(string)
		return s
	}
	if tenantOf(ca) != a.ID || tenantOf(cb) != b.ID {
		t.Fatalf("notes carry %q and %q", tenantOf(ca), tenantOf(cb))
	}
	// A code requested for Jamie in A before the revocation.
	jamieA := a.Personas[1].Address
	pending := newClient(t, w.srv.Handler())
	w.sender.reset()
	pending.postForm("/request", map[string][]string{"email": {jamieA}})
	code := w.sender.code()
	if code == "" {
		t.Fatal("no code for Jamie")
	}

	if rec := w.call(http.MethodPost, "/v1/demo/workspaces/"+a.ID+"/revoke", personasToken); rec.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	for _, x := range w.srv.live.byID {
		if x.Email == alexA || x.Tenant == a.ID {
			t.Errorf("a session of workspace A is still live after the revocation")
		}
	}
	rows, _ := w.st.ListSessions(ctx, w.srv.now())
	for _, x := range rows {
		if x.Email == alexA {
			t.Error("a session row of workspace A is still stored after the revocation")
		}
	}
	wantLogin(t, "A's session after the revocation", ca.get("/verify", roleGuard("caffeine", "")))
	if rec := pending.postForm("/verify-code", map[string][]string{"code": {code}}); rec.Code == http.StatusFound && strings.Contains(rec.Header().Get("Location"), "caffeine") {
		t.Error("a code requested before the revocation signed Jamie in")
	}
	if tenantOf(cb) != b.ID {
		t.Error("B's session changed with A's revocation")
	}
	for _, p := range a.Personas {
		if dead, _ := w.st.DemoTombstoned(ctx, p.Address); !dead {
			t.Errorf("%s has no tombstone", p.Name)
		}
	}
	as, _ := w.st.ListRoleAssignments(ctx, "")
	for _, x := range as {
		for _, p := range a.Personas {
			if x.Ref == p.Address {
				t.Errorf("%s still holds %s:%s", p.Name, x.App, x.Role)
			}
		}
	}
	// Idempotent.
	for range 3 {
		if rec := w.call(http.MethodPost, "/v1/demo/workspaces/"+a.ID+"/revoke", personasToken); rec.Code != http.StatusOK {
			t.Fatalf("a repeated revoke: %d", rec.Code)
		}
	}
	rec := w.call(http.MethodGet, "/v1/demo/workspaces/"+a.ID, personasToken)
	if !strings.Contains(rec.Body.String(), `"state":"revoked"`) || strings.Contains(rec.Body.String(), alexA) {
		t.Errorf("A after revocation: %s", rec.Body)
	}
}

// P7: a revocation racing a persona's sign-in never leaves a live session
// for a retired persona.
func TestPersonasRevocationRacesASignIn(t *testing.T) {
	for i := range 15 {
		w := newPersonasWorld(t)
		ws := w.create(t)
		addr := ws.Personas[0].Address
		c := newClient(t, w.srv.Handler())
		w.sender.reset()
		c.postForm("/request", map[string][]string{"email": {addr}})
		code := w.sender.code()
		var wg sync.WaitGroup
		wg.Go(func() { c.postForm("/verify-code", map[string][]string{"code": {code}}) })
		wg.Go(func() { w.p.Revoke(context.Background(), ws.ID) })
		wg.Wait()
		// Whatever the order, the revocation is complete and no session of
		// the persona is live.
		if err := w.p.Revoke(context.Background(), ws.ID); err != nil {
			t.Fatal(err)
		}
		for _, x := range w.srv.live.byID {
			if x.Email == addr {
				t.Fatalf("run %d: a retired persona has a live session", i)
			}
		}
		if rec := c.get("/verify", roleGuard("caffeine", "")); rec.Code == http.StatusOK {
			t.Fatalf("run %d: the retired persona was admitted", i)
		}
	}
}

// P9, P17: the sweeper revokes an expired workspace through the same path,
// is idempotent across a restart mid-sweep, and leaves a workspace it could
// not revoke for the next sweep.
func TestPersonasSweeper(t *testing.T) {
	w := newPersonasWorld(t)
	ctx := context.Background()
	old := w.create(t)
	w.srv.cfg.DemoWorkspaceMaxAge = 10 * time.Hour
	fresh := w.create(t)
	expires, _ := time.Parse(time.RFC3339, old.Expires)
	later := expires.Add(time.Second)
	w.srv.now = func() time.Time { return later }
	// A restart mid-sweep: one revocation is made, then the sweep starts
	// again from the database.
	if err := w.p.Revoke(ctx, old.ID); err != nil {
		t.Fatal(err)
	}
	left, err := w.p.Sweep(ctx)
	if err != nil || left != 0 {
		t.Fatalf("sweep: %d left, %v", left, err)
	}
	if ids, _ := w.st.ExpiredDemoWorkspaces(ctx, later); len(ids) != 0 {
		t.Errorf("expired workspaces left: %v", ids)
	}
	if rec := w.call(http.MethodGet, "/v1/demo/workspaces/"+fresh.ID, personasToken); !strings.Contains(rec.Body.String(), `"state":"live"`) {
		t.Errorf("the sweeper revoked a live workspace: %s", rec.Body)
	}
	// A sweep that fails is not dropped: the workspace is still expired
	// and the next sweep revokes it.
	w.srv.now = func() time.Time { return later.Add(2 * time.Hour) }
	w.st.Close()
	if left, err := w.p.Sweep(ctx); err == nil && left == 0 {
		t.Error("a failed sweep reported nothing left")
	}
}

// P10: at the limit, creation is refused and nothing is written.
func TestPersonasCapacity(t *testing.T) {
	w := newPersonasWorld(t)
	w.srv.cfg.DemoMaxWorkspaces = 2
	w.create(t)
	w.create(t)
	rec := w.call(http.MethodPost, "/v1/demo/workspaces", personasToken)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("over the limit: %d", rec.Code)
	}
	if n := countWorkspaces(t, w.st); n != 2 {
		t.Errorf("%d workspaces after a refusal", n)
	}
}

// P8: a revocation is recorded, and a restore of a database from before it
// retires the workspace again: tombstones, no personas, no roles.
func TestPersonasRevocationSurvivesARestore(t *testing.T) {
	ctx := context.Background()
	rw := newRestoreWorld(t)
	demoPersonaSettings(t, rw.cfg, "member\tharness\tuser\nvolunteer\tharness\tuser\nadmin\tharness\tuser\n")
	newP := func() *Personas {
		p, err := rw.srv.NewPersonas(rw.st, rw.g)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	ws, err := newP().Create(ctx)
	if err != nil {
		t.Fatal(err)
	}
	backup := rw.backup()
	if err := newP().Revoke(ctx, ws.ID); err != nil {
		t.Fatal(err)
	}
	rw.restore(backup)
	for _, p := range ws.Personas {
		if dead, err := rw.st.DemoTombstoned(ctx, p.Address); err != nil || !dead {
			t.Errorf("after the restore, %s has no tombstone (%v)", p.Name, err)
		}
	}
	got, ok, err := rw.st.DemoWorkspaceByID(ctx, ws.ID)
	if err != nil || !ok || got.Revoked.IsZero() || len(got.Personas) != 0 {
		t.Errorf("after the restore: %+v %v %v", got, ok, err)
	}
	as, _ := rw.st.ListRoleAssignments(ctx, "")
	for _, a := range as {
		for _, p := range ws.Personas {
			if a.Ref == p.Address {
				t.Errorf("after the restore, %s holds %s", p.Name, a.Role)
			}
		}
	}
}

// Logs: no persona address and no token at INFO or above.
func TestPersonasLogNoAddressOrToken(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	defer slog.SetDefault(prev)
	w := newPersonasWorld(t)
	ws := w.create(t)
	w.call(http.MethodGet, "/v1/demo/workspaces/"+ws.ID, personasToken)
	w.call(http.MethodPost, "/v1/demo/workspaces", "wrong-token")
	w.call(http.MethodPost, "/v1/demo/workspaces/"+ws.ID+"/revoke", personasToken)
	out := buf.String()
	for _, p := range ws.Personas {
		if strings.Contains(out, p.Address) {
			t.Errorf("the log names %s's address", p.Name)
		}
	}
	for _, s := range []string{personasToken, hashOf(personasToken), "wrong-token"} {
		if strings.Contains(out, s) {
			t.Errorf("the log holds a token or its hash: %q", s)
		}
	}
}

// Creation is limited per token per hour; each token of a rotation has its
// own limit.
func TestPersonasCreateRateLimit(t *testing.T) {
	w := newPersonasWorld(t)
	w.srv.cfg.DemoMaxWorkspaces = 100
	w.srv.cfg.DemoPersonasTokenHashes = append(w.srv.cfg.DemoPersonasTokenHashes, hashOf(personasNextToken))
	p, err := w.srv.NewPersonas(w.st, restoreguard.Open("", w.st, time.Now))
	if err != nil {
		t.Fatal(err)
	}
	w.p, w.h = p, p.Handler()
	for i := range createsPerHour {
		if rec := w.call(http.MethodPost, "/v1/demo/workspaces", personasToken); rec.Code != http.StatusCreated {
			t.Fatalf("create %d: %d", i, rec.Code)
		}
	}
	if rec := w.call(http.MethodPost, "/v1/demo/workspaces", personasToken); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("over the hourly limit: %d", rec.Code)
	}
	if rec := w.call(http.MethodPost, "/v1/demo/workspaces", personasNextToken); rec.Code != http.StatusCreated {
		t.Errorf("the next token shares the limit: %d", rec.Code)
	}
}

// Tombstones are pruned after a year; a younger one still refuses its
// address.
func TestPersonasTombstonesArePruned(t *testing.T) {
	w := newPersonasWorld(t)
	ctx := context.Background()
	ws := w.create(t)
	if err := w.p.Revoke(ctx, ws.ID); err != nil {
		t.Fatal(err)
	}
	addr := ws.Personas[0].Address
	start := w.srv.now()
	w.srv.now = func() time.Time { return start.Add(tombstoneAge - time.Hour) }
	if _, err := w.p.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if dead, _ := w.st.DemoTombstoned(ctx, addr); !dead {
		t.Fatal("a tombstone younger than a year was pruned")
	}
	w.srv.now = func() time.Time { return start.Add(tombstoneAge + time.Hour) }
	if _, err := w.p.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if dead, _ := w.st.DemoTombstoned(ctx, addr); dead {
		t.Error("a tombstone older than a year was kept")
	}
}

// Without a personas API (NewPersonas never called), a sign-in for an
// address in the personas' domain is refused, and any other is allowed.
func TestPersonaSignInWithoutTheAPI(t *testing.T) {
	srv, _ := rolesServer(t, "")
	ctx := context.Background()
	if err := srv.personaSignInAllowed(ctx, "alex.morgan.abcdefghij@demo.example.invalid"); err == nil {
		t.Error("a persona's address signed in with no personas API")
	}
	if err := srv.personaSignInAllowed(ctx, "amy@example.com"); err != nil {
		t.Errorf("an ordinary address: %v", err)
	}
}

// A sign-in for an address in the personas' domain is allowed only while a
// live persona holds it: not once retired, and never for an address no
// persona was given.
func TestPersonaSignInOnlyForALivePersona(t *testing.T) {
	w := newPersonasWorld(t)
	ctx := context.Background()
	ws := w.create(t)
	addr := ws.Personas[0].Address
	if err := w.srv.personaSignInAllowed(ctx, addr); err != nil {
		t.Fatalf("a live persona: %v", err)
	}
	if err := w.p.Revoke(ctx, ws.ID); err != nil {
		t.Fatal(err)
	}
	if err := w.srv.personaSignInAllowed(ctx, addr); err == nil {
		t.Error("a retired persona may sign in")
	}
	if err := w.srv.personaSignInAllowed(ctx, "alex.morgan.aaaaaaaaaa@demo.example.invalid"); err == nil {
		t.Error("an address no persona was given may sign in")
	}
	if err := w.srv.personaSignInAllowed(ctx, "amy@example.com"); err != nil {
		t.Errorf("an ordinary address: %v", err)
	}
}
