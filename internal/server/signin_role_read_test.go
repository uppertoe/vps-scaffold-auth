package server

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uppertoe/vps-scaffold-auth/internal/authz"
	"github.com/uppertoe/vps-scaffold-auth/internal/config"
	"github.com/uppertoe/vps-scaffold-auth/internal/store"
)

// groupReadCounter is a store that counts GroupsForEmail by address.
type groupReadCounter struct {
	store.Store
	mu    sync.Mutex
	reads map[string]int
}

func (c *groupReadCounter) GroupsForEmail(ctx context.Context, email string) ([]string, error) {
	c.mu.Lock()
	c.reads[strings.ToLower(email)]++
	c.mu.Unlock()
	return c.Store.GroupsForEmail(ctx, email)
}

func (c *groupReadCounter) take(email string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.reads[email]
	c.reads = map[string]int{}
	return n
}

// roleReadKind is an address of one kind, with the destination it signs in
// to and the role loginRole gives it there.
type roleReadKind struct {
	name, addr, rd, role string
}

// roleReadServer is a gateway with an address of every kind: staff, an
// administrator at no staff domain, a member through a list and through a
// person assignment, a guest on a host open to guests, an address refused at
// a domain the gateway knows of and one at a domain it does not.
func roleReadServer(t *testing.T) (*Server, *groupReadCounter, []roleReadKind) {
	t.Helper()
	srv, _ := testServerWith(t, func(c *config.Config) {
		c.AdminEmails = append(c.AdminEmails, "boss@outside.example")
	})
	testGuardApp(t, srv, "listapp")
	testGuardApp(t, srv, "guestapp")
	mustListWith(t, srv, "advisers", "listed@outside.example")
	mustAssign(t, srv, store.RoleAssignment{App: "listapp", Role: "user", Kind: store.AssignList, Ref: "advisers"})
	mustAssign(t, srv, store.RoleAssignment{App: "listapp", Role: "user", Kind: store.AssignPerson, Ref: "person@outside.example", How: store.AssignedByAdmin})
	mustAssign(t, srv, store.RoleAssignment{App: "guestapp", Role: "user", Kind: store.AssignGuests})
	counter := &groupReadCounter{Store: srv.store, reads: map[string]int{}}
	srv.store = counter
	open := "https://guestapp.example.com/"
	return srv, counter, []roleReadKind{
		{"staff", "user@example.com", "", authz.RoleUser},
		{"off-domain administrator", "boss@outside.example", "", authz.RoleAdmin},
		{"member by a list", "listed@outside.example", "", authz.RoleMember},
		{"member by a person assignment", "person@outside.example", "", authz.RoleMember},
		{"guest", "nobody@outside.example", open, authz.RoleGuest},
		{"refused", "nobody@outside.example", "", authz.RoleDeny},
		{"unknown domain", "user@exbmple.com", "", authz.RoleDeny},
	}
}

// /request and "Send a new code" read an address's lists exactly once,
// whatever kind of address it is: staff and administrators are not spared
// the read that every other address takes, so the time /request takes does
// not tell them apart (G11).
func TestSignInReadsListsForEveryAddress(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	srv, counter, kinds := roleReadServer(t)
	base := time.Now()
	for _, k := range kinds {
		srv.now = func() time.Time { return base }
		if got := srv.loginRole(context.Background(), k.addr, k.rd != ""); got != k.role {
			t.Fatalf("%s: loginRole = %q, want %q", k.name, got, k.role)
		}
		counter.take(k.addr)

		c := newClient(t, srv.Handler())
		form := url.Values{"email": {k.addr}}
		if k.rd != "" {
			form.Set("rd", k.rd)
		}
		if rec := c.postForm("/request", form); rec.Code != 200 {
			t.Fatalf("%s: /request answered %d", k.name, rec.Code)
		}
		if n := counter.take(k.addr); n != 1 {
			t.Errorf("%s: /request read the lists %d times, want 1", k.name, n)
		}

		srv.now = func() time.Time { return base.Add(config.OTPResendCooldown + time.Second) }
		if rec := c.postForm("/resend-code", url.Values{}); rec.Code != 200 {
			t.Fatalf("%s: /resend-code answered %d", k.name, rec.Code)
		}
		if n := counter.take(k.addr); n != 1 {
			t.Errorf("%s: /resend-code read the lists %d times, want 1", k.name, n)
		}
	}
}

// A code alert, which /request can ask for before it answers, reads an
// address's lists exactly once, whatever kind of address it is (G11).
func TestCodeAlertReadsListsForEveryAddress(t *testing.T) {
	srv, counter, kinds := roleReadServer(t)
	now := time.Now()
	for _, k := range kinds {
		counter.take(k.addr)
		srv.alertAboutCodes(k.addr, codeAlertDaily, now)
		if n := counter.take(k.addr); n != 1 {
			t.Errorf("%s: a code alert read the lists %d times, want 1", k.name, n)
		}
	}
}

// groupReadFails is a store whose list reads fail.
type groupReadFails struct{ store.Store }

func (groupReadFails) GroupsForEmail(context.Context, string) ([]string, error) {
	return nil, errors.New("disk I/O error")
}

// While the lists cannot be read, staff and administrators keep their roles,
// since the read made for them is not used; an address that would be a
// member through a list or a person assignment is refused, as before, and a
// guest is still a guest.
func TestRolesWhenListsCannotBeRead(t *testing.T) {
	srv, counter, kinds := roleReadServer(t)
	srv.store = groupReadFails{Store: counter.Store}
	ctx := context.Background()
	for _, k := range kinds {
		wantLogin, wantCurrent := k.role, k.role
		switch k.role {
		case authz.RoleMember:
			wantLogin, wantCurrent = authz.RoleDeny, authz.RoleDeny
		case authz.RoleGuest:
			wantCurrent = authz.RoleDeny
		}
		if got := srv.loginRole(ctx, k.addr, k.rd != ""); got != wantLogin {
			t.Errorf("%s: loginRole = %q, want %q", k.name, got, wantLogin)
		}
		if got := srv.currentRole(ctx, k.addr); got != wantCurrent {
			t.Errorf("%s: currentRole = %q, want %q", k.name, got, wantCurrent)
		}
	}
}

// answeredBeforeAlertBuilt runs step, which raises a code alert, while every
// alert's build is held, and fails unless step returns while it is held and
// an alert is built once it is released.
func answeredBeforeAlertBuilt(t *testing.T, srv *Server, step func()) {
	t.Helper()
	entered, release := make(chan struct{}, 8), make(chan struct{})
	srv.alertBuilding = func() {
		entered <- struct{}{}
		<-release
	}
	done := make(chan struct{})
	go func() {
		step()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("the response waited for the code alert to be built")
	}
	close(release)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no code alert was built")
	}
}

// A code alert's messages are built after the response, on the send's own
// goroutine, for /verify-code and for /request.
func TestCodeAlertBuiltAfterTheResponse(t *testing.T) {
	// Standard build only: signs in through /request, which the demonstration build closes.
	standardOnly(t)
	t.Run("verify-code", func(t *testing.T) {
		srv, _ := testServerWith(t, func(c *config.Config) { c.OTPMaxDailyWrong = 1 })
		c := newClient(t, srv.Handler())
		c.postForm("/request", url.Values{"email": {"user@example.com"}})
		answeredBeforeAlertBuilt(t, srv, func() {
			c.postForm("/verify-code", url.Values{"code": {"nope"}})
		})
	})
	t.Run("request", func(t *testing.T) {
		srv, _ := testServerWith(t, func(c *config.Config) {
			c.RateLimitPerEmailDaily = config.RateLimit{Count: 1, Window: 24 * time.Hour}
			c.RateLimitPerEmailCeiling = config.RateLimit{Count: 100, Window: time.Hour}
			c.RateLimitSendsPerIP = config.RateLimit{Count: 100, Window: time.Hour}
		})
		base := time.Now()
		srv.now = func() time.Time { return base }
		c := newClient(t, srv.Handler())
		c.postForm("/request", url.Values{"email": {"user@example.com"}})
		srv.now = func() time.Time { return base.Add(config.OTPResendCooldown + time.Second) }
		answeredBeforeAlertBuilt(t, srv, func() {
			c.postForm("/request", url.Values{"email": {"user@example.com"}})
		})
	})
}
