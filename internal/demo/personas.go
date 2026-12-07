//go:build demo

package demo

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// AddressDomain is the only domain a persona's address may be in. It is
// under .invalid (RFC 6761), so no message to it can leave the capture
// mailbox.
const AddressDomain = "demo.example.invalid"

// Persona is one of the three people every visit is given. Key names it in
// the role map; the display name is the same in every visit.
type Persona struct {
	Key   string // member, volunteer or admin
	First string // lower case, for the address
	Last  string
	Name  string // as shown
}

// Personas are the visit's three people, in the order they are made.
var Personas = []Persona{
	{Key: "member", First: "alex", Last: "morgan", Name: "Alex Morgan"},
	{Key: "volunteer", First: "jamie", Last: "chen", Name: "Jamie Chen"},
	{Key: "admin", First: "taylor", Last: "reid", Name: "Taylor Reid"},
}

// b32 is RFC 4648 base-32 in lower case without padding: a to z and 2 to 7.
var b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// randomB32 is n base-32 characters from crypto/rand.
func randomB32(n int) string {
	b := make([]byte, (n*5+7)/8)
	rand.Read(b)
	return b32.EncodeToString(b)[:n]
}

// NewWorkspaceID is "w" and 26 base-32 characters (130 bits), a valid
// tenant (assertion.ValidTenant).
func NewWorkspaceID() string { return "w" + randomB32(26) }

// NewPersonaID is "p" and 26 base-32 characters (130 bits), a persona's uid.
func NewPersonaID() string { return "p" + randomB32(26) }

// AddressSuffixLen is the length of the random part of a persona's address:
// ten base-32 characters, 2^50 values for each name, so that an address
// drawn again after its tombstone is pruned (a year after retirement) is
// negligible. A reuse would be harmless all the same: each visit has its own
// tenant, its workspace and records end with it, and apps take the tenant
// only from the verified claim, so a recycled address could never reach an
// old visit's data.
const AddressSuffixLen = 10

// NewAddress is a persona's address: first.last, a dot, ten base-32
// characters from crypto/rand, at AddressDomain. The caller checks it
// against every address ever issued and draws again on a collision.
func NewAddress(p Persona) string {
	return p.First + "." + p.Last + "." + randomB32(AddressSuffixLen) + "@" + AddressDomain
}

var (
	workspaceIDRule = regexp.MustCompile(`^w[a-z2-7]{26}$`)
	personaIDRule   = regexp.MustCompile(`^p[a-z2-7]{26}$`)
	addressRule     = regexp.MustCompile(`^[a-z]+\.[a-z]+\.[a-z2-7]{10}@demo\.example\.invalid$`)
)

// ValidWorkspaceID, ValidPersonaID and ValidAddress check the forms above.
func ValidWorkspaceID(s string) bool { return workspaceIDRule.MatchString(s) }
func ValidPersonaID(s string) bool   { return personaIDRule.MatchString(s) }
func ValidAddress(s string) bool     { return addressRule.MatchString(s) }

// RoleGrant is one app role the role map gives a persona.
type RoleGrant struct{ App, Role string }

// RoleMap is DEMO_PERSONA_ROLES_FILE: for each persona's key, the app roles
// it is given.
type RoleMap map[string][]RoleGrant

// ParseRoleMap reads the role map: one line per grant, the persona's key,
// the app and the role, separated by tabs or spaces. Blank lines and lines
// starting with # are skipped. Any other line, or a key that is not a
// persona's, is an error, and so is a persona given nothing.
func ParseRoleMap(r io.Reader) (RoleMap, error) {
	m := RoleMap{}
	keys := map[string]bool{}
	for _, p := range Personas {
		keys[p.Key] = true
	}
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			return nil, fmt.Errorf("line %d: want a persona, an app and a role", n)
		}
		if !keys[f[0]] {
			return nil, fmt.Errorf("line %d: %q is not a persona (member, volunteer or admin)", n, f[0])
		}
		m[f[0]] = append(m[f[0]], RoleGrant{App: f[1], Role: f[2]})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for _, p := range Personas {
		if len(m[p.Key]) == 0 {
			return nil, fmt.Errorf("the role map gives %s no role", p.Key)
		}
	}
	return m, nil
}

// TokenHashes are the SHA-256 hashes of the bearer tokens the personas API
// accepts: the current one and, during a rotation, the next.
type TokenHashes [][sha256.Size]byte

// ParseTokenHash reads one hash: 64 lower-case hex characters.
func ParseTokenHash(s string) ([sha256.Size]byte, error) {
	var h [sha256.Size]byte
	if len(s) != 2*sha256.Size || strings.ToLower(s) != s {
		return h, errors.New("must be the SHA-256 of the token, as 64 lower-case hex characters")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return h, errors.New("must be the SHA-256 of the token, as 64 lower-case hex characters")
	}
	copy(h[:], b)
	return h, nil
}

// Accepts reports, in time that does not depend on the token, whether
// token hashes to one of the hashes. An empty token is never accepted.
func (hs TokenHashes) Accepts(token string) bool {
	sum := sha256.Sum256([]byte(token))
	ok := 0
	for _, h := range hs {
		ok |= subtle.ConstantTimeCompare(sum[:], h[:])
	}
	return ok == 1 && token != ""
}
