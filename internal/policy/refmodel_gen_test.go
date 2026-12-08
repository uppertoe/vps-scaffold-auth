package policy_test

import "github.com/uppertoe/vps-scaffold-auth/internal/testkit/refgen"

// The generator lives in internal/testkit/refgen, shared with the server
// tests. Every case comes from rand.PCG(seed, index), so a seed and an index
// reproduce a case exactly.

var genNow = refgen.GenNow

// GenCase builds case i of seed.
func GenCase(seed uint64, i int) Case { return refgen.GenCase(seed, i) }
