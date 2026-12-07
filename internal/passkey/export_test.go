package passkey

// WithoutUserVerification returns rp with the user-verified check lifted. It
// exists only in the test binary, for the WebAuthn test vectors
// (w3c_vectors_test.go), and no build of the gateway can reach it.
func WithoutUserVerification(rp RelyingParty) RelyingParty {
	rp.uvNotRequired = true
	return rp
}

// SetPolicy replaces the algorithm policy with algs until restore is called,
// as a later release that withdraws an algorithm would. It exists only in the
// test binary.
func SetPolicy(algs ...int) (restore func()) {
	saved := allowedAlgs
	allowedAlgs = algs
	return func() { allowedAlgs = saved }
}

// DuplicateMember is duplicateMember, for the differential test.
var DuplicateMember = duplicateMember
