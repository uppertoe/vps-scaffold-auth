package passkey

// WithoutUserVerification returns rp with the user-verified check lifted. It
// exists only in the test binary, for the WebAuthn test vectors
// (w3c_vectors_test.go), and no build of the gateway can reach it.
func WithoutUserVerification(rp RelyingParty) RelyingParty {
	rp.uvNotRequired = true
	return rp
}
