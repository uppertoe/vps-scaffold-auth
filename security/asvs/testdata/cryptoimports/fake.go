// Package fake is a fixture for TestCryptoInventoryDiscoversNewLibraries. It
// is never built: it imports libraries the gateway does not use, so that the
// inventory's discovery can be shown to find them.
package fake

import (
	_ "crypto/mlkem"
	_ "example.com/ordinary"
	_ "example.com/pqcrypto/slhdsa"
	_ "filippo.io/mlkem768"
	_ "github.com/cloudflare/circl/sign/mldsa/mldsa87"
)
