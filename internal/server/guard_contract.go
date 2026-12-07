package server

import (
	"fmt"

	"github.com/uppertoe/vps-scaffold-auth/internal/roles"
)

// guardContractMin is the oldest guard contract this gateway relies on: the
// set of strip, header and cookie lines a server's Caddy catalogue must keep,
// which the catalogue declares on its first line (# guard-contract: N) and
// the scaffold's renderer copies into the manifest as @contract. Each
// version's lines are listed in caddy_contract_test.go, which holds every
// catalogue in this repository to the version it declares.
//
// Raise it only in a release after every server's catalogue declares the new
// version, since -check-config under GUARD_CONTRACT=enforce then stops the
// deploy of a server whose catalogue is older.
const guardContractMin = 1

// guardContractShortfall returns the operator's line when the manifest
// declares an older guard contract than this gateway relies on, or "" when
// it declares this one or a later one. The start logs the line as a warning;
// -check-config reports it as a warning or, under GUARD_CONTRACT=enforce, as
// a problem, which stops a deploy that runs the check.
func guardContractShortfall(m roles.Manifest) string {
	if m.Contract >= guardContractMin {
		return ""
	}
	declared := "declares no guard contract"
	if m.Contract > 0 {
		declared = fmt.Sprintf("declares guard contract %d", m.Contract)
	}
	return fmt.Sprintf("guard contract: the manifest %s and this gateway needs %d; copy deploy/auth.caddy from the gateway release into apps/auth/auth.caddy and render again", declared, guardContractMin)
}
