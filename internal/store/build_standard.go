//go:build !demo

package store

import "database/sql"

// demoBuild is false in the standard build: a database marked by a
// demonstration build is refused (demo_marker.go).
const demoBuild = false

// demoTables makes nothing in the standard build, which has no
// demonstration tables.
func demoTables(*sql.Tx) error { return nil }
