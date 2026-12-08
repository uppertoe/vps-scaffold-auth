//go:build demo

package store

// demoBuild is true in a demonstration build: the database is marked as a
// demonstration's at its first start, and an unmarked one is refused
// (demo_marker.go).
const demoBuild = true
