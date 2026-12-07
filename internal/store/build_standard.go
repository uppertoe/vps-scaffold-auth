//go:build !demo

package store

// demoBuild is false in the standard build: a database marked by a
// demonstration build is refused (demo_marker.go).
const demoBuild = false
