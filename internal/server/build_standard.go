//go:build !demo

package server

// adminPages is true in the standard build: the admin pages and the admin
// door (/admin/, /totp) are served. A demonstration build has no gateway
// administrators and serves neither (build_demo.go).
const adminPages = true
