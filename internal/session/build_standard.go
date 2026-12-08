//go:build !demo

package session

// legacyFlowNames is true in the standard build: until the fallback is
// removed, a flow cookie under its old, unprefixed name is still read
// (flowCookie).
const legacyFlowNames = true
