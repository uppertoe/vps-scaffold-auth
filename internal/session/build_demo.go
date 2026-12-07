//go:build demo

package session

// legacyFlowNames is false in a demonstration build, which never set a flow
// cookie under an old name, so none is read (flowCookie).
const legacyFlowNames = false
