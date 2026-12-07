//go:build demo

package main

import "errors"

// buildIncomplete stops a demonstration build after its checks, before it
// serves anything: its sign-in, its personas and its capture transport are
// not yet in this build, so it must not serve. A later change removes this
// once each of them is in place.
func buildIncomplete() error {
	return errors.New("the demonstration sign-in is not complete in this build, so the demonstration gateway does not serve")
}
