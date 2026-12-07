package main

import (
	"fmt"
	"io"
	"runtime/debug"

	"github.com/uppertoe/vps-scaffold-auth/internal/config"
)

// runVersion prints the build (standard or demo, as the image's label
// org.backbar.gateway.build names it) and the source revision, if the
// binary records one, on one line.
func runVersion(stdout io.Writer) int {
	rev := "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && s.Value != "" {
				rev = s.Value
			}
		}
	}
	fmt.Fprintf(stdout, "interlock build=%s revision=%s\n", config.Build, rev)
	return 0
}
