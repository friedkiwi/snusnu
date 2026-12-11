package server

import "runtime/debug"

// Version identifies the running build, normally "<latest tag>-<short commit>"
// such as v0.1.0-8048556. Release builds set it with
//
//	-ldflags "-X github.com/friedkiwi/snusnu/concentrator/internal/server.Version=..."
//
// Without that, a build inside a git checkout reports its commit from the Go
// toolchain's VCS stamp, and any other build reports "dev".
var Version = ""

// BuildVersion is the version shown in the page footer and startup log.
func BuildVersion() string {
	if Version != "" {
		return Version
	}
	return versionFromBuildInfo(debug.ReadBuildInfo())
}

func versionFromBuildInfo(info *debug.BuildInfo, ok bool) string {
	if !ok {
		return "dev"
	}
	var revision string
	var modified bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if len(revision) > 7 {
		revision = revision[:7]
	}
	if revision == "" {
		return "dev"
	}
	if modified {
		return "dev-" + revision + "-dirty"
	}
	return "dev-" + revision
}
