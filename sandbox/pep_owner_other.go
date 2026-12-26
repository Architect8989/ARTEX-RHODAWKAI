//go:build !unix

package sandbox

import "os"

// pepFileOwner has no numeric-owner source on non-unix runner builds (the
// runner itself only ships on linux; the !unix variant exists to keep the
// cross-compilation CI gate green). Ownership checks degrade to "unknown",
// which makes repairPEPDirContents fail closed instead of skipping.
func pepFileOwner(os.FileInfo) (uid, gid int, ok bool) { return 0, 0, false }
