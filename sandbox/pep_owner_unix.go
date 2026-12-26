//go:build unix

package sandbox

import (
	"os"
	"syscall"
)

// pepFileOwner extracts the numeric owner of a file or directory from the
// platform stat record. ok=false on file types or platforms that carry no
// numeric owner (never on the unix builds the runner ships in).
func pepFileOwner(info os.FileInfo) (uid, gid int, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}
