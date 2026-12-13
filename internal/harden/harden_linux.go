//go:build linux

// Package harden keeps key material out of places it could leak from: swap, core dumps, and other processes of the same user
package harden

import (
	"fmt"
	"syscall"
)

const (
	prSetDumpable = 4
	mclCurrent    = 1
	mclFuture     = 2
	mclOnFault    = 4
)

// Process makes the process non-dumpable (no core file, no ptrace or /proc/PID/mem from same-uid processes), and locks its memory so a key is
// never paged to swap --> the lock is attempted only with an unlimited RLIMIT_MEMLOCK (the systemd unit sets it), because locking future
// mappings under a small limit makes later Go allocations fail
func Process() (locked bool, err error) {
	syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0})
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return false, fmt.Errorf("prctl(PR_SET_DUMPABLE): %w", errno)
	}

	var lim syscall.Rlimit
	if err := syscall.Getrlimit(8 /* RLIMIT_MEMLOCK */, &lim); err != nil {
		return false, nil
	}
	if lim.Cur != ^uint64(0) {
		return false, nil
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_MLOCKALL, mclCurrent|mclFuture|mclOnFault, 0, 0); errno != 0 {
		if _, _, errno = syscall.Syscall(syscall.SYS_MLOCKALL, mclCurrent|mclFuture, 0, 0); errno != 0 {
			return false, fmt.Errorf("mlockall: %w", errno)
		}
	}
	return true, nil
}
