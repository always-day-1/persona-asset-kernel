//go:build linux

package mcp

import (
	"fmt"
	"net"
	"os"
	"syscall"
)

// checkPeer rejects Unix socket peers running under a different uid.
// The 0600 socket mode is the primary boundary; this is defense in depth.
func checkPeer(c net.Conn) error {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return nil
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return err
	}
	if credErr != nil {
		return credErr
	}
	if int(cred.Uid) != os.Getuid() {
		return fmt.Errorf("peer uid %d does not match server uid %d", cred.Uid, os.Getuid())
	}
	return nil
}
