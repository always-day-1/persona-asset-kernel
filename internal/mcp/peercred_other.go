//go:build !linux

package mcp

import "net"

// checkPeer relies on the 0600 socket mode on platforms without SO_PEERCRED.
func checkPeer(c net.Conn) error { return nil }
