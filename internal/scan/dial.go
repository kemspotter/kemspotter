package scan

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// Every connection a measurement makes goes through newDialer, so that one
// rule can be put in front of all of them.
//
// Run by hand, the scanner connects wherever it is pointed: that is how a
// server inside a private network gets checked. Run as a public web page
// (serve.go) it is pointed by strangers, and must not be usable to reach the
// machines around the one it runs on. DialGuard is where that is enforced. It
// sees the address a connection is about to be made to, after any name has
// been resolved, so no redirect and no change of DNS answer gets round it.
var DialGuard func(network, address string, c syscall.RawConn) error

func newDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Control: DialGuard}
}

func DialTimeout(network, addr string, timeout time.Duration) (net.Conn, error) {
	return newDialer(timeout).Dial(network, addr)
}

var errNotPublic = errors.New("not a public address")

// PublicOnly is the guard a public checker runs under: a connection may go to
// a public address, on the port of a website, and nowhere else.
func PublicOnly(network, address string, _ syscall.RawConn) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return errNotPublic
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !publicAddr(addr) {
		return errNotPublic
	}
	if port != "443" && port != "80" {
		return errNotPublic
	}
	return nil
}

// notPublic lists what is never a website on the public internet: this
// machine, private and shared address space, link-local addresses (which is
// where a cloud keeps its metadata service), multicast, and the ranges set
// aside for documentation, testing and translation between address families.
var notPublic = prefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20",
)

// globalUnicast is the only part of IPv6 that public websites live in.
var globalUnicast = netip.MustParsePrefix("2000::/3")

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func publicAddr(addr netip.Addr) bool {
	if addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap() // ::ffff:10.0.0.1 is 10.0.0.1
	if addr.Is6() && !globalUnicast.Contains(addr) {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(addr) {
			return false
		}
	}
	return addr.IsValid()
}

// PublicIP is publicAddr for an address written as text.
func PublicIP(s string) bool {
	addr, err := netip.ParseAddr(s)
	return err == nil && publicAddr(addr)
}
