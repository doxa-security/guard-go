package guard

import (
	"net/netip"
	"strconv"
	"strings"
)

// Addresses as the owner's block and allow rules and the blocked addresses read them, the same in every guard
// (src/guard/ip.ts). The standard library alone reads ranges written as IPv6 differently: to it ::ffff:203.0.113.0/120 holds
// no IPv4 address.

// readAddress reads one address however it is written, or gives the zero Addr for anything else. ::ffff:203.0.113.7 is
// 203.0.113.7, and a zone is left out.
func readAddress(s string) netip.Addr {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "%")
	a, _ := netip.ParseAddr(s)
	return a.Unmap()
}

// readRange reads an entry of a list: an address, or a range such as 203.0.113.0/24. ok is false for one that not every
// guard could read.
func readRange(entry string) (r netip.Prefix, ok bool) {
	base, size, ranged := strings.Cut(entry, "/")
	at, err := netip.ParseAddr(base)
	if err != nil || at.Zone() != "" {
		return r, false
	}
	skip := 0
	if at.Is4In6() { // an IPv4 range written as IPv6: its first 96 bits are the same for all of them
		at, skip = at.Unmap(), 96
	}
	bits := at.BitLen()
	if ranged {
		n, err := strconv.ParseUint(size, 10, 8)
		if err != nil || len(size) > 1 && size[0] == '0' {
			return r, false
		}
		bits = int(n) - skip
	}
	r, err = at.Prefix(bits)
	return r, err == nil
}

// addressSet is a list of addresses and ranges, read once, so that asking whether it holds an address costs the same however
// long it is.
type addressSet struct {
	ranges    map[netip.Prefix]struct{}
	four, six []int // how long the ranges in it are
}

// newAddressSet leaves out what can't be read.
func newAddressSet(entries []string) *addressSet {
	s := &addressSet{ranges: make(map[netip.Prefix]struct{}, len(entries))}
	have := map[[2]int]bool{}
	for _, entry := range entries {
		r, ok := readRange(entry)
		if !ok {
			continue
		}
		s.ranges[r] = struct{}{}
		kind := [2]int{r.Addr().BitLen(), r.Bits()}
		switch {
		case have[kind]:
		case r.Addr().Is4():
			s.four = append(s.four, r.Bits())
		default:
			s.six = append(s.six, r.Bits())
		}
		have[kind] = true
	}
	return s
}

func (s *addressSet) has(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	sizes := s.six
	if a.Is4() {
		sizes = s.four
	}
	for _, bits := range sizes {
		r, _ := a.Prefix(bits)
		if _, ok := s.ranges[r]; ok {
			return true
		}
	}
	return false
}
