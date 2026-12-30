package guard

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// FingerprintSource says where a client's TLS fingerprint (JA3 or JA4) comes from: what kind of program is connecting, read
// from how it opens a secure connection. The app cannot see that itself behind a proxy, but the edge that ends TLS can, and
// can pass it on in a header. With one, an attack bans that client at its address, not everybody who shares the address. It
// is never the fingerprint alone, which everyone with the same browser has.
//
// Anyone can send a header, and one who makes up a new fingerprint for each request is never banned. So the header is read
// only on connections from the proxies named here. The zero value reads none.
type FingerprintSource struct {
	// Header is what your TLS edge writes a JA3 or JA4 in, such as "x-ja4". The edge must overwrite any copy the visitor
	// sent. Prefer JA4: browsers shuffle what JA3 is made of.
	Header string
	// From lists the addresses or ranges of the proxies that connect to this app, such as "127.0.0.1" or "10.0.0.0/8". They
	// are compared with r.RemoteAddr, so put the guard outside any handler that changes that.
	From []string
}

// Validate returns what is wrong with it; empty when it is valid, or not set at all.
func (s FingerprintSource) Validate() []string {
	if s.Header == "" && len(s.From) == 0 {
		return nil
	}
	var problems []string
	if s.Header == "" {
		problems = append(problems, "Fingerprint needs the Header your proxy writes it in.")
	}
	if len(s.From) == 0 {
		problems = append(problems, "Fingerprint needs From, the addresses of the proxies that write it.")
	}
	for _, a := range s.From {
		if _, err := parsePrefix(a); err != nil {
			problems = append(problems, fmt.Sprintf("Fingerprint: From entry %q is not an address or range.", a))
		}
	}
	return problems
}

// reader gives what reads the fingerprint of a request, or "" when there is none to believe.
func (s FingerprintSource) reader() func(*http.Request) string {
	var from []netip.Prefix
	for _, a := range s.From {
		if p, err := parsePrefix(a); err == nil {
			from = append(from, p)
		}
	}
	return func(r *http.Request) string {
		// Who really connected, never an address from a header.
		peer, ok := parseIP(hostOf(r.RemoteAddr))
		if !ok || !slices.ContainsFunc(from, func(p netip.Prefix) bool { return p.Contains(peer) }) {
			return ""
		}
		sent := r.Header.Values(s.Header)
		if len(sent) != 1 { // sent twice: one of them may be the visitor's own
			return ""
		}
		return cleanFingerprint(sent[0])
	}
}

// cleanFingerprint is a fingerprint as it is counted, or "" for anything else. Then the address is used. It is folded
// first, because to Go's patterns and lower case some letters outside ASCII are the same as an ASCII one.
func cleanFingerprint(value string) string {
	v := strings.ToLower(strings.TrimSpace(fold(value)))
	if !fingerprintShape.MatchString(v) {
		return ""
	}
	return v
}
