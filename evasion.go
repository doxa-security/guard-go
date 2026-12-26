package guard

import (
	"net/netip"
	"regexp"
	"strings"
)

var (
	pathParams  = regexp.MustCompile(`;[^/]*`)
	asciiEscape = regexp.MustCompile(`%[0-7][0-9a-fA-F]`)
	withPort    = regexp.MustCompile(`^(?:(\d+\.\d+\.\d+\.\d+):\d+|\[([^\]]+)\](?::\d+)?)$`)
)

// MatchPath gives a path as the app is likely to read it, for matching against a rule: /AUTH, //auth, /%61uth, /./auth and
// /x/../auth are all /auth. Only used to compare; events keep the path as it came.
func MatchPath(path string) string {
	p := pathParams.ReplaceAllString(path, "")
	p = asciiEscape.ReplaceAllStringFunc(p, func(e string) string { return string(rune(unhex(e[1])<<4 | unhex(e[2]))) })
	b := []byte(strings.ReplaceAll(p, `\`, "/"))
	for i, ch := range b {
		if ch >= 'A' && ch <= 'Z' {
			b[i] = ch + 'a' - 'A'
		}
	}
	parts := strings.Split(string(b), "/")
	out := []string{}
	for _, s := range parts {
		switch s {
		case "", ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, s)
		}
	}
	last := parts[len(parts)-1]
	end := ""
	if len(out) > 0 && (last == "" || last == "." || last == "..") {
		end = "/"
	}
	return "/" + strings.Join(out, "/") + end
}

// PathAllowed reports whether a path, as it was sent, is opted out of guarding by one of these path prefixes. It must be
// under the prefix both as an app might read it and just as it came: /admin/..%2fapi/payments can be read as
// /api/payments, but an app may still serve /admin. A blank prefix, such as an unset setting, opts nothing out.
func PathAllowed(path string, prefixes []string) bool {
	if len(prefixes) == 0 {
		return false
	}
	read, came := MatchPath(path), strings.ToLower(path)
	for _, p := range prefixes {
		if strings.TrimSpace(p) == "" {
			continue
		}
		p = MatchPath(p)
		if underPath(read, p) && underPath(came, strings.TrimSuffix(p, "/")) {
			return true
		}
	}
	return false
}

func unhex(c byte) byte {
	switch {
	case c >= 'a':
		return c - 'a' + 10
	case c >= 'A':
		return c - 'A' + 10
	}
	return c - '0'
}

// ClientAddress gives the visitor's address behind proxies. Each proxy adds the address it was called from at the end of
// X-Forwarded-For, and the visitor can write anything before that, so this counts from the end. proxies is how
// many there are (0: trust none). Private addresses there are proxies of your own and are passed over.
// Kept the same in every guard (guards/shared-cases.json).
func ClientAddress(forwarded, remote string, proxies int) string {
	if remote == "" {
		remote = "unknown"
	}
	if proxies < 1 {
		return remote
	}
	all := []string{}
	for _, s := range strings.Split(forwarded, ",") {
		if s = withPort.ReplaceAllString(strings.TrimSpace(s), "${1}${2}"); s != "" {
			all = append(all, s)
		}
	}
	// Fewer than the proxies there are: this did not come through all of them.
	if len(all) < proxies {
		return remote
	}
	seen := all[:len(all)-proxies+1]
	for i := len(seen) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(seen[i])
		if err != nil || !isPrivateAddr(a.Unmap().WithZone("")) {
			return seen[i]
		}
	}
	return seen[len(seen)-1]
}

func isPrivateAddr(a netip.Addr) bool {
	for _, p := range privateNets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
