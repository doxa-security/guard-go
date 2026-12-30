package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// The owner's own rules on who may come in, as in the main guard (src/guard/access.ts).
//
// A block rule refuses addresses, pages, methods or a mix of them. An allow rule trusts an address: Shield's checks, limits
// and bans don't stop it, but what it does is still written down. When both match, the block wins.
//
// An address in a header can be made up by anyone. So an allow rule, and the "except" list of a block rule, count only when
// the address is certain (sureOf): the app passed the address check, and the request came the way that was checked.
//
// A rule with anything in it that this guard doesn't know is skipped whole, never followed in part, and never costs the other
// rules. Every guard does the same (guards/shared-cases.json). That is why the rules are read from JSON by hand: a struct
// would drop a field it doesn't know without a word.

const (
	// checkPath is where the address check asks. Nothing answers there: the request goes on to the app like any other.
	checkPath = "/.well-known/doxa-address-check/"
	// The widest range that may be trusted: 4,096 IPv4 addresses, or one IPv6 site.
	widestTrust4, widestTrust6 = 20, 48
	// doxaBlocks is the rule Doxa fills by itself with addresses attacking now. The owner's allow rules come before it, after
	// every other block.
	doxaBlocks = "doxa-blocked-addresses"
	// What events say of the owner's own rules.
	ownerBlock = "Your own block rule"
	ownerAllow = "Your own allow rule"
	// What an event says when an address is on a list, but may be made up.
	unsureAddress = "unsure_address"
)

var (
	accessMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	accessFields  = []string{"id", "do", "ips", "paths", "methods", "except", "until"}

	// Headers in which proxies, hosting companies and server software write a visitor's address.
	addressHeaders = []string{
		"X-Forwarded-For", "X-Real-Ip", "True-Client-Ip", "X-Client-Ip", "Cf-Connecting-Ip", "Forwarded", "Cf-Connecting-Ipv6", "Fastly-Client-Ip", "Fly-Client-Ip", "X-Cluster-Client-Ip",
		"X-Envoy-External-Address", "X-Original-Forwarded-For", "X-Appengine-User-Ip", "X-Azure-Clientip", "Do-Connecting-Ip", "X-Nf-Client-Connection-Ip", "Client-Ip", "X-Remote-Ip", "X-Originating-Ip",
	}
	pageHeaders   = []string{"X-Original-Url", "X-Rewrite-Url"}
	methodHeaders = []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override"}

	checkCode = regexp.MustCompile(`^[a-z0-9]{20,64}$`)
	endShape  = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,3})?Z$`)
	siteStart = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*`)
	// The field in which a form asks for another method: _method=DELETE or "_method":"DELETE".
	methodField = regexp.MustCompile(`(?i:_method)[^A-Za-z0-9_]+([A-Za-z]{3,7})`)
	methodPart  = regexp.MustCompile(`(?i:(?:name[*0-9]*[ \t]*=|content-id[ \t]*:)[ \t\r\n]*(?:[a-z0-9-]*'[a-z-]*')?["']?_method)`)
	partValue   = regexp.MustCompile(`^[ \t\r\n]*([A-Za-z]{3,7})`)
)

// methodSet is some of accessMethods, one bit each.
type methodSet uint8

// ordinary are the methods of ordinary visits: a block of these on every page, for everyone, would close the site.
var ordinary = methodOf("GET") | methodOf("HEAD") | methodOf("POST") | methodOf("OPTIONS")

// methodOf is empty for a method that no rule can name.
func methodOf(name string) methodSet {
	for i, m := range accessMethods {
		if strings.EqualFold(name, m) {
			return 1 << i
		}
	}
	return 0
}

// accessRule is a rule that this guard can follow.
type accessRule struct {
	id      string
	allow   bool
	ips     *addressSet // nil: every address
	paths   []string    // nil: every page. Of a block rule as pagesOver writes them, of an allow rule as they are compared
	methods methodSet   // 0: every method
	except  *addressSet
	ends    bool
	until   time.Time
}

func (r *accessRule) ended(now time.Time) bool { return r.ends && !r.until.After(now) }

// readAccessRule reads a rule, or says why this guard can't follow it.
func readAccessRule(raw any) (*accessRule, string) {
	sent, ok := raw.(map[string]any)
	if !ok {
		return nil, "it is not a rule"
	}
	r := &accessRule{}
	if r.id, ok = sent["id"].(string); !ok || !idRe.MatchString(r.id) {
		return nil, "its id must be lower-case letters, digits, - or _"
	}
	do, _ := sent["do"].(string)
	if r.allow = do == "allow"; !r.allow && do != "block" {
		return nil, `do must be "block" or "allow"`
	}
	var unknown []string
	for field := range sent {
		if !slices.Contains(accessFields, field) {
			unknown = append(unknown, field)
		}
	}
	if len(unknown) > 0 {
		return nil, fmt.Sprintf(`this guard does not know "%s"`, cut(slices.Min(unknown), 40))
	}
	// A list that is there but empty is a mistake, never "every address" or "every page".
	list := func(field string, ok func(string) bool) (out []string, good bool) {
		v, there := sent[field]
		if !there {
			return nil, true
		}
		all, _ := v.([]any)
		for _, v := range all {
			s, text := v.(string)
			if !text || !ok(s) {
				return nil, false
			}
			out = append(out, s)
		}
		return out, len(out) > 0 && len(out) <= 1_000
	}
	readable := func(s string) bool { _, ok := readRange(s); return ok }
	trusted := func(s string) bool {
		r, ok := readRange(s)
		return ok && (r.Addr().Is4() && r.Bits() >= widestTrust4 || r.Addr().Is6() && r.Bits() >= widestTrust6)
	}

	from, why := readable, "ips must be addresses or ranges"
	if r.allow {
		from, why = trusted, "ips must be addresses, or ranges no wider than /20 (IPv4) or /48 (IPv6)"
	}
	ips, ok := list("ips", from)
	if !ok {
		return nil, why
	}
	if ips != nil {
		r.ips = newAddressSet(ips)
	}
	paths, ok := list("paths", pathRe.MatchString)
	if !ok {
		return nil, "paths must start with / and use plain characters"
	}
	if until, there := sent["until"]; there {
		if r.until, r.ends = readUntil(until); !r.ends {
			return nil, "until must be a moment in UTC, such as 2027-01-31T12:00:00.000Z"
		}
	}
	_, methods := sent["methods"]
	_, except := sent["except"]
	if r.allow {
		if ips == nil {
			return nil, "an allow rule needs an address"
		}
		if methods || except {
			return nil, "an allow rule has no methods and no except"
		}
		for _, p := range paths {
			if p = MatchPath(p); len(p) > 1 {
				p = strings.TrimSuffix(p, "/")
			}
			r.paths = append(r.paths, p)
		}
		return r, ""
	}

	names, ok := list("methods", func(s string) bool { return slices.Contains(accessMethods, s) })
	if !ok {
		return nil, "methods must be some of " + strings.Join(accessMethods, ", ")
	}
	for _, name := range names {
		r.methods |= methodOf(name)
	}
	apart, ok := list("except", trusted)
	if !ok {
		return nil, "except must be addresses, or ranges no wider than /20 (IPv4) or /48 (IPv6)"
	}
	if apart != nil {
		r.except = newAddressSet(apart)
	}
	for _, p := range paths {
		over := pagesOver(MatchPath(p), len(p))
		r.paths = append(r.paths, over[len(over)-1])
	}
	if ips == nil && (paths == nil || slices.Contains(r.paths, "/")) && (!methods || r.methods&ordinary != 0) {
		return nil, "it would close the site for everyone"
	}
	if r.methods&methodOf("GET") != 0 {
		r.methods |= methodOf("HEAD")
	}
	return r, ""
}

// readUntil reads when a rule ends. ok is false for a date that not every guard reads the same.
func readUntil(v any) (t time.Time, ok bool) {
	s, _ := v.(string)
	if !endShape.MatchString(s) {
		return t, false
	}
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil
}

// accessRules are an app's access rules, read once.
type accessRules struct {
	problems       []string // what was skipped, and why
	blocks, allows []*accessRule
	checked        bool // the app passed the address check, with this many proxies
	hops           int
	proxies        *addressSet
	replaced       bool // the server puts the visitor's address, from a header, in the place of who connected, and the owner agreed
	depth          int  // how many parts the longest page of a block rule has

	mu    sync.Mutex
	codes map[string]bool // of an address check that is going on
	idle  bool            // nothing to do for any request
}

func newAccessRules(raw json.RawMessage) *accessRules {
	a := &accessRules{codes: map[string]bool{}}
	const unreadable = "The access rules could not be read."
	var v any
	read := json.NewDecoder(bytes.NewReader(raw))
	read.UseNumber() // or one number too large to hold would cost all of the rules
	_ = read.Decode(&v)
	sent, ok := v.(map[string]any)
	if !ok {
		a.problems = append(a.problems, unreadable)
	}
	texts := func(v any) (out []string) {
		all, _ := v.([]any)
		for _, v := range all {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	if n, ok := sent["hops"].(json.Number); ok {
		if f, err := n.Float64(); err == nil && f >= 0 && f <= 20 && f == float64(int(f)) {
			a.checked, a.hops = true, int(f)
		}
	}
	a.proxies = newAddressSet(texts(sent["proxies"]))
	a.replaced = sent["replaced"] == true
	for _, code := range texts(sent["check"]) {
		if checkCode.MatchString(code) && len(a.codes) < 10 {
			a.codes[code] = true
		}
	}
	rules, ok := sent["rules"].([]any)
	if _, there := sent["rules"]; there && !ok {
		a.problems = append(a.problems, unreadable)
	}
	ids := map[string]bool{}
	for _, raw := range rules {
		r, why := readAccessRule(raw)
		if why == "" && ids[r.id] {
			why = "its id is used twice"
		}
		if why != "" {
			id := "?"
			if sent, _ := raw.(map[string]any); sent != nil {
				if s, ok := sent["id"].(string); ok {
					id = cut(s, 63)
				}
			}
			a.problems = append(a.problems, fmt.Sprintf("Access rule %s was skipped: %s.", id, why))
			continue
		}
		ids[r.id] = true
		if r.allow {
			a.allows = append(a.allows, r)
			continue
		}
		a.blocks = append(a.blocks, r)
		for _, p := range r.paths {
			a.depth = max(a.depth, strings.Count(p, "/"))
		}
	}
	a.idle = len(a.blocks) == 0 && len(a.allows) == 0 && len(a.codes) == 0
	return a
}

// codeIn is the code of an address check that asks for this page, or "". Each is given once: a second request with it is any
// other request.
func (a *accessRules) codeIn(path string) string {
	code, asks := strings.CutPrefix(path, checkPath)
	if !asks {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.codes[code] {
		return ""
	}
	delete(a.codes, code)
	return code
}

// sureOf says whether the visitor can't have made this address up. The app must have passed the address check with the proxy
// setting this copy has, and the request must have come the way that was checked: who connected, and every address after the
// visitor's in X-Forwarded-For, are proxies on the list.
func (a *accessRules) sureOf(address netip.Addr, req *Request) bool {
	if !a.checked || req.Proxies != a.hops || !address.IsValid() || isPrivateAddr(address) { // a private one is a proxy, or something of the owner's own
		return false
	}
	peer := readAddress(hostOf(req.Peer))
	if !peer.IsValid() || !a.replaced && namesPeer(req, peer) {
		return false
	}
	if a.hops == 0 {
		return peer == address
	}
	forwarded := forwardedList(req.header("X-Forwarded-For"))
	at := visitorAt(forwarded, a.hops)
	return at >= 0 && readAddress(forwarded[at]) == address && a.proxies.has(peer) &&
		!slices.ContainsFunc(forwarded[at+1:], func(p string) bool { return !a.proxies.has(readAddress(p)) })
}

// ---- Pages ----

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// trimPart is a part of a path without the blanks around it and the dots after it, which some servers leave out.
func trimPart(s string) string {
	for len(s) > 0 && s[0] <= ' ' {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] <= ' ' || s[len(s)-1] == '.') {
		s = s[:len(s)-1]
	}
	return s
}

// readPage is what an app reads of a page: what follows a ; or # both left out and kept, since in /x;%2f../admin an app that
// undoes %2f first finds /admin.
func readPage(p string) []string {
	if strings.ContainsAny(p, ";#") {
		return []string{MatchPath(p), readPath(p)}
	}
	return []string{MatchPath(p)}
}

// pageForms is a page in every way an app may read it. settled: undoing it a further time adds nothing.
//
//   - Once, and again for apps that undo %25 twice.
//   - Undone to the end before .. is worked out, as in /x/%252e/../admin.
//   - With .. never worked out: an app that goes by the first part of a path takes /admin/../x to what serves /admin.
//   - Up to a ? that was sent as %3f: some servers run /admin.php for /admin.php%3fx.
func pageForms(path string) (forms []string, settled bool) {
	add := func(form string) {
		if !slices.Contains(forms, form) {
			forms = append(forms, form)
		}
	}
	last := []string{path}
	for times := 0; times <= 3 && !settled; times++ {
		seen := len(forms)
		for _, p := range last {
			if times > 0 && !strings.ContainsAny(p, "%;#") {
				continue // the rest was undone the first time
			}
			for _, form := range readPage(p) {
				add(form)
			}
		}
		last = forms[seen:len(forms):len(forms)]
		if settled = len(last) == 0; times == 3 {
			forms = forms[:seen]
		}
	}
	if strings.Contains(path, "%") || strings.Contains(path, "..") {
		plain := path
		for range 3 {
			plain = plainPath(plain)
			add(plain)
			cut := plain
			if at := strings.IndexAny(plain, "?#"); at >= 0 {
				cut = plain[:at]
			}
			add(pathParams.ReplaceAllString(cut, ""))
			for _, form := range readPage(plain) {
				add(form)
			}
		}
		settled = settled && plainPath(plain) == plain
		for _, form := range forms {
			cut, _, _ := strings.Cut(form, "?")
			add(cut)
		}
	}
	return forms, settled
}

// pagesOver lists the pages a request is under, at most depth parts deep: /admin/users.json is under /, /admin, /admin/users
// and itself.
func pagesOver(form string, depth int) []string {
	out, at := []string{"/"}, ""
	for n, rest, more := 0, form[min(1, len(form)):], true; more && n < depth; {
		var part string
		part, rest, more = strings.Cut(rest, "/")
		if part = trimPart(part); part == "" {
			continue
		}
		// /admin.json is /admin in many frameworks, whatever the ending. Only /v1.1 is not /v1: that dot stands in a number.
		if dot := strings.LastIndexByte(part, '.'); dot > 0 && !(isDigit(part[dot-1]) && isDigit(part[dot+1])) {
			out = append(out, at+"/"+part[:dot])
		}
		at += "/" + part
		out = append(out, at)
		n++
	}
	return out
}

// wellUnder says whether a page is under one of these entries, just as it came and in every way an app might read it.
func wellUnder(path string, entries []string) bool {
	forms, settled := pageForms(path)
	forms = append(forms, strings.ToLower(path))
	return settled && !strings.Contains(path, "#") && slices.ContainsFunc(entries, func(e string) bool {
		return !slices.ContainsFunc(forms, func(f string) bool { return !underPath(f, e) })
	})
}

// ---- What a request says ----

// header is all of the headers of this name, joined with a comma.
func (r *Request) header(name string) string { return strings.Join(r.Header.Values(name), ",") }

// quad finds IPv4 addresses, whatever stands around them.
var quad = regexp.MustCompile(`[0-9]{1,3}(?:\.[0-9]{1,3}){3}`)

var (
	forwardedFor = regexp.MustCompile(`(?i:for)[ \t]{0,20}=[ \t]{0,20}"?\[?([^\s,;"\]]*)`)
	hiddenName   = regexp.MustCompile(`^_[^:]*(?::[0-9]*)?$`) // what a proxy may write in place of an address
	portAfter    = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|):[0-9]+$`)
)

// unreadable says whether a header holds something in the place of an address that can't be read plainly. Server software
// may still make an address of it, as of 203.0.113.007 or 0xcb.0.113.7, so nobody can tell whose.
func unreadable(name, text string, words []string) bool {
	if strings.EqualFold(name, "Forwarded") {
		words = nil
		for _, m := range forwardedFor.FindAllStringSubmatch(text, -1) {
			words = append(words, m[1])
		}
	}
	return slices.ContainsFunc(words, func(s string) bool {
		s = portAfter.ReplaceAllString(s, "$1")
		return s != "" && !hiddenName.MatchString(s) && !strings.EqualFold(s, "unknown") && !readAddress(s).IsValid()
	})
}

// namesPeer says whether a header of the request names who connected, or may do so. Then server software may have put a header's address in
// its place, as RealIP of chi does. An IPv4 address counts whatever stands around it, such as a port that is none: that
// software may cut it off, and "1.2.3.4:x" must not go unseen here.
func namesPeer(req *Request, peer netip.Addr) bool {
	for _, name := range addressHeaders {
		text := req.header(name)
		if text == "" {
			continue
		}
		// Whatever its form: "1.2.3.4, 5.6.7.8", or Forwarded's for="[2001:db8::1]:443".
		words := strings.FieldsFunc(text, func(r rune) bool { return r <= ' ' || strings.ContainsRune(`,;="[]`, r) })
		for _, s := range append(words, quad.FindAllString(text, -1)...) {
			if readAddress(hostOf(s)) == peer {
				return true
			}
		}
		if unreadable(name, text, words) {
			return true
		}
	}
	return false
}

// methodsAsked are the methods a request asks for in its headers, address or form, in place of its own.
func methodsAsked(req *Request) (out methodSet) {
	for _, name := range methodHeaders {
		for _, word := range strings.FieldsFunc(req.header(name), func(r rune) bool { return (r|0x20) < 'a' || (r|0x20) > 'z' }) {
			out |= methodOf(word)
		}
	}
	for _, text := range append(readings(req.Query), readings(req.Body)...) {
		if hasMethodField(text) || strings.Contains(text, `\`) && hasMethodField(strings.ReplaceAll(text, `\`, "")) {
			out |= methodsIn(text)
		}
	}
	return out
}

// methodsIn are the methods that fields in this text ask for. As a part of an upload a field has headers of its own, and its
// value stands after the first empty line. That is looked for step by step and only ever forwards, as in the main guard, so
// that no text takes long.
func methodsIn(text string) (out methodSet) {
	for _, m := range methodField.FindAllStringSubmatchIndex(text, -1) {
		out |= methodOf(text[m[2]:m[3]])
	}
	text = strings.ReplaceAll(text, `\`, "") // some read name="\_method" as _method
	for {
		part := methodPart.FindStringIndex(text)
		if part == nil {
			return out
		}
		value, found := afterEmptyLine(text[part[1]:])
		if !found {
			return out
		}
		if m := partValue.FindStringSubmatchIndex(value); m != nil {
			out |= methodOf(value[m[2]:m[3]])
		}
		text = value
	}
}

// afterEmptyLine is what follows the first empty line, whether lines end in \n or \r\n.
func afterEmptyLine(text string) (rest string, found bool) {
	for {
		if _, text, found = strings.Cut(text, "\n"); !found {
			return "", false
		}
		if rest, found = strings.CutPrefix(strings.TrimPrefix(text, "\r"), "\n"); found {
			return rest, true
		}
	}
}

// hasMethodField says whether "_method" is in a text, in capitals or not. Nearly no request has it, and this is much quicker
// than the patterns.
func hasMethodField(text string) bool {
	const field = "_method"
	for at := 0; ; at++ {
		next := strings.IndexByte(text[at:], '_')
		if next < 0 || len(text)-at-next < len(field) {
			return false
		}
		if at += next; strings.EqualFold(text[at:at+len(field)], field) {
			return true
		}
	}
}

// asking is one request, held against the rules. What costs something is worked out only when a rule asks for it, and once.
type asking struct {
	rules   *accessRules
	req     *Request
	now     time.Time
	address netip.Addr

	names       []string // the pages it may be for, its own first
	pages       map[string]bool
	elsewhere   map[string]bool // the pages the others are under
	methods     methodSet
	methodsRead bool
	sure        bool
	sureRead    bool
}

// pagesNamed are the page it asks for, and the others that some apps go to instead.
func (a *asking) pagesNamed() []string {
	if a.names != nil {
		return a.names
	}
	names := []string{a.req.Path}
	// An outer handler may have changed the address, as http.StripPrefix does. The app then goes by what that made of it.
	if app := a.req.AppPath; app != "" && app != a.req.Path {
		if came, err := url.PathUnescape(a.req.Path); err != nil || came != app {
			names = append(names, app)
		}
	}
	for _, name := range pageHeaders {
		text := strings.TrimSpace(a.req.header(name))
		if text == "" {
			continue
		}
		said := []string{text}
		if strings.Contains(text, ",") {
			said = append(said, strings.Split(text, ",")...)
		}
		for _, s := range said {
			if s = strings.TrimSpace(s); s == "" {
				continue
			}
			path, _, _ := strings.Cut(s[len(siteStart.FindString(s)):], "?")
			if path == "" {
				path = "/"
			}
			names = append(names, path)
		}
	}
	a.names = names
	return names
}

// over are all the pages that these are under, in every way an app may read them.
func (a *asking) over(names ...string) map[string]bool {
	pages := map[string]bool{}
	for _, name := range names {
		forms, _ := pageForms(name)
		for _, form := range forms {
			for _, page := range pagesOver(form, a.rules.depth) {
				pages[page] = true
			}
		}
	}
	return pages
}

func (a *asking) isSure() bool {
	if !a.sureRead {
		a.sure, a.sureRead = a.rules.sureOf(a.address, a.req), true
	}
	return a.sure
}

// blocked says whether a block rule refuses the request. unsure: its address is on the except list, but it may be made up.
func (a *asking) blocked(r *accessRule) (hit, unsure bool) {
	if r.ended(a.now) || r.ips != nil && !r.ips.has(a.address) {
		return false, false
	}
	if r.paths != nil {
		// The page itself first: whatever is wrong with a header, that one is closed.
		if a.pages == nil {
			a.pages = a.over(a.req.Path)
		}
		if !slices.ContainsFunc(r.paths, func(p string) bool { return a.pages[p] }) {
			if a.elsewhere == nil {
				a.elsewhere = a.over(a.pagesNamed()[1:]...)
			}
			if !slices.ContainsFunc(r.paths, func(p string) bool { return a.elsewhere[p] }) {
				return false, false
			}
		}
	}
	if r.methods != 0 && r.methods&methodOf(a.req.Method) == 0 {
		if !a.methodsRead {
			a.methods, a.methodsRead = methodsAsked(a.req), true
		}
		if r.methods&a.methods == 0 {
			return false, false
		}
	}
	if r.except == nil || !r.except.has(a.address) {
		return true, false
	}
	return !a.isSure(), true
}

// allowedBy is the id of the allow rule for this request, or "".
func (a *asking) allowedBy() string {
	for _, r := range a.rules.allows {
		if r.ended(a.now) || !r.ips.has(a.address) {
			continue
		}
		if r.paths == nil || !slices.ContainsFunc(a.pagesNamed(), func(p string) bool { return !wellUnder(p, r.paths) }) {
			return r.id
		}
	}
	return ""
}

// checkDetail is what Doxa gets to hear of an address check: how this copy of the app saw the request that carried the code.
func checkDetail(code string, req *Request) string {
	plain := func(s string) string { return unprintable.ReplaceAllString(s, "?") }
	from := hostOf(req.Peer)
	named := "no"
	if peer := readAddress(from); peer.IsValid() && namesPeer(req, peer) {
		named = "yes"
	}
	forwarded := plain(req.header("X-Forwarded-For"))
	return fmt.Sprintf("code=%s; peer=%s; hops=%d; named=%s; platform=; forwarded=%s", code, cut(plain(from), 60), req.Proxies, named, forwarded[max(0, len(forwarded)-400):])
}

// ---- In the guard ----

// SkippedRules says which of the owner's block and allow rules this guard could not follow, and why. The other rules hold.
func (g *Guard) SkippedRules() []string {
	if g.access == nil {
		return nil
	}
	return slices.Clone(g.access.problems)
}

// byOwner is what the owner's own rules say of a request: refuse it, let it through, or nothing (nil). Blocks come first, so
// they win.
func (g *Guard) byOwner(req *Request) *Decision {
	g.answerCheck(req)
	ask := asking{rules: g.access, req: req, now: g.now(), address: readAddress(req.IP)}
	for _, r := range g.access.blocks {
		if hit, unsure := g.refusedBy(&ask, r); hit {
			detail := ""
			if unsure {
				detail = unsureAddress
			}
			d := g.caught(Rule{ID: r.id, Reason: ownerBlock}, Decision{Block: true, Status: http.StatusForbidden}, detail, true, false, *req)
			return &d
		}
	}
	if len(g.access.allows) == 0 {
		return nil
	}
	return g.trusted(&ask)
}

// answerCheck tells Doxa how the request of an address check came in. After a fault in it the owner's rules still hold.
func (g *Guard) answerCheck(req *Request) {
	defer func() {
		if p := recover(); p != nil {
			g.fault(*req, p, true)
		}
	}()
	if code := g.access.codeIn(req.Path); code != "" {
		g.emit(Event{At: g.now().UTC().Format(time.RFC3339Nano), RuleID: "address-check", Action: addressCheck, IP: req.IP, Method: req.Method, Path: checkPath, Reason: "The address check from the dashboard", Detail: checkDetail(code, req)})
	}
}

// refusedBy asks one block rule. A fault in it is reported, and the other rules still hold.
func (g *Guard) refusedBy(ask *asking, r *accessRule) (hit, unsure bool) {
	defer func() {
		if p := recover(); p != nil {
			hit = false
			g.fault(*ask.req, p, true)
		}
	}()
	return ask.blocked(r)
}

// trusted asks the allow rules. After a fault in them the normal checks apply.
func (g *Guard) trusted(ask *asking) (d *Decision) {
	req := ask.req
	defer func() {
		if p := recover(); p != nil {
			d = nil
			g.fault(*req, p, true)
		}
	}()
	id := ask.allowedBy()
	if id == "" {
		return nil
	}
	if !ask.isSure() {
		g.letThrough(Event{RuleID: id, Action: "unsure"}, req)
		return nil
	}
	ip, ok := parseIP(req.IP)
	for _, r := range g.cfg.Rules {
		if r.Kind != "block_ip" || r.ID == doxaBlocks {
			continue
		}
		if d, detail, quiet := g.decide(r, nil, ip, ok, *req); d != nil {
			refused := g.caught(r, *d, detail, quiet, false, *req)
			return &refused
		}
	}
	e := g.noticed(req, g.skipped(ip, ok, req.Path), ip, ok)
	e.RuleID, e.Action = id, "allowed"
	g.letThrough(e, req)
	g.stats.allowed.Add(1)
	return &Decision{Allowed: id}
}

// noticed is what Shield would have said of a request that the owner's allow rule lets through. Nothing is counted.
func (g *Guard) noticed(req *Request, skip []string, ip netip.Addr, ipOK bool) Event {
	for _, r := range g.cfg.Rules {
		t := g.trackers[r.ID]
		if t == nil {
			continue
		}
		if signal, detail, matched := t.look(req.Method, req.Path, req.Query, skip); signal != "" {
			return Event{Detail: detail, Matched: matched}
		}
		if v := t.onBody(req.Body, skip); v.block {
			return Event{Detail: v.detail, Matched: v.matched}
		}
	}
	for _, r := range g.cfg.Rules {
		if r.Kind != "bot" {
			continue
		}
		if d, detail, _ := g.decide(r, skip, ip, ipOK, *req); d != nil {
			return Event{Detail: detail, Tool: g.toolIn(detail, req.UserAgent)}
		}
	}
	return Event{}
}

// letThrough sums what the owner's allow rules did, or would have done.
func (g *Guard) letThrough(e Event, req *Request) {
	e.At, e.IP, e.Method, e.Reason = g.now().UTC().Format(time.RFC3339Nano), req.IP, req.Method, ownerAllow
	if e.Detail != "" { // of an ordinary request only that it came is kept, not where it went
		e.Path = cut(req.Path, 200)
	}
	g.addToTally(e, &g.passed)
}
