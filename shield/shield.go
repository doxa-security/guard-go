// Package shield is the turnkey Doxa Shield middleware for Go net/http apps.
//
// It sets up the engine (github.com/doxa-security/guard-go) with safe defaults: a fault in the guard lets the request
// through, the visitor's address is taken from X-Forwarded-For, findings are kept in a file, and with an app key
// (DOXA_KEY) the rules come from Doxa and the findings go to it. One import and one call:
//
//	mux := http.NewServeMux()
//	// ... register your handlers on mux ...
//	guarded := shield.WithShield(shield.Options{})(mux)
//	log.Fatal(http.ListenAndServe(":8080", guarded))
//
// The guard checks EVERY request, signed-in users included: an attacker may hold valid or phished
// credentials, or simply register an account, so there is no "authenticated" exemption. The rules
// look for attack tools, secret files, attack strings and floods of sign-in attempts, logged in or not.
//
// It also reads what a request carries, such as a form, JSON or a webhook, and looks for attacks there: the first 1 MB before
// your handler starts, and the rest as your handler reads it. A request over the app's size limit is refused: 50 MB, unless
// the dashboard or Config.Size says otherwise.
// That happens inside the app: only the short piece that gives an attack away is sent to Doxa. An attack there refuses that request and never
// bans the address. Your handlers still read every byte from r.Body.
//
// While the owner has the business check on, Doxa also gets a summary of requests and their answers, without passwords, keys,
// tokens, card data or what people write: see the README and Options.NoBusinessCheck.
package shield

import (
	"context"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	guard "github.com/doxa-security/guard-go"
)

// Version is the version of this module.
const Version = guard.Version

// defaultEventLog is where findings are written when no Report sink is given. Events carry no query
// string, body or cookies, but for the piece that gives an attack away. `doxa shield report` reads this file. With an app key they also go to Doxa.
const defaultEventLog = ".doxa/shield-events.jsonl"

// refreshEvery is how often the rules are asked for again, plus up to 10 seconds at random: new ones arrive within a minute.
var refreshEvery = 50 * time.Second

// Options configures WithShield. Every field is optional; the zero value guards the whole site with
// Doxa's default rules, blocking.
type Options struct {
	// Key is the app key from the dashboard; left empty, DOXA_KEY is used. With one, Shield loads the app's rules
	// from Doxa, reports what it catches there, and shows as connected. Call Close when the app stops, so the last
	// few seconds are reported too.
	Key string

	// Offline ignores the app key: no rules are fetched and nothing is reported to Doxa.
	Offline bool

	// DoxaURL and Keys are for Doxa's own testing and for self-hosting: another host (left empty, DOXA_URL) and the
	// public keys its rules are signed with.
	DoxaURL string
	Keys    []guard.BuiltinKey

	// NoBusinessCheck keeps the business check off here, whatever the app's Shield tab at Doxa says. Left false, it follows
	// the switch there, which is on by default.
	NoBusinessCheck bool

	// Mode is "enforce" (block) or "shadow" (record only, never block). When set, here or in Config or ConfigPath
	// (this one first), it wins over the dashboard's both ways: rules from Doxa can neither turn blocking on nor
	// off. With no mode anywhere Shield blocks; with an app key as well, it only watches until the first verified
	// rules arrive, then the dashboard's mode decides. A value that is neither is treated as shadow, with a warning.
	Mode string

	// CloudManaged lets the dashboard decide even though a mode is set, which then only holds until the first
	// verified rules arrive. It does nothing without an app key.
	CloudManaged bool

	// Allow opts path prefixes out of guarding. It is empty by default: the whole site is guarded, sign-in,
	// webhooks, payments and media included. Add one only to clear a false positive on a path. "/api/payments"
	// covers "/api/payments/charge" but not "/api/payments-admin", and a path written to look allowed, such as
	// "/admin/..%2fapi/payments", is guarded. What a request to such a path carries is not read. "/" leaves the whole site unguarded; an empty entry is ignored.
	Allow []string

	// TrustProxy says whether to read the client IP from X-Forwarded-For. nil means true. Set it to false
	// when nothing proxies to the app: the header is then ignored and the connection address is used.
	TrustProxy *bool

	// TrustedProxyHops is how many proxies in front of the app add to X-Forwarded-For; 0 means the default,
	// 1 (one load balancer or CDN). The visitor is counted from the END of the header, because a visitor can
	// write anything before that. Get it right: with 2 proxies that have public addresses (a CDN, then nginx)
	// and a count of 1, Shield sees the CDN's address and can block everyone behind it; too high, and visitors
	// can fake their address. Ignored when TrustProxy is false.
	TrustedProxyHops int

	// Fingerprint is for a TLS edge of your own that passes on a JA3 or JA4 fingerprint in a header: an attack then bans
	// that client at its address, not everybody who shares the address. It names the header, and the proxies to believe
	// about it. Left empty, no such header is read. A mistake in it is logged, and never stops the app.
	Fingerprint guard.FingerprintSource

	// Config is the rules to enforce. nil loads ConfigPath, or, if that is empty too, Doxa's built-in
	// default rules (StarterConfig). Mode, when set, overrides Config.Mode.
	Config *guard.Config

	// ConfigPath is a doxa-shield.json file to load when Config is nil.
	ConfigPath string

	// Report receives every finding. nil writes them to .doxa/shield-events.jsonl (created if needed). With an app
	// key, findings go to Doxa as well.
	Report func(guard.Event)

	// Record receives one entry per finished request when the config's "record" is "all". Usually nil.
	Record func(guard.RequestRecord)

	// ClientIP overrides IP extraction entirely when set (TrustProxy is then ignored).
	ClientIP func(*http.Request) string

	// Checker lets an integrator or a test supply a pre-built guard (a *guard.Guard or a
	// *guard.LiveGuard for Doxa Cloud rules). When set, Config, ConfigPath, Report and Key are
	// not used to build one. Mode still gates blocking.
	Checker guard.Checker

	// Logf receives one-off fail-open warnings (bad config, a guard panic). nil uses log.Printf.
	Logf func(format string, args ...any)
}

// WithShield builds the middleware. It never panics on a bad option set: a configuration it cannot
// use becomes a pass-through guard (fail-open) with a single logged warning, so a mistake in setup
// can never take the app down.
func WithShield(opts Options) func(http.Handler) http.Handler {
	return build(opts).wrap
}

func (s *shield) wrap(next http.Handler) http.Handler {
	if s.checker == nil {
		return next // it could not be set up, which the log says
	}
	guarded := guard.MiddlewareWith(gate{s.checker, s.enforce}, next, guard.MiddlewareOptions{Proxies: s.proxies, Address: s.clientIPFn, Fingerprint: s.fingerprint, Fault: func(p any) {
		s.warnOnce.Do(func() { s.logf("doxa shield: the guard failed (%v); requests it fails on go through", p) })
	}})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if path, _ := guard.RequestTarget(r); guard.PathAllowed(path, s.allow) {
			next.ServeHTTP(w, r)
			return
		}
		guarded.ServeHTTP(w, r)
	})
}

// gate keeps a guard that was handed in from blocking when Mode is shadow.
type gate struct {
	guard.Checker
	enforce bool
}

func (g gate) CheckRequest(r guard.Request) guard.Decision {
	d := g.Checker.CheckRequest(r)
	d.Block = d.Block && g.enforce
	return d
}

// Follow judges what comes after the start of a request, when the guard can.
func (g gate) Follow(r guard.Request) *guard.Following {
	can, ok := g.Checker.(guard.Follower)
	if !ok {
		return nil
	}
	f := can.Follow(r)
	if !g.enforce {
		f.OnlyWatch()
	}
	return f
}

// Watching is for the business check, when the guard has one.
func (g gate) Watching() *guard.ExchangeSender {
	if can, ok := g.Checker.(guard.Watcher); ok {
		return can.Watching()
	}
	return nil
}

type shield struct {
	checker     guard.Checker
	enforce     bool
	allow       []string // path prefixes left alone
	proxies     int      // how many add to X-Forwarded-For; 0 ignores the header
	clientIPFn  func(*http.Request) string
	fingerprint guard.FingerprintSource
	logf        func(string, ...any)
	warnOnce    sync.Once
}

func build(opts Options) *shield {
	logf := log.Printf
	if opts.Logf != nil {
		logf = func(format string, args ...any) {
			defer func() { _ = recover() }() // a broken logger must never break the app
			opts.Logf(format, args...)
		}
	}
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode != "" && mode != "shadow" && mode != "enforce" {
		logf("doxa shield: unknown mode %q, falling back to shadow", opts.Mode)
		mode = "shadow"
	}

	// With no Mode the config's (or the given guard's) own mode decides; an explicit shadow gates everything.
	s := &shield{enforce: mode != "shadow", clientIPFn: opts.ClientIP, fingerprint: opts.Fingerprint, logf: logf}
	if opts.TrustProxy == nil || *opts.TrustProxy {
		s.proxies = max(opts.TrustedProxyHops, 1)
	}

	for _, problem := range opts.Fingerprint.Validate() {
		logf("doxa shield: %s", problem)
	}

	for _, p := range opts.Allow {
		if strings.TrimSpace(p) == "" {
			logf("doxa shield: ignoring an empty Allow entry") // from a setting left empty, not a wish
			continue
		}
		if guard.MatchPath(p) == "/" {
			logf("doxa shield: the Allow entry %q leaves the whole site unguarded", p)
		}
		s.allow = append(s.allow, p)
	}

	// An integrator-supplied guard wins; otherwise build one from config and fail open on any problem.
	if opts.Checker != nil {
		s.checker = opts.Checker
		return s
	}

	cfg, err := resolveConfig(opts)
	if err != nil {
		logf("doxa shield: %v; running open (no blocking) until fixed", err)
		return s // checker nil -> pass-through
	}
	key := ""
	if !opts.Offline {
		key = strings.TrimSpace(opts.Key)
		if key == "" {
			key = strings.TrimSpace(os.Getenv("DOXA_KEY"))
		}
	}
	if mode != "" {
		cfg.Mode = mode // authoritative local gate
	}
	chosen := cfg.Mode
	if cfg.Mode == "" {
		// Nobody chose: block. With Doxa Cloud, only watch until its first verified rules arrive.
		cfg.Mode = "enforce"
		if key != "" {
			cfg.Mode = "shadow"
		}
	}

	sink := opts.Report
	if sink == nil {
		sink = defaultSink(logf)
	}
	sink = withoutAddressChecks(sink)
	if key != "" {
		managed := chosen == "" || opts.CloudManaged
		s.enforce = s.enforce || managed // the rules in force say whether to block
		return s.connect(cfg, managed, key, sink, opts)
	}
	g, err := guard.New(cfg, sink)
	if err != nil {
		logf("doxa shield: %v; running open (no blocking) until fixed", err)
		return s
	}
	if opts.Record != nil {
		g.SetRecordSink(opts.Record)
	}
	s.sayAll(g.SkippedRules())
	s.checker = g
	onClose(func(context.Context) { g.Flush() })
	return s
}

// sayAll logs which of the owner's rules this guard can't follow.
func (s *shield) sayAll(problems []string) {
	for _, problem := range problems {
		s.logf("doxa shield: %s", problem)
	}
}

// withoutAddressChecks keeps the answer to an address check from the app: that is between the guard and Doxa.
func withoutAddressChecks(sink func(guard.Event)) func(guard.Event) {
	return func(e guard.Event) {
		if e.Action != "address_check" {
			sink(e)
		}
	}
}

// connect builds the guard an app with an app key gets: rules from Doxa, and findings reported to it.
func (s *shield) connect(cfg guard.Config, managed bool, key string, sink func(guard.Event), opts Options) *shield {
	host := opts.DoxaURL
	if host == "" {
		host = os.Getenv("DOXA_URL")
	}
	warn := func(msg string) { s.logf("%s", msg) }
	reporter := guard.NewReporter(guard.CloudEventsURL(host), key, warn)
	live, err := guard.NewLive(cfg, func(e guard.Event) {
		reporter.Report(e) // first: it cannot fail, and the other sink is the app's own
		sink(e)
	}, opts.Record)
	if err != nil {
		s.logf("doxa shield: %v; running open (no blocking) until fixed", err)
		return s
	}
	live.URL, live.Key, live.Keys = guard.CloudRulesURL(host), key, opts.Keys
	if live.Keys == nil {
		live.Keys = guard.DoxaShieldKeys
	}
	s.sayAll(live.SkippedRules())
	live.Trust = &s.proxies
	live.AllowRemoteEnforce = managed
	live.MaxAgeMs = (7 * 24 * time.Hour).Milliseconds()
	live.OnError = func(msg string) { warn("doxa shield: " + msg) }
	if !opts.NoBusinessCheck {
		live.Exchanges = guard.NewExchangeSender(guard.CloudExchangesURL(host), key, live.Business)
	}
	live.Start(refreshEvery)
	s.checker = live
	onClose(func(ctx context.Context) {
		live.Flush()
		reporter.Flush(ctx)
		live.Exchanges.Flush(ctx)
	})
	return s
}

var closers struct {
	sync.Mutex
	list []func(context.Context)
}

func onClose(f func(context.Context)) {
	closers.Lock()
	defer closers.Unlock()
	closers.list = append(closers.list, f)
}

// Close reports what is still waiting to go to Doxa and finishes writing the event file. Call it when the app stops,
// after the server has: Go gives a library no way to do this by itself. It returns when done, or when ctx is.
func Close(ctx context.Context) {
	closers.Lock()
	list := closers.list
	closers.Unlock()
	for _, f := range list {
		f(ctx)
	}
	guard.FlushFiles(ctx)
}

func resolveConfig(opts Options) (guard.Config, error) {
	switch {
	case opts.Config != nil:
		return *opts.Config, nil
	case opts.ConfigPath != "":
		return guard.LoadConfig(opts.ConfigPath)
	default:
		return withoutMode(guard.StarterConfig()), nil
	}
}

// withoutMode leaves the mode of the built-in rules open, so it is not mistaken for the owner's choice.
func withoutMode(cfg guard.Config) guard.Config {
	cfg.Mode = ""
	return cfg
}

func defaultSink(logf func(string, ...any)) func(guard.Event) {
	if err := os.MkdirAll(filepath.Dir(defaultEventLog), 0o700); err != nil {
		logf("doxa shield: %v; findings will not be written to %s", err, defaultEventLog)
	}
	return guard.FileSink(defaultEventLog)
}
