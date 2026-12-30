package guard

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Checker is anything that can check and record requests: a Guard or a LiveGuard.
type Checker interface {
	CheckRequest(Request) Decision
	Record(Request, int, time.Duration, Decision)
}

// Middleware wraps an http.Handler. Set trustProxy only behind a proxy that sets X-Forwarded-For.
// Behind more than one, such as a CDN and then a load balancer with a public address, use MiddlewareBehind.
func Middleware(c Checker, next http.Handler, trustProxy bool) http.Handler {
	proxies := 0
	if trustProxy {
		proxies = 1
	}
	return MiddlewareBehind(c, next, proxies)
}

// MiddlewareBehind is Middleware for an app behind this many proxies.
func MiddlewareBehind(c Checker, next http.Handler, proxies int) http.Handler {
	return MiddlewareWith(c, next, MiddlewareOptions{Proxies: proxies})
}

// VisitorAddress is ClientAddress for a request that came through this many proxies.
func VisitorAddress(r *http.Request, proxies int) string {
	remote := hostOf(r.RemoteAddr)
	if _, ok := parseIP(remote); !ok {
		remote = "" // a Unix socket has no address: "@" would stand for every visitor
	}
	return ClientAddress(strings.Join(r.Header.Values("X-Forwarded-For"), ","), remote, proxies)
}

// hostOf is an address without its port, when it has one.
func hostOf(address string) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return address
}

// MiddlewareFrom is Middleware with your own way to find the visitor's address: MiddlewareWith and only these two options.
func MiddlewareFrom(c Checker, next http.Handler, address func(*http.Request) string, fault func(any)) http.Handler {
	return MiddlewareWith(c, next, MiddlewareOptions{Address: address, Fault: fault})
}

// MiddlewareOptions is for MiddlewareWith. Every field is optional.
type MiddlewareOptions struct {
	// Proxies is how many proxies in front of the app are trusted: see VisitorAddress. The owner's allow rules need it to be
	// right, also when Address finds the visitor.
	Proxies int
	// Address finds the visitor's address; nil goes by Proxies.
	Address func(*http.Request) string
	// Fault is told of a panic in Address or in the checker, after which the request goes through.
	Fault func(any)
	// Fingerprint says which header holds the client's TLS fingerprint, and which proxies to believe about it.
	Fingerprint FingerprintSource
}

// MiddlewareWith is Middleware with options. A panic in Address or in the checker lets the request through, and Fault, when
// given, is told of it. The app's own panics are left alone: they count as a 500 and go on to whoever handles them.
//
// It looks for attacks in what a request carries: the first 1 MB before the app starts, and the rest as the app reads it from
// r.Body. The app gets every byte, unless there is an attack in the rest or it is over the limit in the rules: then reading
// fails as if the visitor had left, and the visitor gets the block page when the app has not begun to answer.
func MiddlewareWith(c Checker, next http.Handler, o MiddlewareOptions) http.Handler {
	address, fault, fingerprint := o.Address, o.Fault, o.Fingerprint.reader()
	if address == nil {
		address = func(r *http.Request) string { return VisitorAddress(r, o.Proxies) }
	}
	proxies := max(o.Proxies, 0)
	safely := func(f func()) (ok bool) {
		defer func() {
			if p := recover(); p != nil && fault != nil {
				defer func() { _ = recover() }()
				fault(p)
			}
		}()
		f()
		return true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req Request
		var d Decision
		var long *longBody
		// net/http looks here for how much is still to come. Without its own body it would first wait for more of it.
		defer func(body io.ReadCloser) { r.Body = body }(r.Body)
		if !safely(func() {
			path, query := RequestTarget(r)
			req = Request{IP: address(r), Method: r.Method, Path: path, Query: query, UserAgent: r.UserAgent(), AcceptLanguage: r.Header.Get("Accept-Language"), Fingerprint: fingerprint(r), Peer: r.RemoteAddr, Proxies: proxies, Header: r.Header, AppPath: r.URL.Path}
			d, long = judge(c, r, &req)
		}) {
			next.ServeHTTP(w, r)
			return
		}
		if d.Block {
			turnAway(w, r, d)
			safely(func() { c.Record(req, d.Status, 0, d) })
			letFinish(w, r, r.Body)
			return
		}
		a := &answer{ResponseWriter: w, r: r, long: long}
		if long != nil {
			a.headers = w.Header().Clone()
		}
		var exchanges *ExchangeSender
		var told exchangeSeen
		safely(func() {
			if can, ok := c.(Watcher); ok && can.Watching().watches(req.Method, req.Path) {
				told = newExchangeSeen(r, req)
				told.answer = &exchangeAnswer{}
				exchanges, a.copy = can.Watching(), told.answer
			}
		})
		req.Body = "" // judged; nothing below has a use for it
		started, returned := time.Now(), false
		defer func() {
			if a.refused() {
				defer letFinish(w, r, long.rest)
			}
			if long != nil {
				long.stop()
				if late := long.late.Load(); late != nil {
					if d = *late; d.Block {
						a.status = d.Status // also when the app had begun to answer: it was cut off
					}
				}
			}
			switch {
			case a.status != 0 || a.hijacked: // what the visitor got; of a hijacked connection only the app knows
			case returned:
				a.status = http.StatusOK // net/http sends this for a handler that writes nothing
			default:
				a.status = http.StatusInternalServerError
			}
			req.Bytes = &a.bytes
			took := time.Since(started)
			safely(func() { c.Record(req, a.status, took, d) })
			if exchanges != nil && !d.Block && !a.hijacked && a.status != http.StatusSwitchingProtocols {
				told.status, told.took = a.status, took
				safely(func() { exchanges.see(told) })
			}
		}()
		next.ServeHTTP(a.writer(), r)
		returned = true
	})
}

// RequestTarget is the path and query as the visitor sent them. r.URL has the path decoded, which hides some attacks,
// and an outer handler may have changed it.
func RequestTarget(r *http.Request) (path, query string) {
	if strings.HasPrefix(r.RequestURI, "/") {
		path, query, _ = strings.Cut(r.RequestURI, "?")
		return path, query
	}
	// Made by hand, or not a path: "OPTIONS *", CONNECT, or a whole address.
	if path = r.URL.EscapedPath(); path == "" {
		path = "/"
	}
	return path, r.URL.RawQuery
}

func writeBlock(w http.ResponseWriter, d Decision) {
	status := d.Status
	if status == 0 {
		status = http.StatusForbidden
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Secured-By", BlockedBanner)
	if d.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(d.RetryAfter))
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, BlockPage(status))
}

// Middleware wraps an http.Handler with this guard.
func (g *Guard) Middleware(next http.Handler, trustProxy bool) http.Handler {
	return Middleware(g, next, trustProxy)
}

// answer notes what the app answers: the status and how many bytes.
type answer struct {
	http.ResponseWriter
	status   int
	bytes    int64
	hijacked bool
	copy     *exchangeAnswer // for the business check, while that is on

	// For a long request: see refused.
	r       *http.Request
	long    *longBody
	headers http.Header // as they were before the app
	paged   bool        // the visitor has the block page
}

func (a *answer) WriteHeader(code int) {
	if a.refused() {
		return
	}
	// 100 to 199 only announce the answer, except 101, which is one.
	if a.status == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		a.status = code
		a.copy.begin(a.Header())
	}
	a.ResponseWriter.WriteHeader(code)
}

func (a *answer) sent() {
	if a.status == 0 {
		a.status = http.StatusOK
		a.copy.begin(a.Header())
	}
}

func (a *answer) Write(b []byte) (int, error) {
	if a.refused() {
		return len(b), nil // an app that answers with an error must not fail over it
	}
	a.sent()
	n, err := a.ResponseWriter.Write(b)
	a.bytes += int64(n)
	a.copy.keep(b[:max(n, 0)])
	return n, err
}

// ReadFrom keeps the fast way to send a file when the real writer has one; io.Copy does without when it has not.
func (a *answer) ReadFrom(src io.Reader) (int64, error) {
	if a.refused() {
		return io.Copy(io.Discard, src)
	}
	a.sent()
	n, err := a.copy.readFrom(a.ResponseWriter, src)
	a.bytes += n
	return n, err
}

// Unwrap lets http.ResponseController reach the real writer.
func (a *answer) Unwrap() http.ResponseWriter { return a.ResponseWriter }

type flusher struct{ to *answer }

func (f flusher) Flush() { _ = f.FlushError() }
func (f flusher) FlushError() error {
	if f.to.refused() {
		return nil
	}
	f.to.sent()
	return http.NewResponseController(f.to.ResponseWriter).Flush()
}

type hijacker struct {
	real http.Hijacker
	to   *answer
}

func (h hijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h.to.refused() {
		return nil, nil, http.ErrHijacked
	}
	c, rw, err := h.real.Hijack()
	h.to.hijacked = err == nil
	return c, rw, err
}

// writer gives the app a writer that can do what the real one can, and claims nothing it cannot. Server-sent events
// ask for http.Flusher and WebSockets for http.Hijacker, and frameworks choose how to work by what they find.
func (a *answer) writer() http.ResponseWriter {
	w := a.ResponseWriter
	_, flush := w.(http.Flusher)
	hj, hijack := w.(http.Hijacker)
	p, push := w.(http.Pusher)
	cn, closes := w.(http.CloseNotifier) // deprecated, but some frameworks still panic without it
	f, h := flusher{a}, hijacker{hj, a}
	switch {
	case flush && hijack && closes && !push: // net/http, HTTP/1
		return struct {
			*answer
			flusher
			hijacker
			http.CloseNotifier
		}{a, f, h, cn}
	case flush && push && closes && !hijack: // net/http, HTTP/2
		return struct {
			*answer
			flusher
			http.Pusher
			http.CloseNotifier
		}{a, f, p, cn}
	case flush && hijack && push:
		return struct {
			*answer
			flusher
			hijacker
			http.Pusher
		}{a, f, h, p}
	case flush && hijack:
		return struct {
			*answer
			flusher
			hijacker
		}{a, f, h}
	case flush && push:
		return struct {
			*answer
			flusher
			http.Pusher
		}{a, f, p}
	case hijack && push:
		return struct {
			*answer
			hijacker
			http.Pusher
		}{a, h, p}
	case flush:
		return struct {
			*answer
			flusher
		}{a, f}
	case hijack:
		return struct {
			*answer
			hijacker
		}{a, h}
	case push:
		return struct {
			*answer
			http.Pusher
		}{a, p}
	}
	return a
}
