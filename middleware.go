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
	return MiddlewareFrom(c, next, func(r *http.Request) string { return VisitorAddress(r, proxies) }, nil)
}

// VisitorAddress is ClientAddress for a request that came through this many proxies.
func VisitorAddress(r *http.Request, proxies int) string {
	remote := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	if _, ok := parseIP(remote); !ok {
		remote = "" // a Unix socket has no address: "@" would stand for every visitor
	}
	return ClientAddress(strings.Join(r.Header.Values("X-Forwarded-For"), ","), remote, proxies)
}

// MiddlewareFrom is Middleware with your own way to find the visitor's address. A panic in address or in the checker
// lets the request through, and fault, when given, is told of it. The app's own panics are left alone: they count as a
// 500 and go on to whoever handles them.
func MiddlewareFrom(c Checker, next http.Handler, address func(*http.Request) string, fault func(any)) http.Handler {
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
		if !safely(func() {
			path, query := RequestTarget(r)
			req = Request{IP: address(r), Method: r.Method, Path: path, Query: query, UserAgent: r.UserAgent(), AcceptLanguage: r.Header.Get("Accept-Language")}
			d = c.CheckRequest(req)
		}) {
			next.ServeHTTP(w, r)
			return
		}
		if d.Block {
			writeBlock(w, d)
			safely(func() { c.Record(req, d.Status, 0, d) })
			return
		}
		a := &answer{ResponseWriter: w}
		started, returned := time.Now(), false
		defer func() {
			switch {
			case a.status != 0 || a.hijacked: // what the visitor got; of a hijacked connection only the app knows
			case returned:
				a.status = http.StatusOK // net/http sends this for a handler that writes nothing
			default:
				a.status = http.StatusInternalServerError
			}
			req.Bytes = &a.bytes
			safely(func() { c.Record(req, a.status, time.Since(started), d) })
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
}

func (a *answer) WriteHeader(code int) {
	// 100 to 199 only announce the answer, except 101, which is one.
	if a.status == 0 && (code >= 200 || code == http.StatusSwitchingProtocols) {
		a.status = code
	}
	a.ResponseWriter.WriteHeader(code)
}

func (a *answer) sent() {
	if a.status == 0 {
		a.status = http.StatusOK
	}
}

func (a *answer) Write(b []byte) (int, error) {
	a.sent()
	n, err := a.ResponseWriter.Write(b)
	a.bytes += int64(n)
	return n, err
}

// ReadFrom keeps the fast way to send a file when the real writer has one; io.Copy does without when it has not.
func (a *answer) ReadFrom(src io.Reader) (int64, error) {
	a.sent()
	n, err := io.Copy(a.ResponseWriter, src)
	a.bytes += n
	return n, err
}

// Unwrap lets http.ResponseController reach the real writer.
func (a *answer) Unwrap() http.ResponseWriter { return a.ResponseWriter }

type flusher struct{ to *answer }

func (f flusher) Flush() { _ = f.FlushError() }
func (f flusher) FlushError() error {
	f.to.sent()
	return http.NewResponseController(f.to.ResponseWriter).Flush()
}

type hijacker struct {
	real http.Hijacker
	to   *answer
}

func (h hijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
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
