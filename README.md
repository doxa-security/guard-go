# Doxa Shield for Go

A request guard inside your Go app, for anything that serves with `net/http`. It refuses attack tools, attack strings,
requests for secret files and floods of sign-in attempts before your handlers see them. Standard library only, Go 1.22
or later.

```go
package main

import (
	"log"
	"net/http"

	"github.com/doxa-security/guard-go/shield"
)

func main() {
	mux := http.NewServeMux()
	// ... your handlers ...

	guarded := shield.WithShield(shield.Options{})(mux)
	log.Fatal(http.ListenAndServe(":8080", guarded))
}
```

Put it around everything else, images and scripts included: attackers aim at those too, and Shield can't stop or count what
it never sees.

## Install

Install the module rather than copying its code into your app. A copy gets no new signatures, rules or fixes.

In your app's folder:

```
go get github.com/doxa-security/guard-go/shield
```

To update, run it again with `@latest` at the end.

A Go module is its source, so the code is readable. It is proprietary all the same: see [LICENSE](LICENSE).

## Connect it to Doxa

Set `DOXA_KEY` to the app key from your dashboard. Shield then:

- loads your app's signed rules when it starts and about every 5 minutes, in the background;
- gets Doxa's full list of attack patterns with them, so a new attack is covered without a deploy;
- reports what it refused to your dashboard.

Without a key, and until the first rules arrive, Shield goes by the built-in rules and a basic list of attack patterns.
Without a key nothing is sent to Doxa. `Offline: true` ignores the key.

Reports go out in small batches in the background: a request never waits for Doxa. If Doxa doesn't take one, it is dropped
and the log says why, at most once a minute and never with the key. A report holds the time, address, method, path, rule
and, for a known attack tool, its name. It never holds a query string, body or cookie.

What a banned address is refused is counted, and sent as sums every 15 seconds: one event for each address and page, with
how many. So an attack of thousands of requests is a few events, and the total is still right.

Go gives a library no way to act when the app stops, so call `shield.Close` then, or the last few seconds are not reported:

```go
srv := &http.Server{Addr: ":8080", Handler: shield.WithShield(shield.Options{})(mux)}
stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
defer cancel()
go func() {
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}()
<-stop.Done()

ctx, done := context.WithTimeout(context.Background(), 10*time.Second)
defer done()
srv.Shutdown(ctx)
shield.Close(ctx)
```

## Block or only watch

`Mode: "enforce"` blocks. `Mode: "shadow"` only records what it would have blocked.

| Set in your code or config | App key | What happens |
| --- | --- | --- |
| nothing | no | it blocks |
| nothing | yes | it watches until the first signed rules arrive, then the dashboard decides |
| `enforce` or `shadow` | yes or no | that holds; the dashboard changes the rules but not the mode |
| either, with `CloudManaged: true` | yes | it holds until the first signed rules arrive, then the dashboard decides |

`Mode` goes before the mode in `Config` or `ConfigPath`. A mistyped `Mode` only watches, and the log says so.

## How many proxies

Shield bans addresses, so it must see the visitor's and not your proxy's. It reads `X-Forwarded-For` from the end, because a
visitor can write anything before that. `TrustedProxyHops` is how many proxies in front of the app add to the header:

- 1, the default: one load balancer or CDN.
- 2: a CDN and then a proxy of your own with a public address. Too low, and Shield can block everyone behind the CDN. Too
  high, and visitors can fake their address.
- none: set `TrustProxy` to a pointer to `false`, or visitors can fake their address by sending the header themselves.

`ClientIP` replaces all this with your own function.

## The built-in rules

They apply until your own rules arrive, or when you give none in `Config` or `ConfigPath`:

- At most 10 POST requests a minute from one address to the sign-in, sign-up, code and password-reset pages together. Past
  that the answer is 429, with `Retry-After`.
- Known attack tools, and requests that name no client at all, are refused.
- On admin pages, scripts are refused too.
- Attack strings in the path or query, secret files such as `/.env`, and the methods TRACE, TRACK, DEBUG and CONNECT are
  refused. Two or three of them within ten minutes ban the address for 2 minutes, and twice as long each time after that.

**No ban is longer than an hour**, whatever the rules say, because a phone network or an office can share one address. Private
addresses are never banned unless a rule asks for it. New rules and floods of new addresses lift no ban.

**Signed-in users are checked too.** An attacker may have stolen a password or simply registered, so a session proves
nothing.

**Search engines and AI crawlers** that give their name may read pages (GET and HEAD) past the rules against scripts. That
goes by the name only, which anyone can use, so it lets nothing else through: attack strings, secret files and attack tools
are refused whoever asks.

If a rule gets in the way of a path, `Allow: []string{"/api/hooks"}` leaves that path and what is under it unguarded. The
whole site is guarded otherwise.

## When something goes wrong

The guard never takes your app down:

- A fault inside it lets the request through and is recorded as an event with the rule `guard:error`.
- A config it can't use is logged, and every request goes through until it is fixed.
- Your app runs once for each request. Its own panics are left alone, and count as a 500.
- Streaming, WebSockets and file sending work as without it.

`Logf` receives these messages; without it they go to the standard logger. It is what `on_error` is in other Doxa guards.

Findings are also written to `.doxa/shield-events.jsonl`, which `doxa shield report` reads (the Doxa command line, signed in). Past 10 MB it becomes
`shield-events.jsonl.1` and a new one starts. `Report` replaces the file with your own function.

## The engine

The parent package holds the guard itself, for when you want to set it up yourself:

```go
g, err := guard.New(guard.StarterConfig(), guard.FileSink(".doxa/shield-events.jsonl"))
if err != nil {
	log.Fatal(err)
}
log.Fatal(http.ListenAndServe(":8080", g.Middleware(mux, true))) // true: behind one proxy
```

`g.Metrics()`, `g.Banned()` and `g.Unban(address)` show what it does and lift a ban. A `Request` given to
`g.CheckRequest` may have a `Body`, which is then looked through as well.

## What it does not do

- It does not look into request bodies by itself, since reading them would break streaming and uploads.
- It does not check that a crawler's address really belongs to it. Doxa's Node guard can.
- It does not keep the signed rules on disk. After a restart while Doxa can't be reached, the app has the built-in rules and
  the basic list until Doxa answers, and with a key and no mode set it only watches until then.
- There are no adapters for frameworks: use it where yours takes an `http.Handler` or serves through one.
