# Doxa Shield for Go

A request guard inside your Go app, for anything that serves with `net/http`. It refuses attack tools, attacks in
the address or in what a request carries, requests for secret files and floods of sign-in attempts before your handlers
see them. Standard library only, Go 1.22 or later.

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

- loads your app's signed rules when it starts and about every minute, in the background;
- gets Doxa's full list of attack patterns with them, so a new attack is covered without a deploy;
- reports what it refused to your dashboard.

Without a key, and until the first rules arrive, Shield goes by the built-in rules and a basic list of attack patterns.
Without a key nothing is sent to Doxa. `Offline: true` ignores the key.

Reports go out in small batches in the background: a request never waits for Doxa. If Doxa doesn't take one, it is dropped
and the log says why, at most once a minute and never with the key. A report holds the time, address, method, path, rule
and, for a known attack tool, its name. It holds the client's TLS fingerprint too if you
[set that up](#people-who-share-an-address). For an attack in the query string or in what was sent it also holds the piece
of text that gives it away: at most 80 characters, with secrets, long numbers and email addresses hidden before it leaves your app.
It never holds the rest of the request or a cookie. [The business check](#the-business-check) is apart from this.

What a banned address is refused is counted, and sent as sums every 15 seconds: one event for each address (or client there)
and page, with how many. So an attack of thousands of requests is a few events, and the total is still right.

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

### People who share an address

Many people can share one address, on a mobile network or in an office. If a TLS edge of your own passes on a JA3 or JA4
fingerprint in a header, an attack bans that client, not everybody at its address:

```go
shield.WithShield(shield.Options{
	Fingerprint: guard.FingerprintSource{Header: "x-ja4", From: []string{"10.0.0.0/8"}}, // guard is github.com/doxa-security/guard-go
})
```

`Header` is the header your edge writes, and `From` the addresses or ranges of the proxies that connect to your app.

- Your edge must overwrite the header if a visitor sends it, or visitors can choose their own fingerprint.
- The header is believed only on connections from the proxies in `From`, and `X-Forwarded-For` does not count for that. Shield
  goes by `r.RemoteAddr`, so put it outside any handler that changes it.
- Use JA4 if you can: browsers shuffle what JA3 is made of, so one browser has many.
- Guessing pages and passwords still counts for the whole address, and so do rate limits.

It is off by default. Without a fingerprint, or with one that is not a JA3 or JA4, the ban is for the address. A mistake
in the setting is logged, and without a header and at least one valid address no fingerprint is read.

## The built-in rules

They apply until your own rules arrive, or when you give none in `Config` or `ConfigPath`:

- At most 10 POST requests a minute from one address to the sign-in, sign-up, code and password-reset pages together,
  wherever your app has them: `/login`, `/en/login` and `/api/admin-login` alike. Past that the answer is 429, with
  `Retry-After`.
- Known attack tools, and requests that name no client at all, are refused.
- On admin pages, scripts are refused too.
- Attack strings in the path or query, secret files such as `/.env`, and the methods TRACE, TRACK, DEBUG and CONNECT are
  refused. Two or three of them within ten minutes ban the address for 2 minutes, and twice as long each time after that.
  With [a fingerprint](#people-who-share-an-address) they ban only that client there.
- Attacks in what a request carries are refused, and never lead to a ban. See [What a request carries](#what-a-request-carries).

**No ban is longer than an hour**, whatever the rules say, because a phone network or an office can share one address. Private
addresses are never banned unless a rule asks for it. New rules and floods of new addresses lift no ban.

**Signed-in users are checked too.** An attacker may have stolen a password or simply registered, so a session proves
nothing.

**Search engines and AI crawlers** that give their name may read pages (GET and HEAD) past the rules against scripts. That
goes by the name only, which anyone can use, so it lets nothing else through: attack strings, secret files and attack tools
are refused whoever asks.

If a rule gets in the way of a path, `Allow: []string{"/api/hooks"}` leaves that path and what is under it unguarded. The
whole site is guarded otherwise.

To skip only one check for calls you know, such as a partner's server that sends no User-Agent, choose **Let it through** on
the dashboard's **Your rules** tab, or put it in your rules file. Everything else still applies to those calls:

```json
"exceptions": [{ "id": "our-partner", "skip": ["no_user_agent"], "paths": ["/api/partner"], "ips": ["203.0.113.7"] }]
```

`skip` takes the kinds of a `bot` rule, the signals of a `behavior` rule, and `rate_limit`. `no_user_agent`,
`script_client` and `fake_browser` may be skipped for the whole app; the others need `paths` or `ips`.

## Block and allow rules

Your own rules on who may come in. Shield asks them before its own. Add them on the dashboard's **Your rules** tab, under
**Block and allow**, from version 1.3.0 of this package:

- A **block rule** refuses addresses, pages, methods, or a mix of them. It can leave some addresses alone ("except") and end
  on a day. `/admin` covers everything under it, and the other ways to write it, such as `/ADMIN` and `/admin.php`. A name
  that goes on, such as `/admin-help` or `/admin.php.bak`, is another page. To close a page, name the page and not only
  a method: a form can ask for another method, and only its first 256 KB are looked at for that. A block is an extra lock:
  keep the sign-in.
- An **allow rule** trusts an address, on every page or on some. Shield's checks, limits and bans don't stop it, but the size
  limit still does. What it lets through is still counted, and attacks among it are shown first.
- When both match, the block wins.

An older version follows only a block of an address on every page, and the tab says so.

**Allow rules and "except" count only when Shield is certain of the address**, because anybody can write one in a header. Run
the address check on that tab first. Until it passes, Shield checks those calls like all others. In Go:

- Put the guard outside any handler that changes `r.RemoteAddr`, such as chi's `RealIP`. Where a header names who connected, no address is certain, unless you agree in the check that only your own proxy can write that header.
- Behind `http.StripPrefix("/app", …)`, a block of `/admin` also closes `/app/admin`. An allow rule for some pages needs both ways to write a page under it, so put the guard outside `StripPrefix`.
- With `guard.MiddlewareWith`, say how many proxies there are in `Proxies`; `MiddlewareFrom` can't. If you call `g.CheckRequest` yourself, fill in `Peer`, `Proxies` and `Header` of the `Request`.

In a rules file of your own, where no check runs, you state how visitors reach the app:

```json
"access": {
  "hops": 1,
  "proxies": ["10.0.3.0/24"],
  "rules": [
    { "id": "close-admin", "do": "block", "paths": ["/admin"], "except": ["203.0.113.7"] },
    { "id": "our-partner", "do": "allow", "ips": ["198.51.100.20"], "paths": ["/api/partner"], "until": "2027-03-31T00:00:00.000Z" }
  ]
}
```

`hops` is the same number as `TrustedProxyHops`, and `proxies` are the addresses that connect to your app. State them only if nobody
can reach the app without going through those proxies; otherwise a visitor can pretend to be on the list. A rule that can't be
read is skipped whole and reported, and the others still count.

## What a request carries

Shield reads what each request carries, such as a form, JSON, a payment or a webhook, to look for attacks. It does so inside
your app. Doxa gets only the kind of attack, the path, and the short piece of text that gives the attack away, with secrets
hidden.

An attack there refuses that request with 403 and never bans the address. A payment company's webhook repeats what its
customers typed, so banning it over one of them would stop every payment.

Your handlers still get every byte of a request that is let through, unchanged, from `r.Body`, so a signature over the raw
bytes still matches.

- Shield looks through the first 1 MB before your handler starts, and through the rest as your handler reads it, a stretch at
  a time. It never holds a whole large request in memory.
- When there is an attack in the rest, your handler never gets that stretch: reading fails with `io.ErrUnexpectedEOF`, as if
  the visitor had left. The visitor gets the 403 page, unless your handler has begun to answer. So finish reading before you
  act on a request.
- Of an upload it looks at the fields and the names of the files, not at what is inside the files, unless a file's name or
  type leaves doubt that it is one.
- What was sent packed with gzip or deflate is unpacked for the check, to its end. Of anything packed another way, only
  the text that can be read without unpacking it is looked at.
- Shield reads before your handler starts. Audio, gRPC, lines of JSON and the like, sent without their length, may never
  end: Shield reads those for at most a second, then your handler starts and gets the rest as it comes.
- When reading fails, for example because the visitor left, your handler runs and meets the same error.
- What is sent to a path in `Allow` is not read at all.

### The size limit

A request over **50 MB** is refused with 413, before any of it is read when it says how long it is. What was packed counts
unpacked too. This never leads to a ban. **If your app takes larger uploads, raise the limit**: it is in the dashboard under
Shield, from 1 MB to 10 GB. There you can also have larger requests only reported; what comes after the limit is then not
looked at. With your own rules, it is `Size: &guard.SizeLimit{MaxMB: 200, Over: "block"}` (or `"report"`) in the `Config`.

## The business check

Some gaps look like no attack: a price that can be changed, a coupon that works twice, an order that belongs to somebody
else. With a key, Doxa's AI looks for those once a day. It is **on by default** and never blocks anything.

For it, Shield makes a summary of a request and its answer inside your app and sends that to Doxa:

- **Sent:** the time, the method, the path, the status, the time taken, the names of fields, amounts, recent dates, and words
  known to be harmless, such as `paid` or `admin`. Ids become a code, and so does who asked. Of everything else, also in a
  field Shield has never heard of, only the length is sent.
- **Never sent:** passwords, keys, tokens, cookies, card data, names, email and postal addresses, phone numbers, the visitor's
  address, what people write, and files.
- **Doxa deletes it every day** and keeps only the gaps it found. In your app it is never in a file or a log.

It goes out in the background, after the answer, at most 300 requests a minute from one process. If Doxa can't be reached it
is dropped, and Shield waits 10 minutes. Requests that Shield refused are left out, and so are pictures, scripts, other files
and WebSockets. Answers are looked at when they are JSON of at most 64 KB; of a longer one only that it was long is sent. The
visitor gets every answer as without it, streams too.

**To switch it off**, use the Shield tab of your app in the dashboard, or `NoBusinessCheck` in code, which wins over the
dashboard:

```go
shield.WithShield(shield.Options{NoBusinessCheck: true})
```

## When something goes wrong

The guard never takes your app down:

- A fault inside it lets the request through and is recorded as an event with the rule `guard:error`.
- A config it can't use is logged, and every request goes through until it is fixed.
- Your app runs once for each request. Its own panics are left alone, and count as a 500.
- Streaming, WebSockets and file sending work as without it.

`Logf` receives these messages; without it they go to the standard logger. It is what `on_error` is in other Doxa guards.

What a banned address or [a block of your own](#block-and-allow-rules) is refused is summed for 15 seconds, and is one event with
a `count`.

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

`g.Metrics()`, `g.Banned()` and `g.Unban(address)` show what it does and lift every ban at an address.
`guard.MiddlewareWith` takes options, `Fingerprint` among them. The middleware reads what a request carries as well. If
you call `g.CheckRequest` yourself, give that text as the `Body` of the `Request`.

## What it does not do

- It does not look inside uploaded files, nor past the size limit when larger requests are only reported.
- It does not check that a crawler's address really belongs to it. Doxa's Node guard can.
- It does not keep the signed rules on disk. After a restart while Doxa can't be reached, the app has the built-in rules and
  the basic list until Doxa answers, and with a key and no mode set it only watches until then.
- There are no adapters for frameworks: use it where yours takes an `http.Handler` or serves through one.
