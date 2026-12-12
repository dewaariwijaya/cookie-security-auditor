# Cookie Security Auditor

Audit the `Set-Cookie` flags on a website you own: are its cookies
`Secure`, `HttpOnly`, and `SameSite`-protected — or can they be read
over plain HTTP, stolen by JavaScript, or sent cross-site?

One Python 3 file, standard library only. Nothing to install.

## What it checks

For every cookie a site sets (including cookies set on redirect hops):

- **Secure** — missing means the cookie can travel over plain HTTP
- **HttpOnly** — missing means page JavaScript can read it, so one XSS
  bug can steal it (flagged as high severity for session/auth-like names)
- **SameSite** — missing, `None` without `Secure`, or unrecognised values
- **`__Host-` / `__Secure-` prefixes** — and whether their strict
  requirements are actually met (browsers reject violators outright)
- **Partitioned** (CHIPS) without `Secure`
- **Domain** scope shared with subdomains
- **Lifetime** longer than the 400-day cap Chrome enforces

Each run ends with a 0–100 score and a letter grade. Cookie values are
never printed in full — only a masked preview — because a session
cookie value is a credential.

## Usage

```bash
# Audit a live site (redirects are followed, cookies recorded per hop)
python3 cookie_security_auditor.py https://example.com

# Audit saved response headers instead of fetching
python3 cookie_security_auditor.py --file samples/headers_sample.txt

# Built-in samples, no network needed
python3 cookie_security_auditor.py --sample         # weak cookies
python3 cookie_security_auditor.py --sample-clean   # strong cookies

# Machine-readable output
python3 cookie_security_auditor.py --sample --json
```

Exit codes: `0` = no serious findings, `1` = high/medium findings,
`2` = usage or fetch error — handy in CI.

## Example run

```
$ python3 cookie_security_auditor.py --sample
Cookie audit: built-in weak sample
4 cookies set. Score: 38/100 (grade F)

  session_id=ab...(17 chars)  [path=/]
    [HIGH] Missing Secure: this cookie can also be sent over plain HTTP, where anyone on the network can read it.
    [HIGH] Missing HttpOnly: JavaScript on the page can read this cookie, so one XSS bug can steal it. The name looks like a session/auth cookie, which makes this worse.
    [MEDIUM] Missing SameSite: browsers default to Lax, but stating it explicitly (Lax or Strict) is safer and clearer.
  ...
```

Against a well-configured site it looks like this (real run):

```
$ python3 cookie_security_auditor.py https://github.com
Cookie audit: https://github.com
3 cookies set. Score: 97/100 (grade A)
```

## Fixing what it finds

A strong session cookie looks like:

```
Set-Cookie: __Host-session=<value>; Path=/; Secure; HttpOnly; SameSite=Lax
```

## Authorised use only

Run this against sites you own or are authorised to test. It sends a
single ordinary GET request, the same as a browser visiting the page,
and only reads the public response headers. Do not use it to probe
systems you have no permission to test.

## License

MIT — see [LICENSE](LICENSE).
