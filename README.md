# nginxvet

Static review of nginx configuration files. It reads the config without
running nginx and points at the settings that turn into incidents: weak TLS
protocols and ciphers, an HTTPS server without a certificate or HSTS, `alias`
locations that allow path traversal, directory listing, plain-HTTP upstreams,
wildcard CORS, `if` inside `location` and more.

Standard library only.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `ssl-protocols-weak` | high | `ssl_protocols` includes SSLv2, SSLv3, TLSv1 or TLSv1.1. |
| `ssl-ciphers-weak` | high | `ssl_ciphers` includes RC4, 3DES, DES, NULL, EXPORT, MD5 or anonymous. |
| `ssl-certificate-missing` | high | A server has `listen ... ssl` (or `ssl on`) and no `ssl_certificate`. |
| `alias-traversal` | high | `alias` uses a variable, or a trailing-slash `location` maps to a path without the trailing slash. |
| `user-root` | high | `user root` / `user sudo`. |
| `hsts-missing` | medium | HTTPS server has no `Strict-Transport-Security` header. |
| `autoindex-on` | medium | `autoindex on`. |
| `proxy-pass-http` | medium | `proxy_pass` targets `http://`. |
| `proxy-ssl-verify-off` | medium | `proxy_ssl_verify off`. |
| `client-body-unlimited` | medium | `client_max_body_size 0`. |
| `cors-wildcard` | medium | `Access-Control-Allow-Origin *`. |
| `if-in-location` | medium | `if` inside a `location` block. |
| `return-http-redirect` | medium | `return 30x http://...`. |
| `csp-missing` | low | HTTPS server has no `Content-Security-Policy` header. |
| `server-tokens-on` | low | `server_tokens on` is set explicitly. |
| `access-log-off` | low | `access_log off`. |
| `error-log-off` | low | `error_log off` (which writes to a file named `off`). |

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m nginxvet --help
```

## Usage

```console
$ nginxvet                          # scan the current directory
$ nginxvet /etc/nginx               # a directory (*.conf, **/*.conf, sites-enabled/*, conf.d/*.conf)
$ nginxvet site.conf
$ nginxvet site.conf --format json
$ nginxvet site.conf --fail-on medium
```

Options:

- `--format text|json` — default `text`.
- `--fail-on low|medium|high|never` — lowest severity that makes the exit code 1.
  Default `high`, so style findings alone do not break a build.
- `--list-rules` — print every rule id with its severity and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` no readable file or a config that does not parse.

## Example

`examples/site.conf`:

```nginx
user root;
worker_processes auto;

http {
    server_tokens on;

    server {
        listen 443 ssl;
        server_name shop.test;

        ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
        ssl_ciphers HIGH:RC4-SHA:!aNULL;
        ssl_certificate /etc/ssl/shop.pem;
        ssl_certificate_key /etc/ssl/shop.key;

        access_log off;

        location /static/ {
            alias /srv/shop/static;
            autoindex on;
        }

        location /api/ {
            proxy_pass http://api:8080;
            proxy_ssl_verify off;
            client_max_body_size 0;
            add_header Access-Control-Allow-Origin "*";

            if ($request_method = POST) {
                return 405;
            }
        }

        location /old/ {
            return 301 http://shop.test/new/;
        }
    }
}
```

```console
$ PYTHONPATH=src python3 -m nginxvet examples/site.conf --fail-on never
```

```
HIGH line 1    user-root
       worker processes run as root
       in: examples/site.conf: http
HIGH line 11   ssl-protocols-weak
       weak TLS protocol enabled: TLSv1, TLSv1.1
       in: examples/site.conf: server shop.test
HIGH line 12   ssl-ciphers-weak
       cipher list includes a weak suite (RC4, 3DES, NULL, EXPORT, MD5 or anonymous)
       in: examples/site.conf: server shop.test
HIGH line 19   alias-traversal
       alias for a trailing-slash location does not end with /; path traversal is possible
       in: examples/site.conf: server shop.test > location /static/
MED  line 7    hsts-missing
       HTTPS server has no Strict-Transport-Security header
       in: examples/site.conf: server shop.test
MED  line 20   autoindex-on
       directory listing is enabled
       in: examples/site.conf: server shop.test > location /static/
MED  line 24   proxy-pass-http
       proxy_pass goes to an upstream over plain HTTP
       in: examples/site.conf: server shop.test > location /api/
MED  line 25   proxy-ssl-verify-off
       certificate verification of the upstream is disabled
       in: examples/site.conf: server shop.test > location /api/
MED  line 26   client-body-unlimited
       client_max_body_size 0 removes the request body limit
       in: examples/site.conf: server shop.test > location /api/
MED  line 27   cors-wildcard
       Access-Control-Allow-Origin is *; any site can read the response
       in: examples/site.conf: server shop.test > location /api/
MED  line 29   if-in-location
       if inside location is evaluated per request and has surprising semantics; use a separate location or map
       in: examples/site.conf: server shop.test > location /api/
MED  line 35   return-http-redirect
       redirect points at plain http:// instead of https://
       in: examples/site.conf: server shop.test > location /old/
LOW  line 5    server-tokens-on
       server_tokens is on; the nginx version is sent in every response
       in: examples/site.conf: http
LOW  line 7    csp-missing
       HTTPS server has no Content-Security-Policy header
       in: examples/site.conf: server shop.test
LOW  line 16   access-log-off
       access logging is disabled
       in: examples/site.conf: server shop.test

summary: 4 high, 8 medium, 3 low in 1 file(s)
```

The same run without `--fail-on never` exits `1` because of the four `high` findings.

`examples/clean.conf` is the same site written safely and produces no findings:

```console
$ PYTHONPATH=src python3 -m nginxvet examples/clean.conf
nginxvet: no findings in 1 file(s)
```

JSON output:

```json
{
  "files_scanned": 1,
  "summary": {
    "high": 4,
    "medium": 8,
    "low": 3
  },
  "findings": [
    {
      "rule": "user-root",
      "severity": "high",
      "message": "worker processes run as root",
      "line": 1,
      "context": "examples/site.conf: http"
    }
  ]
}
```

## How it reads a config

- `#` starts a comment outside quotes. Single and double quotes are kept as
  one argument, with `\"` unescaped.
- Blocks nest; a directive ends at `;`. A missing `;`, a stray `{` or `}` or an
  unterminated quote is reported as a parse error for that file (exit 2).
- `ssl_protocols` and `ssl_ciphers` are checked wherever they appear.
- A `server` block is treated as HTTPS when a `listen` argument is `ssl` or
  when `ssl on` is present.
- HSTS and CSP are looked up only among `add_header` directives directly in
  the `server` block.
- Each finding carries the `server_name` (or `listen` value) and `location`
  path it came from.

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```
