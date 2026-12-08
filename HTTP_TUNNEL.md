# Peer HTTP/HTTPS tunnel

The isolated worker does **not** have unrestricted network access. Its script
imports of `urllib.request` and `http.client` use a per-job authenticated Unix
socket to ask the parent peer supervisor to perform bounded HTTP(S) requests.
All HTTPS certificates and DNS names are verified by the supervisor using the
host Python's normal CA trust store.

Enable egress by setting a hostname allowlist in the worker's `peer.json`, or
using the peer dashboard's advanced configuration:

```json
{
  "http_tunnel_hosts": ["api.example.com", "www.example.com"]
}
```

This field is optional; with the default empty list, HTTP access is disabled.
Restart the worker after changing the configuration. Use only exact DNS names,
not wildcard domains or URLs. DNS resolution to private, loopback, link-local,
reserved or otherwise non-global IPs is blocked. Ports are restricted to 80
and 443. The tunnel never accepts a custom TLS context or disables certificate
validation.

## Script compatibility

```python
from urllib.request import Request, urlopen

with urlopen(Request('https://api.example.com/status'), timeout=8) as response:
    print(response.status, response.read().decode())

from http.client import HTTPSConnection

with HTTPSConnection('api.example.com') as conn:
    conn.request('GET', '/status')
    response = conn.getresponse()
    print(response.status, response.read())
```

Normal Python script imports use the local adapters. They preserve common
`urllib.request.urlopen` and `http.client` one-shot request workflows, but are
not a fully transparent TCP proxy. Third-party libraries that open sockets
directly, streaming/chunked requests, WebSockets, HTTP CONNECT, custom TLS
contexts, redirects and arbitrary ports are unsupported. A 3xx redirect is
returned as-is and is not followed automatically. Avoid putting sensitive
credentials in URLs or logs.

## Resource and safety limits

- One job may make at most **32** HTTP requests.
- Each request body is limited to **128 KiB** and response to **256 KiB**.
- Each supervisor-side connection has an **8-second** maximum timeout, further
  shortened by the job deadline.
- Remote HTTP I/O runs outside the broker's scheduling lock; a stalled web
  server does not hold that lock.
- HTTP/HTTPS is initiated only by the supervisor; scripts still have no raw
  IP networking in the sandbox.

Tests are in `tests/test_http_tunnel.py`. The worker's full Linux
Bubblewrap/Unix-socket integration should also be tested on the target VM.
