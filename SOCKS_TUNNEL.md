# Worker SOCKS-style TCP tunnel

Worker scripts can use the standard Python `socket` interface to establish
outbound TCP connections through the same per-job, authenticated Unix-domain
broker used by the HTTP tunnel. The peer supervisor performs DNS resolution,
validates the destination, opens the outbound TCP socket and forwards bytes.
The guest remains in its existing network-isolated sandbox.

The wire framing between guest and supervisor is an authenticated internal
CONNECT protocol, **not an externally exposed SOCKS5 listener**. The public
peer port does not become a general-purpose proxy. Only the script-side
Python `socket` adapter is exposed; inbound `bind()`, `listen()` and `accept()`
are disabled.

## Configuration

In the worker peer's `peer.json` (or its advanced dashboard configuration):

```json
{
  "socks_tunnel_hosts": ["example.com", "api.example.com"],
  "socks_tunnel_ports": [80, 443]
}
```

The empty default hostname allowlist disables the tunnel. Hostnames must be
exact matches, not wildcards. All DNS answers must be globally routable IP
addresses; loopback, link-local, private and reserved addresses are rejected.
Ports are explicitly selected by the operator. Restart the worker after edits.

## Standard-library usage

```python
import socket

with socket.create_connection(("example.com", 80), timeout=5) as conn:
    conn.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
    print(conn.recv(4096))

import ssl

context = ssl.create_default_context()
with socket.create_connection(("api.example.com", 443), timeout=5) as plain:
    with context.wrap_socket(plain, server_hostname="api.example.com") as secure:
        secure.sendall(b"GET / HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n")
        print(secure.recv(4096))
```

The common `socket.socket(AF_INET, SOCK_STREAM)` plus `connect()` pattern is
also supported. The socket adapter returns a connected Unix socket for
`socket.create_connection`, so Python `ssl` can perform a normal TLS handshake
through the byte tunnel. These adapters are imported by project scripts, not
by the trusted supervisor's own standard library.

## Limits and non-goals

- Maximum **16 CONNECT attempts** and **2 MiB** total forwarded bytes per
  connection. Every connection ends at the parent job deadline.
- The guest cannot open arbitrary TCP ports or contact unlisted hosts.
- No UDP, server/listener operations, raw sockets, HTTP CONNECT public proxy,
  or externally exposed SOCKS5 daemon.
- A small compatibility layer is not a full replacement for all Python socket
  operations, exotic TLS configurations, or third-party socket internals.
- The allowed destination can see traffic and metadata. Use TLS for sensitive
  content. Certificate validation still matters.

Tests: `python -m unittest discover -s tests -p test_socks_tunnel.py`.
End-to-end VM integration testing on the target Linux host is recommended.
