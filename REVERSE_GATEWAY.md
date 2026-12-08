# Reverse HTTP/HTTPS gateway

This feature lets a peer behind NAT/firewall expose its **public blockchain
routes** through a separate Internet-facing gateway without opening inbound
ports on the peer. The peer runs an outbound client connection loop; the
gateway dispatches incoming requests to the connected peer and returns its
responses. The implementation uses bounded HTTPS long polling (a request is
held open for up to 20 seconds, then renewed), not a raw TCP proxy, SOCKS
listener, or permanent WebSocket.

## Deployment

First generate a random shared token on the two machines through your normal
secret manager. It must be at least 32 characters and **must not** be placed
in public web content or the peer configuration JSON.

### Gateway host

```bash
export PEER_GATEWAY_TOKEN='REPLACE_WITH_40_PLUS_RANDOM_CHARACTERS'
python python_env/reverse_gateway.py \
  --host 0.0.0.0 --port 8890 --peer-id alpha \
  --tls-cert /etc/ssl/gateway/fullchain.pem \
  --tls-key /etc/ssl/gateway/privatekey.pem
```

The gateway can also run behind a hardened HTTPS reverse terminator; in that
case bind `127.0.0.1` and publish only the allowed paths through the terminator.
The standalone gateway requires `--tls-cert` and `--tls-key` when binding
outside localhost. The connector verifies the gateway's HTTPS certificate
with its normal system trust store.

### Peer host

```bash
export PEER_GATEWAY_TOKEN='SAME_SECRET_AS_GATEWAY'
python python_env/peer.py --config peer-one/peer.json \
  --api-host 127.0.0.1 --no-work \
  --reverse-gateway https://gateway.example.org:8890 \
  --reverse-gateway-id alpha
```

The peer starts a private loopback HTTP relay for its public block transport
even if its normal peer transport is UDP. It also starts a background outbound
connector. No extra inbound NAT port-forward is required for the gateway.

### Caller

```text
GET  https://gateway.example.org:8890/p/alpha/peers
GET  https://gateway.example.org:8890/p/alpha/public/blocks
GET  https://gateway.example.org:8890/p/alpha/public/blocks/<128-uppercase-hex-block-id>
POST https://gateway.example.org:8890/p/alpha/public/blocks
```

The POST endpoint forwards signed encrypted block proposals to the peer's
existing validation path. It does **not** bypass certificate authorization
or grant new clients any new privileges.

## Local demonstration

```bash
export PEER_GATEWAY_TOKEN='a_random_token_at_least_32_characters_long'
python python_env/reverse_gateway.py --peer-id alpha --port 8890
```

On the peer, add `--reverse-gateway http://127.0.0.1:8890`
`--reverse-gateway-id alpha --reverse-gateway-local-http`. The HTTP exception
works **only** for loopback development; remote URLs require HTTPS.

## Scope and limits

- One gateway instance currently serves **one configured peer ID**. Deploy
  multiple instances or extend the routing/authentication registry for many.
- Up to 64 pending requests; request/response bodies at most 2 MiB.
- At most 128 active connections. Excess connections are closed immediately.
  TLS handshakes run in worker threads, with a 5-second socket idle timeout;
  one stalled handshake does not block the accept loop. Each connection has
  a 35-second absolute lifetime, including header/body reads, and serves one
  request before closing. This also bounds clients that slowly drip bytes.
- Expired requests are removed from both the pending map and dispatch queue,
  including when no connector is online. Chunked request bodies and duplicate
  Content-Length headers are rejected rather than interpreted ambiguously.
- Gateway public requests expire after about 24 seconds. The connector
  long-polls for up to 20 seconds and reconnects automatically with backoff.
- Only the public block routes and `/peers` are exposed. Administrative,
  private network, worker, settlement and certificate-authority routes are
  not forwarded. Both the gateway and peer connector check this allowlist.
- The peer connector sends only to its own fixed loopback relay/API, never
  to an address supplied by the remote caller.
- The connector authenticates to the gateway using a bearer token. Treat
  the token as a high-value secret; rotate it on suspected compromise.
- Incoming public requests are not authenticated by the gateway; the
  existing peer block validation still authenticates block proposals.
- Long polling requires idle read timeouts greater than 20 seconds on any
  upstream HTTPS terminator. Public POST requests can have ambiguous outcomes
  if the connection fails after the peer applied a block; callers should
  reconcile using the immutable block identifier before retrying.

Test with `python -m unittest discover -s tests -p test_reverse_gateway.py`.
Security regressions: `python -m unittest discover -s tests -p test_security_regressions.py`.
On Windows, select the portable hash backend with `$env:HPHASH_BACKEND='python'`
before running these tests; the bundled native AVX2 backend requires Linux.
