# Client certificate trust service (experimental)

The service issues X.509 P-256 client certificates, tracks certificate
permissions and revocations, and publishes a signed trust registry. It is
separate from public peer participation: peers still replicate and validate
according to their existing protocol, while **only trusted client identities**
with `database` and `block:create` can produce database blocks.

## 1. Set up the authority

Run these commands from `python_env/`:

```bash
python trust_service.py init authority
python trust_service.py serve authority --host 127.0.0.1 --port 8789
```

Open **http://127.0.0.1:8789/admin** on the authority computer for the
administrator dashboard. It provides CSR submission, permissions, certificate
downloads, client listing, and one-click revocation. Administrator endpoints
are disabled if the service binds to a non-loopback interface. The public
`/trust/registry` and `/trust/authority` endpoints remain read-only.

The **client dashboard → Networks & certificates** now provides a guided
three-stage enrollment form: generate a key/CSR locally, obtain the issued
certificate in the authority dashboard, then verify the issuer and install the
new identity. Legacy private-network enrollment and manual worker-certificate
pinning remain under an **Advanced** disclosure because existing VM worker
flows still depend on them. The peer dashboard separately exposes the signed
trust registry URL and pinned CA certificate settings.

Authority-issued clients are **not** automatically granted access to private
worker, wallet, or database traffic. Public block authorization and private
packet decryption are separate roles.

Protect `authority/authority.key`: it is the certificate-signing key. Never
distribute it. For remote access, run the read-only registry endpoint behind
an HTTPS reverse proxy; the registry is also independently signed.

## 2. Prepare a client, without transferring its private key

On the **client machine**:

```bash
python trust_service.py client-keygen my-client "Alice"
```

Send only `my-client/client.csr` to the authority administrator. On the
**authority machine**:

```bash
python trust_service.py issue authority /path/to/client.csr \
  --allow database block:create wallet --output alice.pem
```

Return only `alice.pem` to the client. On the **client machine**:

```bash
python trust_service.py install-client my-client alice.pem your-network-name \
  --peer udp://known-peer.example:8780
```

The generated `my-client/peer.json` references the private key already on
the client machine. The HP application certificate is generated locally too.
As with the existing private packet protocol, peer certificate distribution
and network membership must be configured for encrypted transport.

## 3. Publish trusted-client permissions to peers

Copy **only** `authority/authority.pem` to each peer and pin it to the peer's
local configuration. Set these two fields in the peer's `peer.json`:

```json
{
  "trust_anchor": "authority.pem",
  "trust_registry_url": "https://authority.example/trust/registry"
}
```

The first field is a path to the copied public CA certificate, and the second
is the signed registry URL. Peers attempt to load it at startup and again
during maintenance (every ~60 seconds). They verify the CA signature, each
issued client certificate, and the monotonically increasing registry epoch.
The locally cached last epoch prevents rollback across restarts. A temporary
outage leaves the last successfully verified registry in memory for an active
peer; a newly started peer must retrieve it before relying on its clients.

Do not edit generated client entries by hand: only the authority can grant or
revoke their rights. Manual peer entries remain separate and cannot be
overwritten by the authority feed. New permissions are effective after the
peer has refreshed the signed registry.

## 4. Revoke a client

```bash
python trust_service.py revoke authority CLIENT_CERTIFICATE_FINGERPRINT
```

Revocation advances the signed registry epoch. Peers reject subsequently
processed database events from the revoked identity once the update arrives.

## Important current limits

- A trust feed is **not** network consensus. Different peers can temporarily
  hold different epochs, and a disconnected peer cannot learn a revocation.
- This service manages trusted client issuance and permissions. It does not
  make the underlying encrypted peer transport fully permissionless.
- Existing database blocks are not rewritten or retroactively removed when
  a client is revoked. A production public chain needs deterministic rules
  for authorization at each block height and consensus-backed registry state.
- The certificate service should remain under operator control. It has no
  public anonymous issuance endpoint; issuance is explicitly authorized by
  the local CA administrator.

## Public peer transport and encrypted block submissions

The normal peer HTTP and UDP transports now offer a **separate public block
lane**. Unknown peers may discover neighbors, list/download public blocks,
upload existing signed blocks, and replicate them without joining a private
certificate membership group. Legacy private packet RPCs remain restricted.

The client dashboard has a **Submit an encrypted public block** form. Choose
the peer transport address (`udp://host:8780` or `http://host:8780`), a
recipient certificate (blank means yourself), and a JSON object. The client
encrypts the data locally, signs the outer proposal with its own certificate,
then sends it to the peer. The peer checks `block:create` plus `database`
against its trusted registry. A public peer can relay the ciphertext without
obtaining the decryption key.

For the command line:

```bash
python public_chain.py --network your-network-name \
  --key my-client/client.key --certificate my-client/client.pem \
  --recipient my-client/client.pem --json data.json \
  --endpoint udp://peer.example.net:8780
```

HTTP peers expose `GET /public/blocks`, `GET /public/blocks/HASH`, and
`POST /public/blocks`; UDP peers expose public listing, chunk transfer, and
unsigned peer discovery. The public block **content is encrypted** and signed
client-to-peer, not readable transaction JSON.

**The public lane is not yet consensus finality:** it distributes authenticated
encrypted block proposals, but it does not establish one canonical ordering,
reward accounting, or network-wide fork choice. A block-receipt means a peer
accepted and stored the proposal, not that the network finalized it. A peer
needs the signed CA trust registry to decide which client signatures may
create blocks. New peer connection itself does not need CA approval.

Existing `Database` writes made with an encrypted private packet also attempt
to mirror that encrypted packet as a signed public block, without publishing
the decrypted value. A mirror failure is logged and does not roll back the
original database write; reconcile/publish the missing mirror separately.
The public transfer currently limits a single mirror/proposal to 512 KiB.
