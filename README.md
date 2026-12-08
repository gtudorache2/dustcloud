# Decentralized Python environments

**Source layout:** See [PROJECT_STRUCTURE.md](PROJECT_STRUCTURE.md) for the
categorized libraries, runtime entry points, active dashboard templates,
research prototypes and removed legacy assets.

**Web documentation:** Open [`docs/index.html`](docs/index.html), or run
`python -m http.server 8088 --directory python_env/docs` from the project
parent and visit `http://127.0.0.1:8088/`. The static documentation reflects
the current public encrypted-block transport, signed certificate authority,
client/peer dashboards, worker operations, and implementation limitations.

**Optional worker HTTP/HTTPS egress:** Configure an explicit
`http_tunnel_hosts` allowlist on the worker peer to support standard
`urllib.request` and basic `http.client` calls through a bounded, authenticated
supervisor tunnel. See [HTTP_TUNNEL.md](HTTP_TUNNEL.md) for examples and limits.

**Optional SOCKS-style TCP egress:** The `socks_tunnel_hosts` and
`socks_tunnel_ports` worker allowlists permit standard `socket` / `ssl`
connections through the peer's authenticated per-job broker, without giving
the guest raw network access. See [SOCKS_TUNNEL.md](SOCKS_TUNNEL.md).

**Reverse HTTP/HTTPS gateway:** Run `reverse_gateway.py` on a reachable server
and start `peer.py` with `--reverse-gateway` and `--reverse-gateway-id`. The peer
maintains outbound long-polling requests and forwards only public block and
peer-list endpoints. See [REVERSE_GATEWAY.md](REVERSE_GATEWAY.md).

> This is experimental software. The older implementation notes below include
> historical private-only transport and SHA-1 details; refer to the web docs
> and current source for the updated HPHash and public-block architecture.

[Distributed work](../Docs/DISTRIBUTED_WORK.md) adds the automatically available
`peer_threads` module, explicitly admitted isolated function workers, and client
dashboard batches that repeat scripts across selected workers. Function-only
workers use `peer.py --function-worker`; their keys never need a database owner
identity. Restart workers and the client dashboard after updating.

New peers use [private networks](../Docs/PRIVATE_NETWORKS.md), including encrypted
transport and financial journals. Existing stores require offline migration.
[Client debt and paid results](../Docs/CLIENT_DEBT.md) uses signed job budgets,
private invoices, verified settlement, and conditional result-key delivery.
Paid workers use encrypted snapshots and must never hold the client private key.

Optional [transaction advertising and quorum settlement](../Docs/SETTLEMENT.md)
is now available through `peer.py --settlement-manifest PATH` and the client wallet
dashboard. It requires an explicitly trusted genesis and at least eleven pinned
validators; private network enrollment alone does not enable monetary validation.

New database writes have signed SHA-256 predecessor links. Use `peer_api.py
--config PATH audit` or `validate PEER BLOCK --certificate VERIFIED_PEER.pem` to
inspect them. See [block integrity](../Docs/BLOCK_INTEGRITY.md) for quarantine,
CPU/GPU hashing, and the explicit opt-in needed for old unchained database events.

Run `python python_env/client_dashboard.py` for the owner's
[client dashboard](../Docs/CLIENT_DASHBOARD.md) at `http://127.0.0.1:8790/`:
database records, scripts/results, worker libraries, wallets, and network
certificates. This is separate from the peer status/restart dashboard.

Start `python python_env/peer.py` for the single-process UDP peer with automatic
LAN discovery, NAT probes, continuous replication, and `GET /peers`. See
[automatic peers](../Docs/PEER_NETWORK.md) for setup, public-peer discovery,
worker configuration flags, and database reset. The manual HTTP setup below
remains available for compatibility.

See the [database guide](../Docs/DATABASE_GUIDE.md) for local setup, the database
API, replication configuration, recovery, and troubleshooting. The
[architecture and protocol](../Docs/DATABASE_ARCHITECTURE.md) reference covers
packet format, trust checks, consistency, and implementation limits.

The signed job CLI is `peer_api.py` (`vm_cluster.py` is an alias). It uses no
SSH and needs no separate database server. Each environment has a generated
ECDSA certificate/private key. Explicit certificate fingerprints define group
membership and allowed operations: `run`, `pip`, `database`, and `result`.
Packets are signed and encrypted to one recipient using ECDH and AES-GCM.
Untrusted peers can store/relay packets without reading their payloads.

## Setup

Install `python -m pip install -r python_env/requirements.txt` on trusted nodes.
Create identities with:

```powershell
python python_env/peer_api.py enroll python_env/state/alpha alpha
python python_env/peer_api.py enroll python_env/state/worker-alpha alpha
```

Production enrollment applies OS directory permissions. Run enrollment directly
under your production account; the restricted automated Windows account cannot
validate production ACLs. Keep private keys out of source control.

Each command prints its certificate fingerprint and creates `peer.json`. Exchange
PUBLIC certificates and verify fingerprints through a trusted channel. In the
owner's `members`, add the worker fingerprint with its certificate path and
`permissions: ["result"]`. In the worker's `members`, add the owner fingerprint
with `permissions: ["run", "pip"]`. Keep the same `environment` on both configs.
Paths are relative to the config file. Do not grant workers another environment.
To revoke, set a member's `revoked` to true in each relevant config and restart
its worker (short CLI commands reload on invocation). Revocation also excludes
that member's older records; this is local trust configuration, not global PKI.

On each peer, set `store` to its existing Pascal `db` directory, or a separate
packet directory if desired. Packets use the same uppercase SHA-1 content-addressed
filenames as the original node. Signatures, not SHA-1, authorize operations.
Start the replication endpoint alongside that node:

```powershell
python python_env/peer_transport.py --store db --host 0.0.0.0 --port 8780
```

Add reachable peer addresses to each config's `peers`, for example
`["http://192.0.2.10:8780", "http://192.0.2.11:8780"]`. These are examples;
replace them. Each peer can receive packets; none is a central database server.
The endpoint exposes opaque packet GET/POST and listing. The older UDP transport
has 512-byte datagrams and cannot carry these bundles reliably: use this node
replication extension for Python packets. This is a new transport alongside the
Pascal store, not a rewrite of its UDP wire protocol or NAT traversal.

## VM worker

Provide a dedicated Linux VM with Python 3.10+, venv, pip, cryptography and
`systemd-detect-virt`. Copy `python_env` into it and provision the worker identity.
Use an unprivileged account, a clean disposable VM per trust group, resource
limits, no host mounts/devices/management access, and restricted networking.
VM provisioning is external; no image or hypervisor is bundled here.

Provision only this database's owner identity into that VM as a separate database
config; the script needs its key to read and sign database events. In the worker's
config set `database_config` to that owner's peer.json INSIDE the VM. Its `peers`
should reach the packet nodes. The worker key identifies the job recipient; the
owner database key grants database access. No keys are transmitted in jobs.

```sh
python python_env/peer_api.py --config /private/worker-alpha/peer.json worker
```

Use a distinct worker certificate per VM. Owner configs may authorize multiple
workers; address each job to one fingerprint. Workers on separate machines run
concurrently without a central scheduler. One worker processes one job at a time.

## APIs

The CLI is the owner interface to signed packet APIs (not unauthenticated HTTP
code-execution routes):

```powershell
python python_env/peer_api.py --config python_env/state/alpha/peer.json pip WORKER_FINGERPRINT requests==2.32.5
python python_env/peer_api.py --config python_env/state/alpha/peer.json run WORKER_FINGERPRINT script.py --timeout 60
python python_env/peer_api.py --config python_env/state/alpha/peer.json run WORKER_FINGERPRINT script.pyc
python python_env/peer_api.py --config python_env/state/alpha/peer.json results
python python_env/peer_api.py --config python_env/state/alpha/peer.json sync
```

`pip` records a package policy for subsequent jobs. Each job creates a fresh VM
venv and installs that policy plus cryptography. Install failures become job
errors. Packages/build hooks are arbitrary guest code. `.pyc` must match the
worker Python version. Bytecode is not an isolation boundary.

Scripts receive `db` with `create_table`, `put`, `get`, `delete`, `items`, `tables`:

```python
db.put('results', 'first', {'score': 42})
print(db.get('results', 'first'))
```

Database records are encrypted owner-signed events in the peer packet store.
Reads reconstruct the local replicated view. Writes persist locally and attempt
replication; unavailable peers do not roll back local writes. Conflicting writes
use deterministic timestamp/id order, not consensus or transactions. Relays can
withhold, delete, replay or delay records; signatures prevent unauthorized edits,
but do not provide completeness, freshness, availability or exactly-once execution.
An operation ledger suppresses replay on a worker; a crash after `started` leaves
an uncertain job that is not automatically re-executed. Results currently contain
exit codes/errors; script output goes to the guest console.

The relay has a 256 MiB storage quota, 6 MiB packet limit, 10,000-item listing,
and socket deadlines. It is a prototype; operate it on a controlled network.
Public Internet flood resistance, paging, storage compaction, certificate renewal,
secure boot/attestation and automatic VM reset are not implemented. Private keys
and configuration remain trusted OS-managed files. A compromised VM can use its
assigned database key. Reset the VM between mutually untrusted jobs.

## Validation

```powershell
python -m unittest discover -s python_env/tests -v
```

Tests exercise encryption, certificate permissions/revocation, tampering, peer
replication, replay suppression, host refusal and the legacy Pascal backend.
Actual Linux VM execution and cross-machine deployment need provisioned workers.
The old standalone service remains solely for compatibility and its regression
tests; it is not used by this decentralized path. Its documentation is in
`docs/history/LEGACY_SERVICE.md`. Existing legacy database records are not auto-migrated.

## Certificate wallets and bitwise experiments

Use `peer_api.py --config PATH wallet --help` for certificate-encrypted wallets.
See `Docs/CERTIFICATE_WALLETS.md` and `Docs/BITWISE_RESEARCH.md` in the project root.
Wallets sign transfer intents; the optional settlement module can advertise them
and verify finalized balances using a pinned validator genesis. See the settlement
guide for public-amount and leader-availability limitations.
Research dependencies are optional: `requirements-research.txt`.
# Worker stall protection (experimental)

The peer's continuous worker poll now dispatches up to two independent job
threads instead of waiting for one job's `pip` download, installation, or
script to finish before accepting the next. `poll(..., once=True)` remains
synchronous for CLI and test use. Existing started-job journal records remain
non-replayable after a restart to avoid repeating ambiguous side effects.

Each job keeps an isolated virtual environment. Validated binary wheel
downloads are reused from a private, per-user temporary cache; the wheels are
copied into each job's temporary workspace before installation. Disk usage in
the cache should be monitored and old entries can be removed while the worker
is stopped. Subprocesses use an isolated resource-limit launcher, avoiding
`preexec_fn` deadlocks in the multithreaded peer. The existing 90/120/300-second
environment creation/download/install deadlines still apply; independent
script execution retains its configured timeout.

# Trusted block-creation clients

New identities receive an explicit `block:create` permission alongside
`database`. A certificate must possess **both** permissions, and must not be
revoked, to publish a new database block. This is enforced at both
`Packets.put()` and the lower-level `Packets._put()` entry point. Readers
also reject replicated database events from configured members that lack
`block:create`, even if their signatures are valid. Certificates can be
granted/revoked using the client dashboard's certificate manager.

Existing identity configurations are **not** silently upgraded: an operator
must explicitly add `block:create` to each trusted legacy block creator in
its `peer.json` or certificate-management UI. This avoids granting new
privileges without review. Certificate membership is currently configured
per node; distributing a consensus-backed public authorization registry and
making network transport fully permissionless are separate protocol changes.

# Certificate trust service

See [TRUST_SERVICE.md](TRUST_SERVICE.md) to issue client certificates from
locally generated signing keys, publish a CA-signed trust/permission registry,
configure automatic peer refresh, and revoke clients. The trust endpoint
publishes read-only signed data; issuance is an administrator CLI operation.

