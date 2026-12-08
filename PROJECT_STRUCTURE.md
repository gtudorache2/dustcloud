# Project structure and maintenance

The project keeps its existing top-level Python command entry points and
importable runtime modules. This avoids breaking external scripts, the VM's
explicit `--ro-bind` module paths, and `python peer.py` / `python peer_api.py`.

## Directory categories

| Path | Purpose |
| --- | --- |
| `peer.py`, `peer_api.py`, `client_dashboard.py`, `trust_service.py`, `reverse_gateway.py` | Stable command/service entry points |
| `libraries/core/` | Canonical protocol serialization |
| `libraries/security/` | Certificate identity helpers |
| `libraries/network/` | Shared public route authorization policy |
| `assets/dashboards/` | Active peer, client and authority HTML templates |
| `assets/` | Client CSS/JavaScript and editor assets |
| `ui/` | Source/build files for the frontend bundle |
| `libraries/experimental/hashing/` | Non-production FP64 hash candidates, benchmarks and diagnostics |
| `libraries/historical/migrations/` | Offline legacy packet/state migrations, with a CLI compatibility shim |
| `vendor/` | AVX2 hashing implementation and bindings |
| `examples/` and `examples/config/` | Script examples and configuration samples |
| `docs/` | Offline-deployable HTML documentation site |
| `docs/history/` | Historical reference material, not active instructions |
| `tests/` | Runtime and integration regression tests |

## Consolidated helpers

- `libraries.core.serialization.canonical` is shared by packet, chain,
  trust, certificate and integrity modules. It preserves the exact canonical
  JSON bytes used by hashes and signatures.
- `libraries.security.identity.fingerprint` is shared by peer and trust
  modules. It retains the SHA-256 X.509 certificate fingerprint used for
  compatibility with certificate identity and pinning (separate from
  experimental HPHash content fingerprints).
- `libraries.network.routes.public_peer_route` is the single allowlist used
  by the reverse gateway server and its peer-side connector.

## Removed and preserved

- Removed the unused legacy `client_dashboard.html` template. Current client
  UI code serves `assets/dashboards/client_shell.html` and static assets.
- Excluded bytecode caches, test caches and intermediate builds from the
  downloadable distribution. These are regenerable outputs, not source.
- Preserved hash experiments under `libraries/experimental/hashing/` and legacy guidance
  under `docs/history/` instead of deleting potentially useful investigations.

## Safe maintenance policy

Do not move the runtime Python modules without updating the guest sandbox's
explicit module mounts, legacy import paths, command scripts, and tests.
Any further removal should be based on verified lack of references from
runtime code, tests, packaging and user-facing CLI/documentation.
