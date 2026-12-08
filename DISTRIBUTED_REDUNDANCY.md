# Experimental distributed redundancy

The replication system is **RAID-1-like replication, not erasure coding**.
It does not promise recovery when every replica of a chunk is lost or corrupt.
Never deploy an unbacked-up ledger on an experimental hash/protocol.

## Roles

- `full` (default): participates in normal peer packet replication, retains the
  complete encrypted packets, and seeds chunk replicas to its trusted peers.
- `shard`: stores only deterministic assigned chunks and their commitments;
  does not synchronize complete packet history. It cannot execute jobs or run
  settlement validation.
- `metadata`: stores only the chunk manifests/HPHash commitments, samples
  remote chunks periodically for integrity, and never persists payload chunks.
  It cannot execute jobs or run settlement validation.

All roles still use encrypted, authenticated private peer RPC. A metadata-only
node is *not* a substitute for a quorum validator, and a set of manifests is
not a cryptographic proof that the original signed packet was ever valid.

## Configure

Set `redundancy_role` in each `peer.json` to `full`, `shard`, or `metadata`.
Configure `redundancy_nodes` with other trusted nodes' reachable HTTP(S)
**peer API** addresses (not their UDP packet ports):

```json
{
  "redundancy_role": "full",
  "redundancy_nodes": [
    {
      "identity": "64-character-pinned-transport-certificate-fingerprint",
      "endpoint": "https://peer.example.net:8782",
      "certificate": "relative/path/to/pinned-peer.pem",
      "role": "shard"
    }
  ]
}
```

Each entry must correspond to an existing, non-revoked member in `members`.
Configure reciprocal trusted membership and reachable peer APIs on the
participants. Private RPC remains certificate-encrypted. `redundancy_nodes`
is an explicit trusted placement roster, not an unauthenticated discovery list.
At least two distinct data-capable nodes are needed for two replicas; use a
`full` node as a reliable source for rebuilding lost shards.
All `full` publishers for the same packet must use the **same data-capable
membership roster**. Different rosters produce conflicting placement manifests;
this prototype deliberately rejects those conflicts instead of silently
reassigning chunks. Planned membership changes require a controlled migration.

## Validation and repair

- At download, each packet's own hash/signature and immediate *available*
  predecessor/successor are checked. A missing neighbor is tracked as a gap,
  not automatically treated as a malicious packet.
- The `ChainIndex` SQLite database stores neighbor metadata and can be kept
  without packet bodies. It is not a consensus source.
- Every 60 seconds, the background replica cycle exchanges authenticated
  manifests, checks stored chunk hashes, repairs bad chunks from another
  holder, and periodically refreshes replica placement. Metadata-only nodes
  sample remote chunk digests without saving them. Full nodes also reconstruct
  missing/corrupted encrypted packet files from valid chunks and recheck the
  authenticated envelope before replacing the damaged local copy.
- Every 300 seconds, full nodes run a deeper local block history audit and
  update the verified neighbor index. The ledger still replays locally stored
  finalized certificates as required for settlement safety.
- A rebuilt complete packet must match its original 512-bit content address
  **and** validate as a signed packet before being used.

Packet data cannot be reconstructed from hash metadata alone. Neither
automatic membership election, parity/erasure coding, independently signed
manifests, global availability consensus, nor guaranteed repair of fully lost
content is implemented. Do not delete original full-node data until replication
has been independently verified in a multi-peer test environment.
