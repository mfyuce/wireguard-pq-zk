# Symbolic model of the wgzk handshake (ProVerif)

Written from [`docs/protocol-r1.md`](../docs/protocol-r1.md) as of release `r1-release`
(commit `54b12a5`). The protocol code is not changed by these files.

## Run

ProVerif 2.05. From this directory:

```bash
for f in *.pv; do proverif -lib primitives "$f" > "${f%.pv}.out"; done
```

The `*.out` files here are the outputs of that run. Comments in the `.pv` and `.pvl` files were
edited after the run; the model code is the same.

## Files and results

| File | Property | Result |
|---|---|---|
| `wgzk_mode2.pv` | mode 0x02 (ZK + ML-KEM): non-injective and injective agreement on client key, gateway key, nonce and ciphertext hash; secrecy of the first transport payload against record-now-break-later; reachability | agreement true; injective agreement true under the replay restriction (below); secrecy true; reachable |
| `wgzk_mode1.pv` | the same for mode 0x01 (ZK only) | agreement true; injective agreement true under the restriction; secrecy **false** (the expected attack: no post-quantum confidentiality); reachable |
| `unlink_wgzk.pv` | unlinkability across connections, gateway corrupt, discrete logarithms in phase 1 (diff-equivalence) | observational equivalence true |
| `unlink_prior.pv` | the same for the earlier design as its code behaves (`wireguard-zk-handshake`, tag `cose-104887`) | cannot be proved; distinguishing trace: the gateway decrypts the client's static key from two initiations and compares |
| `unlink_wireguard.pv` | the same for stock WireGuard | cannot be proved; distinguishing trace of the same kind |

"Cannot be proved" is ProVerif's answer and is not by itself a proof of non-equivalence.
`primitives.pvl` holds the shared primitives.

## Abstractions and limits

- Dolev-Yao adversary, perfect primitives. The Schnorr++ proof is an opaque term, sound and
  zero-knowledge by assumption, not by its algebra. ML-KEM is an ideal key-encapsulation
  mechanism that the discrete-logarithm oracle does not break; discrete logarithms are
  computed only in phase 1.
- Noise IKpsk2 is reduced to the Diffie-Hellman terms that key each message. MACs, cookies,
  counters, timestamps and the TLS 1.3 connection (modelled as the open network) are left out.
- One epoch and one gateway, one handshake per connection; revocation and epoch change are not
  modelled. Re-keys of one connection are linkable by design.
- Timing, traffic volume, IP addresses and ports are outside the model.
- Replay: ProVerif treats a table lookup and the later insertion as separate steps, so without
  a further assumption two copies of the gateway can both accept one nonce. The daemon
  serializes decisions per nonce (`gateway.rs`, per-nonce lock before the replay check); the
  model states this as a restriction. Injective agreement holds under that restriction, which
  the code and the acceptance tests `auth-replay` and `k-same-index` support, not by the
  model alone.
