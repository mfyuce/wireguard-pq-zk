# Acceptance tests, 20261203T094128Z

Commit `2e9c8297841724d654d0de4865b3fa629e1fc3bf`, 0 files changed in the working tree. Test bed: ist-mlkem.

Artefacts under test:

```
built 2026-12-03T09:41:23Z
commit 2e9c8297841724d654d0de4865b3fa629e1fc3bf dirty_files=0
kernel 6.8.0-59-generic
rustc rustc 1.98.0 (88d9e12ae 2026-08-18)
8486e9881ee71f78e092440215d79a03b4a61221fc8de66f8843151fc7354ffe  wireguard.ko
2a4506042286554535c4c52e094ac0db13496e6c0acb0e3871b644caedad3b9a  wg-zk-daemon
e03736c4e9c1475069e7f9b9a5a53102d866ae01b19abc5bf28074ab351d931b  wg-zk-daemon-1024
e638c6d710e756666197fdc197b897ffd0117ec01cff61cb46ed553a710b6651  wg-zk-daemon-fault
d36b2ca4142e1b2d9fbe5aefb344c1aa913d6391abf439da90d4ff62456c90c7  wg-zk-daemon-fault-1024
7801f83a4848390db416b0de413044b82c91faaff51137316b06e66d7d3dfb96  gen-pk
0ed69936f8911784493efb9d2139d710cc916b90be4affd0012ecfcdff45efef  gen-mlkem
8f924108ad187051b8d7b9bb75848dfb1a231d5e138099b8bc201a04e07d3c19  gen-mlkem-1024
```

Passed 18, failed 0, skipped 0.

| Test | Area | Variant | Result | Checks | Claim |
|---|---|---|---|---|---|
| `pos-zkpq` | Positive path | zk-pq1024 | pass | 12/12 | A client with the credential gets a session (with ML-KEM). |
| `pos-tool` | Positive path | zk-pq1024 | pass | 12/12 | The same with the wg tool in place of the netlink interface. |
| `id-connections` | Identity | zk-pq1024 | pass | 9/9 | Two connections of one client show different session keys, addresses and TLS connections. |
| `id-rekey` | Identity | zk-pq1024 | pass | 5/5 | A new handshake inside a connection keeps session key and address. |
| `id-rekey-natural` | Identity | zk-pq1024 | pass | 4/4 | WireGuard's own re-key after two minutes passes through the proof and keeps the peer. |
| `id-idle` | Identity | zk-pq1024 | pass | 6/6 | The gateway removes the peer of a connection that has gone idle. |
| `pq-skip-ct` | PQ enforcement | zk-pq1024 | pass | 7/7 | Without a ciphertext there is no session, although the proof is valid. |
| `pq-other-nonce` | PQ enforcement | zk-pq1024 | pass | 7/7 | A ciphertext that arrived for another nonce does not count. |
| `pq-flip-ct` | PQ enforcement | zk-pq1024 | pass | 7/7 | A ciphertext that differs from the one the proof is bound to is refused. |
| `auth-replay` | Authorisation | zk-pq1024 | pass | 8/8 | A recorded initiation that is sent again creates nothing. |
| `pq-failed-tls` | PQ enforcement | zk-pq1024 | pass | 7/7 | If the ciphertext cannot be delivered, the client sends no initiation. |
| `pq-wrong-pin` | TLS | zk-pq1024 | pass | 8/8 | If the certificate of the gateway does not match the fingerprint, the client sends nothing. |
| `pq-failed-psk` | PQ enforcement | zk-pq1024 | pass | 7/7 | If the client cannot install its key, it sends no initiation. |
| `pq-no-psk` | PQ enforcement | zk-pq1024 | pass | 5/5 | A client that does not use the ML-KEM secret gets no session, although its proof is valid. |
| `tls-12-refused` | TLS | zk-pq1024 | pass | 3/3 | The gateway refuses a client that offers TLS 1.2. |
| `k-locks` | Kernel | zk-pq1024 | pass | 9/9 | After 1,000 stored initiations that time out or are rejected, the gateway can change its key, remove the interface and unload the module. |
| `b-ciphertexts` | Bounded state | zk-pq1024 | pass | 8/8 | 10,000 side-channel messages that no initiation follows leave the memory and the peers bounded. |
| `b-connections` | Bounded state | zk-pq1024 | pass | 3/3 | Connections that send nothing are closed after the handshake timeout. |
