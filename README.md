# WireGuard ZK Handshake

A modified Linux 6.8 WireGuard kernel module that adds **Schnorr zero-knowledge proof authentication** and **ML-KEM-768 post-quantum confidentiality** to the WireGuard handshake. A peer must prove knowledge of a secret key — without revealing it — before the gateway accepts the handshake. A small Rust userspace daemon handles proof generation, verification, and the out-of-band PQ key exchange via Generic Netlink and TLS.

This is the reference implementation for the paper:
> *Privacy-Preserving and Post-Quantum VPN Handshakes with Schnorr-Based Zero-Knowledge Proofs*, Computers & Security 2026.

## Symbolic model

[`formal/`](formal/README.md) holds a ProVerif model of the R1 handshake (authorization,
post-quantum secrecy, unlinkability across connections), its outputs and its limits. It was
added after the release `r1-release`.

## Protocol revision R1

This branch implements protocol revision R1. **[docs/protocol-r1.md](docs/protocol-r1.md) is
the specification**; where a section below disagrees with it, the section describes the first
version and has not been rewritten yet. What changed:

- A client has no long-term WireGuard key. It uses a new key for every connection
  (`wg-zk-daemon new-connection`), and the gateway registers the key as a peer only after it
  has verified the proof that came with the initiation.
- The gateway stores an initiation, asks its daemon, and processes the initiation only after
  an accepting verdict. It decapsulates nothing and installs nothing before that.
- The proof is bound to the credential, the epoch, the keys of both sides, the nonce and a
  hash of the ML-KEM ciphertext. Accepted nonces are remembered.
- The side channel is TLS 1.3 only, and the client verifies the handshake signature of the
  pinned certificate.
- The netlink family requires privileges, and every table has a bound and a timeout.

### Test bed

Two VirtualBox machines, built with Vagrant. On the host:

```bash
bash vagrant/build-artifacts.sh    # kernel module, daemon (two builds), key generators
(cd vagrant && bash build-base.sh) # once: base box with kernel 6.8.0-59-generic
vagrant up                         # gateway and client; ends with an end-to-end test
WGZK_VARIANT=zk-only vagrant provision   # authorization only, without ML-KEM
```

### Acceptance tests

```bash
python3 bench/acceptance/run.py --list
python3 bench/acceptance/run.py            # all tests, about 15 minutes
```

Every test starts from freshly provisioned machines, states what it expects and records what
it saw, in `bench/results/acceptance/<time>/`. The negative tests use
`bench/acceptance/wgzk_probe.py`, which sends what an attacker could send, and a daemon built
with the cargo feature `fault-injection`, which misbehaves in one chosen way. The released
daemon contains no fault injection and refuses to start when `WGZK_FAULT` is set.

### Measurements

```bash
bash vagrant/fetch-rosenpass.sh && bash vagrant/fetch-pqwireguard.sh   # the systems compared with
(cd vagrant/pqwireguard && vagrant up)                                  # test bed of PQ-WireGuard
python3 bench/campaign.py --out bench/results/r1/NAME --blocks 10 --trials 100 --max-load 4
python3 bench/latency.py wgzk-zkpq --trials 100 --out /tmp/one-system   # one system alone
```

The metric is the same for every system: the round-trip time of the first packet on a tunnel
without a session, minus the median round-trip time over the established session. Systems:
WireGuard as shipped with the kernel, with and without a preshared key; Rosenpass 0.2.3;
PQ-WireGuard; this design with and without ML-KEM. The systems take turns block by block,
and every block records the load of the host, because other work on the host delays the
machines. `bench/when-quiet.sh` runs a campaign while the host is quiet and waits while it
is not.

---

> **New to the crypto?** See [EXPLANATIONS.md](EXPLANATIONS.md) for background on X25519, Schnorr zero-knowledge proofs, ML-KEM-768, and the hybrid PSK design used in this repo.

---

## How It Works

### Hybrid Design

The system provides two independent security layers:

| Layer | Scheme | Purpose | Security assumption |
|-------|--------|---------|---------------------|
| ZK Auth | Schnorr++ over Ristretto255 | Unlinkable client identity | Classical DLOG |
| PQ Confidentiality | ML-KEM-768 (FIPS 203) | PQ-safe session key | Module-LWE |

The ML-KEM shared secret is derived out-of-band (separate TLS channel) and injected as a WireGuard PSK, mixing into the Noise transcript via `K_session = BLAKE2s(K_DH ‖ psk ‖ transcript)`. The tunnel is secure if either x25519 **or** ML-KEM-768 is unbroken.

---

### ZK Scheme (Schnorr++)

The scheme is a hardened Schnorr proof over **Ristretto255** (prime-order group, no cofactor):

| Role | Operation |
|------|-----------|
| Client (prover) | `r = HMAC-SHA512(sk, salt ‖ OSRAND)` (hedged nonce)<br>`R = r·G`, `c = H("WGZK-v1/schnorr-ristretto255" ‖ R ‖ nonce)`, `s = r + c·sk` |
| Gateway (verifier) | Accept iff `s·G == R + c·X`, with canonical point/scalar checks |

`nonce` is a fresh 32-byte session nonce generated by the daemon per proof, bound to the challenge to prevent cross-session replay. `X = sk·G` is the client's long-term public key, preconfigured at the gateway.

### Protocol Flow

Three concurrent channels:

```
CLIENT                      KERNEL/WireGuard              GATEWAY
  │                               │                           │
  │  [Ch 1 – Netlink/ZK]          │                           │
  │  ping 10.20.10.10             │                           │
  │──packet queued───────────────>│                           │
  │                               │──NEED_PROOF (genl)──>daemon│
  │<──SET_PROOF (r,s,nonce)───────│                           │
  │                               │──ZK initiation (0xA1)───>│
  │                               │                    daemon<──NEED_VERIFY
  │                               │                    daemon──>SET_VERIFY(ok)
  │                               │<──Noise response──────────│
  │                               │                           │
  │  [Ch 2 – TLS/ML-KEM]          │                           │
  │──TLS connect :51821──────────────────────────────────────>│
  │──ML-KEM CT (1088B)───────────────────────────────────────>│
  │  encap → ss → psk             │          decap → ss → psk │
  │  wg set psk locally           │          wg set psk locally│
  │                               │                           │
  │  [Ch 3 – WireGuard data]      │                           │
  │<──────────────────── session established ─────────────────│
  │<──────────────────── ICMP reply ──────────────────────────│
```

### Extended Handshake Packet

The kernel module introduces a new packet type (`0xA1`) alongside the standard WireGuard initiation:

```c
struct message_handshake_initiation_zk {   // 244 bytes total
    struct message_header header;           // offset   0, type = 0xA1
    __le32 sender_index;                   // offset   4
    u8 unencrypted_ephemeral[32];          // offset   8
    u8 encrypted_static[48];              // offset  40
    u8 encrypted_timestamp[28];           // offset  88
    u8 zk_r[32];                          // offset 116  ← Ristretto255 R
    u8 zk_s[32];                          // offset 148  ← Schnorr scalar s
    u8 zk_nonce[32];                      // offset 180  ← session nonce (transcript binding)
    struct message_macs macs;             // offset 212
} __packed;
```

### Kernel ↔ Daemon Interface

All communication uses the `wgzk` Generic Netlink family:

| Direction | Command | Payload |
|-----------|---------|---------|
| kernel → daemon | `NEED_PROOF` | `ifindex`, `peer_id`, `token` |
| daemon → kernel | `SET_PROOF` | `peer_id`, `token`, `r[32]`, `s[32]`, `ifindex`, `session_nonce[32]` |
| kernel → daemon | `NEED_VERIFY` | `sender_index`, `r[32]`, `s[32]`, `session_nonce[32]` |
| daemon → kernel | `SET_VERIFY` | `sender_index`, `result` (0/1) |

The `session_nonce` is generated by the client daemon, included in `SET_PROOF`, stored in the kernel alongside `(r, s)`, embedded in the ZK initiation packet as `zk_nonce`, extracted by the gateway, and forwarded in `NEED_VERIFY` — so both sides compute the same Fiat-Shamir challenge.

---

## Repository Layout

```
wireguard-6.8/          Modified kernel module source
  messages.h              ZK packet struct definitions
  noise.c                 Handshake state machine (ZK proof insertion)
  send.c                  Handshake initiation with ZK / rate-limiter fix
  receive.c               ZK initiation receive + NEED_VERIFY dispatch
  wgzk_genl.c/h           Generic Netlink family (NEED_PROOF, SET_PROOF, …)
  zk_proof.c/h            In-kernel proof cache (peer_id → r/s/nonce)
  zk_pending.c/h          Pending handshake table (sender_index → peer)

userspace/
  wg-zk-daemon/           Rust daemon (proof generation + verification + ML-KEM exchange)
    src/main.rs             Client + gateway event loops (ZK + ML-KEM tasks)
    src/netlink.rs          neli 0.7 async helpers
    src/zk.rs               Schnorr++ prove/verify (Ristretto255, hedged nonces)
    src/mlkem.rs            ML-KEM-768 encap/decap, PSK derivation, PSK injection
  gen-pk/                 Schnorr++ key-pair generator (Ristretto255)
  gen-mlkem/              ML-KEM-768 keypair + TLS cert generator

run/
  wg_vm_left.sh           VM setup script — LEFT/client side
  wg_vm_right.sh          VM setup script — RIGHT/gateway side
```

---

## Prerequisites

- Linux **6.8** kernel (Ubuntu 22.04 HWE or equivalent)
- Kernel headers for the running kernel: `sudo apt install linux-headers-$(uname -r)`
- Build tools: `sudo apt install git build-essential libelf-dev`
- **Rust** toolchain: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- `libnl-genl` tools (optional, for debugging): `sudo apt install libnl-genl-3-dev`

For the two-VM demo: two machines (physical or virtual) that can reach each other over UDP, both running Linux 6.8.

---

## Building the Kernel Module

### Out-of-tree (quick)

```bash
cd wireguard-6.8
make -C /lib/modules/$(uname -r)/build M=$(pwd) modules
# .ko is at wireguard-6.8/wireguard.ko
```

### In-tree (recommended for correct symbol resolution)

```bash
# 1. Get the Ubuntu HWE 6.8 kernel source
wget https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/linux-signed-hwe-6.8/6.8.0-59.61~22.04.1/linux-signed-hwe-6.8_6.8.0-59.61~22.04.1.dsc
wget https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/linux-signed-hwe-6.8/6.8.0-59.61~22.04.1/linux-signed-hwe-6.8_6.8.0-59.61~22.04.1.tar.xz
sudo dpkg-source -x linux-signed-hwe-6.8_6.8.0-59.61~22.04.1.dsc
cd linux-signed-hwe-6.8-6.8.0
sudo apt install ubuntu-dev-tools
pull-lp-source linux-hwe-6.8
cd linux-hwe-6.8-6.8.0

# 2. Replace the WireGuard driver with this repo's version
mv drivers/net/wireguard drivers/net/wireguard.bck
cp -r /path/to/this-repo/wireguard-6.8 drivers/net/wireguard

# 3. Configure and build
cp /boot/config-$(uname -r) .config
scripts/config --disable SYSTEM_TRUSTED_KEYS
scripts/config --disable SYSTEM_REVOCATION_KEYS
make olddefconfig
make modules_prepare
make -C /lib/modules/$(uname -r)/build M=drivers/net/wireguard -j$(nproc) modules
```

The `.ko` ends up at `drivers/net/wireguard/wireguard.ko`.

---

## Building the Daemon

```bash
cd userspace/wg-zk-daemon
cargo build --release
# binary: target/release/wg-zk-daemon
```

### Key Generation

```bash
cd userspace/gen-pk
cargo run --release
# Output:
#   <pk_hex>
#   WGZK_SK_HEX=<sk_hex>
#   WGZK_PK_HEX=<pk_hex>
```

Save `WGZK_SK_HEX` for the client `.env` and `WGZK_PK_HEX` for the gateway `.env`.

---

## Two-VM Demo

### Quick Start with Vagrant (recommended)

The easiest way to try the demo is with Vagrant. It spins up two VMs, loads the module, and runs the ping test automatically.

**Pre-requisites** (run on host, once):

```bash
# 1. Build the kernel module and all userspace tools
cd wireguard-6.8 && make -C /lib/modules/6.8.0-59-generic/build M=$(pwd) modules
cd userspace/wg-zk-daemon && cargo build --release
cd userspace/gen-pk && cargo build --release
cd userspace/gen-mlkem && cargo build --release   # ML-KEM key + TLS cert generator

# 2. Build the base Vagrant box (installs kernel 6.8.0-59-generic — takes ~5 min)
cd vagrant && bash build-base.sh
```

**Run:**

```bash
vagrant up
```

This will:
1. Generate WireGuard + ZK key pairs on the host
2. Boot two VMs from the pre-built base image (kernel already installed — fast)
3. Load `wireguard.ko` from the host into each VM
4. Configure WireGuard interfaces and start the ZK daemon
5. Run a 5-packet ping test and print `TEST PASSED`

**Tear down:**

```bash
vagrant destroy -f
```

**When code changes** — rebuild on host, then re-provision:

```bash
# After editing wireguard-6.8/ or userspace/:
make -C ...   # or cargo build --release
vagrant destroy -f && vagrant up
# The base box (kernel) is reused — no kernel reinstall needed.
```

---

### Manual Two-VM Setup

This demo uses two VMs with the network layout:

```
LEFT VM (client)                    RIGHT VM (gateway)
  dum0l  10.10.10.10/24               dum0r  10.20.10.10/24
  wg1l   192.168.1.1/32  <=========>  wg1r   192.168.1.2/32
         UDP 10.0.2.5:51821           UDP 10.0.2.4:51921
```

### Step 1 — Load the kernel module on both VMs

Copy `wireguard.ko` to each VM at `/home/m/wireguard.ko`, then:

```bash
sudo modprobe -r wireguard
sudo install -D -m644 /home/m/wireguard.ko /lib/modules/$(uname -r)/extra/wireguard.ko

# Load dependencies
sudo modprobe libchacha20poly1305 libcurve25519 udp_tunnel ip6_udp_tunnel \
             curve25519-x86_64 libcurve25519-generic chacha20poly1305 \
             gcm aes_generic aesni_intel af_alg

sudo insmod /lib/modules/$(uname -r)/extra/wireguard.ko

# Verify the wgzk netlink family is registered
cat /proc/net/genetlink | grep wgzk
# → wgzk   41   1
```

### Step 2 — Bring up WireGuard interfaces

On **LEFT** VM (adjust `PEER_ENDPOINT` to RIGHT's underlay IP):

```bash
cd /path/to/repo/run
sudo ./wg_vm_left.sh up
```

On **RIGHT** VM:

```bash
cd /path/to/repo/run
sudo ./wg_vm_right.sh up
```

These scripts create the `wg1l`/`wg1r` and `dum0l`/`dum0r` interfaces, configure peers, routes, and disable `rp_filter` so cross-interface traffic is forwarded.

> **Tip:** the first time, run `ensure_keys` manually to exchange public keys between VMs via `scp`.

### Step 3 — Generate a ZK key pair

```bash
cd userspace/gen-pk && cargo run --release
# → WGZK_SK_HEX=<secret>
# → WGZK_PK_HEX=<public>
```

### Step 4 — Create `.env` files

**LEFT VM** — `wg-zk-daemon/.env` (client: holds the secret key):

```dotenv
WGZK_MODE=client
WGZK_SK_HEX=<sk_hex from gen-pk>
```

**RIGHT VM** — `wg-zk-daemon/.env` (gateway: holds the public key):

```dotenv
WGZK_MODE=gateway
WGZK_PK_HEX=<pk_hex from gen-pk>
```

### Step 5 — Start the daemons

On **RIGHT** (gateway) first:

```bash
cd /home/m
./wg-zk-daemon   # reads .env automatically
```

Then on **LEFT** (client):

```bash
cd /home/m
./wg-zk-daemon
```

You should see on the client:

```
[daemon] Starting
[daemon] Keys loaded
[daemon] Mode = client
[wgzk] joined events
```

### Step 6 — Test the tunnel

```bash
# From LEFT VM — use source IP, not device name
ping -I 10.10.10.10 10.20.10.10 -c 5
```

Expected output:

```
PING 10.20.10.10 (10.20.10.10) from 10.10.10.10 : 56(84) bytes of data.
64 bytes from 10.20.10.10: icmp_seq=1 ttl=64 time=0.455 ms
64 bytes from 10.20.10.10: icmp_seq=2 ttl=64 time=0.575 ms
...
5 packets transmitted, 5 received, 0% packet loss
```

#### What you'll see in daemon logs

**Client:**
```
[daemon] NEED_PROOF ifindex=X peer_id=Y token=Z
[client] proving r=<hex> s=<hex> nonce=<hex>
[daemon] SET_PROOF sent peer_id=Y token=Z
```

**Gateway:**
```
[gateway] r=<hex> s=<hex> nonce=<hex>
[gateway] verify result=true idx=W
[gateway] SET_VERIFY idx=W result=true
```

---

## Configuration Reference

| Environment variable | Side | Description |
|----------------------|------|-------------|
| `WGZK_MODE` | both | `client` (generates proofs) or `gateway` (verifies proofs) |
| `WGZK_SK_HEX` | client | 32-byte Schnorr secret key, hex-encoded |
| `WGZK_PK_HEX` | both | 32-byte Schnorr public key (`X = sk·G`), hex-encoded |
| `WG_IFACE` | both | WireGuard interface name (e.g. `wg1l`, `wg1r`) for PSK injection |
| `WG_PEER_PUBKEY` | both | WireGuard peer public key (base64), used by PSK injection |
| `MLKEM_DK_SEED` | gateway | 64-byte ML-KEM-768 decapsulation key seed, hex-encoded |
| `MLKEM_CERT_PEM` | gateway | Self-signed TLS certificate PEM (for ML-KEM channel) |
| `MLKEM_KEY_PEM` | gateway | TLS private key PEM |
| `MLKEM_SERVER_EK` | client | Gateway ML-KEM-768 encapsulation key, hex-encoded |
| `MLKEM_SERVER_ADDR` | client | Gateway TLS address for ML-KEM channel (e.g. `192.168.100.1:51821`) |
| `MLKEM_CERT_FP` | client | SHA-256 fingerprint of gateway TLS cert (hex); prevents MITM |

---

## Troubleshooting

### Kernel module fails to load — "Unknown symbol in module"

Load all dependencies first (see Step 1 above). The full list matters; partial modprobe leaves unresolved symbols.

### `wgzk` family not found in `/proc/net/genetlink`

The module did not load completely. Check `dmesg | grep -i wg` for errors.

### Ping: 100% packet loss, but tcpdump on `wg1l` shows packets

Reverse-path filter is dropping replies. Fix:

```bash
sudo sysctl -w net.ipv4.conf.all.rp_filter=0
```

The `wg_vm_*.sh up` scripts do this automatically via `rp_off()`.

### Ping using `-I dum0l` (interface name) gives 0% received

`-I <device>` binds the socket to `dum0l`, which is a dummy interface — packets never reach the WireGuard tunnel. Use the source IP instead:

```bash
ping -I 10.10.10.10 10.20.10.10   # ✓ correct
ping -I dum0l 10.20.10.10          # ✗ wrong — binds to dummy device
```

### Daemon reconnects every second

Versions prior to the `recv_next` fix treated ACK frames from `SET_PROOF`/`SET_VERIFY` as fatal errors, tearing down the socket. Ensure you are running the patched `netlink.rs` where `NlPayload::Ack` is handled with `continue` (not returned as `Err`).

### First ping always drops, subsequent succeed

This is expected on first handshake (the proof cache is cold). The kernel emits `NEED_PROOF`, the daemon responds with `SET_PROOF`, then the handshake retries immediately. The `atomic64_set(&peer->last_sent_handshake, 0)` fix in `send.c` ensures the retry is not rate-limited.

---

## Key Design Notes

- **No changes to the Noise protocol**: `zk_r`, `zk_s`, and `zk_nonce` are appended after `encrypted_timestamp` and before `macs` in a new packet type (`0xA1`, 244 bytes). The Noise IK handshake state machine is unchanged.
- **Ristretto255**: the prime-order group eliminates cofactor-8 subgroup attacks present in raw Ed25519. Point encoding is canonical by construction; non-canonical inputs are rejected at deserialization.
- **Hedged nonces**: `r = HMAC-SHA512(sk, salt ‖ OSRAND)` — the secret-key component prevents RNG-failure attacks; the random component prevents fault attacks that aim to recover `sk` by inducing repeated nonces.
- **Transcript-bound challenge**: `c = H(domain ‖ R ‖ session_nonce)` where `session_nonce` is fresh per proof and travels inside the packet. A captured `(r, s)` replayed in a different session produces a different `c`, so `s·G ≠ R + c·X` and verification fails.
- **Proof is single-use**: `zk_proof_get_and_clear` removes the cached proof after one use at the kernel level.
- **Rate-limiter fix**: when the proof cache is empty, `last_sent_handshake` is reset to 0 so the daemon's `SET_PROOF` triggers an immediate retry without waiting `REKEY_TIMEOUT` (5 s).
- **Both roles in one binary**: the daemon runs client and gateway loops concurrently; `WGZK_MODE` controls which key is loaded.
- **Key regeneration required after Schnorr++ upgrade**: Ristretto255 and Ed25519 Edwards produce different 32-byte public key encodings for the same scalar. Run `gen-pk` again and redistribute `WGZK_PK_HEX`.

---

## License

GPL-2.0 (kernel module). See [COPYING](COPYING).
The Rust userspace daemon is MIT/Apache-2.0 (Rust ecosystem crates).
