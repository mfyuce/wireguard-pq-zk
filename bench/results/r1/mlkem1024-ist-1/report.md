## Handshake latency (ms): first packet to its reply, minus the steady round trip

| run | system | blocks | trials | succeeded | failed | host load, lowest to highest | threads |
|---|---|---|---|---|---|---|---|
| wireguard | wireguard | 10 | 1000 | 1000 | 0 | 0.0 to 0.27 | 8 |
| wgzk-zkpq | wgzk-zkpq | 10 | 1000 | 1000 | 0 | 0.0 to 0.19 | 8 |
| wgzk-zkpq1024 | wgzk-zkpq1024 | 10 | 1000 | 1000 | 0 | 0.0 to 0.16 | 8 |

| run | n | median | p25 | p75 | p95 | p99 | max |
|---|---|---|---|---|---|---|---|
| wireguard | 1000 | 0.83 | 0.52 | 1.13 | 1.63 | 2.04 | 2.39 |
| wgzk-zkpq | 1000 | 3.89 | 3.41 | 4.47 | 5.49 | 5.94 | 7.01 |
| wgzk-zkpq1024 | 1000 | 4.17 | 3.61 | 4.75 | 5.56 | 6.17 | 7.29 |

## Steady round trip over the established session (ms)

| run | n | median | p25 | p75 | p95 | p99 | max |
|---|---|---|---|---|---|---|---|
| wireguard | 1000 | 1.12 | 0.99 | 1.25 | 1.42 | 1.54 | 1.71 |
| wgzk-zkpq | 1000 | 1.13 | 1.03 | 1.23 | 1.37 | 1.51 | 1.58 |
| wgzk-zkpq1024 | 1000 | 1.13 | 1.00 | 1.24 | 1.40 | 1.53 | 1.80 |

## This design: phases inside the daemons (ms), trials with exactly one handshake


### wgzk-zkpq (1000 trials)

| side, phase | n | median | p25 | p75 | p95 | p99 | max |
|---|---|---|---|---|---|---|---|
| client, zk | 1000 | 0.05 | 0.05 | 0.11 | 0.15 | 0.20 | 0.33 |
| client, encap | 1000 | 0.08 | 0.07 | 0.10 | 0.16 | 0.19 | 0.29 |
| client, tls | 1000 | 2.38 | 2.03 | 2.71 | 3.19 | 3.48 | 3.82 |
| client, write | 1000 | 0.03 | 0.01 | 0.03 | 0.04 | 0.07 | 0.12 |
| client, psk | 1000 | 0.04 | 0.03 | 0.04 | 0.07 | 0.12 | 0.15 |
| client, total | 1000 | 2.66 | 2.33 | 3.02 | 3.52 | 3.77 | 4.19 |
| gateway, wait_ct | 1000 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.05 |
| gateway, verify | 1000 | 0.09 | 0.09 | 0.13 | 0.28 | 0.32 | 0.52 |
| gateway, decap | 1000 | 0.09 | 0.09 | 0.12 | 0.17 | 0.27 | 0.41 |
| gateway, peer | 1000 | 0.08 | 0.08 | 0.09 | 0.14 | 0.25 | 0.39 |
| gateway, total | 1000 | 0.33 | 0.29 | 0.41 | 0.58 | 0.68 | 0.89 |
| outside the daemons | 1000 | 0.90 | 0.62 | 1.22 | 1.77 | 2.10 | 2.72 |

### wgzk-zkpq1024 (1000 trials)

| side, phase | n | median | p25 | p75 | p95 | p99 | max |
|---|---|---|---|---|---|---|---|
| client, zk | 1000 | 0.06 | 0.05 | 0.12 | 0.15 | 0.21 | 0.26 |
| client, encap | 1000 | 0.12 | 0.11 | 0.15 | 0.20 | 0.25 | 0.43 |
| client, tls | 1000 | 2.44 | 2.07 | 2.76 | 3.24 | 3.54 | 4.02 |
| client, write | 1000 | 0.03 | 0.01 | 0.03 | 0.04 | 0.07 | 0.11 |
| client, psk | 1000 | 0.04 | 0.03 | 0.04 | 0.06 | 0.12 | 0.15 |
| client, total | 1000 | 2.77 | 2.40 | 3.12 | 3.60 | 3.93 | 4.33 |
| gateway, wait_ct | 1000 | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0.16 |
| gateway, verify | 1000 | 0.09 | 0.09 | 0.13 | 0.29 | 0.35 | 0.48 |
| gateway, decap | 1000 | 0.14 | 0.13 | 0.17 | 0.23 | 0.35 | 0.61 |
| gateway, peer | 1000 | 0.08 | 0.08 | 0.09 | 0.14 | 0.25 | 0.35 |
| gateway, total | 1000 | 0.38 | 0.34 | 0.45 | 0.66 | 0.75 | 1.31 |
| outside the daemons | 1000 | 1.00 | 0.70 | 1.31 | 1.86 | 2.28 | 3.02 |

## CPU time per handshake (ms)

Daemon: on-CPU time of its threads. All tasks: on-CPU time of every task of the machine,
idle window subtracted; it contains the driver of the trials. Interrupts: tick counts of
10 ms, idle window subtracted.

| run | machine | handshakes | daemon | all tasks | interrupts (ticks) | window (s) |
|---|---|---|---|---|---|---|
| wireguard | client | 1000 |  | 9.684 | 0.110 | 1137.8 |
| wireguard | gateway | 1000 |  | -1.544 | 0.230 | 1137.8 |
| wgzk-zkpq | client | 1000 | 0.983 | 18.533 | 0.290 | 1153.1 |
| wgzk-zkpq | gateway | 1000 | 1.320 | 0.142 | 0.260 | 1152.8 |
| wgzk-zkpq1024 | client | 1000 | 1.037 | 18.712 | 0.320 | 1153.8 |
| wgzk-zkpq1024 | gateway | 1000 | 1.375 | 0.345 | 0.320 | 1153.9 |
