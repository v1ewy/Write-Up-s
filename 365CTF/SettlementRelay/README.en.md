# Settlement Relay

365CTF · CRYPTOGRAPHY

## `./recon`

The challenge archive contains `capture.json`, a session capture with four records, and `heartbeat.json`, a reference message. The capture metadata identifies the software as `settlement-relay/1.4.2` and the encryption mode as **AES-256-CTR**.

All four captured records have the same key identifier, nonce, and starting counter.

| `seq` | Channel | `key_id` | `nonce` | `counter_start` |
| --- | --- | --- | --- | --- |
| `10421` | `heartbeat` | `RC-1042/relay-02` | `c5adaff4723689ea` | `1` |
| `10422` | `settlement` | `RC-1042/relay-02` | `c5adaff4723689ea` | `1` |
| `10423` | `reconciliation` | `RC-1042/relay-02` | `c5adaff4723689ea` | `1` |
| `10424` | `receipt` | `RC-1042/relay-02` | `c5adaff4723689ea` | `1` |

## `./vuln`

Counter mode (CTR) uses a block cipher to produce a keystream. It encrypts the plaintext `P` by XORing it with the keystream `K` to produce the ciphertext `C` (`C = P ⊕ K`). The key, nonce, and starting counter determine the keystream.

The relay used the same key, nonce (`c5adaff4723689ea`), and starting counter (`1`) for every packet in the cycle. As a result, all four messages used the same keystream. This is a nonce-reuse vulnerability. It breaks confidentiality when the plaintext for one of the messages is already known.

## `./impact`

The reference file `heartbeat.json` contains the plaintext of the first captured packet (`seq: 10421`). The challenge illustrates the impact of reusing the keystream across channels. The capture exposed the heartbeat, the settlement batch details, the reconciliation status, and the final receipt.

## `./flag`

The recovered records from the challenge capture are shown below.

```text
[10421] heartbeat: {"type":"heartbeat","node":"CLR-EDGE-02","cycle":"RC-1042","status":"ready","queue_depth":0,"capabilities":["settlement","reconciliation","receipt"],"software":"settlement-relay/1.4.2"}
[10422] settlement: {"type":"settlement","cycle":"RC-1042","batch":"B-17041","debtor":"BANK-ALFA","creditor":"PAY-FLOW","currency":"RUB","net_amount":"1734200.00","status":"accepted"}
[10423] reconciliation: {"type":"reconciliation","cycle":"RC-1042","batch":"B-17041","documents":18,"balance":"0.00","status":"matched"}
[10424] receipt: {"type":"cycle_receipt","cycle":"RC-1042","batch":"B-17041","status":"approved","audit_token":"CTF365{r3us3d_ctr_n0nc3}"}
```

The final `receipt` record (`seq: 10424`) contained the flag in the `audit_token` field.

```text
CTF365{r3us3d_ctr_n0nc3}
```
