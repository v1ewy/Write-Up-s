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

CTR mode combines each message with a keystream. The relay reused the same key, nonce, and starting counter for every record in the cycle, repeating the keystream across all four messages. The reference heartbeat matched the first captured record (`10421`), so the capture demonstrates how nonce reuse exposes other records when one message's plaintext is known.

## `./flag`

The final `receipt` record (`10424`) contained the flag in its `audit_token` field.

```text
CTF365{r3us3d_ctr_n0nc3}
```
