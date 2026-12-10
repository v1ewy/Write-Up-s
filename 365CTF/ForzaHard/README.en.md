<div align="center">

# Forza Hard

[![Difficulty](https://img.shields.io/badge/Difficulty-Hard-000000?style=for-the-badge&logoColor=ff0000)]()[![Category](https://img.shields.io/badge/Forensics-000000?style=for-the-badge&logoColor=ff0000)]()[![Category](https://img.shields.io/badge/Reversing-000000?style=for-the-badge&logoColor=ff0000)]()

</div> <br/>

## `./recon`

The story: link the outgoing traffic to a process on the compute node and recover the transferred files. The PCAP holds two TCP connections of one session, and the keys for TLS and for the protocol inside the WebSocket live in different areas of the process memory dump

We'll need Python 3.8+, TShark from Wireshark, OpenSSL `libcrypto`, `libzstd`, `jq`, `unzip`, `shasum`, `tar` and `objdump` for inspecting the ELF. Put `forza_hard.zip` and `forza_hard_decode.py` in one folder and unpack the archive into a fresh directory

```sh
BASE="$PWD"
unzip -Z1 "$BASE/forza_hard.zip"
unzip -q "$BASE/forza_hard.zip" -d "$BASE/forza_hard"
cd "$BASE/forza_hard"

sed '/  README\.txt$/d' SHA256SUMS.txt | shasum -a 256 -c -
```

`SHA256SUMS.txt` references `README.txt`, but the ZIP listing shows the file isn't in the archive — we cut that line out with `sed` and verify all 13 files from `evidence/`. Each one checks out `OK`

<br/>

## `./flows`

We start with the largest outgoing flows and correlate them with the host events by port

```sh
jq -rs 'sort_by(.["source.bytes"]) | reverse | .[:4][] |
  [.["event.id"], .["source.ip"], .["source.port"], .["destination.ip"],
   .["tls.server.name"], .["source.bytes"]] | @tsv
' evidence/siem/network-flows.jsonl
cat evidence/siem/host-activity.jsonl

jq -s --arg addr 198.51.100.73 '
  map(select(.["destination.ip"] == $addr) | {
    flow: .["event.id"],
    port: .["source.port"],
    bytes: .["source.bytes"],
    action: .["event.action"]
  }) | {flows: ., total_source_bytes: (map(.bytes) | add)}
' evidence/siem/network-flows.jsonl

cat evidence/siem/detection-rules.yaml
grep -F 'telemetry.vsc-support.example' evidence/siem/exception-list.csv
```

On `vs-settle-03` the process `vsc-agent` with PID `4381` loaded `/usr/lib/vsc/libvsc-transport.so` and connected twice to `198.51.100.73:443`. We match the source ports between the host events and the network flows

| SIEM event | Source port | Outgoing bytes | Teardown |
|---|---:|---:|---|
| `flow-0005` | 51342 | 97,107 | TCP reset |
| `flow-0012` | 51407 | 102,910 | TCP close |

<font color="#ff0000">Why the detection never fired</font> — the `EGRESS_BULK_SINGLE_FLOW` rule counts bytes within a single TCP flow over five fields, including the source port, and resets its state on close or reset

**1. Each flow stayed under the threshold** — 150,000 bytes per flow, versus 97,107 and 102,910 here

**2. 200,017 bytes left in total** — per the SIEM counters, but no rule works across flows

**3. The SNI is covered by an exception** — `telemetry.vsc-support.example` is listed for `RARE_TLS_TARGET`

<br/>

## `./tls`

We set the TShark path (on macOS the path inside `Wireshark.app` works) and pull the TLS secrets out of the process heap — they sit there in keylog format

```sh
TSHARK="$(command -v tshark || true)"
TSHARK="${TSHARK:-/Applications/Wireshark.app/Contents/MacOS/tshark}"
PCAP='evidence/edge_20261016.pcapng'
HEAP='evidence/process/regions/0000559f61200000-0000559f61300000.bin'

LC_ALL=C grep -aoE \
  '(CLIENT_HANDSHAKE_TRAFFIC_SECRET|SERVER_HANDSHAKE_TRAFFIC_SECRET|CLIENT_TRAFFIC_SECRET_0|SERVER_TRAFFIC_SECRET_0|EXPORTER_SECRET) [0-9a-f]{64} [0-9a-f]{96}' \
  "$HEAP" > tls.keys
wc -l tls.keys

"$TSHARK" -n -r "$PCAP" -Y 'tls.handshake.type == 1' -T fields \
  -e tcp.stream -e tcp.srcport -e tls.handshake.random \
  -e tls.handshake.extensions_server_name

"$TSHARK" -n -r "$PCAP" -o "tls.keylog_file:$PWD/tls.keys" \
  -Y 'http.request || http.response' -T fields \
  -e tcp.stream -e http.request.method -e http.request.uri \
  -e http.response.code -e http.sec_websocket_protocol
```

`tls.keys` ends up with 15 lines across three `ClientHello.random` values. Streams `4` and `11` use the SNI `telemetry.vsc-support.example` and the subprotocol `vsc-bin.v3`. The client sends `GET /v2/edge/events`, the server answers `101 Switching Protocols`. The third decrypted stream, `8`, uses `metrics.v1` and belongs to metrics — not our target

<br/>

## `./protocol`

We inspect the library's imports and the bytes in `.rodata` — `objdump` reads the ELF as a file

```sh
objdump -T evidence/files/libvsc-transport.so
objdump -s -j .rodata evidence/files/libvsc-transport.so
objdump -d --start-address=0x1360 --stop-address=0x1ae0 evidence/files/libvsc-transport.so > transport.asm
```

The imports show `EVP_aes_256_gcm`, `HMAC`, `EVP_sha256` and `ZSTD_decompress_usingDict`. The `.rodata` contains the labels `vsc/c2s` and `vsc/s2c`. In the disassembly, key rotation starts at `0x1360`, the state block is read at `0x16e0`, and the record decryption happens at `0x17d0`

The records of the `vsc-bin.v3` protocol: the header starts with `b7 31 03 00`, takes 32 bytes and holds the key epoch, direction, session ID, record number, channel and the ciphertext length with tag. One WebSocket message can carry several records

Candidates for the state block can be validated by the `VSC\x03` signature, the block size, the session ID and CRC32:

```sh
python3 - <<'PY'
from pathlib import Path
import re
import zlib

path = Path("evidence/process/regions/00007f3188000000-00007f3188080000.bin")
data = path.read_bytes()
for match in re.finditer(rb"VSC\x03\x00\x01\x00\x00", data):
    offset = match.start()
    state = data[offset:offset + 256]
    sid = state[0x38:0x40].hex()
    valid = zlib.crc32(state[:0xfc]) == int.from_bytes(state[0xfc:0x100], "little")
    print(f"{offset:#07x}  session={sid}  crc_ok={valid}")
PY
```

For session `d93024c9ae58d2cc` the block at offset `0x1ce40` fits. The block at `0x62000` carries the same ID, but the CRC32 check returns `False` — a decoy

<br/>

## `./keys`

The keys are derived from the state block. A 32-byte seed is taken from `0x18`, a 16-byte salt from `0x08`. The initial key comes from HKDF-SHA256 with `info = b"vsc/session\x00" + sid`; the direction key and the 4-byte nonce prefix come from HKDF-SHA256 with the salt `sid` and `info = label + epoch.to_bytes(4, "big")`. The last 8 bytes of the nonce are the record number. The header is fed to AES-GCM as AAD

<font color="#ff0000">How the decoder works</font> — a pipeline of 6 steps:

**1. TCP reassembly** — the payload is reassembled by `tcp.seq_raw`. Retransmissions and out-of-order segments in the PCAP prevent getting the whole stream via a plain `Follow TLS Stream` — and break partial reassembly too. The decoder then decrypts TLS 1.3 with the `TLS_AES_256_GCM_SHA384` suite, unmasks the client frames and merges the WebSocket fragments

**2. Parsing `vsc-bin.v3`** — every record starts with `b7 31 03 00`, header is 32 bytes

**3. Key derivation** — seed and salt from the state block, HKDF-SHA256, two derivation levels: session → direction + epoch

**4. Key rotations** — via the `0x7e` records: the new session key equals HMAC-SHA256 of `b"vsc/rotate\x00" + salt + next_epoch.to_bytes(4, "big")` keyed with the previous key. The `0x7f` record in the second TCP stream carries `reason=transport-reset` and the old session ID — the channel was re-established after the reset

**5. File reassembly** — chunks are glued by offsets, the CRC32 of each chunk and the overlapping content are verified

**6. Decompression** — Zstandard with the dictionary the server sent up front in the `0x20` record (ID `1289497496`)

<br/>

## `./recover`

We run the decoder from the directory holding `evidence/` and `tls.keys`. It reads the secrets from the dumps itself

```sh
python3 "$BASE/forza_hard_decode.py" evidence recovered --tshark "$TSHARK"
```

If the decoder can't find the libraries on macOS with Homebrew — set the paths and run again:

```sh
export LIBCRYPTO="$(brew --prefix openssl@3)/lib/libcrypto.3.dylib"
export LIBZSTD="$(brew --prefix zstd)/lib/libzstd.dylib"
```

In the decrypted commands, `q-1139` requests `/var/lib/vesper/reconcile/outbox/RCL-20261016-0042.tar`. Transfer `11073` is the reconciliation archive, `11074` is `diagnostics.tar`. For `11073` we get 170,039 compressed bytes and a 471,040-byte TAR, and the SHA-256 of the TAR matches the hash in the receiver's acknowledgment

<br/>

## `./flag`

We verify the TAR and pull the field from `handover.json`:

```sh
shasum -a 256 recovered/RCL-20261016-0042.tar
tar -tf recovered/RCL-20261016-0042.tar
tar -xOf recovered/RCL-20261016-0042.tar RCL-20261016-0042/handover.json \
  | jq -r '.control_mark'
```

```text
b917b5d8cbe1b1c81735e4cf8fbbb4b258e089d5a28105af0e3b661c7373d8d0
CTF365{fl0ws_ch4ng3_s3ss10ns_r3m41n}
```

Flag captured!

```text
CTF365{fl0ws_ch4ng3_s3ss10ns_r3m41n}
```
