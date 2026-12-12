# PBX Саботаж

SolarCTF · FORENSICS

## `./recon`

In the challenge scenario, a contractor called a Solaris-3 PBX service extension, entered a code, and took the nightly backup. `SOLARCTF Capture.pcapng` contains 61,045 packets recorded over 22 minutes and 20 seconds.

I started with incoming `INVITE` requests. The external trunk at `198.51.100.66` called extension `108` three times.

```wireshark
sip.Method == "INVITE" && ip.src == 198.51.100.66 && sip.to.user == "108"
```

| Frame | Relative time, s | Trunk RTP port advertised in SDP |
| --- | ---: | ---: |
| 6029 | 180 | 21294 |
| 26807 | 453 | 21438 |
| 34807 | 650 | 20176 |

SDP advertises G.711 A-law (PCMA, payload type `8`) and `telephone-event` (type `101`). I followed the RTP from the trunk to the PBX. Return traffic and internal calls use separate streams.

## `./dtmf`

In `rtpevent`, each digit can span several packets. I kept the first event for each `SSRC + RTP timestamp` pair. That gave 32 symbols in the first call, zero in the second, and 18 in the third. The third call had gaps between groups of four events.

```wireshark
ip.src == 198.51.100.66 && (rtpevent || rtp.p_type == 8)
```

I checked those gaps in the audio. After decoding PCMA to PCM, I split the signal into tone segments by amplitude and ran Goertzel on each segment. One frequency from each group identifies a DTMF key.

```text
low   697  770  852  941 Hz
high  1209 1336 1477 1633 Hz
```

The second call yielded 34 symbols from audio, and the third supplied another 16. I merged the third call's events and tones by capture time.

```text
1  98B599B2CD56AC546B3CAD516DA618BA
2  BA566CBC4A0D591732CD5AB9794C381A89
3  899C 016A 90A0 A331 437B C950 C956 9C38 0C
```

The groups on the third line alternate between RTP events and audio. The code fragments overlap by `BA` and `89` at the two joins. Keeping each pair once gives a 96-character code.

## `./backup`

After the third call, `10.20.30.77` sent three files to the same external IP. Each used a different protocol.

| Transport | Frame or stream | Where to get the bytes | Size with header |
| --- | --- | --- | ---: |
| TFTP | WRQ in frame `48342`, 745 s | `pbx_backup.part1`, DATA blocks `1` and `2` | 641 B |
| HTTP | TCP stream `8` | `pbx_backup.part2` from the multipart POST body | 641 B |
| SMTP | TCP stream `10` | Base64 attachment `node_report.dat` | 640 B |

Each file starts with `SOLPBKCH`. The next two bytes are the index and part count. The body length and CRC32 follow as four-byte little-endian values. I verified the lengths and CRCs, removed the 18-byte headers, and joined the bodies in index order `0 → 1 → 2`. The resulting 1,868-byte container starts with `SOLPBK01`.

## `./flag`

The `SOLPBK01` header holds the PBKDF2 iteration count, a 16-byte salt, and a 16-byte IV. I derived a 32-byte key from the 96-character code using PBKDF2-HMAC-SHA256 with 60,000 iterations, then decrypted the body with AES-256-CTR. The plaintext CRC32 is at offset `53`. The ciphertext starts at `57`.

The plaintext is 1,811 bytes long and has CRC32 `9e34e966`. The flag is in `secret_code` under `[backup-v2]`.

```text
SOLARCTF{v0ip_c4ll_1nt3rc3pt3d}
```
