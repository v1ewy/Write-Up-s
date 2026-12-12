# Пустота

SolarCTF · FORENSICS

## `./recon`

`memory.elf` is a Void Linux memory dump from kernel `6.12.113_1`. The task is to recover a package ASRN prepared for dispatch. I started with the `asrn-sync` process and found the package key in the document history.

```sh
file memory.elf
LC_ALL=C rg -ao 'Linux version 6\.12\.113_1|hwsens_aux|asrn-sync' memory.elf | sort -u
```

The core stores physical memory ranges as `PT_LOAD` segments. To read virtual addresses, the decoder walks the x86-64 page tables. The kernel page-table root is at `0xb9c2000`, and the process root is at `0xb9c0000`. At `0xffff8d69af086900`, the `task_struct` field `comm` reads `asrn-sync`.

## `./cache`

The data needed to recover the cache is masked in the memory of `hwsens_aux.ko`. The decoder reads 64 bytes at `0xffffffffc0529040` and a 16-byte mask at `0xffffffffc0529080`. Once decoded, the first 16 bytes are followed by the label `asrn-cache:`. The key derivation uses the first 16 as a hex string.

The two cache fragments are in the `asrn-sync` address space. Each header holds a length and an FNV-1a checksum. The payload starts on the next page.

| Header address | Fragment length | FNV-1a 64 |
| --- | ---: | --- |
| `0x7fa51653f000` | 13,384 | `343a3f7c92dbc03b` |
| `0x7fa51652e000` | 13,384 | `09abc9f54a580008` |

Both FNV-1a values matched. I joined the fragments in this order, reversed the XOR mask derived from the boot nonce and LCG, and undid the rotation. The resulting AES-GCM blob starts with a 12-byte nonce and ends with a 16-byte tag. The key is `SHA256("asrn-cache:" + secret_hex)`. The tag verified, yielding 26,740 bytes.

`ASRNCACHE/1` contains a log with `wrap_session`, the original and injected `DLS3` records, and the outer `SND1` envelope.

## `./history`

I recovered `journal.sqlite` and `objects.bin` from the page cache. In SQLite I selected updates `77–93` for `doc-ef6d002186b9fc6ac4758b6a5ad934a2`. The object store contained 20 records.

Undoing the three `DLS3` passes gives `LCV3` records. A full record carries its complete payload. A delta keeps a prefix and suffix of the reconstructed parent and inserts its own bytes between them. I matched `parent_digest` against the SHA-256 of the **sealed DLS3 envelope**. Hashing the plaintext leaves the chain unresolved. I verified the lengths and CRC32 at both layers.

The original cache record yielded a 321-byte Yjs update. I applied the SQLite updates and the original update to a `Y.Doc({gc: false})`, which preserves data that older snapshots can reference. Then I rebuilt views from compatible snapshots and read `dispatch.release_key` as text.

The journal tip has a 64-character key. Applying the original update produces a 256-character candidate. Several snapshot views also have 64-character keys, so length alone cannot identify the right one.

## `./flag`

`SND1` has two AES-256-GCM layers. The outer envelope opened with `SHA256("asrn-wrap:" + wrap_session + secret_hex)`. For the inner layer I tested `SHA256(release_key)` for each candidate. The journal tip and the 256-character candidate failed tag verification. The 64-character key from snapshot `#2` authenticated the inner envelope.

The decoder saved a ZIP with SHA-256 `d9a35e46fb2405dd32a1a9149a1db174556824c1a771f624e40d631fd450b318`. The flag is in `Самая инсайдерская информация.txt`.

```text
SOLARCTF{v01d_l1nuzz_yjs_cv3_buzzw0rd5}
```
