# AfterImage 2

Лига ЦТФ · FORENSICS

> The owner says the last published message for the organizers is still in there.

## `./recon`

Along with the flag, `vault.zip` from [the first challenge](../1/README.en.md) contained `recovered.tar.gz`. I unpacked it to see what survived the crash.

```sh
tar -xzf recovered.tar.gz
cd recovered
ls -l
cat recovery.log
file *.bin
```

```text
image: disk-17.raw
filesystem: partially recovered
block size: 4096
owner request: recover the published message marked organizers / final / ready
```

All 13 binaries came back as `data`. The filenames were gone, so I'll refer to `00001842.bin` as `1842`, its inode number.

The log gave me three tags to search for. My first thought was to look for `organizers` and `flag{`. The catch was the word **published**. As it turned out, even with the exact document ID I could pull two different messages off the drive.

## `./headers`

I grouped the files by their first eight bytes. Most sizes were multiples of 4096. The four smallest files stood out.

```python
from pathlib import Path
import struct
import zlib

files = {int(p.stem): p.read_bytes() for p in Path(".").glob("*.bin")}
for ino, data in sorted(files.items(), key=lambda item: len(item[1]))[:4]:
    print(ino, len(data), data[:8].hex(" "))
```

```text
1847 64 d2 4f 0b 9a 01 01 28 00
1851 108 91 3b d7 22 01 01 28 00
1858 164 91 3b d7 22 01 01 28 00
1894 220 91 3b d7 22 01 01 28 00
```

The last three share a signature and grow by exactly 56 bytes each time. If they hold one, two and three records respectively, that leaves 52 bytes of overhead in every file. I compared the first 48 bytes with `xxd -g1 -l48`.

```text
offset   1851                      1858                      1894
0x08     11 00 21 3e 09 41 a8 72   12 00 21 3e 09 41 a8 72   13 00 21 3e 09 41 a8 72
0x10     00 00 00 00 00 00 00 00   00 00 00 00 00 00 00 00   00 00 00 00 00 00 00 00
0x18     29 00 00 00 00 00 00 00   2a 00 00 00 00 00 00 00   2b 00 00 00 00 00 00 00
0x20     01 00 00 00 fd fa 27 ee   02 00 00 00 c4 80 d2 89   03 00 00 00 d3 56 7e ab
0x28     01 00 38 00 00 00 00 00   02 00 38 00 00 00 00 00   03 00 38 00 00 00 00 00
```

All 13 files have `28 00` at `0x06`. Big-endian gives 10,240, which is 160 times the size of the smallest file. Little-endian gives 40. Right at that offset in the three files I found the counts `1, 2, 3`, each followed by `38 00`. In decimal `0x38` is **56**, exactly the record size I'd worked out from the file lengths.

I used `struct` to read the header of `1858`. The `<` selects little-endian, `4s` and `2s` keep the bytes as-is, and `H`, `I` and `Q` read unsigned integers of 2, 4 and 8 bytes. The last argument to `unpack_from` is the offset into the file.

```python
data = files[1858]
fmt = "<4s2sHQQQII"
magic, tag, size, uid, link, gen, count, crc = struct.unpack_from(fmt, data, 0)
assert struct.calcsize(fmt) == size == 40
assert zlib.crc32(data[:36]) == crc
assert zlib.crc32(data[:-4]) == struct.unpack_from("<I", data, -4)[0]
```

A change of just a couple of header bytes gave completely different values at `0x24`. I tried CRC32 over the first 36 bytes and got `0x89d280c4` for `1858`. I also checked the last four bytes against the CRC32 of everything before them. Both checks passed on all 13 files.

That accounted for all 52 bytes of overhead. The common header takes 40, the `<HHI` block with the record count and size takes another 8, and the final CRC32 takes 4. The first record starts at `0x30`.

## `./manifest`

I compared the first record in `1851` and `1858`. Only the last reference and the checksum changed. The offsets below are relative to the record.

```text
         1851                      1858
+0x00    04 00 21 3e 09 41 a8 72   04 00 21 3e 09 41 a8 72
+0x08    00 00 00 00 10 00 00 00   00 00 00 00 10 00 00 00
+0x10    00 00 00 00               00 00 00 00
+0x14    04 00 21 3e 09 41 a8 72   04 00 21 3e 09 41 a8 72
+0x1c    05 00 21 3e 09 41 a8 72   05 00 21 3e 09 41 a8 72
+0x24    06 00 21 3e 09 41 a8 72   06 00 21 3e 09 41 a8 72
+0x2c    00 00 00 00 00 00 00 00   07 00 21 3e 09 41 a8 72
+0x34    ab 8d 6b fb               4a da ca f7
```

I'd seen `21 3e 09 41 a8 72` at `0x0a` in the file headers. I built a lookup using the full eight-byte ID at `0x08` and replaced the references with inode numbers. The ID `04 00 21 3e 09 41 a8 72` matched `1842`. The new reference starting with `07` matched `1863`.

```python
by_id = {struct.unpack_from("<Q", b, 8)[0]: ino for ino, b in files.items()}
row = files[1858][48:104]
sid, base, n, mode, *refs, crc = struct.unpack("<QIII4QI", row)
assert zlib.crc32(row[:52]) == crc
print(base, n, mode, [by_id[r] if r else None for r in refs])
```

The values `41, 42, 43` at `0x18` looked like generations. Each successive file adds a segment. I treated the three files as manifests and decoded all their records.

| Manifest | Generation | Base | Count | Mode | References in order |
| --- | ---: | ---: | ---: | ---: | --- |
| `1851` | 41 | 0 | 16 | 0 | `1842 1871 1859 —` |
| `1858` | 42 | 0 | 16 | 0 | `1842 1871 1859 1863` |
| `1858` | 42 | 16 | 496 | 0 | `1879 1880 1870 —` |
| `1894` | 43 | 0 | 16 | 0 | `1842 1871 1859 1863` |
| `1894` | 43 | 16 | 496 | 0 | `1879 1880 1870 —` |
| `1894` | 43 | 512 | 64 | 1 | `1901 — — —` |

The ranges helped pin down `base` and `n`. The first starts at 0 and spans 16 documents. The second starts at 16 and spans 496. Adding `16 + 496` gives 512, exactly where the third starts.

## `./root`

I went back to the smallest file. In `1847` there are only 20 bytes between the common header and the trailing CRC32.

```text
0x28   12 00 21 3e 09 41 a8 72
0x30   2a 00 00 00 00 00 00 00
0x38   c4 80 d2 89
```

```python
target, generation, expected = struct.unpack_from("<QQI", files[1847], 40)
manifest = files[by_id[target]]
assert struct.unpack_from("<Q", manifest, 24)[0] == generation
assert zlib.crc32(manifest[:36]) == expected
print(by_id[target], generation, hex(expected))
```

```text
1858 42 0x89d280c4
```

The ID, generation and header CRC32 all matched `1858`. That made `1847` the pointer to the published manifest. The checksums on `1894` are valid too, but the root still points to generation **42**. A power failure between writing a new generation and updating the pointer would explain that.

This ruled out `1901`, referenced only by generation 43, and `1903`. The latter holds 512 documents and carries generation 44. Its ID never appears in any of the three manifests.

## `./index`

In both segments of `1858` the first three references matched up by file signature. I spotted parts of words in the first pair, `1842` and `1879`. In `1842` the four bytes following the header, `b5 01 00 00`, give a payload length of 437 bytes. The text starts at `0x2c`.

```text
00 06  61 63 63 65 73 73        00 02    access
02 04  74 69 76 65              03 03    tive
01 04  64 6d 69 6e              07 02    dmin
05 08  69 73 74 72 61 74 6f 72  0a 02    istrator
```

`access` and `active` share two letters and `tive` has `02 04` in front of it. I kept two characters from the preceding word and appended four bytes. Then `active[:1] + "dmin"` gave `admin` and `admin[:5] + "istrator"` gave `administrator`. Front coding explains why searching for whole words misses some of the terms.

That left the pairs `0, 2`, `3, 3`, `7, 2` and `10, 2`. Adding the two values and one extra byte gave me the next offset. I checked those offsets in `1871` relative to `0x2c`.

```text
access          +0    02 01 0c       ->  1, 13
active          +3    03 02 06 06    ->  2, 8, 14
admin           +7    02 00 08       ->  0, 8
administrator   +10   02 01 08       ->  1, 9
```

The first byte always matched the document count in the dictionary. The two sixes in the list for `active` looked odd. Storing the same ID twice made little sense, so I tried deltas. Start at 2, add 6, then add 6 again to get `2, 8, 14`. I had an inverted index. The terms and offsets live in `1842`, the posting lists in `1871`. Across the segment I counted 51 terms and 96 IDs. The sum `51 + 96 = 147` accounts for every byte of the payload in `1871`.

Reading one byte per number broke on `administrator` in the second segment. The offset for `admin` is `0x7d` and its count is `0x3e`. The next list should start at `125 + 1 + 62 = 188`. The bytes in `1879` are `bc 01`. Reading them as `<H` gives 444.

```text
bc = 1 0111100    -> 60
01 = 0 0000001    ->  1 << 7
60 + 128 = 188
```

That worked out to unsigned LEB128. The high bit tells me whether another byte follows. The other seven bits go into the value, shifting each successive group left by another seven bits. I used this for the dictionary offsets and counts, then for the list lengths and deltas in the postings.

```python
def varint(data, pos):
    value = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7f) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
```

At `0x208` in `1879` I found `01 09`, then `rganizers` and `8b 11 02`. Taking the first letter of the previous term, `operators`, gave me `organizers`. The bytes `8b 11` decode to `11 + (17 << 7) = 2187`, followed by a document count of `02`. At `44 + 2187` in `1880` I found `02 11 0c`.

```python
posts = files[1880]
n, pos = varint(posts, 44 + 2187)
doc = 0
for _ in range(n):
    delta, pos = varint(posts, pos)
    doc += delta
    print(doc)
```

That gave me 17 and 29. The IDs in `1880` already span `16–511` without adding the segment base. I looked up all three terms and intersected the lists within each segment.

| Term | Offset in `1871` | IDs | Offset in `1880` | IDs |
| --- | ---: | --- | ---: | --- |
| `organizers` | 109 | 4, **11** | 2187 | **17**, 29 |
| `final` | 74 | 8, **11** | 1414 | **17**, 31 |
| `ready` | 115 | 3, **11** | 2274 | **17**, 24 |

## `./livedocs`

That left documents `11` and `17`. Both belong to the published manifest and both match all three tags. I went back to the fourth reference that appeared in the first segment between generations 41 and 42. The dictionary, postings and documents were all unchanged. So what did the new file do?

The header of `1863` is followed by a payload length of 18 bytes. Inside are four integers and the two bytes `bf b7`.

```text
0x28   12 00 00 00
0x2c   00 00 00 00  10 00 00 00  10 00 00 00  02 00 00 00
0x3c   bf b7
```

Sixteen documents, sixteen bits. A live document mask would let the writer delete a document by clearing one bit and reusing all three existing files. I read each byte least significant bit first.

```python
mask = files[1863][0x3c:0x3e]
removed = [i for i in range(16) if not mask[i // 8] & (1 << (i % 8))]
print(removed)  # [6, 11, 14]
```

For document `11` I needed byte `11 // 8 = 1` and bit `11 % 8 = 3`. That gave `0xb7 & 0x08 = 0`. The three terms still lead to the deleted document because its ID is in `1871` and the deletion lives in `1863`.

The second segment has no mask reference. That left **document 17** in `1870`.

## `./store`

At `0x2c` in `1870` I found `1f 00 00 00`, followed by two values of 16 and, a little further down, a series of increasing integers. The `78 da` at `0x8c` looked like a zlib stream.

```text
0x28   f2 61 00 00 1f 00 00 00
0x30   10 00 00 00 10 00 01 00 44 00 00 00 f6 02 00 00
0x40   b4 0b 00 00 1d c0 66 17 00 00 00 00 ba 00 00 00
0x50   29 01 00 00 df 01 00 00 ab 02 00 00 67 03 00 00
...
0x88   b4 0b 00 00 78 da 9d 56
```

The manifest already gave me 496 documents starting at ID 16. Dividing `496 / 16` gives 31, exactly `0x1f`. I tried reading the store as 31 blocks of 16 documents.

The block header contains `44 00 00 00`, or 68 bytes. That's the distance from `0x48` to `0x8c`. The 17 four-byte integers in that space start at 0 and end at `0x0bb4`. I found the same `b4 0b 00 00` at `0x40` in the header. If these are offsets into the decompressed block, the last one should equal its size. That also explains the extra offset. Each document ends where the next begins, and the last document needs an end offset too.

```python
store = files[1870]
base, n, codec, table, packed, size, crc = struct.unpack_from("<IHHIIII", store, 0x30)
offsets = struct.unpack_from(f"<{n+1}I", store, 0x48)
start = 0x48 + table
raw = zlib.decompress(store[start:start + packed])
assert len(raw) == offsets[-1] == size
assert zlib.crc32(raw) == crc
```

The 758 bytes decompressed to 2,996 bytes and the CRC32 matched `0x1766c01d`. The first offsets are `0, 186, 297, 479`. This is where I needed a local index. Document `17` is the second record in the block starting at `16`.

```python
i = 17 - base
record = raw[offsets[i]:offsets[i + 1]]  # raw[186:297]
```

## `./flag`

I got 111 bytes. The first two bytes are `07 00`, followed by seven TLV-like fields. I replaced the printable values with their text below.

```text
07 00
01 01 0d 00   administrator
02 02 04 00   11 00 00 00
03 01 0d 00   notes batch17
05 01 0a 00   organizers
06 01 05 00   final
08 01 05 00   ready
07 01 1f 00   ...
```

`administrator` takes 13 bytes, `organizers` takes 10 and both `final` and `ready` take 5. The corresponding lengths are `0d 00`, `0a 00` and twice `05 00`. The second byte is `01` for every string and `02` for the document ID. The first byte is the field ID. I read each field header as `<BBH` and checked that the parser consumed all 111 bytes.

```python
count, = struct.unpack_from("<H", record)
fields, pos = {}, 2
for _ in range(count):
    key, kind, length = struct.unpack_from("<BBH", record, pos)
    pos += 4
    value = record[pos:pos + length]
    fields[key] = value.decode() if kind == 1 else int.from_bytes(value, "little")
    pos += length

assert pos == len(record) and fields[2] == 17
assert (fields[5], fields[6], fields[8]) == ("organizers", "final", "ready")
print(fields[7])
```

Out of curiosity I pulled the same ID from `1903`. The author `administrator`, the subject `notes batch17` and all three tags matched. Even the block CRC32 checked out. Field 7 held 32 bytes there and 31 in `1870`. Searching by tags alone would have left me with both versions.

I followed `1847` to `1858` and the second segment's store reference to `1870`. Field `7` gave me these 31 bytes.

```text
flag{bytes_exist_state_decides}
```
