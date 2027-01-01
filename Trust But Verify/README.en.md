# Trust but Verify

Duckerz · FORENSICS

> An unknown source, a suspicious file and an unsuspecting victim... Looks like a stranger found out a little too much about your computer. Find out what was leaked.

## `./recon`

Got a single capture, `trust_but_verify.pcapng`. Opened it in Wireshark and filtered on `http.request`. Just three requests.

```text
621    GET /index.html
689    GET /favicon.ico
1008   GET /game.exe
```

Followed the first TCP stream. The page says "Snake Game: CMD Edition" and has a button to download `game.exe`. Snake in a terminal, why not.

In `tcp.stream == 4`, `192.168.1.7` downloaded 61,952 bytes from `192.168.1.5:8080`. Frame 1013 already shows `200 OK` but only carries the headers. The last chunk arrived before the second-to-last one, so Wireshark finished reassembling the response in frame 1029.

Saved `game.exe` as `game.bin` via `File → Export Objects → HTTP`. Did the rest statically.

## `./upx`

```sh
file game.bin
objdump -h game.bin
objdump -p game.bin
xxd -g 1 -s 0x200 -l 16 game.bin
```

```text
PE32+ executable (console) x86-64

Idx Name     Size       VMA                Type
  0 DAT0     00000000   0000000140001000   BSS
  1 DAT1     0000ee00   0000000140015000   DATA
  2 DAT2     00000200   0000000140024000   DATA

00000200: 35 2e 31 30 00 44 41 54 21 0d 24 02 08 ee ed 8e  5.10.DAT!.$.....
```

Five imports for the whole game. I can see `LoadLibraryA`, `GetProcAddress` and `VirtualProtect`. So what draws the snake and reads the keyboard?

`DAT0` is empty on disk, `DAT1` takes up almost the entire file and starts with `5.10` and `DAT!`. Looks a lot like `UPX0`, `UPX1`, `UPX2` and `UPX!`. Checked what was left of the header.

```python
from pathlib import Path
import struct
import zlib

game = Path("game.bin").read_bytes()
h = game.index(b"DAT!")
method = game[h + 6]
raw_sum, packed_sum, size, packed_size = struct.unpack_from("<4I", game, h + 8)
packed = game[h + 32 : h + 32 + packed_size]

print(hex(h), method, packed_size, size)
print(hex(zlib.adler32(packed)), zlib.adler32(packed) == packed_sum)
```

```text
0x205 2 59981 136798
0xb0a0aedc True
```

Method `2` is `NRV2B_LE32`. The compressed block starts at `0x225` and its Adler-32 matches. The signature had changed, but everything needed to unpack the data was still there.

The unpacker is here — [layers.py](./layers.py). I put it next to `game.bin`. I used Python 3 and the `objdump` from Command Line Tools on macOS.

```sh
python3 layers.py outer
```

Got `outer.raw` with 136,798 bytes and `outer.asm` with the disassembly. For the latter the script also restores the relative branch offsets transformed by the UPX filter.

## `./dropper`

```sh
strings -a -n 4 outer.raw | grep -Ei 'diagnos|temp|start %s|ase\.exe|snake'
```

I made this harder for myself at first. I set the minimum string length to five and missed `TEMP` entirely.

```text
\DiagnosH
\DiagnosH
ase.exe
TEMP
start %s
Welcome to the Snake game
1. Use arrow keys to move the snake.
```

What’s `ase.exe`? Found `start %s` at offset `0x1662c`. The reference to that string (RVA `0x1762c`) turned up at `0x1bc1` in `outer.asm`. Scrolled up a bit and found the path being built a few bytes at a time.

```text
[rax + 0x00]    \Diagnos
[rax + 0x08]    tics\CHK
[rax + 0x0e]    HKR-Rele
[rax + 0x16]    ase.exe\0
```

Concatenating the strings gives an extra `HK`. The third write starts at offset 14 and overwrites the last two bytes of the previous one. Turns out Snake writes and launches **`%TEMP%\Diagnostics\CHKR-Release.exe`**.

Where did the second executable come from? `fwrite` gets `0x5600` bytes. Traced the buffer back to this loop.

```asm
1a02: lea   rdx, [rip + 0x10617]   ; RVA 0x12020
1a09: movzx r8d, byte ptr [rax + rdx]
...
1a1e: and   edx, 0x7
...
1a27: lea   rdx, [rip + 0x105da]   ; RVA 0x12008
1a2e: movzx ecx, byte ptr [rax + rdx]
...
1a48: xor   edx, ecx
1a4a: mov   byte ptr [rax], dl
...
1a59: mov   edx, 0x5600
1a5e: cmp   eax, edx
1a60: jb    0x19fa
```

`i & 7` cycles through indices 0 to 7. A repeating eight-byte XOR mask. Offset zero in this particular `outer.raw` corresponds to RVA `0x1000`, so I subtracted `0x1000` from both addresses.

```python
from pathlib import Path

raw = Path("outer.raw").read_bytes()
mask = raw[0x11008:0x11010]
data = raw[0x11020:0x11020 + 0x5600]
inner = bytes(b ^ mask[i % 8] for i, b in enumerate(data))

print(inner[:2], len(inner), inner[0x200:0x209])
```

```text
b'MZ' 22016 b'5.10\x00DAT!'
```

`DAT!` again. Used the same script for the second layer. The arguments are the array RVA, array size, mask RVA and mask length.

```sh
python3 layers.py inner 0x12020 0x5600 0x12008 8
```

The second Adler-32 check failed on my first try. I had calculated `start2` and `end2` but still used `start:end` from the first file. Python silently sliced to the end and picked up 1,233 extra bytes. Fixed the slice and got 20,234 bytes compressed, 71,378 unpacked.

## `./CHKR-Release.exe`

```sh
strings -a -n 4 inner.raw | grep -Ei 'systeminfo|192\.168|flag\.txt|program files|^===|^(CryptEncrypt|send|connect)$'
```

```text
192.168.1.5
systeminfo
C:\Program Files
C:\Program Files (x86)
C:\flag.txt
=== SYSTEM INFO ===
=== PROGRAM FILES ===
=== PROGRAM FILES (X86) ===
=== EXTRA ===
CryptEncrypt
connect
send
```

There’s the IP we downloaded the game from. Even `C:\flag.txt` is right there. It’s just the path though. Back to the capture for the contents.

Checked the cross-references. One function runs `systeminfo`, both directories go through the same function with `FindFirstFileA` and `FindNextFileA`, and a separate function reads `C:\flag.txt`. A few bytes further down I found the full format string.

```python
from pathlib import Path

raw2 = Path("inner.raw").read_bytes()
pos = raw2.index(b"=== SYSTEM INFO ===")
print(raw2[pos:].split(b"\0", 1)[0].decode("ascii"))
```

```text
=== SYSTEM INFO ===
%s
=== PROGRAM FILES ===
%s
=== PROGRAM FILES (X86) ===
%s
=== EXTRA ===
%s
```

All four `%s` lines were too short for `strings`. The last one gets the contents of `C:\flag.txt`. Time to find where the report went.

## `./tcp`

Back in Wireshark I filtered for connections from the victim to the same IP.

```text
ip.src == 192.168.1.7 && ip.dst == 192.168.1.5 && tcp.flags.syn == 1 && tcp.flags.ack == 0
```

Three connections to `8080`, then another one about 12 seconds after the download, this time to **31337**. Converted the port to hex and searched `inner.asm`.

```sh
printf '0x%x\n' 31337
grep -i -A6 '0x7a69' inner.asm
```

```asm
1a51: mov  ecx, 0x7a69
1a5d: call qword ptr [rip + 0xcaed]    ; htons
1a63: lea  rcx, [rip + 0x861c]         ; "192.168.1.5"
1a6f: call qword ptr [rip + 0xcae3]    ; inet_addr
```

Both the IP and port match. Found `send` in the same function. Went back to the caller of `0x1A01` to see what it passed in.

```asm
1bbd: lea  r8, [rsp + 0x4c]
1bc2: mov  rcx, rsi
1bc5: mov  edx, eax
1bc7: call 0x1852
1bcf: mov  rbx, rax
...
1be1: mov  edx, dword ptr [rsp + 0x4c]
1be5: mov  rcx, rbx
1be8: call 0x1a01
```

Same `[rsp + 0x4c]` twice. First `lea` passes the address of the length variable, then `mov` reads the length back. `RBX` holds the buffer returned by `0x1852`. That function calls `CryptEncrypt` twice (at `0x195a` and `0x19b8`), once to get the required buffer size and once to encrypt the report.

Opened `tcp.stream == 27` → Follow TCP Stream → Raw, selected `192.168.1.7:58072` to `192.168.1.5:31337` and saved it as `flow.bin`.

```text
Frame    Seq     Len
4312       1    1448
4313    1449    1448
4314    2897    1448
4315    4345    1448
4316    5793    1088
```

`1448 × 4 + 1088 = 6880` bytes. The server acknowledged all of them in frame 4321 with `ACK = 6881`.

## `./flag`

Decrypted `flow.bin` as a single AES-256-CBC message with OpenSSL. Removing five bytes of padding left 6,875 bytes. The headings looked fine, but the Russian text was a mess. Remembered that the output came from a Windows console utility. Saved the OpenSSL output to `report.cp866` and decoded it as `cp866`.

```python
from pathlib import Path

report = Path("report.cp866").read_bytes().decode("cp866")
for part in report.split("=== ")[1:]:
    title, _, body = part.partition(" ===")
    if "PROGRAM FILES" in title:
        print(title, body.count("[DIR]"), body.count("[FILE]"))
    if title == "EXTRA":
        print(body.strip())
```

The `systeminfo` output had the same `192.168.1.7` as the capture. It leaked the hostname `OLEGE_DESKTOP`, owner `Oleg`, Windows 11 Pro build 26200, hardware, updates and network adapters. The report listed 52 directories and `desktop.ini` under `Program Files`, plus 28 directories and `desktop.ini` under `Program Files (x86)`. Only the names made it into those two listings.

The contents of `C:\flag.txt` went out in full. Grabbed the flag from `EXTRA`.

```text
DUCKERZ{v3ry_5u5p1c10u5_5n4k3_g4m3}
```
