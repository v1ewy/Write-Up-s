# Self-Sabotage

Duckerz · FORENSICS

> I’m a genius of self-sabotage. Set an insanely complex password for my password manager, ceremoniously forgot it, and now I can’t even access my meme wallet. Miraculously guessed the combination thanks to muscle memory. I even took a snapshot just in case.

## `./recon`

We are given a memory dump `kdbx.vmem`, captured right after entering the master password in KeePass. Started with basic analysis using Volatility 3: identified the OS profile as Windows and listed running processes.

```sh
vol -f kdbx.vmem windows.info
vol -f kdbx.vmem windows.pslist
```

Among the processes, I found `KeePass.exe` with PID `3240` and several `firefox.exe` processes. Checked the command-line arguments via `windows.cmdline` and spotted the path to the opened database: `MyPasswords.kdbx`.

```sh
vol -f kdbx.vmem windows.cmdline --pid 3240
```

## `./cve-2023-32784`

For KeePass 2.x, there is a known vulnerability CVE-2023-32784 that allows extracting master password characters from a memory dump. Ran the dump through an exploit and got an almost complete string, missing only the first character and containing placeholders for repeated positions:
```sh
python3 keepass_dump.py kdbx.vmem
```

```text
Extracted: `UNKNOWN}UWhyD<{0, o}><{1, I}>K<{3, e}><{3, e}>pF<{0, o}>rg<{3, e}>tt<{1, i}>ngP<{4, a}>ssw<{0, o}>rdsM<{4, a}>yb<{3, e}><{1, I}>Sh<{0, o}>uldJustUs<{3, e}>P<{4, a}>ssword123ButTh<{4, a}>tsT<{0, o}><{0, o}>BasicSoH<{3, e}>reW<{3, e}>GoAgain`
```

To brute-force the first character and verify the candidates, I needed the actual `MyPasswords.kdbx` database.

## `./browser-history`

Tried extracting the database directly from the dump using the KDBX signature, but the file was fragmented across memory pages and couldn't be reassembled. Switched to analyzing the in-memory filesystem: `windows.mftscan.MFTScan`revealed three entries with the same MFT record number (`44239`). Two shared the same Sequence Number, and a temporary `.part` file appeared among the names:

| File | MFT Record Number | Sequence |
|---|---:|---:|
| `39eabo0S.kdbx` | 44239 | 5 |
| `39eabo0S.kdbx.part` | 44239 | 6 |
| `MyPasswords.kdbx` | 44239 | 6 |

This indicates the file was downloaded via Firefox and then renamed/moved.

Firefox's download history is stored in `places.sqlite`. Extracted the database files from the browser process (`PID 3780`) and retrieved the direct download link:

```sh
vol -q -f kdbx.vmem -o ff-history \
  windows.dumpfiles.DumpFiles \
  --pid 3780 \
  --filter 'places\.sqlite(-wal)?$'


LC_ALL=C grep -ahoE '(https?|file)://[A-Za-z0-9._:/-]+/MyPasswords[.]kdbx' ff-history/*places.sqlite*.dat | sort -u
```

The output revealed the URL:`https://download.tasks.duckerz.ru/KDBX/MyPasswords.kdbx`.

## `./flag`

Downloaded `MyPasswords.kdbx` and extracted the hash for John the Ripper:

```sh
keepass2john MyPasswords.kdbx > hash.txt
```

A full brute-force of all mask combinations would take too long, so I first tested two edge cases for the unknown positions: digits only (for `leet` substitutions) and letters only, keeping `?a` for the first character.

```sh
john --mask='?aUWhyD01K33pF0rg3tt1ngP4ssw0rdsM4yb31Sh0uldJustUs3P4ssword123ButTh4tsT00BasicSoH3reW3GoAgain' hash.txt
john --mask='?aUWhyDoIKeepForgettingPasswordsMaybeIShouldJustUsePassword123ButThatsTooBasicSoHereWeGoAgain' hash.txt
```

The second option with letters worked (the first character turned out to be `q`):

```
qUWhyDoIKeepForgettingPasswordsMaybeIShouldJustUsePassword123ButThatsTooBasicSoHereWeGoAgain
```

Opened the database in KeePass, browsed through the entries (looking for the largest one by size), and grabbed the flag from its password field:

```
DUCKERZ{why_d0_w3_3v3n_h4v3_7h353_53rv1c35_1f_n0n3_0f_7h3m_c4n_r3m3mb3r_my_p455w0rd_f0r_m3}
```
