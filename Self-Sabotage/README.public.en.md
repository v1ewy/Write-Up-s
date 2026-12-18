# Self-Sabotage

Duckerz · FORENSICS

## `./recon`

The challenge supplied `kdbx.vmem`, a memory snapshot taken shortly after the KeePass master password was entered. I used Volatility 3 to identify the Windows system and list its processes.

```sh
vol -f kdbx.vmem windows.info
vol -f kdbx.vmem windows.pslist
```

The process list showed `KeePass.exe` at PID `3240` and several Firefox processes. The KeePass command-line arguments pointed to `MyPasswords.kdbx`.

## `./memory`

CVE-2023-32784 is a memory exposure in affected KeePass 2.x versions that can leave traces of master-password input. The challenge dump contained fragments of the entered characters. KeePass 2.54 improved process memory protection for secure input fields. [KeePass 2.54 release notes](https://keepass.info/news/n230603_2.54.html)

## `./browser-history`

The database was split across memory pages, and the KDBX signature did not yield a complete file. I looked at the MFT records instead. Three filenames shared a record number across two sequence numbers.

| Filename | MFT record | Sequence number |
| --- | ---: | ---: |
| `39eabo0S.kdbx` | 44239 | 5 |
| `39eabo0S.kdbx.part` | 44239 | 6 |
| `MyPasswords.kdbx` | 44239 | 6 |

The `.part` filename pointed to a download. Firefox history in `places.sqlite` linked it to `MyPasswords.kdbx`.

## `./flag`

The flag was in the password field of a database entry.

```text
DUCKERZ{why_d0_w3_3v3n_h4v3_7h353_53rv1c35_1f_n0n3_0f_7h3m_c4n_r3m3mb3r_my_p455w0rd_f0r_m3}
```
