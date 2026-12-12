# РакушкаBreach

SolarCTF · FORENSICS

## `./recon`

EnergyVHD lost design files for a solar panel. A disk image remained after the departure of engineer `d.korshunov`. The challenge asks which file is tied to the leak and where it went.

The `EVIDENCE` NTFS partition starts at sector `128`. I looked at `NTUSER.DAT` in the user profile, the reports and shortcuts under `SolarGrid`, and `ProgramData/Microsoft/Diagnosis/diag_perfmon.edb`.

## `./registry`

`Documents/Personal/todo.txt` contains the password `dr0pp3d_th3_k3y`. It repeats in parts of `NTUSER.DAT` where a normal hive would contain zeroes. XORing the bytes with that 15-byte repeating key reveals the hive structure. The first `0x14` header bytes are still zeroed.

In a copy of the hive, I restored `regf`, set both sequence numbers to `1`, kept the zero timestamp, and XORed successive 32-bit words up to `0x1fc` to calculate the checksum. In the repaired hive, I found `BagMRU` and `Explorer\Diagnostic\PerfLogPath`. The latter points to `diag_perfmon.edb`.

## `./shellbags`

Three `BagMRU` shell items have unusual fields. Their type differs from `0x31`, the DOS date is all `ff`, and the short name is zeroed. Reading the items by hand gives `Export`, `report_q3.xlsx`, and `drop_link.lnk`.

**`Export\drop_link.lnk`** points to `\\192.168.50.10\drop\solar_docs`. MFT record `64` for **`report_q3.xlsx`** contains two `$DATA` attributes. The resident stream named `metadata` contains 44 bytes of ciphertext for the final step.

## `./srum`

`diag_perfmon.edb` opens as an ESE database containing SRUM tables. Map the application name from `SruDbIdMapTable` to Network Data Usage by `AppId`. For `AppId 78`, the path ends in `AppData\Local\Temp\solarsync.exe`. At `2024-09-15 14:30:20`, the record shows 50,753,567 bytes sent and 9,937 received. Application Resource Usage records large reads for the same application around 14:29–14:30. The network counter shows the transfer volume. The shortcut and ADS provide separate clues for recovering the evidence.

## `./flag`

In the `TrackerDataBlock` of `drop_link.lnk`, the last six bytes of the file GUID give the key `aa bb cc 11 22 33`. I used it to decode the 44-byte `metadata` stream.

```python
ciphertext = bytes.fromhex(
    "f9f4 8050 7070 fefd b762 4a00 c6d7 ae25 "
    "456c c78f a264 435f f5cb ad63 5102 c4dc "
    "9378 516c ded3 ff4e 5507 d3c6"
)
key = bytes.fromhex("aa bb cc 11 22 33")
print(bytes(byte ^ key[i % len(key)] for i, byte in enumerate(ciphertext)).decode())
```

```text
SOLARCTF{sh3llb4g_m4nual_pars1ng_is_th3_w4y}
```
