# Izi Forza

365CTF · FORENSICS

## `./recon`

In the challenge scenario, someone changed one recipient's bank details at the payment gateway before the batch was executed. The amounts stayed the same.

The ZIP contains `approved_registry.csv` and `gateway_capture.pcap`. I started with the CSV. It lists 12 transfers in batch `CLR-20261008-A3`, each with its own `instruction_id`. That field lets us match the approved transfers to the traffic capture.

## `./http`

I opened the capture in Wireshark and found the execution request with `http.request.method == "POST"`.

```http
POST /v1/clearing/batches/CLR-20261008-A3/execute HTTP/1.1
```

Right-click the packet and select **Follow → TCP Stream**. Frame `32` contains the start of the request, and the stream window shows the full JSON.

I checked all 12 transfers. The amounts and `approval_ref` values matched throughout. The only mismatch was the IBAN for `TRX-734208`, a transfer of `93999.58 PLN`.

```text
CSV   beneficiary_iban  PL73137184936704622230616938
POST  destination_iban  PL18726352490638071045239117
```

In frame `60`, the server responded with `202 Accepted` and queued the batch. By frame `92`, its status was `held` with the reason `operator_stop`.

## `./dns`

After the `202` response, the capture showed DNS queries to `snap.edge-diag.example`. The long query names included the same transfer ID, `trx-734208`. I filtered the capture to that transfer.

```wireshark
dns.flags.response == 0 && dns.qry.name contains "trx-734208"
```

One of the matching queries was in frame `69`.

```text
03-04.nzrwszdfnz2f63lbojvwk4rchiregvcggm3dk63sgb2xim27.trx-734208.snap.edge-diag.example
```

The `03-04` label marks the third of four pieces, followed by Base32 data. The pieces arrived out of order, so I sorted them by the first label. The resulting frame order was `73 → 71 → 69 → 75`.

## `./flag`

I decoded each piece separately and joined the bytes to recover a JSON record. Its `route` field contained the same IBAN as the POST request, and `incident_marker` held the flag.

Run the following from the directory containing the capture to reproduce the result.

```bash
python3 - <<'PY'
import base64
import json
import re
import subprocess

dns = subprocess.check_output(
    ['tcpdump', '-nn', '-r', 'gateway_capture.pcap', 'udp dst port 53'],
    text=True,
)
pattern = r'(\d{2})-04\.([a-z2-7]+)\.trx-734208\.snap\.edge-diag\.example\.'
parts = sorted(re.findall(pattern, dns))
if [index for index, _ in parts] != ['01', '02', '03', '04']:
    raise SystemExit('Expected four DNS fragments')

payload = b''.join(
    base64.b32decode(chunk.upper() + '=' * (-len(chunk) % 8))
    for _, chunk in parts
)
record = json.loads(payload)
print(f"IBAN: {record['route']}")
print(record['incident_marker'])
PY
```

```text
IBAN: PL18726352490638071045239117
CTF365{r0ut3_sw4p_tr4c3d}
```
