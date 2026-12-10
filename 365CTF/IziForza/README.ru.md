# Izi Forza

365CTF · FORENSIC

## `./recon`

По легенде на платёжном шлюзе перед исполнением поменяли реквизиты одного получателя. Суммы остались те же.

В ZIP два файла, `approved_registry.csv` и `gateway_capture.pcap`. Сначала глянул CSV. Там 12 переводов в пакете `CLR-20261008-A3`, у каждого свой `instruction_id`. По нему и будем сверять платежи с дампом.

## `./http`

Открыл дамп в Wireshark и нашёл запрос на исполнение через `http.request.method == "POST"`.

```http
POST /v1/clearing/batches/CLR-20261008-A3/execute HTTP/1.1
```

Правый клик по пакету → **Follow → TCP Stream**. Первый кусок запроса лежит в кадре `32`, а в окне потока видно весь JSON.

Сверил 12 строк. Суммы и `approval_ref` везде те же. Разъехался только IBAN у `TRX-734208` на `93999.58 PLN`.

```text
CSV   beneficiary_iban  PL73137184936704622230616938
POST  destination_iban  PL18726352490638071045239117
```

В кадре `60` сервер ответил `202 Accepted` и поставил пакет в очередь. В кадре `92` статус уже `held`, причина — `operator_stop`.

## `./dns`

После ответа `202` в дампе пошли DNS-запросы к `snap.edge-diag.example`. В длинных именах заметил тот же `trx-734208`. Оставил запросы по этому платежу.

```wireshark
dns.flags.response == 0 && dns.qry.name contains "trx-734208"
```

Вот один из них, из кадра `69`.

```text
03-04.nzrwszdfnz2f63lbojvwk4rchiregvcggm3dk63sgb2xim27.trx-734208.snap.edge-diag.example
```

`03-04` — третий кусок из четырёх. Следом идёт Base32. В дампе куски лежат вперемешку, поэтому отсортировал их по первой метке. Получился порядок `73 → 71 → 69 → 75`.

## `./flag`

Декодировал каждый кусок отдельно и склеил байты. Вышел JSON. В `route` тот же IBAN, что и в POST, а рядом в `incident_marker` лежит флаг.

Из папки с дампом это можно повторить так.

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
    raise SystemExit('Не собралось четыре DNS-фрагмента')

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
