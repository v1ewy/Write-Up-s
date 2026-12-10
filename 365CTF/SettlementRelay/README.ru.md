# Settlement Relay

365CTF · CRYPTO

## `./recon`

Внутри архива лежат два JSON-файла: перехват сессии `capture.json` с четырьмя записями и эталонное сообщение `heartbeat.json`. По метаданным из дампа видно, что утилита `settlement-relay/1.4.2` шифрует трафик алгоритмом **AES-256-CTR**.

При изучении массива `records` сразу бросается в глаза критическая ошибка реализации — у всех четырёх перехваченных пакетов совпадают параметры инициализации:

| `seq` | Канал (`channel`) | `key_id` | `nonce` | `counter_start` |
| --- | --- | --- | --- | --- |
| `10421` | `heartbeat` | `RC-1042/relay-02` | `c5adaff4723689ea` | `1` |
| `10422` | `settlement` | `RC-1042/relay-02` | `c5adaff4723689ea` | `1` |
| `10423` | `reconciliation` | `RC-1042/relay-02` | `c5adaff4723689ea` | `1` |
| `10424` | `receipt` | `RC-1042/relay-02` | `c5adaff4723689ea` | `1` |

## `./vuln`

Режим счётчика (CTR) превращает блочный шифр в потоковый: шифротекст C вычисляется как побитовый XOR открытого текста P и ключевого потока K (`C = P ⊕ K`). Сам ключевой поток зависит исключительно от ключа, значения `nonce` и начального счётчика.

Поскольку подрядчик использовал один и тот же `nonce` (`c5adaff4723689ea`) с тем же ключом и стартовым счётчиком `1` для каждого пакета в цикле, все четыре сообщения зашифрованы **одинаковой гаммой**. Это классическая уязвимость *Nonce Reuse*, которая позволяет провести атаку на основе известного открытого текста (Known-Plaintext Attack).

## `./exploit`

Второй файл из архива (`heartbeat.json`) содержит открытый текст первого перехваченного пакета (`seq: 10421`). Зная `P_0` и соответствующий ему шифротекст `C_0`, можно восстановить первые 256 байт ключевого потока:

```text
K = C_0 ⊕ P_0
```

После этого остаётся применить полученную гамму `K` к остальным записям из `capture.json`, чтобы восстановить их исходное содержимое (`P_i = C_i ⊕ K`).

## `./flag`

Скрипт ниже запускается из папки с распакованным архивом, восстанавливает ключевой поток по `heartbeat.json` и расшифровывает весь перехваченный трафик.

```bash
python3 - <<'PY'
import json
from pathlib import Path

capture = json.loads(Path('capture.json').read_text())
known_pt = Path('heartbeat.json').read_bytes().rstrip(b'\r\n')

ct0 = bytes.fromhex(capture['records'][0]['ciphertext'])
keystream = bytes(c ^ p for c, p in zip(ct0, known_pt))

for rec in capture['records']:
    ct = bytes.fromhex(rec['ciphertext'])
    pt = bytes(c ^ k for c, k in zip(ct, keystream))
    print(f"[{rec['seq']}] {rec['channel']}: {pt.decode().strip()}")
PY
```

В последнем пакете `receipt` (`seq: 10424`) находится токен аудита с флагом.

```text
[10421] heartbeat: {"type":"heartbeat","node":"CLR-EDGE-02","cycle":"RC-1042","status":"ready","queue_depth":0,"capabilities":["settlement","reconciliation","receipt"],"software":"settlement-relay/1.4.2"}
[10422] settlement: {"type":"settlement","cycle":"RC-1042","batch":"B-17041","debtor":"BANK-ALFA","creditor":"PAY-FLOW","currency":"RUB","net_amount":"1734200.00","status":"accepted"}
[10423] reconciliation: {"type":"reconciliation","cycle":"RC-1042","batch":"B-17041","documents":18,"balance":"0.00","status":"matched"}
[10424] receipt: {"type":"cycle_receipt","cycle":"RC-1042","batch":"B-17041","status":"approved","audit_token":"CTF365{r3us3d_ctr_n0nc3}"}
```

```text
CTF365{r3us3d_ctr_n0nc3}
```
