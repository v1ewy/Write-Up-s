<div align="center">

# Forza Hard

[![Difficulty](https://img.shields.io/badge/Difficulty-Hard-000000?style=for-the-badge&logoColor=ff0000)]()[![Category](https://img.shields.io/badge/Forensics-000000?style=for-the-badge&logoColor=ff0000)]()[![Category](https://img.shields.io/badge/Reversing-000000?style=for-the-badge&logoColor=ff0000)]()

</div> <br/>

## `./recon`

Легенда: нужно связать исходящий трафик с процессом на расчётном узле и восстановить переданные файлы. В PCAP — два TCP-соединения одной сессии, а ключи для TLS и для протокола внутри WebSocket лежат в разных областях дампа процесса

Понадобятся Python 3.8+, TShark из Wireshark, OpenSSL `libcrypto`, `libzstd`, `jq`, `unzip`, `shasum`, `tar` и `objdump` для просмотра ELF. Кладём `forza_hard.zip` и `forza_hard_decode.py` в одну папку и распаковываем архив в новую директорию

```sh
BASE="$PWD"
unzip -Z1 "$BASE/forza_hard.zip"
unzip -q "$BASE/forza_hard.zip" -d "$BASE/forza_hard"
cd "$BASE/forza_hard"

sed '/  README\.txt$/d' SHA256SUMS.txt | shasum -a 256 -c -
```

`SHA256SUMS.txt` ссылается на `README.txt`, а в списке содержимого ZIP этого файла нет — вырезаем строку через `sed` и проверяем все 13 файлов из `evidence/`. Для каждого — `OK`

<br/>

## `./flows`

Начинаем с самых больших исходящих потоков и сопоставляем их с событиями хоста по портам

```sh
jq -rs 'sort_by(.["source.bytes"]) | reverse | .[:4][] |
  [.["event.id"], .["source.ip"], .["source.port"], .["destination.ip"],
   .["tls.server.name"], .["source.bytes"]] | @tsv
' evidence/siem/network-flows.jsonl
cat evidence/siem/host-activity.jsonl

jq -s --arg addr 198.51.100.73 '
  map(select(.["destination.ip"] == $addr) | {
    flow: .["event.id"],
    port: .["source.port"],
    bytes: .["source.bytes"],
    action: .["event.action"]
  }) | {flows: ., total_source_bytes: (map(.bytes) | add)}
' evidence/siem/network-flows.jsonl

cat evidence/siem/detection-rules.yaml
grep -F 'telemetry.vsc-support.example' evidence/siem/exception-list.csv
```

На `vs-settle-03` процесс `vsc-agent` с PID `4381` загрузил `/usr/lib/vsc/libvsc-transport.so` и дважды подключился к `198.51.100.73:443`. Сопоставляем исходные порты в событиях хоста и сетевых потоках

| Событие SIEM | Исходный порт | Исходящие байты | Завершение |
|---|---:|---:|---|
| `flow-0005` | 51342 | 97 107 | TCP reset |
| `flow-0012` | 51407 | 102 910 | закрытие TCP |

<font color="#ff0000">Вот почему детект не сработал</font> — правило `EGRESS_BULK_SINGLE_FLOW` считает байты в пределах одного TCP-потока по пяти полям, включая исходный порт, и сбрасывает состояние при закрытии или reset

**1. Каждый поток остался ниже порога** — 150 000 байт на поток, а тут 97 107 и 102 910

**2. Суммарно ушло 200 017 байт** — по счётчикам SIEM, но правила, работающего через потоки, нет

**3. SNI прикрыт исключением** — `telemetry.vsc-support.example` указан в списке для `RARE_TLS_TARGET`

<br/>

## `./tls`

Задаём путь к TShark (на macOS сработает путь внутри `Wireshark.app`) и вытаскиваем TLS-секреты из кучи процесса — они лежат в ней в формате keylog

```sh
TSHARK="$(command -v tshark || true)"
TSHARK="${TSHARK:-/Applications/Wireshark.app/Contents/MacOS/tshark}"
PCAP='evidence/edge_20261016.pcapng'
HEAP='evidence/process/regions/0000559f61200000-0000559f61300000.bin'

LC_ALL=C grep -aoE \
  '(CLIENT_HANDSHAKE_TRAFFIC_SECRET|SERVER_HANDSHAKE_TRAFFIC_SECRET|CLIENT_TRAFFIC_SECRET_0|SERVER_TRAFFIC_SECRET_0|EXPORTER_SECRET) [0-9a-f]{64} [0-9a-f]{96}' \
  "$HEAP" > tls.keys
wc -l tls.keys

"$TSHARK" -n -r "$PCAP" -Y 'tls.handshake.type == 1' -T fields \
  -e tcp.stream -e tcp.srcport -e tls.handshake.random \
  -e tls.handshake.extensions_server_name

"$TSHARK" -n -r "$PCAP" -o "tls.keylog_file:$PWD/tls.keys" \
  -Y 'http.request || http.response' -T fields \
  -e tcp.stream -e http.request.method -e http.request.uri \
  -e http.response.code -e http.sec_websocket_protocol
```

В `tls.keys` — 15 строк на три значения `ClientHello.random`. Потоки `4` и `11` используют SNI `telemetry.vsc-support.example` и протокол `vsc-bin.v3`. Клиент отправляет `GET /v2/edge/events`, сервер отвечает `101 Switching Protocols`. Третий расшифрованный поток, `8`, использует `metrics.v1` и относится к метрикам — не он

<br/>

## `./protocol`

Смотрим импорты библиотеки и байты в `.rodata` — `objdump` читает ELF как файл

```sh
objdump -T evidence/files/libvsc-transport.so
objdump -s -j .rodata evidence/files/libvsc-transport.so
objdump -d --start-address=0x1360 --stop-address=0x1ae0 evidence/files/libvsc-transport.so > transport.asm
```

В импортах — `EVP_aes_256_gcm`, `HMAC`, `EVP_sha256` и `ZSTD_decompress_usingDict`. В `.rodata` видны метки `vsc/c2s` и `vsc/s2c`. В дизассемблированном коде по `0x1360` начинается смена ключа, по `0x16e0` — чтение блока состояния, по `0x17d0` — расшифровка записи

Записи протокола `vsc-bin.v3`: заголовок начинается с `b7 31 03 00`, занимает 32 байта и содержит эпоху ключа, направление, ID сессии, номер записи, канал и длину шифротекста с тегом. Одно сообщение WebSocket может содержать несколько записей

Проверить кандидатов на блок состояния можно по сигнатуре `VSC\x03`, размеру блока, ID сессии и CRC32:

```sh
python3 - <<'PY'
from pathlib import Path
import re
import zlib

path = Path("evidence/process/regions/00007f3188000000-00007f3188080000.bin")
data = path.read_bytes()
for match in re.finditer(rb"VSC\x03\x00\x01\x00\x00", data):
    offset = match.start()
    state = data[offset:offset + 256]
    sid = state[0x38:0x40].hex()
    valid = zlib.crc32(state[:0xfc]) == int.from_bytes(state[0xfc:0x100], "little")
    print(f"{offset:#07x}  session={sid}  crc_ok={valid}")
PY
```

Для сессии `d93024c9ae58d2cc` подходит блок по смещению `0x1ce40`. Блок по `0x62000` содержит тот же ID, но проверка CRC32 выдаёт `False` — подделка

<br/>

## `./keys`

Ключи выводятся из блока состояния. Из `0x18` берётся 32-байтовый seed, из `0x08` — 16-байтовая соль. Начальный ключ — HKDF-SHA256 с `info = b"vsc/session\x00" + sid`; ключ направления и четырёхбайтовый префикс nonce — HKDF-SHA256 с солью `sid` и `info = label + epoch.to_bytes(4, "big")`. Последние 8 байт nonce — номер записи. Заголовок передаётся в AES-GCM как AAD

<font color="#ff0000">Вот как работает декодер</font> — конвейер из 6 шагов:

**1. Сборка TCP** — полезная нагрузка собирается по `tcp.seq_raw`. Повторы и сегменты вне порядка в PCAP мешают получить весь поток через обычный `Follow TLS Stream` — они же ломают и частичную сборку. Дальше декодер расшифровывает TLS 1.3 с набором `TLS_AES_256_GCM_SHA384`, снимает маску с клиентских кадров и объединяет фрагменты WebSocket

**2. Разбор `vsc-bin.v3`** — каждая запись начинается с `b7 31 03 00`, заголовок 32 байта

**3. Деривация ключей** — seed и соль из блока состояния, HKDF-SHA256, два уровня вывода: сессия → направление + epoch

**4. Смены ключей** — по записям `0x7e`: новый ключ сессии равен HMAC-SHA256 от `b"vsc/rotate\x00" + salt + next_epoch.to_bytes(4, "big")` с предыдущим ключом. Запись `0x7f` во втором TCP-потоке содержит `reason=transport-reset` и прежний ID сессии — канал пересобрался после reset

**5. Сборка файла** — чанки склеиваются по смещениям, сверяется CRC32 каждого чанка и содержимое перекрытий

**6. Распаковка** — Zstandard со словарём, который сервер передал заранее в записи `0x20` (ID `1289497496`)

<br/>

## `./recover`

Запускаем декодер из каталога, в котором находятся `evidence/` и `tls.keys`. Он сам читает секреты из дампов

```sh
python3 "$BASE/forza_hard_decode.py" evidence recovered --tshark "$TSHARK"
```

Если декодер не находит библиотеки на macOS с Homebrew — задаём пути и повторяем:

```sh
export LIBCRYPTO="$(brew --prefix openssl@3)/lib/libcrypto.3.dylib"
export LIBZSTD="$(brew --prefix zstd)/lib/libzstd.dylib"
```

В расшифрованных командах `q-1139` запрашивает `/var/lib/vesper/reconcile/outbox/RCL-20261016-0042.tar`. Передача `11073` — расчётный архив, `11074` — `diagnostics.tar`. Для `11073` получается 170 039 сжатых байт и TAR размером 471 040 байт, а SHA-256 TAR совпадает с хешем в подтверждении получателя

<br/>

## `./flag`

Проверяем TAR и достаём поле из `handover.json`:

```sh
shasum -a 256 recovered/RCL-20261016-0042.tar
tar -tf recovered/RCL-20261016-0042.tar
tar -xOf recovered/RCL-20261016-0042.tar RCL-20261016-0042/handover.json \
  | jq -r '.control_mark'
```

```text
b917b5d8cbe1b1c81735e4cf8fbbb4b258e089d5a28105af0e3b661c7373d8d0
CTF365{fl0ws_ch4ng3_s3ss10ns_r3m41n}
```

Флаг получен!

```text
CTF365{fl0ws_ch4ng3_s3ss10ns_r3m41n}
```
