# Forza Medium

365CTF · FORENSIC

## `./archive`

В ZIP лежат логи шлюза и адаптера, подписанный пакет платежей и SQLite-справочник с WAL. Начал с `acquisition.json` и выписал два ID — пакет `CLR-20261009-C7` и платёж `PAY-0005`.

В `inbox/CLR-20261009-C7.json` у `PAY-0005` стоят `participant_id = P12` и `beneficiary_ref = vendor-0002`. В `adapter.toml` эти два поля указаны как ключ поиска реквизитов. Подпись пакета проверил по `sender.pub.pem`, она сошлась.

## `./logs`

Поискал `PAY-0005` в `worker.jsonl`. Платёж есть в двух строках `segment.prepared`, обе для сегмента `3`. По `delivery_id` нашёл эти две попытки в `gateway/ingress.jsonl`.

| Попытка | `delivery_id` | Что записал шлюз |
| --- | --- | --- |
| `0` | `d-072fc0db2087ae0a8ccc` | `accepted`, `durable: true` |
| `1` | `d-6c0df36e5f11a4102695` | `duplicate`, `stored_delivery_id` указывает на попытку `0` |

Дальше смотрел первую попытку, которую сохранил шлюз. Пакет остался в `HELD` с `dispatched_payments: 0`.

Вернулся в `worker.jsonl` и из строки `segment.prepared` взял `pid=3184`, `conn_id=c0`, `tx_no=1`. По этой тройке можно собрать события одной транзакции. Вот где пригодился `sync.jsonl` — пока воркер держал транзакцию открытой, справочник успел обновиться несколько раз.

```text
05:41:18.500  worker  BEGIN DEFERRED
05:41:20.000  sync    commit 419
05:41:23.000  worker  читает cache_metadata
05:41:30.000  sync    commit 420
05:41:34.000  sync    commit 421
05:41:36.000  worker  читает beneficiary_route для PAY-0005
```

В SQLite при `BEGIN DEFERRED` снимок для чтения фиксируется при первом обращении к базе. Здесь это `cache_metadata` в `05:41:23 UTC`. К этому моменту уже закоммитили `419`, и запрос реквизитов в `05:41:36` всё ещё видел эту версию.

## `./wal`

В одном `directory.db` лежит версия `417`. Если открыть его со всем `directory.db-wal`, получается `421`. Чтобы добраться до `419`, перебрал границы коммитов в WAL и на каждой прочитал `cache_meta.generation`.

У WAL заголовок `32` байта. Дальше идут кадры из `24` байт заголовка и одной страницы SQLite. Здесь размер страницы `4096` байт. Если в заголовке кадра поле размера базы ненулевое, этим кадром заканчивается коммит. Версия `419` нашлась на кадре `96`, так что на временной копии оставил первые `32 + 96 × (24 + 4096) = 395552` байта WAL.[](https://www.sqlite.org/fileformat2.html#the_write_ahead_log)

## `./flag`

В `beneficiary_route` для `P12 / vendor-0002` нашёл IBAN `DE74000000003653626827` и ключ `beneficiary/P12/vendor-0002`. По нему достал `payload` из `transport_cache`. В конфиге указано, что это gzip с JSON внутри. Распаковал и забрал `review.control_marker`.

Скрипт ниже запускается из папки с распакованным архивом. Он сам находит нужный коммит и печатает результат.

```bash
python3 - <<'PY'
import gzip
import json
import sqlite3
import struct
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

source = Path('rootfs/var/lib/settlement-adapter')
base = (source / 'directory.db').read_bytes()
wal = (source / 'directory.db-wal').read_bytes()
page_size, = struct.unpack_from('>I', wal, 8)
frame_size = 24 + page_size

with TemporaryDirectory() as tmp:
    for frame, offset in enumerate(range(32, len(wal) - frame_size + 1, frame_size), 1):
        db_size, = struct.unpack_from('>I', wal, offset + 4)
        if db_size == 0:
            continue

        end = offset + frame_size
        folder = Path(tmp) / str(frame)
        folder.mkdir()
        db = folder / 'directory.db'
        db.write_bytes(base)
        (folder / 'directory.db-wal').write_bytes(wal[:end])

        with closing(sqlite3.connect(db.as_uri() + '?mode=ro', uri=True)) as conn:
            generation, = conn.execute('SELECT generation FROM cache_meta').fetchone()
            if generation != 419:
                continue

            iban, payload = conn.execute('''
                SELECT r.iban, c.payload
                FROM beneficiary_route AS r
                JOIN transport_cache AS c ON c.cache_key = r.source_cache_key
                WHERE r.participant_id = ? AND r.beneficiary_ref = ?
            ''', ('P12', 'vendor-0002')).fetchone()

            record = json.loads(gzip.decompress(payload))
            print(f'Commit frame: {frame}, WAL bytes: {end}')
            print(f'IBAN: {iban}')
            print(record['review']['control_marker'])
            break
    else:
        raise SystemExit('Версия 419 не найдена')
PY
```

```text
Commit frame: 96, WAL bytes: 395552
IBAN: DE74000000003653626827
CTF365{cl34n_c4ch3_d1rty_p4ym3nts}
```
