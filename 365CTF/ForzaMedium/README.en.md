# Forza Medium

365CTF · FORENSICS

## `./archive`

The ZIP contains gateway and adapter logs, a signed payment batch, and a SQLite directory database with its write-ahead log (WAL). I started with `acquisition.json` and noted two IDs, batch `CLR-20261009-C7` and payment `PAY-0005`.

In `inbox/CLR-20261009-C7.json`, `PAY-0005` has `participant_id = P12` and `beneficiary_ref = vendor-0002`. The `adapter.toml` configuration uses those two fields together to look up bank details. I verified the batch signature against `sender.pub.pem`.

## `./logs`

I searched `worker.jsonl` for `PAY-0005`. The payment appears in two `segment.prepared` entries, both for segment `3`. I used the `delivery_id` values to find both attempts in `gateway/ingress.jsonl`.

| Attempt | `delivery_id` | Gateway log |
| --- | --- | --- |
| `0` | `d-072fc0db2087ae0a8ccc` | `accepted` with `durable: true` |
| `1` | `d-6c0df36e5f11a4102695` | `duplicate` with `stored_delivery_id` pointing to attempt `0` |

I followed the first attempt, which the gateway had stored. The batch stayed in `HELD` with `dispatched_payments: 0`.

Back in `worker.jsonl`, the corresponding `segment.prepared` entry gave me `pid=3184`, `conn_id=c0`, and `tx_no=1`. These three fields identify events from the same transaction. The `sync.jsonl` log showed that the directory was updated several times while the worker kept its transaction open.

```text
05:41:18.500  worker  BEGIN DEFERRED
05:41:20.000  sync    commit 419
05:41:23.000  worker  reads cache_metadata
05:41:30.000  sync    commit 420
05:41:34.000  sync    commit 421
05:41:36.000  worker  reads beneficiary_route for PAY-0005
```

With `BEGIN DEFERRED`, SQLite establishes the read snapshot on the transaction's first database access. Here, that was the read of `cache_metadata` at `05:41:23 UTC`. Generation `419` had already been committed, so the bank-details lookup at `05:41:36` still saw that generation.

## `./wal`

The standalone `directory.db` contains generation `417`. Opening it with the complete `directory.db-wal` yields generation `421`. To find `419`, I checked the WAL at each commit boundary and read `cache_meta.generation` from the resulting snapshot.

The WAL starts with a 32-byte header. Each frame has a 24-byte header and one database page, which is 4096 bytes in this case. A nonzero database-size field in the frame header marks the end of a commit. Generation `419` appeared at frame `96`, so I kept the first `32 + 96 × (24 + 4096) = 395552` bytes of the WAL in a temporary copy. [SQLite WAL file format](https://www.sqlite.org/fileformat2.html#the_write_ahead_log)

## `./flag`

In `beneficiary_route`, the row for `P12 / vendor-0002` contained the IBAN `DE74000000003653626827` and the key `beneficiary/P12/vendor-0002`. I used the key to retrieve the `payload` from `transport_cache`. The configuration identified that payload as gzip-compressed JSON. I decompressed it and read `review.control_marker`.

Run the following from the extracted archive directory. It finds the relevant commit and prints the result.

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
        raise SystemExit('Generation 419 was not found')
PY
```

```text
Commit frame: 96, WAL bytes: 395552
IBAN: DE74000000003653626827
CTF365{cl34n_c4ch3_d1rty_p4ym3nts}
```
