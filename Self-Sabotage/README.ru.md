# Самосаботаж

Duckerz · FORENSICS

> Я — гений самосаботажа. Поставил безумно сложный пароль на менеджер паролей, торжественно его забыл, а теперь не могу зайти даже в свой кошелек с мемами. Чудом угадал комбинацию, спасибо мышечной памяти. Я даже сделал снапшот на всякий случай.

## `./recon`

Дан дамп оперативной памяти `kdbx.vmem`, снятый сразу после ввода мастер-пароля в KeePass. Начал с базового анализа через Volatility 3: определил профиль ОС как Windows и посмотрел список запущенных процессов.

```sh
vol -f kdbx.vmem windows.info
vol -f kdbx.vmem windows.pslist
```

Среди процессов нашлись `KeePass.exe` с PID `3240` и несколько процессов `firefox.exe`. Через `windows.cmdline` проверил аргументы запуска и увидел путь к открытой базе: `MyPasswords.kdbx`.

```sh
vol -f kdbx.vmem windows.cmdline --pid 3240
```

## `./cve-2023-32784`

Для KeePass 2.x есть известная уязвимость CVE-2023-32784, позволяющая вытащить символы мастер-пароля из дампа памяти. Прогнал дамп через эксплоит и получил почти готовую строку, где не хватало только первого символа и были варианты для повторяющихся позиций:

```sh
python3 keepass_dump.py kdbx.vmem
```

```text
Extracted: {UNKNOWN}UWhyD<{0, o}><{1, I}>K<{3, e}><{3, e}>pF<{0, o}>rg<{3, e}>tt<{1, i}>ngP<{4, a}>ssw<{0, o}>rdsM<{4, a}>yb<{3, e}><{1, I}>Sh<{0, o}>uldJustUs<{3, e}>P<{4, a}>ssword123ButTh<{4, a}>tsT<{0, o}><{0, o}>BasicSoH<{3, e}>reW<{3, e}>GoAgain
```

Чтобы сбрутить первый символ и проверить кандидатов, нужна сама база `MyPasswords.kdbx`.

## `./browser-history`

Попробовал вырезать базу напрямую из дампа по сигнатуре KDBX, но файл оказался фрагментирован по страницам памяти и собрать его не вышло. Пошёл через анализ файловой системы в памяти: в `windows.mftscan.MFTScan` нашлись три записи с одинаковым номером записи MFT (`44239`), причём у двух совпадал Sequence Number, а среди имён мелькал временный файл `.part`:

| Файл | Номер записи MFT | Sequence |
|---|---:|---:|
| `39eabo0S.kdbx` | 44239 | 5 |
| `39eabo0S.kdbx.part` | 44239 | 6 |
| `MyPasswords.kdbx` | 44239 | 6 |

Это значит, что файл скачали через Firefox, а затем переименовали/переместили.

История загрузок Firefox лежит в `places.sqlite`. Вытащил файлы базы из процесса браузера (`PID 3780`) и достал прямую ссылку на скачивание:

```sh
vol -q -f kdbx.vmem -o ff-history \
  windows.dumpfiles.DumpFiles \
  --pid 3780 \
  --filter 'places\.sqlite(-wal)?$'

LC_ALL=C grep -ahoE '(https?|file)://[A-Za-z0-9._:/-]+/MyPasswords[.]kdbx' ff-history/*places.sqlite*.dat | sort -u
```

В выводе нашёлся URL: `https://download.tasks.duckerz.ru/KDBX/MyPasswords.kdbx`.

## `./flag`

Скачал `MyPasswords.kdbx` и извлёк хеш для John the Ripper:

```sh
keepass2john MyPasswords.kdbx > hash.txt
```

Полный перебор всех комбинаций из маски занял бы слишком много времени, поэтому сначала проверил два крайних случая для неизвестных позиций: только цифры (`leet`-замены) и только буквы, оставив `?a` на первый символ.

```sh
john --mask='?aUWhyD01K33pF0rg3tt1ngP4ssw0rdsM4yb31Sh0uldJustUs3P4ssword123ButTh4tsT00BasicSoH3reW3GoAgain' hash.txt
john --mask='?aUWhyDoIKeepForgettingPasswordsMaybeIShouldJustUsePassword123ButThatsTooBasicSoHereWeGoAgain' hash.txt
```

Подошёл второй вариант с буквами (первый символ оказался `q`):

```text
qUWhyDoIKeepForgettingPasswordsMaybeIShouldJustUsePassword123ButThatsTooBasicSoHereWeGoAgain
```

Открыл базу в KeePass, просмотрел записи (ориентируясь на самую объёмную по размеру) и забрал флаг в пароле:

```text
DUCKERZ{why_d0_w3_3v3n_h4v3_7h353_53rv1c35_1f_n0n3_0f_7h3m_c4n_r3m3mb3r_my_p455w0rd_f0r_m3}
```
