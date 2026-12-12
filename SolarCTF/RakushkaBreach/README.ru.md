# РакушкаBreach

SolarCTF · FORENSIC

## `./recon`

У EnergyVHD утекла документация на солнечную панель. После увольнения инженера `d.korshunov` остался образ диска. Нужно понять, какой файл связан с утечкой и куда его отправили.

NTFS-раздел `EVIDENCE` начинается с сектора `128`. В нём смотрел `NTUSER.DAT` в профиле пользователя, отчёты и ярлыки в `SolarGrid` и `ProgramData/Microsoft/Diagnosis/diag_perfmon.edb`.

## `./registry`

В `Documents/Personal/todo.txt` нашёл пароль `dr0pp3d_th3_k3y`. Он повторяется в тех участках `NTUSER.DAT`, где у обычного куста нули. После XOR с этим 15-байтным ключом стала видна структура куста. Первые `0x14` байт заголовка всё ещё были обнулены.

В копии куста восстановил `regf`, поставил оба номера последовательности в `1`, оставил нулевую метку времени и пересчитал контрольную сумму через XOR очередных 32-битных слов до `0x1fc`. В восстановленном кусте нашёл `BagMRU` и значение `Explorer\Diagnostic\PerfLogPath`. Второе указывает на `diag_perfmon.edb`.

## `./shellbags`

У трёх Shell Items из `BagMRU` повреждены поля, по которым их обычно узнаёт парсер. Тип отличается от `0x31`, DOS-дата заполнена `ff`, а короткое имя занулено. При ручном разборе восстанавливаются имена `Export`, `report_q3.xlsx` и `drop_link.lnk`.

**`Export\drop_link.lnk`** указывает на `\\192.168.50.10\drop\solar_docs`. В MFT-записи `64` у **`report_q3.xlsx`** два атрибута `$DATA`. Именованный резидентный поток `metadata` занимает 44 байта. Это и есть шифротекст для последнего шага.

## `./srum`

`diag_perfmon.edb` открывается как база ESE со знакомыми таблицами SRUM. Берём имя приложения из `SruDbIdMapTable` и сопоставляем его с записью Network Data Usage по `AppId`. У `AppId 78` путь заканчивается на `AppData\Local\Temp\solarsync.exe`. В записи за `2024-09-15 14:30:20` видно 50 753 567 исходящих байт и 9 937 входящих. В Application Resource Usage у того же приложения есть крупные чтения около 14:29–14:30. Сетевой счётчик показывает объём передачи, а ярлык и ADS дают отдельные следы для восстановления результата.

## `./flag`

В `TrackerDataBlock` ярлыка `drop_link.lnk` последние шесть байт GUID файла дают ключ `aa bb cc 11 22 33`. Им расшифровал 44 байта потока `metadata`.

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
