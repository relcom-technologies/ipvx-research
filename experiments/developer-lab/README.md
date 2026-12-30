# IPvX developer lab · NODE-003

Local developer preview, 29 December 2026. Node revision d791f3d1.
Read the source before running. The clean application is a Python source zip
archive (ipvx-node.pyz). Inspect with python3 -m zipfile -l ipvx-node.pyz.
It has no fault adapter. lab.py creates a disposable instrumented test copy,
runs four roles on the same host, then removes the disposable instance.
No OS or network service is installed. No keys, identifiers, private paths or
traffic from earlier trials are needed. Do not use any real credentials.

## English

Tested on macOS ARM64, Python 3.13.1. Use a short local path, access to Unix
sockets, 5 GiB free under the lab policy, and a fresh virtual environment.
Compare the ZIP digest on the developer page before unpacking it. Use a new
directory. After unzipping, run these commands from the ipvx-node-003 folder.

```sh
shasum -a 256 -c SHA256SUMS
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.lock
python -IB ipvx-node.pyz doctor
python -IB lab.py one
```

Dependency installation may access package indexes. The trial is local once
dependencies are available. For offline installation supply verified local
wheels for your platform and use pip install --no-index --find-links DIR -r
requirements.lock. No wheels are distributed here. Stop if checksums or
dependency checks fail. Environment setup is separate from the experiment.

Expected result for one: PASS, R -> S, A 265 B 265, COMPLETE. A missing
receipt for block 0 causes a retry after at least five seconds while R still
advertises its path. Compare the output summary from both observers.
Every case uses fresh data and keys. Timing, packet IDs and counts of periodic
announcements can differ.

## На русском

Проверьте сумму ZIP по странице лаборатории и распакуйте в пустую папку.
Перейдите в ipvx-node-003 и выполните команды выше. Проверено на Mac ARM64
с Python 3.13.1. Установка зависимостей может использовать интернет.
Опыт работает на одной машине без внешних подключений. При несовпадении сумм
или ошибке doctor остановитесь. Не вводите личные данные или ключи.

Команда python -IB lab.py one должна показать PASS, R -> S, A 265 B 265,
COMPLETE. Первый блок был записан у B, квитанция потеряна на R, и A повторил
блок через S. B распознал повтор и записал остальные блоки. Задержка до
повтора не меньше пяти секунд. Время и число объявлений могут отличаться.

## Cases / Сценарии

Replace one in the last command with a case name. PASS means the observed
outcome matches that case, including expected refusals. An unexpected outcome
exits with code 2. PASS не всегда означает доставку всего файла.

| Case | Expected outcome | Что проверяем |
| --- | --- | --- |
| clean | R | Доставка без потери |
| one | R, S | Потеря одной квитанции |
| two | R, S, R | Потеря двух квитанций |
| three | R, S, R then INCONCLUSIVE | A подтвердил 0 байт, B сохранил 128 |
| cap | R, R | Стоимость S выше местного предела |
| withdraw | POLICY_DENIED | Отзыв после первого блока |
| suspend | R, S | Первое окно повтора пропущено при приостановке |
| blocked | INCONCLUSIVE | Обе стоимости выше лимита |
| expired | INCONCLUSIVE | Объявления перестали поступать |
| restart | R, S | Перезапуск процессов до срока повтора |
| late | R, S | Перезапуск после первого срока |

If setup fails, check Python, Unix socket permissions, a short temporary
path and dependency versions. Record the case, Python version and error type.
Do not post trace files or keys. Run deactivate to leave the environment.
Remove only the dedicated unpacked folder if no longer needed.

Один оператор и тестовый реестр. Испытание не подтверждает физическую
передачу, независимость сетей и наличие готовой системной службы. Сценарий
сам удаляет временные профили при штатном завершении. Для выхода выполните
deactivate. Удалите только отдельную папку комплекта, когда она не нужна.
