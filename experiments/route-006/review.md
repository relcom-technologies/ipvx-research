# ROUTE-006 · Reviewing an answer

Передайте разработчику только exercise.zip. В этом архиве проверяющего
лежат ответы, поэтому оставьте его у себя. До сравнения сохраните первую
реализацию, ответ и их контрольные суммы. Пользуйтесь Python 3.10 или
новее. Запускайте только прилагаемую программу сравнения. Она читает
ответ разработчика как данные.

Send only exercise.zip to the implementer. Keep this archive separate.
Record the first revision, submission and their SHA-256 digests before
comparison. Use Python 3.10 or later from this directory. The supplied
comparator reads JSON without executing the submitted implementation.

```sh
python3 -I -S -B compare.py /path/to/answer.json
```

The exercise ID hashes the SHA256SUMS.txt inventory of inputs before
adding the blank template. Each inventory row uses a lowercase SHA-256,
two spaces, the relative path and LF. Rows are sorted by path. The
comparator checks the ID, four link summaries and 32 route decisions.
Exit 0 means all rows match, 1 indicates mismatches indexed from zero
and 2 an invalid envelope. A match does not establish authentication,
independent operation, external authorship or release approval.

Код 0 означает совпадение всех 36 строк, код 1 — расхождения с нумерацией
с нуля, код 2 — неверный формат или идентификатор. Совпадение не доказывает
проверку подписей или независимость разработчика. В sources.json приведены
названия опытов и контрольные суммы полных отчётов. Для проверки первичных
записей используйте команды из experiments/route-006/README.md в репозитории.
