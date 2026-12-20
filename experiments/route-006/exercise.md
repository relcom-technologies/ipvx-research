# IPvX · Which path would you take?

## Задание

Восстановите решение двух отправителей по объявлениям соседей.
Исходные данные получены в четырёх локальных опытах по профилю
BCP 0.2. Каждый раз начинайте с пустого состояния. До первой попытки
используйте только этот архив. Работайте без сети. Сохраните свою
первую реализацию и контрольную сумму первого ответа.

1. Сверьте SHA256SUMS.txt. Файлы сети лежат в каталогах A, B, C и D.
   Общие данные об узлах, рёбрах, соединениях и интерфейсах находятся
   в registry.json. Для каждого опыта подставьте из roster в index.json
   пары открытых ключей Ed25519 и X25519 в порядке номеров узлов с 1.
   В реестре status = 1 означает действующую запись. Для HELLO адрес
   назначения равен ff:ff:ff:ff:ff:ff. Здесь используют номер получателя
   из индекса. Остальные кадры отправлены на адрес соседа.
   Права и часы считаются доверенными входными данными этого упражнения.
2. control.pcap содержит только начальный обмен и объявления маршрутов.
   Времена в index.json заданы в микросекундах от начала опыта.
   Каждому кадру по порядку соответствует строка из номера отправителя,
   номера получателя, времени отправки и времени приёма. Все участники
   пользуются одними часами. При равном времени приёма сохраняйте порядок
   файла. Удалённые из задания кадры данных и подтверждений оставляют
   промежутки в нумерации. Не считайте такие промежутки потерей связи.
3. В каждой строке decisions файла answer-template.json рассчитайте выбор
   узла source в момент at_us. Адресат равен 3 − source. Учитывайте только те
   объявления, которые к этому моменту принял сам источник. Проверяйте
   как срок хранения на узле, так и срок действия самого объявления.
   Включите стоимость первого ребра. Правила и смещения приведены ниже.
4. Заполните копию шаблона и сохраните её как answer.json. Сохраните
   исходный порядок строк, идентификаторы и хеш. В count укажите число
   различных доступных путей. В path перечислите номера узлов по порядку
   от источника до получателя включительно. В cost запишите полную
   стоимость. При отсутствии маршрута запишите пустой список и два нуля.
   Значения должны быть целыми числами. Отдельно укажите, какие проверки
   подписей и прав вы провели.

В разделе links заполните также показатели установления сеансов.
В windows для каждого узла указаны интервалы работы в микросекундах
[начало, конец). Вне интервалов узел не отвечает. После перезапуска
он начинает с пустой таблицей сеансов и маршрутов. Сосед меняет
сеанс при подтверждении нового. Первое HELLO после перезапуска
отправителя начинает новый отсчёт на этом порту. Сеанс открывает
сторона с большим числом портов, при равенстве — с меньшим номером.
Первая попытка приходится на возраст процесса 100 000 мкс, затем
через каждые 3 200 000 мкс до установления сеанса.

- preboot_drops — число HELLO до первого запуска получателя.
- rate_rejections — число HELLO, полученных работающим процессом менее
  чем через секунду после последнего принятого HELLO на любом порту.
  Отклонённое приветствие не сдвигает отсчёт.
- retries — число дополнительных HELLO на том же порту в том же
  поколении процесса отправителя.
- sessions — число завершённых обменов HELLO, CHALLENGE и CONFIRM,
  включая замены. Время завершения — приём CONFIRM.
- setup_us — время установления последнего из первоначальных сеансов
  в микросекундах от начала опыта.
- outage_drops — число объявлений ROUTE, пришедших во время перезапуска.
- reconnect_us — список по возрастанию номеров перезапущенных узлов.
  Для каждого узла укажите время от его повторного запуска до
  восстановления последнего соседского сеанса в микросекундах.
  Если перезапусков не было, укажите пустой список.

## Independent routing exercise

Use only these files and start each case with an empty state. Work
offline. Verify the SHA256SUMS.txt inventory and record your first
implementation revision and the digest of your first answer. The
registry and clock are trusted inputs to a route selection exercise.
Signature validation is a separate capability. Report whether your
implementation checked signatures, sessions and policy. Do not send
these frames on a real network.

An active registry entry has status = 1. HELLO uses the broadcast address
ff:ff:ff:ff:ff:ff. Identify its receiver by the index row. Other frames use
the adjacent receiver's unicast address.
Start with registry.json. For each of A, B, C and D add the pairs of
Ed25519 and X25519 public keys in the index roster in node order 1 to 42.
Each case contains a PCAP and an index. Check the SHA-256 of control.pcap
against capture_sha256. Pair one row
with each PCAP record, in order. A row is [sender, receiver, tx_us,
rx_us]. Local times are microseconds since a common origin. The PCAP
timestamp is the receiver time with 2,000,000,000 seconds added. Keep
the file order for ties. Only handshake and route frames remain. Gaps
in link sequences can reflect omitted application frames. They do not
imply a session failure. The private test links stay up and the public
state stays unchanged.

For each decisions row predict the choice at at_us by the given source.
Its destination is 3 minus source.
In a copy of answer-template.json preserve the exercise digest, order,
case, time and source. Replace each null count with the number of
distinct eligible paths, path with the selected list of numeric node
identifiers including both endpoints and cost with its total cost.
When no path is eligible supply count 0, path [] and cost 0. Use only
JSON integers for numbers. Save as answer.json.
The full capture and signed worker observations
are withheld for comparison.

For each links row use the node intervals in windows. A process is
active during [start, end) in microseconds and loses sessions and routes
across a restart. Its neighbour replaces the old session on confirmation.
Count each completed handshake by its CONFIRM receive time.

- preboot_drops counts HELLOs arriving before the recipient first starts.
- rate_rejections counts HELLOs received while active less than one
  second after the last accepted HELLO across all ports of this process.
  Rejection leaves the last acceptance time unchanged.
- retries counts HELLOs after the first per port and sender generation.
  A restarted process begins again with its first HELLO.
- sessions counts completed HELLO/CHALLENGE/CONFIRM exchanges including
  replacements. setup_us is the last initial completion time since origin.
- outage_drops counts ROUTE frames arriving during a recipient restart.
- reconnect_us is a list in ascending restarted node ID order. For each,
  subtract its second start from its final adjacent session completion.
  Use an empty list if no node restarted.

For these records the higher degree node initiates, with the smaller
numeric ID winning a tie. Initial link discovery uses local age 100,000
microseconds. Retry every 3,200,000 microseconds until connected.
Check the recorded peer and session before using an advertisement.
The task compares public observations only. State any excluded checks.

## Reading the public control frames · Разбор кадров

| Field · Поле | Interpretation · Значение |
| --- | --- |
| PCAP | Little-endian, microseconds, 24-byte header, 16-byte record headers, Ethernet without FCS |
| Ethernet | 14 bytes, EtherType 0x88b5 |
| BCP | Big-endian, 44-byte header starting at byte 14. Byte 20 of Ethernet selects the kind |
| Kinds | 1 HELLO, 2 CHALLENGE, 3 CONFIRM, 4 ROUTE |
| ROUTE | Body starts at Ethernet byte 58. UTC issue and expiry are u64 at body offsets 152 and 160. Path count p is u8 at 168 |
| Nodes | p entries starting at body offset 172, each u256 node then u64 epoch. They run from advertising neighbour to destination |
| Edges | p−1 entries immediately following the nodes, each a 32-byte directed rule and u64 version |
| Candidate | Prepend the receiver to the advertised suffix. Include the active receiver-to-neighbour edge and require a simple path to the other endpoint |
| Age | rx_us ≤ at_us ≤ rx_us + 5,000,000. Also require issued ≤ 2,000,000,000 + floor(at_us / 1,000,000) ≤ expires |
| Policy | Require an active connection and active directed edges in its allowed set, matching epochs, DATA mask bit 0, hop and ciphertext limits. DATA is 208 bytes plus a 16-byte tag |
| Ordering | Deduplicate equal node lists. Minimise summed directed edge cost, then edge count, then the numeric node list lexicographically |
| Output | count, path, cost |

Смещения считаются с нуля. К полученному списку узлов добавьте в начало
самого получателя объявления. Допустим только простой путь ко второму
конечному узлу. Не учитывайте повторения одного и того же пути.
Срок хранения объявления на узле составляет пять секунд включительно.
Проверьте разрешение на передачу, направление и состояние каждого
ребра, эпохи ключей, предельное число переходов и размер сообщения.
При равной стоимости выберите меньшее число рёбер, затем меньшую
последовательность номеров узлов при сравнении слева направо.

The supplied wire-format.json gives the full field layout. The predictions
alone establish neither plaintext delivery nor an explicit refusal. The
four captures share an operator. This exercise grants no licence,
network admission, certification or release approval.

Одна лаборатория предоставила все записи. Прогноз не подтверждает
фактическую доставку или явный отказ. Упражнение не предоставляет
лицензию, допуск к сети или сертификацию.
