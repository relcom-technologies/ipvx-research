# IPvX · Which path would you take?

## Задание

Восстановите решение двух отправителей по объявлениям соседей.
Исходные данные получены в пяти локальных опытах по профилю
BCP 0.2. Каждый раз начинайте с пустого состояния. До первой попытки
используйте только этот архив. Работайте без сети. Сохраните свою
первую реализацию и контрольную сумму первого ответа. Кадры предназначены только для разбора без отправки в сеть.

1. Сверьте SHA256SUMS.txt и для каждого опыта capture_sha256 из index.json.
   Файлы сети лежат в каталогах A, B, C, D и E.
   Общие данные об узлах, рёбрах, соединениях и интерфейсах находятся
   в registry.json. Для каждого опыта подставьте из roster в index.json
   пары открытых ключей Ed25519 и X25519 в порядке номеров узлов с 1.
   В реестре status = 1 означает действующую запись. Для HELLO адрес
   назначения равен ff:ff:ff:ff:ff:ff. Здесь используют номер получателя
   из индекса. Остальные кадры отправлены на адрес соседа.
   Права и часы считаются доверенными входными данными этого упражнения.
2. control.pcap содержит только установление сеансов и объявления маршрутов.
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

## Порядок установления сеансов

В windows указаны интервалы работы узла [начало, конец) в микросекундах.
При перезапуске узел забывает сеансы, маршруты и время последнего
принятого HELLO. Одно соединение между соседями считается одной
линией независимо от направления. При первом запуске HELLO отправляет
узел с большим числом соседей, при равенстве — с меньшим номером.
Первое приветствие назначено на возраст процесса 100 000 мкс.

После перезапуска узел отправляет HELLO всем соседям в возрасте
400 000 мкс, прежде чем читать входящие кадры. Если два соседа
отправили встречные приветствия, преимущество получает инициатор
первоначального сеанса. Второй участник отвечает CHALLENGE. Сосед,
сохранивший старый сеанс, отвечает на принятое HELLO и заменяет
сеанс после подтверждения. Без установленного сеанса инициатор
повторяет попытку каждые 3 200 000 мкс. Время завершения обмена
на обоих концах линии в этом задании равно времени приёма CONFIRM.
Отправитель этого кадра — инициатор обмена.

Для каждой строки links запишите следующие показатели за весь опыт.

- preboot_drops — число HELLO до первого запуска получателя.
- rate_rejections — число HELLO, полученных работающим процессом менее
  чем через секунду после последнего принятого HELLO на любом порту.
  Отклонённое приветствие не сдвигает отсчёт. Принятое встречное
  приветствие учитывается даже при отказе от второго CHALLENGE.
- retries — число дополнительных HELLO на том же порту в том же
  поколении процесса отправителя, включая попытки до запуска соседа.
- sessions — число завершённых обменов HELLO, CHALLENGE и CONFIRM,
  включая замены.
- setup_us — время установления последнего из первоначальных сеансов
  в микросекундах от начала опыта.
- outage_drops — число объявлений ROUTE, полученных с момента остановки
  получателя до начала следующего интервала его работы.
- reconnect_us — список по возрастанию номеров перезапущенных узлов.
  Для каждого узла укажите время от его повторного запуска до
  восстановления последнего соседского сеанса в микросекундах.
  Учитывайте оба конца линии независимо от того, кто отправил CONFIRM.
- reversals — число линий, на которых после замены сеанса изменился
  отправитель CONFIRM.
- crossings — число линий со встречными HELLO после перезапуска.
  На каждой такой линии обе отправки произошли до первого приёма
  одного из этих HELLO. При равных отметках отправка считается первой.
- stale_rejections — число ROUTE, полученных работающим узлом после
  перезапуска от соседа по старому сеансу до завершения нового.
  Узел отбрасывает эти объявления.
- held — число ROUTE по действующему сеансу, полученных перезапущенным
  узлом, пока у него ещё нет сеанса хотя бы с одним из других соседей.
  Узел оставляет эти объявления у себя без дальнейшей пересылки.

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
Start with registry.json. For each of A, B, C, D and E add the pairs of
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

## Reconstructing the sessions

For each links row use the node intervals in windows. A process is
active during [start, end) in microseconds. A restart clears its sessions,
routes and last accepted HELLO time. A link is an unordered pair of
neighbours. Initially the higher degree node sends HELLO at local age
100,000 microseconds. The smaller numeric node ID wins a degree tie.

A replacement sends a HELLO on every port at local age 400,000
microseconds before reading incoming frames. For opposing HELLOs the
initial initiator takes precedence. Only its peer sends a CHALLENGE.
A neighbour retaining the old session answers an accepted HELLO and
replaces that session on confirmation. Retry every 3,200,000 microseconds
until connected. For this exercise, use the CONFIRM receive time as
the completion time at **both** ends. Its sender is the initiator.

Compute these values over the whole case.

- preboot_drops counts HELLOs arriving before the recipient first starts.
- rate_rejections counts HELLOs received while active less than one
  second after the last accepted HELLO across all ports of this process.
  Rejection leaves the last acceptance time unchanged. A competing HELLO
  may be accepted for rate accounting even if no CHALLENGE is returned.
- retries counts every HELLO after the first per directed port and sender
  generation, including attempts while the recipient is inactive. A
  restart begins a new sender generation.
- sessions counts completed HELLO/CHALLENGE/CONFIRM exchanges including
  replacements.
- setup_us is the last initial completion time since origin. Take the
  maximum of the first CONFIRM receive times per unordered link.
- outage_drops counts ROUTE frames arriving from the end of the first
  receiver interval up to but excluding its second start.
- reconnect_us is a list in ascending restarted node ID order. For each,
  subtract its second start from its final adjacent session completion.
  Count both ends of a link regardless of which end sent CONFIRM.
- reversals counts links where the replacement CONFIRM sender differs
  from the original CONFIRM sender.
- crossings counts links with opposing first HELLOs after both endpoints
  restart. Both sends precede either receive. Count a send as first for
  equal timestamps. Count each link once.
- stale_rejections counts ROUTE frames received by an active replacement
  on the previous session before the neighbour's new session completes.
  The receiver discards them.
- held counts ROUTE frames on a current session received by a replacement
  still missing a session with another neighbour. It keeps these frames
  local and never forwards them.

Check the recorded peer and session before using an advertisement.
The task compares public observations only. State any excluded checks.

## Reading the public control frames · Разбор кадров

| Field · Поле | Interpretation · Значение |
| --- | --- |
| PCAP | Little-endian, microseconds, 24-byte header, 16-byte record headers, Ethernet without FCS |
| Ethernet | 14 bytes, EtherType 0x88b5 |
| BCP | Big-endian, 44-byte header starting at byte 14. Byte 20 of Ethernet selects the kind |
| Kinds | 1 HELLO, 2 CHALLENGE, 3 CONFIRM, 4 ROUTE |
| Frame body · Тело | Starts at Ethernet byte 58. All offsets are zero-based |
| Session ID · Сеанс | 32 bytes at body offset 248 in CHALLENGE and CONFIRM, offset 0 in ROUTE |
| ROUTE | UTC issue and expiry are u64 at body offsets 152 and 160. Path count p is u8 at 168 |
| Nodes | p entries starting at body offset 172, each u256 node then u64 epoch. They run from advertising neighbour to destination |
| Edges | p−1 entries immediately following the nodes, each a 32-byte directed rule and u64 version |
| Candidate | Prepend the receiver to the advertised suffix. Include the active receiver-to-neighbour edge and require a simple path to the other endpoint |
| Age | rx_us ≤ at_us ≤ rx_us + 5,000,000. Also require issued ≤ 2,000,000,000 + floor(at_us / 1,000,000) ≤ expires |
| Policy | Require an active connection and active directed edges in its allowed set, matching epochs, DATA mask bit 0, hop and ciphertext limits. DATA is 208 bytes plus a 16-byte tag |
| Ordering | Deduplicate equal node lists. Minimise summed directed edge cost, then edge count, then the numeric node list lexicographically |
| Output | count, path, cost |

Смещения считаются с нуля. Идентификатор сеанса занимает 32 байта.
В CHALLENGE и CONFIRM это смещение 248 от начала тела, в ROUTE — 0.
Добавьте в начало пути самого получателя объявления. Допустим только простой путь ко второму
конечному узлу. Не учитывайте повторения одного и того же пути.
Срок хранения объявления на узле составляет пять секунд включительно.
Проверьте идентификатор сеанса с соседом, разрешение на передачу,
направление и состояние каждого
ребра, эпохи ключей, предельное число переходов и размер сообщения.
При равной стоимости выберите меньшее число рёбер, затем меньшую
последовательность номеров узлов при сравнении слева направо.

The supplied wire-format.json gives the full field layout. The predictions
alone establish neither plaintext delivery nor an explicit refusal. The
five captures share an operator. This exercise grants no licence,
network admission, certification or release approval.

Одна лаборатория предоставила все записи. Прогноз не подтверждает
фактическую доставку или явный отказ. Упражнение не предоставляет
лицензию, допуск к сети или сертификацию.
