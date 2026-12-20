# IPvX · ROUTE-008 · When can the neighbours exchange routes again?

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
   Индекс содержит список loss. Каждый его элемент — SHA-256 в нижнем
   регистре от всех байтов одного Ethernet-кадра без заголовков PCAP.
   Эти кадры попали в запись и были намеренно удалены перед обработкой
   у получателя. Учитывайте действие отправителя и факт потери.
   Получатель не видит такой кадр и не меняет своего состояния.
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
первоначального сеанса. Второй участник отвечает CHALLENGE и оставляет
повторные попытки инициатору. При необходимости инициатор повторяет
HELLO с новым случайным числом каждые 3 200 000 мкс.

Рассматривайте состояния обоих концов линии по отдельности.

1. Отправитель HELLO и CONFIRM — инициатор. Он устанавливает локальный
   сеанс при отправке CONFIRM, даже если этот кадр потеряется. Ответчик
   устанавливает сеанс только при получении и принятии CONFIRM для своего
   CHALLENGE. До этого у ответчика остаётся прежний сеанс, если тот ещё
   существует. Повторный HELLO сам по себе сеанс не меняет. При смене
   сеанса нумерация в каждом направлении начинается с 1.
2. При первоначальном запуске для установления связи достаточно принятого
   CONFIRM. При восстановлении линии ответчик сразу после принятия CONFIRM
   отправляет прямой ответ ROUTE. Путь состоит из одного узла — самого
   ответчика, порядковый номер равен 1, срок действия — две секунды.
   Такой ответ не пересылается дальше.
3. После перезапуска инициатор ждёт первый принятый ROUTE от этого соседа
   в новом сеансе. Подойдёт прямой ответ или обычное объявление со сроком
   действия 30 секунд. Кадр прежнего сеанса отбрасывается. До получения
   ответа инициатор может повторить попытку с новым HELLO. Если обычное
   объявление подтвердило сеанс, его можно сразу использовать.
4. Узел пересылает обычное объявление только при готовности всех портов.
   На каждом должен быть сеанс, и на каждом порту, где узел выступил
   инициатором восстановления, он уже должен был получить ответ. Сначала
   учтите возможное подтверждение текущим кадром, затем проверяйте порты.
   Объявления, оставшиеся на узле в ожидании готовности, позже не пересылаются.

Для каждой строки links запишите следующие показатели за весь опыт.

- preboot_drops — число HELLO до первого запуска получателя.
- rate_rejections — число HELLO, полученных работающим процессом менее
  чем через секунду после последнего принятого HELLO на любом порту.
  Отклонённое приветствие не сдвигает отсчёт. Принятое встречное
  приветствие учитывается даже при отказе от второго CHALLENGE.
- retries — число дополнительных HELLO на том же порту в том же
  поколении процесса отправителя, включая попытки до запуска соседа.
- sessions — число принятых ответчиком CONFIRM, включая замены и сеансы,
  в которых инициатор не дождался ответа.
- setup_us — время приёма последнего из первоначальных CONFIRM в
  микросекундах от начала опыта.
- outage_drops — число ROUTE с момента остановки получателя до начала
  следующего интервала его работы.
- reconnect_us — список по возрастанию номеров перезапущенных узлов.
  Для каждой затронутой линии найдите время первого приёма инициатором
  действительного ROUTE от ответчика в окончательном сеансе. Используйте
  эту отметку для обоих концов линии. Для каждого перезапущенного узла
  выберите наибольшую из отметок на его линиях и вычтите время его
  повторного запуска. Результат в микросекундах.
- crossings — число линий со встречными первыми HELLO после перезапуска
  обоих соседей. Обе отправки произошли до первого приёма одного из этих
  HELLO. При равных отметках отправка считается первой.
- held — число принятых обычных ROUTE, которые перезапущенный узел
  оставил у себя из-за неготовности хотя бы одного порта.
- stale_rejections — число ROUTE прежнего сеанса, которые отверг работающий
  перезапущенный получатель. Пропущенные из-за loss кадры сюда не входят.
- losses — число намеренно удалённых кадров из списка loss.
- direct_returns — число отправленных прямых ответов ROUTE, включая
  намеренно потерянные.
- ordinary_returns — число случаев, когда первым принятым инициатором
  ответом в сеансе восстановления стал обычный ROUTE.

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

In each index.json, loss lists lowercase SHA-256 digests of individual
Ethernet frames including the Ethernet header and excluding every PCAP
header. The local test fixture recorded these frames, then discarded
them at ingress before protocol processing. Include their transmission
and their loss. Skip all receiver processing of these frames. Distinguish
these omissions from an inactive receiver, a rate limit or a stale session.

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
That peer leaves retries to the preferred initiator. When needed, the
initiator retries with a fresh HELLO nonce every 3,200,000 microseconds.

Track the two ends of each link separately.

1. The sender of HELLO and CONFIRM is the initiator. Sending CONFIRM
   installs the session locally even if the frame is lost. The responder
   installs a session only on receipt of a valid CONFIRM matching its
   CHALLENGE. Until then it retains any previous session. Another HELLO
   alone changes no session. A new session starts sequence numbering
   at 1 in each direction.
2. An accepted CONFIRM suffices for initial setup. During recovery the
   responder immediately sends a direct return ROUTE after accepting
   CONFIRM. Its path contains only the responder. Its sequence number
   is 1 and its lifetime is two seconds. Never propagate a direct return.
3. A restarted initiator waits for the first valid ROUTE from this peer
   in this new session. Either the direct return or an ordinary 30-second
   advertisement qualifies. Reject ROUTE from a previous session. While
   awaiting a return the initiator may retry with a new HELLO. An ordinary
   advertisement establishing readiness can be used immediately.
4. A router forwards an ordinary advertisement only when all ports are
   ready. Each port must have a session and each one where this router
   initiated recovery must have received a qualifying return. Apply any
   readiness change caused by this frame before checking all ports. An
   advertisement held while waiting is never forwarded later.

Compute these values over the whole case.

- preboot_drops counts HELLOs arriving before the recipient first starts.
- rate_rejections counts HELLOs received while active less than one
  second after the last accepted HELLO across all ports of this process.
  Rejection leaves the last acceptance time unchanged. A competing HELLO
  may be accepted for rate accounting even if no CHALLENGE is returned.
- retries counts every HELLO after the first per directed port and sender
  generation, including attempts while the recipient is inactive. A
  restart begins a new sender generation.
- sessions counts CONFIRMs admitted by responders, including replacements
  and sessions for which no return reached the initiator.
- setup_us is the maximum of the first accepted CONFIRM receive times
  per unordered link, in microseconds from origin.
- outage_drops counts ROUTE frames arriving from the end of the first
  receiver interval up to but excluding its second start.
- reconnect_us is a list in ascending restarted node ID order. For each
  affected link find the first time its initiator accepted a ROUTE from
  its responder in the **final** session. Use this same receive time
  for both ends. For each restarted node take the maximum of those times
  over its incident links and subtract its own second start time.
  Report microseconds.
- crossings counts links with opposing first HELLOs after both endpoints
  restart. Both sends precede either receive. Count a send as first for
  equal timestamps. Count each link once.
- held counts accepted ordinary ROUTEs kept local by a restarted router
  because at least one of its ports was not ready.
- stale_rejections counts old-session ROUTEs rejected by a running
  replacement. Exclude fault omissions.
- losses counts frames in the loss list.
- direct_returns counts transmitted direct return ROUTEs including
  any discarded by the fault fixture.
- ordinary_returns counts recovery sessions for which the first valid
  return received by the initiator was an ordinary ROUTE.

## Reading the public control frames · Разбор кадров

| Field · Поле | Interpretation · Значение |
| --- | --- |
| PCAP | Little-endian, microseconds, 24-byte header, 16-byte record headers, Ethernet without FCS |
| Ethernet | 14 bytes, EtherType 0x88b5 |
| BCP | Big-endian, 44-byte header starting at byte 14. Byte 20 of Ethernet selects the kind |
| Kinds | 1 HELLO, 2 CHALLENGE, 3 CONFIRM, 4 ROUTE |
| Frame body · Тело | Starts at Ethernet byte 58. All offsets are zero-based |
| Session ID · Сеанс | 32 bytes at body offset 248 in CHALLENGE and CONFIRM, offset 0 in ROUTE |
| ROUTE | Sequence is u64 at body offset 32. UTC issue and expiry are u64 at body offsets 152 and 160. Path count p is u8 at 168 |
| Nodes | p entries starting at body offset 172, each u256 node then u64 epoch. They run from advertising neighbour to destination |
| Edges | p−1 entries immediately following the nodes, each a 32-byte directed rule and u64 version |
| Candidate | Prepend the receiver to the advertised suffix. Include the active receiver-to-neighbour edge and require a simple path to the other endpoint |
| Current link | Require the session to remain current for the first hop at selection time. Check peer identities, directed edge permissions and both endpoints' epochs |
| Frame size | 700 + 72 × number of nodes in the full path + ciphertext size ≤ 1500 |
| Age | rx_us ≤ at_us ≤ rx_us + 5,000,000. Also require issued ≤ 2,000,000,000 + floor(at_us / 1,000,000) ≤ expires |
| Policy | Require active nodes, endpoint role bit 0, transit role bit 1, an active connection and active directed edges in its allowed set, matching epochs and versions, DATA mask bit 0, hop and ciphertext limits. DATA is 208 bytes plus a 16-byte tag |
| Ordering | Deduplicate equal node lists. Minimise summed directed edge cost, then edge count, then the numeric node list lexicographically |
| Output | count, path, cost |

Смещения считаются с нуля. Идентификатор сеанса занимает 32 байта.
В CHALLENGE и CONFIRM это смещение 248 от начала тела, в ROUTE — 0.
У ROUTE порядковый номер занимает восемь байт со смещением 32.
Добавьте в начало пути самого получателя объявления. Допустим только
простой путь ко второму конечному узлу. Не учитывайте повторения одного и того же пути.
Срок хранения объявления на узле составляет пять секунд включительно.
Проверьте идентификатор сеанса с соседом, разрешение на передачу,
направление и состояние каждого ребра,
эпохи ключей, версии правил, предельное число переходов и размер сообщения.
Все узлы должны быть активны. Роль конечного узла задаётся битом 0,
роль транзитного — битом 1. В момент выбора первый переход должен
оставаться в том же сеансе. Размер сообщения с тегом равен 224 байтам.
Сумма 700 байтов, 72 байтов на каждый узел полного пути и этих 224 байтов
не должна превышать 1500.
При равной стоимости выберите меньшее число рёбер, затем меньшую
последовательность номеров узлов при сравнении слева направо.

The supplied wire-format.json gives the full field layout. A prediction
alone cannot establish plaintext delivery or an explicit refusal. The
five captures share an operator. This exercise grants no licence,
network admission, certification or release approval.

Одна лаборатория предоставила все записи. Прогноз не подтверждает
фактическую доставку или явный отказ. Упражнение не предоставляет
лицензию, допуск к сети или сертификацию.
