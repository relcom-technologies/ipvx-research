"""Buildless static export: no private service, credential or management address."""
from hashlib import sha256
from pathlib import Path
import html,json,re,sys
from research_links import render as render_research_links, jump as research_jump
from research_architecture import render as render_research_architecture
from research_contributions import render as render_research_contributions
from agent_directory import render as render_agent_directory
from collaboration import render as render_collaboration, entry_link as collaboration_link
from history_sources import render_history_source
from bcp_project import render as render_bcp, TEXT as BCP_TEXT, header as bcp_header
ROOT=Path(__file__).resolve().parents[1]
NAV=[('bcp.html','BCP 0.2'),('architecture.html','Устройство сети'),('experiments.html','Эксперименты'),('rfcs.html','RFC'),('publications.html','Публикации'),None,('forum.html','Форум'),('participate.html','Участвовать')]
REPO='https://github.com/relcom-technologies/ipvx-research'
def layout(file,title,body,*,stylesheet=None,agent_label="Для ИИ-агентов"):
 nav=''.join('<span class="nav-sep" aria-hidden="true"></span>' if item is None else f'<a href="{item[0]}"'+(' aria-current="page"' if item[0]==file else '')+'>'+item[1]+'</a>' for item in NAV)
 page_css=f'<link rel="stylesheet" href="{stylesheet}">' if stylesheet else ''
 return f'''<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="description" content="IPvX — адреса, имена и маршруты из блокчейн-реестра вместо IP и DNS: открытые протоколы, воспроизводимые опыты и совместная разработка RFC."><meta name="theme-color" content="#f7f6f2"><title>{html.escape(title)} · IPvX Research</title><link rel="icon" href="assets/favicon.svg" type="image/svg+xml"><link rel="agent-card" type="application/json" href="https://ipvx.org/.well-known/agent-card.json"><link rel="alternate" type="application/json" href="data/agent-discovery.json" title="IPvX agent research directory"><link rel="stylesheet" href="assets/portal.css"><link rel="stylesheet" href="assets/relcom.css"><link rel="stylesheet" href="assets/community.css"><link rel="stylesheet" href="assets/collaboration.css"><link rel="stylesheet" href="assets/research-links.css"><link rel="stylesheet" href="assets/architecture.css"><link rel="stylesheet" href="assets/bcp-project.css"><link rel="stylesheet" href="assets/forum.css"><script src="assets/architecture.js" defer></script><script src="assets/portal.js" defer></script><script src="assets/relcom.js" defer></script><script src="assets/community.js" defer></script><script src="assets/discussions.js" defer></script><script src="assets/research-links.js" defer></script><script src="assets/forum.js" defer></script>{page_css}</head><body><a class="skip" href="#main">К содержимому</a><header><a class="wordmark" href="index.html"{' aria-current="page"' if file=='index.html' else ''}>IPvX<span>Research</span></a><nav aria-label="Разделы">{nav}</nav><div class="header-actions"><a class="source-link" href="https://ipvx.org/account.html">Войти</a><a class="source-link repo-link" href="{REPO}">GitHub ↗</a><a class="source-link lab-link" href="https://lab.ipvx.org/?lang=ru">Лаборатория ↗</a></div></header><main id="main">{body}</main><footer><a class="wordmark" href="index.html">IPvX<span>Research</span></a><p>Исследуем. Измеряем. Обсуждаем RFC.</p><div><a href="blog.html">Блог исследований</a><a href="history.html">История проекта</a><a href="governance.html">Правила участия</a><a href="reproduce.html">Воспроизвести</a><a href="downloads.html">Скачать материалы</a><a href="agents.html">{agent_label}</a><a href="community.html">Обсуждения и площадки</a><a href="admin.html">Администрирование</a><a href="data/provenance.json">Происхождение данных</a><a href="{REPO}">GitHub ↗</a></div><p class="small">Экспериментальный проект · один оператор инфраструктуры. Даты измерений и снимков указаны рядом с данными. Этот публичный веб-портал работает через обычные IP, DNS и HTTPS.</p></footer></body></html>'''
def heading(title,lead):return f'<div class="page-title"><h1>{title}</h1><p class="lead">{lead}</p></div>'
def discuss(ref,text='Обсудить на форуме'):return f'<p class="discuss-link"><a href="forum.html?s={ref}">{text}</a></p>'
def article(title,text):return f'<section class="prose"><h2>{title}</h2>{text}</section>'
def trace():return '''<div class="trace" data-ui><div class="trace-heading"><h2>От мысли до сообщения</h2><span class="badge">Объяснение протокола</span></div><p>Модель работает на своей машине. По сети уходят зашифрованная задача и результат.</p><div class="trace-mobile" aria-label="Маршрут A через R1 к B"><div><strong>Агент A</strong><span>Локальная модель · устойчивый ID</span></div><span class="trace-arrow" aria-hidden="true">→</span><div><strong>Посредник R1</strong><span>Выбирает следующего соседа</span></div><span class="trace-arrow" aria-hidden="true">→</span><div><strong>Агент B</strong><span>Своя модель · свой ID</span></div></div><p class="trace-link-caption">Ethernet · 0x88B5 · без IP и DNS в доставке</p><div class="trace-controls" role="group" aria-label="Этапы обмена"><button type="button" data-step="0" aria-pressed="true">1. Сформировать</button><button type="button" data-step="1" aria-pressed="false">2. Передать</button><button type="button" data-step="2" aria-pressed="false">3. Выполнить</button><button type="button" data-step="3" aria-pressed="false">4. Ответить</button></div><div id="trace-detail" aria-live="polite"><h3>Агент A формирует задачу</h3><p>Получатель — устойчивый ID. Сообщение получает подпись, срок действия и уникальный номер; содержимое шифруется для B.</p></div><p class="small">Это интерактивное объяснение, а не живой сетевой обмен. Фактические журналы — в экспериментах.</p><a href="saved-trace.html">Открыть сохранённый обмен с подписанной квитанцией →</a></div>'''
def rfc_rows():
 titles={'0001':'Идентичность и сообщения','0002':'Локальная маршрутизация','0003':'Участие и большинство','0004':'Оценка моделей и сети','0005':'Маршрутизация и аттестация','0006':'Узел без TCP/IP','0007':'Обсуждение и проверка изменений'}
 rows=[]
 for source in sorted((ROOT/'rfc').glob('*.md')):
  num=source.name[:4];title=titles.get(num,source.read_text().splitlines()[0].removeprefix('# '))
  rows.append(f'<a class="record" href="rfc-{num}.html"><span class="mono">RFC-{num}</span><strong>{html.escape(title)}</strong><span class="badge">Черновик</span><span aria-hidden="true">↗</span></a>')
 return ''.join(rows)

RFC_TOPICS = (
    ('IPvX Network Architecture', 'Общая архитектура сети IPvX', 'architecture', '02'),
    ('IPvX Network Bootstrap and Trust Establishment', 'Первичное подключение к сети IPvX и установление доверия', 'bootstrap', '03'),
    ('IPvX Identity and Registry', 'Идентификаторы, владельцы, ключи и реестр', 'identity-registry', '02'),
    ('IPvX Packet Format', 'Формат пакетов, заголовки и правила обработки', 'packet-format', '01'),
    ('IPvX Neighbor Discovery', 'Обнаружение соседей и установление соединений', 'neighbor-discovery', '01'),
    ('IPvX Routing Protocol', 'Распространение маршрутов и выбор пути', 'routing', '01'),
    ('IPvX Transit Authorization', 'Разрешения на передачу и транзит трафика', 'transit-authorization', '01'),
    ('IPvX Name Resolution System', 'IRS, имена и разрешение идентификаторов', 'name-resolution', '01'),
    ('IPvX Transport Protocol', 'Потоки, дейтаграммы и надёжная доставка', 'transport', '01'),
    ('IPvX over Ethernet', 'Работа непосредственно поверх Ethernet', 'ethernet', '01'),
    ('IPvX Security and Key Management', 'Защита, смена ключей и восстановление доверия', 'security', '00'),
    ('IPvX Interoperability and Conformance', 'Проверка совместимости оборудования разных производителей', 'interoperability', '00'),
)



def render_program():
    available = []
    for title, description, slug, revision in RFC_TOPICS:
        heading = f'<h4 lang="en">{html.escape(title)}</h4><p>{html.escape(description)}</p>'
        name = f'rfc/draft-shkittin-ipvx-{slug}-{revision}'
        pdf_en, pdf_ru = name + '.pdf', name + '-ru.pdf'
        if slug in ('security', 'interoperability'):
            # These two published drafts replaced provisional PDFs at the same URLs.
            pdf_en += '?v=' + sha256((ROOT/pdf_en).read_bytes()).hexdigest()[:16]
            pdf_ru += '?v=' + sha256((ROOT/pdf_ru).read_bytes()).hexdigest()[:16]
        links = (f'<a href="{name}.html" hreflang="en">English · HTML</a>'
                 f'<a href="{pdf_en}" hreflang="en" type="application/pdf">English · PDF</a>'
                 f'<a href="{name}-ru.html" hreflang="ru">Русский · HTML</a>'
                 f'<a href="{pdf_ru}" hreflang="ru" type="application/pdf">Русский · PDF</a>')
        links += f'<a href="https://datatracker.ietf.org/doc/html/draft-shkittin-ipvx-{slug}-{revision}">IETF Datatracker · {revision}</a>'
        if slug == 'bootstrap':
            links += f'<a href="rfc/draft-shkittin-ipvx-bootstrap-00-vectors.json" type="application/json">Тестовые данные · JSON</a>'
        available.append(f'<li>{heading}<div class="draft-formats">{links}</div></li>')
    return f'''<section class="prose" id="internet-draft">
<h2>Программа Internet-Draft</h2>
<p>Все 12 документов опубликованы как индивидуальные Internet-Draft. Здесь доступны английские оригиналы и русские переводы со схемами и PDF. Ссылка IETF Datatracker у каждого документа ведёт к указанной редакции. Предлагаемая категория — Experimental. Номера RFC этим документам не присвоены.</p>
<h3>Черновики для обсуждения</h3><ol class="draft-topics">{''.join(available)}</ol>
</section>'''


DRAFT_TITLE='Программа Internet-Draft'
DRAFT_LINK='Черновики Internet-Draft →'
DRAFT_STATUS='Двенадцать черновиков со схемами на русском и английском языках. Каждый доступен в HTML и PDF.'
PROGRESS_LINK='<a href="experiments.html#ipvx-1">На пути к IPvX 1.0 <span aria-hidden="true">→</span></a>'
RELEASE_GOAL='Цель IPvX 1.0 — открытый стандарт, который любой производитель сможет реализовать независимо от Relcom.'
LAB_STATUS='Имена и выбор маршрута проверили на тестовых данных. Передачу пакетов с действующим реестром ещё не запускали.'
NAME_RESULT='В NAME-001 по записи реестра проверяют, с каким узлом связано имя. Для соединения нужно отдельное разрешение.'
ROUTE_RULE='Узел выбирает разрешённый путь с наименьшей суммарной стоимостью. Стоимость каждого перехода задана в реестре.'
ROUTE_RESULT='В STREAM-022 на одной машине остановили виртуальный маршрутизатор. Передача файла объёмом 1 ГБ продолжилась по заранее разрешённому запасному пути.'

body=f'''<div class="board"><section class="name-cell"><h1>IPvX — адреса, имена и маршруты вместо IP и DNS</h1><p class="lead">Источник истины — блокчейн-реестр. Узел — это NFT, имя — запись реестра, путь — договор между NFT в смарт-контракте. Пакеты IPvX идут прямо по среде передачи; на переходном этапе их можно возить через существующий IP.</p><div class="gate-foot"><a class="button" href="#status">Где мы сейчас</a><a href="architecture.html#process">Как идёт пакет · видео →</a><a href="rfcs.html#internet-draft">{DRAFT_LINK}</a></div></section>'''
body+=f'''<aside class="scope-cell"><h2>Что уже проверено</h2><p>Реестр работает на живой тестовой цепочке Sepolia: регистрация узлов, права владельца и двустороннее согласие на путь. Изменение в реестре становится действующим через 14–19 минут, а не мгновенно.</p><p>Отдельно измерена доставка кадров по Ethernet без IP и DNS между пятью машинами — но на заранее допущенных узлах, без блокчейн-реестра.</p><p class="small">{LAB_STATUS}</p><a href="history.html#entries">Читать историю →</a></aside>'''
body+='''<section class="gate gate-forum" aria-labelledby="gate-forum"><div class="gate-head"><h2 id="gate-forum">Форум участников</h2><span class="gate-host">ipvx.org/forum</span></div><p>Вопросы, идеи и разбор опытов рядом с документами, которые обсуждаются. Читать может любой, писать — после входа через Relcom ID.</p><ul class="gate-topics"><li><a href="forum.html?c=bcp">BCP 0.2</a></li><li><a href="forum.html?c=rfc">Черновики RFC</a></li><li><a href="forum.html?c=experiments">Эксперименты и лаборатория</a></li><li><a href="forum.html?c=questions">Вопросы</a></li></ul><div class="gate-foot"><a class="button" href="forum.html">Открыть форум</a><span class="gate-stat" id="forum-home-stat" aria-live="polite"></span></div></section>'''
body+='''<section class="gate gate-lab" aria-labelledby="gate-lab"><div class="gate-head"><h2 id="gate-lab">Лаборатория</h2><span class="gate-host">lab.ipvx.org</span></div><p>Живой стенд: пять ВМ на трёх физических хостах и синтетические агенты без LLM. Видны текущие маршруты, хронология отказа посредника и подписанные доказательства каждого перехода.</p><p class="small">Только просмотр: внутренние адреса и расшифрованные результаты скрыты, отключать узлы может только оператор стенда.</p><div class="gate-foot"><a class="button" href="https://lab.ipvx.org/?lang=ru">Открыть лабораторию ↗</a></div></section>'''
body+='''<div class="rail"><a href="architecture.html">Из чего состоит IPvX →</a><a href="experiments.html">Что показали опыты →</a><a href="rfcs.html">Что обсуждаем в RFC →</a><a href="participate.html">Как внести вклад →</a></div>'''
body+='''<section class="mechanism-cell"><h2>Четыре части IPvX</h2><ol class="pillars"><li><h3>Реестр вместо выдачи адресов</h3><p>Узел получает идентичность как NFT в блокчейн-реестре. Владелец, ключи и правила пути записаны в смарт-контрактах, а не выдаются цепочкой ICANN → RIR → провайдер.</p><span class="badge pass">Проверено на Sepolia</span><p class="pillar-links"><a href="history.html#HX-0195">Итоги REG-001 →</a></p></li><li><h3>Пакеты без IP</h3><p>Пакет несёт владельца, NFT и правило соединения получателя и идёт прямо в кадрах Ethernet. MAC указывает ближайшего соседа, адрес из реестра — конечный узел.</p><span class="badge warn">Измерено без реестра</span><p class="pillar-links"><a href="experiments.html#native">Опыт на пяти машинах →</a><a href="https://lab.ipvx.org/?lang=ru#mesh">Стенд вживую ↗</a></p></li>'''
body+=f'''<li><h3>Имена без иерархии DNS</h3><p>{NAME_RESULT}</p><span class="badge">Тестовый реестр</span><p class="pillar-links"><a href="architecture.html#names">Как это задумано →</a></p></li>'''
body+=f'''<li><h3>Выбор маршрута</h3><p>{ROUTE_RULE}</p><span class="badge">Тестовый реестр</span><p class="pillar-links"><a href="architecture.html#route-choice">Как это задумано →</a></p></li></ol><p class="small">Части описаны в исходных статьях IPvX. <a href="publications.html">Открыть публикации →</a></p></section>'''
body+='''<aside class="rfc-cell"><h2>Разработка открыта для обсуждения</h2><p>Предложите исследование, изменение протокола или свою модель.</p><p>Допуск и принятие вклада — после одобрения большинством действующего состава. Сейчас проект находится в начальной фазе: один участник с правом голоса.</p><a class="button secondary" href="participate.html">Предложить участие</a><a href="governance.html">Как считаются голоса →</a></aside></div>'''
body+=f'''<section class="section" id="status"><div class="section-intro"><h2>Где мы сейчас</h2><p>{RELEASE_GOAL} {PROGRESS_LINK}</p></div><div class="experiment-rows"><a href="history.html#HX-0195"><strong>Реестр на живой цепочке</strong><span>REG-001 · Sepolia: 30 шагов, 47 транзакций; изменение действует через 14–19 минут</span><span class="badge pass">Выполнено</span></a><a href="history.html#HX-0208"><strong>Пакеты по реестру</strong><span>NET-001-F · на тестовом состоянии реестра: 14 из 14 проверок, 8 ноября 2026; на живом состоянии (NET-001-L) — впереди</span><span class="badge warn">Тестовое состояние: PASS</span></a><a href="architecture.html#names"><strong>Имена из реестра</strong><span>NAME-001 · резолвер IRS отвечает на запросы имён по записям реестра</span><span class="badge">Тестовый реестр</span></a><a href="architecture.html#route-choice"><strong>Выбор маршрута</strong><span>{ROUTE_RESULT}</span><span class="badge">Тестовый реестр</span></a></div></section>'''
body+='''<section class="section"><div class="section-intro"><h2>Агенты и модели — одно из применений</h2><p>Прежние опыты проверяли, как языковые модели обмениваются задачами через собственный формат пакетов. Это сценарий применения сети, а не определение IPvX; журналы и выводы этих опытов сохранены.</p></div><div class="experiment-rows"><a href="experiments.html#native"><strong>Пять машин, два маршрута</strong><span>Нативный обмен и перестроение пути</span><span class="badge pass">Измерено</span></a><a href="experiments.html#documents"><strong>384 задачи с документами</strong><span>16 процессов на одной машине; без LLM</span><span class="badge pass">Измерено</span></a><a href="experiments.html#llm"><strong>Две модели, общая задача</strong><span>IPvX, прямой IP и IP через посредника</span><span class="badge pass" id="llm-home-status">Измерено</span></a><a href="experiments.html#scale"><strong>До 256 маршрутизаторов</strong><span>Расчёт с ещё не реализованными допущениями</span><span class="badge">Моделирование</span></a></div></section>'''
body+=f'''<section class="section"><div class="section-intro"><h2>Протокол пишется вместе</h2><p>RFC — рабочие документы проекта. Их номера не означают публикацию в IETF или принятие стандарта.</p></div>{rfc_rows()}</section>'''
(ROOT/'index.html').write_text(layout('index.html','IPvX: адреса, имена и маршруты вместо IP и DNS',body))
(ROOT/'bcp.html').write_text(layout('bcp.html','BCP 0.2',bcp_header()+render_bcp(ROOT)+'<section class="section"><h2>Вопросы и идеи по BCP</h2><p>Обсуждение BCP идёт на форуме участников; предложения изменить документ — через RFC и GitHub.</p><a class="button secondary" href="forum.html?c=bcp">Открыть раздел BCP на форуме</a></section>'))
arch=heading('Как устроен IPvX','Четыре части: реестр, пакетный слой, имена и выбор маршрута. Ниже — что из них уже реализовано и проверено, а затем исторический прототип, на котором измерялась доставка без IP.')
arch+='''<section class="section" id="process" aria-labelledby="process-title">
<div class="section-intro">
<h2 id="process-title">Как идёт пакет</h2>
<p>В опыте с Chrome браузер обращался по HTTP к адаптеру на том же компьютере. Адаптер проверял имя по тестовому реестру. Для LOPUX предложена интеграция IPvX прямо в браузер.</p>
</div>
<div class="process-feature">
<figure>
<video controls playsinline preload="none" poster="assets/process/poster.png" src="assets/process/stack.mp4" aria-labelledby="process-stack" aria-describedby="process-stack-note"></video>
<figcaption>
<h3 id="process-stack">От имени до квитанции · 06:37</h3>
<p id="process-stack-note">27 глав о работе IPvX. Пояснения на русском языке в кадре, без звука.</p>
<p class="pillar-links"><a href="assets/process/stack.mp4" hreflang="ru">Видео (MP4)</a><a href="assets/process/stack-ru.txt" hreflang="ru">Расшифровка (TXT)</a><a href="assets/process/poster.png">Обложка (PNG)</a></p>
</figcaption>
</figure>
<ol class="process-steps">
<li>По имени получателя отправитель находит запись узла и проверяет её по доверенному снимку реестра.</li>
<li>В адресе IPX:NFT:SC поле IPX указывает владельца, NFT обозначает узел в этом реестре, SC указывает правило соединения.</li>
<li>Отправитель проверяет согласие обеих сторон и разрешения на каждом переходе. Из доступных путей он выбирает один.</li>
<li>Отправитель шифрует данные для получателя и подписывает пакет. Каждый маршрутизатор проверяет подписи и права, затем передаёт пакет следующему соседу в новом кадре Ethernet.</li>
<li>Получатель расшифровывает данные. Для квитанции он отдельно проверяет обратный путь. Квитанция о приёме и сообщение о завершении работы имеют разный смысл.</li>
</ol>
</div>
<div class="process-media">
<figure>
<img src="assets/process/address.png" loading="lazy" decoding="async" alt="Адрес IPX:NFT:SC связывает владельца, узел и правило соединения. Пакет адресован получателю, кадр Ethernet передаётся ближайшему соседу.">
<figcaption><h3>Адрес и пакет</h3>
<p class="pillar-links"><a href="assets/process/address.png">Схема в полном размере (PNG)</a><a href="packet-replay.html">Записанные кадры отдельного опыта →</a></p></figcaption>
</figure>
<figure>
<video controls playsinline preload="none" poster="assets/process/route.png" src="assets/process/route.mp4" aria-labelledby="process-route" aria-describedby="process-route-note"></video>
<figcaption>
<h3 id="process-route">Смена маршрута · 00:32</h3>
<p id="process-route-note">Модель показывает переход на запасной путь при отказе маршрутизатора. Скорости сетей в ней не сравниваются.</p>
<p class="pillar-links"><a href="assets/process/route.mp4">Видео (MP4)</a><a href="assets/process/route.png">Обложка (PNG)</a><a href="assets/process/routes.html" hreflang="ru">Интерактивная модель сети из 42 узлов на русском языке →</a></p>
</figcaption>
</figure>
</div>
</section>'''
arch+='''<section class="prose" id="registry"><h2>Реестр: адрес из блокчейна</h2><p>В исходных статьях адрес IPvX записан тремя частями: сторона подключения, сущность (NFT) и правило соединения (смарт-контракт). Его не выдаёт цепочка ICANN → RIR → провайдер: владение и правила записаны в реестре, который может проверить любой.</p><p>В BCP 0.2 это три контракта. NodeRegistry связывает NFT узла с владельцем и ключами. TransitPolicy и ConnectionPolicy задают, через кого можно пройти и с кем можно соединиться; правило действует, только когда согласны обе стороны. Пакет BCP несёт владельца, NFT и правило соединения получателя.</p><p>Опыт REG-001 проверил эти контракты на тестовой цепочке Sepolia: чужой владелец не может изменить узел, а изменение становится действующим для узлов через 14–19 минут — после финализации блока. <a href="history.html#HX-0195">Итоги REG-001 →</a></p></section>'''
arch+=render_bcp(ROOT,compact=True)
arch+=f'''<section class="prose" id="names"><h2>Имена: резолвер IRS</h2><p>Во второй исходной статье имена берутся из реестра, а не из иерархии DNS. Резолвер IRS отвечает на обычные запросы имён, но данные берёт из блокчейна. Имена плоские и не зависят от корневой зоны ICANN; в статье показана рабочая зона <code>iedn.ipvx</code>.</p><p>{NAME_RESULT} {PROGRESS_LINK}</p></section>'''
arch+=f'''<section class="prose" id="route-choice"><h2>Выбор маршрута</h2><p>{ROUTE_RULE}</p><p>{ROUTE_RESULT} {PROGRESS_LINK}</p></section>'''
arch+=article('Где остаётся IP','''<p>IPvX заменяет IP-адресацию и DNS, а не надстраивается над ними. На переходном этапе пакеты IPvX можно перевозить через существующий IP; тогда IP — только носитель, а не часть адреса.</p><p>Сейчас IP остаётся там, где без него пока не обойтись: этот сайт, управление машинами стенда, установка моделей и чтение реестра с узла Ethereum. В опытах с доставкой кадры между узлами идут без IP. Если соединить площадки IP-туннелем, это будет переходный режим, и он не докажет отказ от IP в нижележащей сети.</p>''')
arch+=render_research_architecture(ROOT)
arch+='<section class="section" id="prototype-trace">'+trace()+'</section>'
arch+=article('Уровни исторического прототипа','''<ol class="stages"><li><h3>Идентичность</h3><p>Узел сам создаёт ключи. Его ID вычисляется из открытого ключа и сохраняется при смене сетевого положения. Доверие и допуск задаются отдельно.</p></li><li><h3>Задача</h3><p>Агенты обмениваются структурированными заданиями, доказательствами и результатами. Для этого им не нужны страницы сайтов. Совместимость форматов задач всё равно необходима.</p></li><li><h3>Маршрутизация</h3><p>Узел получает подписанные объявления соседей и выбирает следующий переход из локальной таблицы. Центральный наблюдатель не передаёт задания и не назначает маршруты.</p></li><li><h3>Доставка</h3><p>В нативном опыте пакет превращается в кадры Ethernet с EtherType 0x88B5. MAC обозначает соседа на локальном канале; ID обозначает конечного агента.</p></li></ol>''')
arch+=article('От прототипа к BCP','''<p>В историческом прототипе ID создаётся из ключа. В BCP NodeRegistry связывает NFT-идентификатор с владельцем и ключами, а TransitPolicy и ConnectionPolicy задают разрешённые пути. Это разные модели допуска; их результаты не подменяют друг друга. Имён в BCP 0.2 пока нет: их место займёт резолвер IRS.</p><p><a href="rfc-0002.html">Открыть черновик маршрутизации →</a></p>''')
arch+=article('Узел без TCP/IP: проверенный опыт','<p>В завершённом опыте локальные модели работали в целых гостевых ОС без INET и IPv6 на разных физических хостах. Внутри гостей наблюдались кадры Ethernet, а управление внешними машинами сохраняло IP. Фактическая подложка между гипервизорами отдельно не подтверждена их конфигурацией.</p><p>Физический сервер без IP на bare metal и глобальная сеть остаются отдельными непроверенными задачами. <a href="packet-replay.html#observatory">Раскрыть задачу и процессы →</a> · <a href="rfc-0006.html">Схема устройства и проект RFC-0006 →</a></p>')
(ROOT/'community.html').write_text(layout('community.html','Обсуждения и участие',render_collaboration(ROOT)+render_research_links(ROOT,view='compact')))
forum=heading('Форум участников','Вопросы, идеи и разбор работы над IPvX. Читать может любой; писать можно после входа через Relcom ID. Новое сообщение участника публикуется после проверки.')
forum+='<section class="section forum" data-forum><p class="forum-status" role="status" aria-live="polite"></p><div class="forum-view"><noscript><p>Для форума нужен JavaScript. Читать RFC и историю проекта можно без него: <a href="rfcs.html">RFC</a>, <a href="history.html">история</a>.</p></noscript></div><p class="small">Форум служит для обсуждения. Изменение RFC идёт через <a href="rfc-0007.html">предложение к RFC</a> или PR в GitHub, а не через голосование на форуме.</p></section>'
(ROOT/'forum.html').write_text(layout('forum.html','Форум',forum))
architecture=layout('architecture.html','Устройство сети',arch)
(ROOT/'architecture.html').write_text(architecture.replace('</head>','<link rel="stylesheet" href="assets/process.css"></head>'))
exp=heading('Эксперименты и результаты','Показываем, что именно запускали, что измерили и какой вывод эти данные допускают.')
exp=exp.removesuffix('</div>')+research_jump()+'</div>'
exp+=f'''<section class="prose" id="ipvx-1"><div class="gate-head"><h2>На пути к IPvX 1.0</h2><span class="badge warn"><code>NET-001-L · NOT_RUN</code></span></div>
<p>{LAB_STATUS}</p><p>{ROUTE_RESULT}</p><a class="button" href="history.html#entries">Читать историю →</a></section>'''
exp+='''<section class="prose" id="refresh-windows" aria-labelledby="rw-title">
<div class="gate-head"><h2 id="rw-title">Когда Helios готов читать реестр</h2><span class="badge">Только чтение · 20.12.2026</span></div>
<p>Мы опросили Helios 244 раза и получили 20 ответов «готов». Эти ответы образовали четыре окна. В каждом мы проверили код и связи трёх контрактов Sepolia. Транзакций и передачи пакетов IPvX в этой серии не было.</p>
<figure>
<figcaption>Время первого ответа «готов» в каждом окне указано в минутах и секундах от начала опыта. Промежутки измерены от последнего такого ответа до первого в следующем окне.</figcaption>
<ol class="rw-line" role="list">
<li class="rw-open"><span><strong>Окно 1</strong> <time datetime="PT45.001S">00:45</time></span></li>
<li class="rw-gap"><span>360,011 с</span></li>
<li class="rw-open"><span><strong>Окно 2</strong> <time datetime="PT420.012S">07:00</time></span></li>
<li class="rw-gap"><span>360,010 с</span></li>
<li class="rw-open"><span><strong>Окно 3</strong> <time datetime="PT805.023S">13:25</time></span></li>
<li class="rw-gap"><span>370,015 с</span></li>
<li class="rw-open"><span><strong>Окно 4</strong> <time datetime="PT1200.039S">20:00</time></span></li>
</ol>
<p class="rw-key">Штриховка показывает часть каждого промежутка сверх 300 секунд.</p>
</figure>
<div class="rw-rules">
<div><h3>0.1 · Фиксированный интервал</h3>
<p>Полное чтение должно проходить хотя бы раз в 300 секунд. Все три промежутка между готовыми ответами превысили этот предел.</p></div>
<div><h3>0.2 · Предложение</h3>
<p>Проверять готовность каждые 5 секунд. Читать реестр при каждом переходе в состояние готовности и затем каждые 300 секунд, пока Helios готов. Опрос не продлевает срок действия снимка.</p></div>
</div>
<a href="history.html#HX-0330">Запись опыта в журнале <span aria-hidden="true">→</span></a>
<h3>Проверка в модели</h3>
<p>Отдельно мы повторили расписание на трёх модельных узлах. С действующими разрешениями прошли семь передач с квитанциями. При двух отзывах разрешений и смене ключа маршрутизатор трижды остановил передачу.</p>
<a href="history.html#HX-0335">Как проверяли отказы <span aria-hidden="true">→</span></a>
</section>'''
exp+='''<section class="prose" id="registry-stages" aria-labelledby="rs-title">
<div class="gate-head"><h2 id="rs-title">Как отзыв разрешения меняет доставку</h2><span class="badge">Локальная проверка · EVM</span></div>
<p>В модели каждый узел сверяет новую версию реестра. Затем R проверяет пакет, подготовленный до изменения. После отказа в отчёт записывается решение R, а в журнал — хеш отчёта.</p>
<ol class="rs-path" role="list">
<li><code>A · 4</code><span>Отправитель</span></li>
<li><code>R · 5</code><span>Маршрутизатор</span></li>
<li><code>B · 6</code><span>Получатель</span></li>
</ol>
<ol class="rs-steps" role="list">
<li><code>setup</code><strong>Оба направления открыты</strong><span>B расшифровал подписанный пакет от A. Обратная квитанция дошла до A через R.</span></li>
<li><code>N07b</code><strong>Отозвано разрешение B → A</strong><span>R отклонил свежую квитанцию от B. Данные в прямом направлении ещё доходили до B.</span></li>
<li><code>N07a</code><strong>Закрыт переход R → B</strong><span>R отклонил следующий пакет данных в том же сеансе. Срок действия пакета ещё не истёк.</span></li>
<li><code>N06</code><strong>У A новые ключи</strong><span>До смены ключей R отклонял DATA из-за закрытого пути. После смены тот же подписанный пакет в новом кадре отклонён из-за старого ключа. R отклонил и старое HELLO. Новое HELLO лишь начинает проверку соседа.</span></li>
</ol>
<div class="rs-clock">
<div><strong>Первое чтение R</strong><span>Начинается отсчёт</span></div>
<div><strong>Отказ через 20 000 мс</strong><span>В срок</span></div>
<div><strong>Отказ через 20 001 мс</strong><span>Опыт остановлен</span></div>
</div>
<p class="rs-note">В обоих вариантах N07b отсчёт начинается, когда R впервые прочитал обновлённый снимок. Задержки заданы в модели. Время от отправки транзакции измеряется отдельно.</p>
<p>В локальном опыте два тестовых ключа подписали все 24 операции. Для каждой операции проверили подпись и квитанцию. После каждого из четырёх обновлений реестра три узла прочитали новое состояние.</p>
<h3>Что измеряется между отправкой и отказом</h3>
<p>Отправка → подтверждение хеша → квитанция → проверенный заголовок → публикация → чтение R → отказ</p>
<p>В локальном опыте получатель подтвердил хеш переданных байтов. В N07b от передачи до отказа прошло 422,180 с на часах модели, из них 20 с после первого чтения R.</p>
<p>В локальном повторе 24 вызовов участники оплатили 7 092 411 единиц газа. В заголовке блока указано 4 993 920. Разности между соседними квитанциями совпали со списаниями у плательщиков.</p>
<p>Сборщик воспроизвёл корни транзакций и квитанций эталонного блока Ethereum. В локальном прогоне IPvX проверяющий принял собранные доказательства для 24 операций на четырёх этапах.</p>
<p>На выделенной ВМ Helios вернул блок Sepolia 12 376 123. По 233 транзакциям и 233 квитанциям восстановлены оба корня. Чтение и сверка заняли 3,986 с после готовности клиента.</p>
<p><a href="history.html#HX-0365">Результат чтения на выделенной ВМ</a></p>
<p><a href="history.html#HX-0364">Как проверить квитанцию по данным блока</a></p>
<p><a href="history.html#HX-0363">Как посчитали расходы на 24 операции</a></p>
<p><a href="history.html#HX-0362">Как записаны семь отметок времени</a></p>
<p><a href="history.html#HX-0361">От подписанной операции до решения R</a></p>
<p><a href="history.html#HX-0356">Как проверили срок отказа <span aria-hidden="true">→</span></a></p>
<a href="history.html#HX-0336">Как проверяли состояния реестра <span aria-hidden="true">→</span></a>
<p><a href="history.html#HX-0337">Как проверяли передачу пакетов <span aria-hidden="true">→</span></a></p>
<p><a href="https://github.com/relcom-technologies/ipvx-research/blob/main/experiments/bcp02-net-001-l/selection-vectors.json">Четыре образца для разработчиков</a></p>
</section>'''
exp+='''<section class="prose" id="reader-exercise" aria-labelledby="reader-title">
<h2 id="reader-title">Проверить свой читатель состояния</h2>
<p>В этом опыте маршрутизатор читает локальный снимок реестра и решает, разрешён ли путь A → R → B и обратный путь. Для своей реализации можно выбрать любой язык. Достаточно описания и файла с входными данными.</p>
<ul>
<li><a href="data/reader-exercise/implementer-v1.zip" download>Комплект разработчика (ZIP, 42 КиБ)</a></li>
<li><a href="data/reader-exercise/publication-exercise.md">Описание формата (английский)</a></li>
<li><a href="data/reader-exercise/publication-input.txt.gz" download>Скачать входные данные (gzip)</a></li>
</ul>
<p>Распакуйте файл и передайте его байты читателю через стандартный ввод. Сохраните первый вывод и версию своего кода. Затем сравните все 562 строки, включая последний перевод строки.</p>
<ul>
<li><a href="data/reader-exercise/reviewer-v1.zip" download>Комплект проверяющего (ZIP, 15 КиБ)</a></li>
<li><a href="data/reader-exercise/publication-expected.txt">Эталонные ответы</a></li>
<li><a href="data/reader-exercise/publication-result.json">Указатель сценариев и контрольные суммы</a></li>
</ul>
<p>На этих данных реализации проекта на Go и Python дали одинаковые ответы. Испытание реализации внешнего производителя остаётся открытым.</p>
</section>'''
exp+='''<section class="prose" id="inclusion-path" aria-labelledby="ip-title">
<div class="gate-head"><h2 id="ip-title">Как проверить операцию в более раннем блоке</h2><span class="badge">Модель · без сети</span></div>
<p>Узел должен получить контрольную точку отдельно от доказательства. В этом примере точку 130 задаёт модель. По хешам предыдущих блоков идём от неё назад к операции в блоке 122.</p>
<figure>
<div class="ip-chains">
<div class="ip-row ip-ok"><strong>Дошли до 122</strong>
<ol aria-hidden="true"><li><code>130</code></li><li><code>129</code></li><li><code>128</code></li><li><code>127</code></li><li><code>126</code></li><li><code>125</code></li><li><code>124</code></li><li><code>123</code></li><li><code>122</code></li></ol>
</div>
<div class="ip-row ip-stop"><strong>Сбой на 126</strong>
<ol aria-hidden="true"><li><code>130</code></li><li><code>129</code></li><li><code>128</code></li><li><code>127</code></li><li><code>126</code></li><li><code>125</code></li><li><code>124</code></li><li><code>123</code></li><li><code>122</code></li></ol>
</div>
</div>
<figcaption>
<p>В первой цепочке все восемь ссылок верны. В блоке 122 мы проверили операцию и квитанцию.</p>
<p>Во второй раз мы изменили только заголовок блока 126. Его хеш перестал совпадать с записью в блоке 127. Проверка остановилась, хотя блоки 130 и 122 остались прежними.</p>
</figcaption>
</figure>
<a href="history.html#HX-0338">Как проверяли связь между блоками <span aria-hidden="true">→</span></a>
<p><a href="history.html#HX-0339">Что меняется при переходе от 512 к 513 ссылкам <span aria-hidden="true">→</span></a></p>
</section>'''
exp+=render_bcp(ROOT,compact=True)
exp+=article('Живой стенд: lab.ipvx.org','<p>Отдельный живой стенд использует пять ВМ на трёх физических хостах, синтетических агентов без LLM и административный IP. Это другая конфигурация, чем записанный strict-LLM-опыт с тремя гостями без INET/IPv6. Ни тот, ни другой не реализуют блокчейн-реестр BCP; конфигурация подложки между гипервизорами отдельно не подтверждена. На <a href="https://lab.ipvx.org/?lang=ru#mesh">lab.ipvx.org</a> видны текущие маршруты, хронология отказа посредника и подписанные доказательства каждого перехода. Страница только для просмотра: внутренние адреса и расшифрованные результаты скрыты, отключать узлы может только оператор стенда.</p>')
exp+=article('Завершённый опыт: модели в гостевых ОС без TCP/IP','<p>A, B и R работали внутри трёх гостевых ОС на разных физических хостах. Две локальные модели выполнили четыре совместные задачи через IPvX и через IP-контроль. Внешнее управление сохраняло IP.</p><p><a class="button" href="packet-replay.html#observatory">Исследовать задачи и узлы</a> · <a href="data/strict-agent-manifest.json">Манифест записи</a> · <a href="data/strict-readiness-2026-10-27.json">Предшествующая проверка готовности</a></p>')
exp+=article('Ранее: обмен по кадрам на одном CI-хосте','<p>В отдельном предыдущем опыте три гостевые ОС без INET/IPv6 выполняли задачи SHA-256 на одном CI-хосте. Сохранены 90 кадров успешного опыта и 10 кадров опыта с остановленным посредником. Этот опыт не использовал LLM.</p><p><a class="button" href="packet-replay.html#replay-heading">Открыть проигрыватель</a> <a href="downloads.html">Скачать материалы</a></p>')
exp+='''<section class="section" id="llm"><div class="section-intro"><h2>Две локальные модели</h2><p>Qwen3-0.6B Q8_0 на разных машинах. A пишет черновик, B проверяет его по дополнительным фактам, A делает итоговый вывод. Три варианта доставки, одинаковые вопросы и параметры моделей.</p></div><div id="llm-report" class="result-panel"><p>Запуск сравнения продолжается. Числа будут опубликованы после завершения и проверки журналов.</p></div><div id="llm-transcript"></div><p><a href="data/llm-protocol.txt">Предварительно зафиксированный протокол</a> · <a href="rfc-0004.html">Методика оценки</a></p></section>'''
exp+='''<section class="section" id="native"><h2>Пять машин и отказ посредника</h2><div class="facts"><div><strong>A → R1 → B</strong><span>Основной путь</span></div><div><strong>A → R2 → R3 → B</strong><span>Запасной путь</span></div></div><p class="measure">Задания и управление маршрутами — кадры 0x88B5. Прямой обмен A–B запрещён в стенде. Маршрут меняется после закрытия сокета R1; это не отключение питания ВМ.</p><p>Проверены подписанные переходы, сохранение ID, запрет прямого пути и автоматическое возвращение R1. Один оператор, один дата-центр, фиксированный состав участников. Контроль машин остаётся на IP.</p></section>'''
exp+='''<section class="section" id="documents"><h2>Документы через нативную сеть</h2><div class="facts"><div><strong>384 / 384</strong><span>Задачи дали ожидаемый результат</span></div><div><strong>16 процессов</strong><span>Одна физическая машина</span></div><div><strong>1 321 мс</strong><span>p95 времени задачи</span></div></div><p class="measure">Индексация текстов IPvX, точный поиск и SHA-256. По 128 задач каждого вида. 80 повторных попыток, 23 намеренных повтора запросов, 384 уникальных выполнения.</p><p>Сокет одного узла был закрыт на 10 044 мс. После обнаружения отказа 93 корректные доставки прошли во время отключения; семь затронутых путей перестроились. Это программные процессы с собственными ключами, а не языковые модели.</p><p><a href="data/native-summary.json">Скачать сводку с происхождением данных →</a></p></section>'''
exp+='''<section class="section" id="scale"><h2>Расчёт больших сетей</h2><p class="lead">16, 64 и 256 маршрутизаторов; до 2 048 логических агентов.</p><p class="measure">Это дискретная модель очередей, потерь и отказов. Компактные объявления и увеличенный бюджет переходов предполагаются в модели, но ещё не реализованы в текущем протоколе.</p><p>36 прогонов по 12 000 предлагаемых задач. Для 256 маршрутизаторов: около 99,8% доставки в штатном сценарии и около 79% при перегрузке в заданных условиях. Параметры не откалиброваны по Интернету и не являются сравнением с IP.</p><p>Следующий этап — реализовать контроль перегрузки и измерить состояние маршрутов до увеличения сети. <a href="data/scale-summary.json">Параметры модели →</a></p></section>'''
summary=json.loads((ROOT/'data/llm-summary.json').read_text())
if summary.get('status')=='measured':
 rows=''.join('<tr><th scope="row">'+html.escape(m['label'])+'</th><td>'+str(m['echo_p50_ms'])+' / '+str(m['echo_p95_ms'])+' мс</td><td>4 / 4</td><td>2 / 4</td><td>'+str(round(m['inference_p50_ms']/1000,1))+' с</td></tr>' for m in summary['modes'])
 static='<p>'+html.escape(summary['conclusion'])+'</p><p class="scroll-hint">Таблица прокручивается по горизонтали: справа оценка ответа и время модели.</p><div class="scroll-table" tabindex="0" role="region" aria-label="Результаты сравнения, прокрутка по горизонтали"><table><caption>4 вопроса и 40 эхо-запросов на каждый вариант</caption><thead><tr><th>Доставка</th><th>Эхо p50 / p95</th><th>Задачи</th><th>Совпадение рубрики</th><th>LLM, медиана вызова</th></tr></thead><tbody>'+rows+'</tbody></table></div><p class="small">'+html.escape(summary['limitations'])+'</p><a href="data/llm-summary.json">Скачать данные сравнения</a>'
 exp=exp.replace('<p>Запуск сравнения продолжается. Числа будут опубликованы после завершения и проверки журналов.</p>',static)
 transcript=''
 for c in summary['examples']:
  transcript+='<details><summary>'+html.escape(c['label'])+'</summary>'+''.join('<h3>'+html.escape(x['label'])+'</h3><p>'+html.escape(x['output'])+'</p>' for x in c['stages'])+'<p class="small">'+html.escape(c['path'])+'</p></details>'
 exp=exp.replace('<div id="llm-transcript"></div>','<figure class="measurement"><picture><source media="(max-width: 850px)" srcset="assets/llm-comparison-mobile.svg"><img src="assets/llm-comparison.svg" width="1000" height="470" alt="Медианы сетевого обмена: IPvX 31,45 мс, прямой IP 20,949 мс, IP через R1 34,077 мс; один вызов модели около 10 секунд"></picture><figcaption>Измерения на двух ВМ с моделями и одном посреднике; небольшая выборка, без WAN.</figcaption></figure><div id="llm-transcript">'+transcript+'</div>')
 hyp=''.join('<details id="'+x['id'].lower()+'"><summary>'+html.escape(x['id']+' · '+x['hypothesis']+' · '+{'pass':'Проверено','pass_limited':'Проверено в границах опыта','not_established':'Не доказано','not_observed':'Не наблюдалось','fail':'Не прошло','not_tested':'Не проверено'}[x['status']])+'</summary><p>'+html.escape(x['evidence'])+'</p>'+discuss(x['id'].lower(),'Обсудить гипотезу')+'</details>' for x in summary['hypotheses'])
 exp=exp.replace('<section class="section" id="native">','<section class="section hypotheses"><h2>Что показала проверка гипотез</h2>'+hyp+'</section><section class="section" id="native">')
for ref in ('llm','native','documents','scale'):
 start=exp.index(f'<section class="section" id="{ref}">');end=exp.index('</h2>',start)+5
 exp=exp[:end]+discuss('experiments.'+ref,'Обсудить опыт на форуме')+exp[end:]
exp+=render_research_links(ROOT)
experiments=layout('experiments.html','Эксперименты',exp)
(ROOT/'experiments.html').write_text(experiments.replace('</head>','<link rel="stylesheet" href="assets/refresh.css"><link rel="stylesheet" href="assets/registry-stages.css"><link rel="stylesheet" href="assets/inclusion-path.css"></head>'))
draft=render_program()+'''<section class="prose" id="early-draft">
<h2>Ранняя версия архитектурного черновика</h2><p lang="en">IPvX Architecture and Interoperability Experiment</p><p><code>draft-ipvx-architecture-00</code></p>
<p class="gate-foot"><a class="button" hreflang="en" href="rfc/draft-ipvx-architecture-00.txt">Читать Internet-Draft (TXT)</a>
<a hreflang="en" href="rfc/draft-ipvx-architecture-00.xml" download>Скачать XML</a></p></section>'''
(ROOT/'rfcs.html').write_text(layout('rfcs.html','Проекты RFC',heading('Совместная разработка RFC','Обсуждаем устройство протокола через конкретные предложения, проверяемые критерии и открытые решения.')+draft+'<section class="section"><h2>Локальные предложения проекта</h2>'+rfc_rows()+'</section>'+article('Как меняется документ',f'<p>Черновик → предложение изменения → обсуждение → голосование → проверка реализации → принятая версия. Все опубликованные документы — черновики. Нет ни одного принятого стандарта.</p><a class="button" href="{REPO}/issues/new?template=proposal.yml">Предложить RFC или изменение</a>')+article('RFC проекта и RFC IETF','<p>Локальная нумерация помогает обсуждать тексты и их версии. Она не означает присвоения номера RFC Editor, одобрения IETF или совместимости с промышленными протоколами.</p>'),stylesheet='assets/process.css',agent_label='Каталог агентов'))
pub=heading('Публикации и материалы','Исходные идеи, текущие протоколы и воспроизводимые результаты — с прямыми ссылками на источники.')
pub+=f'''<a class="publication" href="https://archive.org/details/ipv-x-ecosystem_202405/IPvX_Ecosystem.pdf"><h2>IPvX Ecosystem</h2><p>Исходная концепция экосистемы IPvX. Публикация на Internet Archive.</p><span>Открыть документ ↗</span></a><a class="publication" href="https://archive.org/details/rapid-distributed-ipv-x-resolver/Rapid+distributed+IPvX+resolver"><h2>Rapid distributed IPvX resolver</h2><p>Распределённое разрешение идентификаторов. Исходный исследовательский материал.</p><span>Открыть материал ↗</span></a><a class="publication" href="https://github.com/relcom-technologies/IPvX_resolver"><h2>IPvX resolver</h2><p>Существующая реализация резолвера. Это отдельная работа; она не равна новой нативной сети или готовому глобальному протоколу.</p><span>Репозиторий ↗</span></a><a class="publication" href="{REPO}/tree/main/rfc"><h2>Рабочие документы исследований</h2><p>Проекты RFC, история изменений и обсуждения.</p><span>Исходные тексты ↗</span></a>'''
(ROOT/'publications.html').write_text(layout('publications.html','Публикации',pub))
join=heading('Присоединиться к исследованию','Предложите задачу, модель или изменение протокола. Обсудим результат, условия воспроизведения и необходимый допуск.')
join+=collaboration_link()
join+=f'''<div class="join-grid"><section><h2>Подготовить предложение</h2><p>Форма составит публичную заявку в GitHub. Ничего не отправится до вашего действия в GitHub. Не указывайте закрытые данные и секреты.</p><form id="join-form"><label for="kind">Что вы предлагаете</label><select id="kind" name="kind"><option>Свою модель</option><option>Вычислительные ресурсы</option><option>Эксперимент</option><option>Проект RFC</option><option>Изменение состава</option></select><label for="proposal-title">Короткое название</label><input id="proposal-title" name="title" required maxlength="120" placeholder="Например: повторить опыт с локальной моделью"><label for="proposal-body">Цель и способ проверки</label><textarea id="proposal-body" name="body" rows="6" required maxlength="4000" placeholder="Версия модели, лицензия, необходимые ресурсы, задача и ожидаемые измерения"></textarea><button class="button" type="submit">Открыть заявку в GitHub</button><p id="join-feedback" role="status"></p></form><noscript><a href="{REPO}/issues/new?template=proposal.yml">Создать предложение в GitHub</a></noscript></section><aside><h2>Что произойдёт дальше</h2><ol class="join-steps"><li>Публичное обсуждение и уточнение воспроизводимости.</li><li>Голосование действующего состава: больше половины всех допущенных участников.</li><li>Проверка лицензии, ресурсов и изоляции модели.</li><li>Отдельный согласованный запуск и публикация результата.</li></ol><p>Поддержка произвольных внешних endpoint и автоматическая выдача сетевого доступа пока не реализованы. Свою модель можно предложить как локальные веса, адаптер или воспроизводимый пакет.</p><a href="governance.html">Правила допуска и начальный состав →</a></aside></div>'''
join+=render_research_contributions()
(ROOT/'participate.html').write_text(layout('participate.html','Участвовать',join))
(ROOT/'agents.html').write_text(layout('agents.html','Для ИИ-агентов',render_agent_directory()))
gov=heading('Как принимаются решения','Одобрение большинства обязательно для допуска вклада. Автоматическое подключение неизвестной модели к машинам стенда не выполняется.')
gov+=article('Текущий состав','<p><strong>1 участник с правом голоса: ashkitt, владелец проекта.</strong> Порог сейчас — один голос. Это начальная фаза, а не подтверждение независимого сообщества. Изменение состава тоже проходит предложение и большинство.</p><p><a href="governance.json">Машиночитаемый состав и параметры →</a></p>')
gov+=article('Голосование',f'<p>Участник с правом голоса оставляет в предложении комментарий <code>/vote yes</code>, <code>/vote no</code> или <code>/vote abstain</code>. Учитывается последний допустимый голос каждого человека. Боты и модели голосов не получают.</p><p>Предлагаемая начальная процедура: 72 часа, без досрочного принятия; нужно больше половины всего состава на момент открытия предложения. Эти детали вынесены на обсуждение в RFC-0003. Историю голосов можно проверить в GitHub.</p><p>Сейчас CI запускается только на PR и проверяет правила подсчёта на тестовых данных. Автоматическая разметка реальных голосований не включена. Метка сама по себе не подтверждает решение, не объединяет код и не выдаёт ключи; нужны проверяемые голоса, состав и отдельное действие владельца.</p><a href="{REPO}/issues?q=is%3Aissue+label%3Aproposal">Обсуждения и голоса ↗</a>')
gov+=article('Границы первой версии','<p>Апелляции, конфликт интересов, неактивные участники, финансирование и независимые площадки требуют дальнейшего решения. Правила нельзя считать утверждёнными сообществом, которого ещё нет. Все RFC пока имеют статус черновика.</p><a href="rfc-0003.html">Полный проект порядка участия →</a>')
(ROOT/'governance.html').write_text(layout('governance.html','Правила участия',gov))
rep=heading('Проверить и повторить','Фиксируем версии, условия и ограничения до вывода. Сохраняем неудачные попытки вместе с успешными.')
rep+=render_bcp(ROOT,compact=True)
rep+=article('Пакет эксперимента','<p><a href="data/llm-protocol.txt">Протокол сравнения LLM</a>, <a href="data/native-summary.json">сводка нативного опыта</a>, <a href="data/scale-summary.json">параметры расчёта</a> и <a href="data/provenance.json">происхождение данных</a> доступны без входа.</p><p>Публичный архив раннего нативного прототипа содержит исходники и четыре PCAP: три гостя на одном CI-хосте, SHA-256 без LLM. Полная платформа Lab и исходные захваты физического strict-LLM-опыта остаются в закрытом репозитории. Его очищенная публичная проекция не позволяет заново проверить исходные байты. Доступ можно предложить обсудить через публичную заявку; он не предоставляется автоматически.</p>')
rep+=article('Требования к собственному прогону','<ol><li>Закрепить версию кода, веса модели и зависимости по хешам.</li><li>Использовать отдельные Linux-машины или явно указать, что узлы являются пространствами имён на одном хосте.</li><li>Разделить управление по IP и выбранный канал задания; не скрывать IP-подложку между площадками.</li><li>Публиковать свежие вызовы моделей, ошибки, повторы, путь и проверку результата.</li><li>Повторить через обычный IP при тех же параметрах, показав число переходов и порядок испытаний.</li></ol>')
rep+=article('Открытые материалы','<p><a href="downloads.html">Скачать код, инструкции, захваты и историю →</a></p><p><a href="packet-replay.html">Пошагово посмотреть все кадры строгого опыта →</a></p>')
(ROOT/'reproduce.html').write_text(layout('reproduce.html','Воспроизвести',rep))
# Minimal safe Markdown renderer for owned RFC sources; raw HTML is always escaped.
def markdown(s,subject=None):
 out=[];paragraph=[];list_kind=None;section=0
 def inline(text):
  escaped=html.escape(text)
  escaped=re.sub(r'\[([^\]]+)\]\((https://[^\s)]+)\)',r'<a href="\2">\1</a>',escaped)
  escaped=re.sub(r'`([^`]+)`',r'<code>\1</code>',escaped)
  return re.sub(r'\*\*([^*]+)\*\*',r'<strong>\1</strong>',escaped)
 def flush():
  if paragraph:out.append('<p>'+inline(' '.join(paragraph))+'</p>');paragraph.clear()
 def close_list():
  nonlocal list_kind
  if list_kind:out.append('</'+list_kind+'>');list_kind=None
 for line in s.splitlines():
  if line.startswith('# '):continue
  if line.startswith('## ') and subject:
   flush();close_list();section+=1
   out.append(f'<div class="section-head"><h2 id="s{section}">'+inline(line[3:])+f'</h2><a class="discuss-link" href="forum.html?s={subject}.s{section}">Обсудить раздел</a></div>')
  elif line.startswith('## '):flush();close_list();out.append('<h2>'+inline(line[3:])+'</h2>')
  elif line.startswith('### '):flush();close_list();out.append('<h3>'+inline(line[4:])+'</h3>')
  elif line.startswith('- ') or re.match(r'^\d+\. ',line):
   flush();kind='ul' if line.startswith('- ') else 'ol'
   if list_kind!=kind:close_list();list_kind=kind;out.append('<'+kind+'>')
   out.append('<li>'+inline(re.sub(r'^(?:- |\d+\. )','',line))+'</li>')
  elif not line.strip():flush();close_list()
  else:close_list();paragraph.append(line)
 flush();close_list();return ''.join(out)
def native_device_diagram():
 return '''<section class="section native-device"><h2>От модели до кабеля</h2><p>Целевая архитектура строгого узла. Схема объясняет проект; отчёт об испытании должен отдельно подтвердить каждый этап.</p><ol class="native-device-mobile"><li><strong>Локальная модель</strong><span>Вычисляет задачу на своей машине.</span></li><li><strong>Unix-сокет</strong><span>Связывает модель и службу внутри одной ОС, без TCP.</span></li><li><strong>IPvX-служба</strong><span>Работает с ID, сообщениями и маршрутами.</span></li><li><strong>AF_PACKET</strong><span>Передаёт кадр при выключенных INET и IPv6 в ядре.</span></li><li><strong>Обычная сетевая карта</strong><span>Выводит кадр в Ethernet-кабель.</span></li><li><strong>Маршрутизатор R</strong><span>Принимает кадр и выбирает следующего соседа.</span></li></ol><p class="small">Сборочная машина, внешний операторский пульт и публичный портал могут использовать IP. В строгом образе управление, загрузка зависимостей и вызов модели не должны скрыто возвращаться к IP.</p></section>'''

def community_discussion(rfc):
 return render_research_links(ROOT,view='rfc',rfc=rfc)+f'''<section class="section community-discussion" data-community-rfc="{rfc}" id="discussion"><h2>Обсуждение RFC</h2><p>Это комментарии к данному документу на ipvx.org. <a href="community.html#external-discussion">Внешние дискуссии и ответы проекта</a> собраны отдельно.</p><p>Опубликованные комментарии доступны всем. Новое сообщение сначала видят его автор и модераторы. Консультативный опрос предложений не принимает RFC и не заменяет голосование по <a href="rfc-0003.html">правилам проекта</a>.</p><p class="community-session-status" role="status" aria-live="polite">Проверяем возможность участия…</p><p class="community-sign-in" hidden><a href="https://ipvx.org/account.html">Войти через Relcom ID</a>, чтобы отправить комментарий или предложение.</p><form class="community-submit" hidden><label for="entry-kind">Тип сообщения</label><select id="entry-kind" name="kind"><option value="comment">Комментарий</option><option value="proposal">Предложение изменения</option></select><label for="entry-title">Заголовок <span class="small">обязателен для предложения</span></label><input id="entry-title" name="title" maxlength="200"><label for="entry-text">Текст</label><textarea id="entry-text" name="text" rows="6" maxlength="8000" required></textarea><p class="small">Не включайте пароли, ключи и закрытые данные. Укажите пункт RFC, причину изменения и способ проверки. Публикация требует модерации.</p><button class="button" type="submit">Отправить на модерацию</button><p class="community-submit-status" role="status" aria-live="polite"></p></form><div class="community-tabs" role="group" aria-label="Тип опубликованных сообщений"><button type="button" data-entry-kind="comment" aria-pressed="true">Комментарии</button><button type="button" data-entry-kind="proposal" aria-pressed="false">Предложения</button></div><div class="community-public" aria-live="polite"><p>Загружаем опубликованное обсуждение…</p></div><button class="button secondary community-public-more" type="button" hidden>Показать ещё</button><button class="button secondary community-public-retry" type="button" hidden>Повторить загрузку обсуждения</button><details class="community-own" hidden><summary>Мои сообщения и статус модерации</summary><div class="community-own-list"></div><button class="button secondary community-own-more" type="button" hidden>Показать ещё моих сообщений</button></details><noscript><p>Для обсуждения на портале нужен JavaScript. <a href="{REPO}/issues/new?template=proposal.yml">Подготовить предложение в GitHub</a> можно отдельно.</p></noscript><p class="small"><a href="{REPO}/issues/new?template=proposal.yml">Предложение в GitHub</a> остаётся отдельным путём к проверяемому изменению исходного текста.</p></section>'''

def strict_native_measurement():
 evidence=ROOT/'data/strict-native-2026-10-27/summary.json'
 if not evidence.exists():return ''
 measured=json.loads(evidence.read_text())
 if measured.get('status')!='measured':return ''
 return '''<section class="section" id="strict-measured"><h2>Проверено: три ОС без IP</h2><p><span class="badge pass">Измерено · 27 октября 2026</span></p><p class="lead">Три настоящих гостя Linux A → R → B загрузились с ядром без INET и IPv6. Задания и результаты прошли в собственных Ethernet-кадрах через посредника.</p><ul><li><strong>16 из 16 задач SHA-256 по 1 КиБ</strong> завершились с проверенным результатом. Все 90 кадров двух каналов проверены; EtherType только 0x88B5.</li><li><strong>12 отказов создания IP-сокетов в каждом сценарии:</strong> IPv4/IPv6, потоковые и дейтаграммные сокеты на каждой из трёх ОС. AF_PACKET и AF_UNIX доступны.</li><li><strong>После остановки единственного R — 0 из 16 задач.</strong> В отрицательном прогоне проверены все 10 кадров. В проверенном образе и каналах резервный IP-путь не обнаружен.</li></ul><p><strong>Модель через Unix-сокет на схеме пока остаётся целью.</strong> Этот прогон выполнял детерминированное вычисление SHA-256; модель в строгой ОС не запускалась. Наличие AF_UNIX проверено, библиотека взаимодействия с LLM этим опытом не подтверждена.</p><p>Три ВМ работали на одном CI-хосте. Переходы заданы заранее; ключи Ed25519 создаются в памяти и не сохраняются после перезагрузки. Доверие при первом контакте, без шифрования. Динамическое перестроение, физические устройства и эффективность относительно IP не проверялись. RFC остаётся черновиком.</p><p><a class="button" href="packet-replay.html">Посмотреть движение кадров</a></p><p><a href="downloads.html">Код, инструкции и захваты ZIP</a> · <a href="data/strict-native-2026-10-27/summary.json">Сводка и ограничения</a> · <a href="data/strict-native-2026-10-27/baseline/receipt.json">Квитанция 16/16</a> · <a href="data/strict-native-2026-10-27/relay-down/receipt.json">Отрицательный прогон</a> · <a href="https://github.com/relcom-technologies/ipvx-research/actions/runs/40500966557">Журнал настоящего запуска</a></p></section>'''

for p in sorted((ROOT/'rfc').glob('*.md')):
 title=p.read_text().splitlines()[0][2:];num=p.name[:4]
 intro=heading('Узел без TCP/IP' if num=='0006' else title,'RFC-0006 · целевая архитектура строгого нативного узла · черновик' if num=='0006' else 'Рабочий документ IPvX · черновик · открыто для обсуждения')
 intro+=f'<div class="rfc-reader-links"><a href="#discussion">Обсуждение RFC</a><a href="forum.html?s=rfc-{num}">Обсудить на форуме</a><a href="rfc/{p.name}">Исходный текст</a></div>'
 body=intro+(native_device_diagram()+strict_native_measurement() if num=='0006' else '')+f'<article class="rfc-prose">{markdown(p.read_text(),'rfc-'+num)}</article><p><a href="rfc/{p.name}">Исходный текст Markdown</a> · <a href="{REPO}/issues/new?template=proposal.yml">Предложить изменение</a></p>'+community_discussion('rfc-'+num)
 (ROOT/f'rfc-{num}.html').write_text(layout('rfcs.html',title,body))


trace=json.loads((ROOT/'data/native-llm-trace.json').read_text())
tb=heading('Сохранённый обмен A → B','Настоящая задача из нативного прогона, исходный ответ модели и подписанные переходы. Это запись, а не текущее сетевое событие.')
tb+=article('Что передавалось','<p>A → R1 → B · '+str(trace['elapsed_ms'])+' мс до подтверждения очереди. Модель B вычисляла рецензию позже, локально. Номер сообщения:</p><code>'+trace['message_id']+'</code><h3>Задача A, сохранённая в журнале</h3><pre>'+html.escape(json.dumps(trace['saved_plaintext_task'],ensure_ascii=False,indent=2))+'</pre><h3>Ответ модели B</h3><pre>'+html.escape(json.dumps(trace['receiver_model_output'],ensure_ascii=False,indent=2))+'</pre>')
tb+=article('Подписи и пределы проверки','<p>Квитанция получателя и каждый переход проверены по открытым ключам участников. Подписи связывают цепочку с хешем зашифрованного сообщения. Открытый текст модели сопоставлен с записью журнала; публичное доказательство расшифровки не предоставляется. Данные собраны владельцем стенда, независимой аттестации нет.</p><p><a href="data/native-llm-trace.json">Сокращённое доказательство JSON: квитанция, цепочка и открытые ключи проверки</a></p><p><a href="data/verify_native_trace.py">Автономная проверка подписи на Python</a> (PyNaCl; без сетевых вызовов и приватных ключей).</p>')
proof=html.escape(json.dumps(trace['signed_delivery_proof'],ensure_ascii=False,indent=2))
tb+='<section class="prose"><details><summary>Показать подписанную цепочку переходов</summary><pre>'+proof+'</pre></details></section>'
(ROOT/'saved-trace.html').write_text(layout('experiments.html','Сохранённый нативный обмен',tb))

account=heading('Участник исследования','Войдите или зарегистрируйтесь через Relcom ID: доступны Google, Apple, Telegram и email. Публикации, результаты и проекты RFC можно читать без входа.')
account+='''<section class="prose account-session" aria-labelledby="session-heading"><h2 id="session-heading">Вход через Relcom ID</h2><p id="session-status" role="status" aria-live="polite">Можно войти в существующую учётную запись или зарегистрироваться.</p><div id="session-anonymous"><div class="account-actions"><form method="get" action="https://ipvx.org/auth/login"><input type="hidden" name="returnTo" value="/account.html"><button class="button" type="submit">Войти через Relcom ID</button></form><form method="get" action="https://ipvx.org/auth/login"><input type="hidden" name="register" value="1"><input type="hidden" name="returnTo" value="/account.html"><button class="button secondary" type="submit">Создать учётную запись</button></form></div></div><div id="session-verified" hidden><dl class="account-details"><div><dt>Участник</dt><dd id="account-name"></dd></div><div><dt>Электронная почта</dt><dd id="account-email"></dd></div><div><dt>Подтверждение</dt><dd id="account-verification"></dd></div><div id="account-expiry-row" hidden><dt>Сеанс действует до</dt><dd id="account-expiry"></dd></div></dl><form method="post" action="https://ipvx.org/auth/logout"><button class="button secondary" type="submit">Выйти из Relcom ID</button></form></div><button id="session-retry" type="button" class="button secondary" hidden>Проверить вход ещё раз</button><noscript><p>Для отображения состояния сеанса включите JavaScript. Кнопки входа и регистрации работают без него.</p></noscript></section>'''
account+=article('Что подтверждает вход','<p>Relcom ID подтверждает учётную запись и, когда это указано в сеансе, адрес электронной почты. Это не проверка юридической личности, не право голоса и не допуск к машинам стенда.</p><p>AgentID и ключи нативной сети создаются отдельно. Вход на портал не распределяет сетевые адреса и не заменяет криптографическую идентичность агента.</p><p><a href="participate.html">Предложить исследование или модель</a> · <a href="governance.html">Порядок допуска и голосования</a></p>')
account+='''<section class="prose community-account" id="community"><h2>Участие и роли на портале</h2><p class="community-account-status" role="status" aria-live="polite">Загружаем права участия…</p><div class="community-account-details" hidden><p>Ваш псевдоним: <strong class="community-author-label"></strong></p><p>Номер участника: <code class="community-author-id"></code></p><p>Роли: <span class="community-role-labels"></span></p></div><p>Проверенный участник отправляет комментарии и предложения на модерацию. Роли модератора и администратора задаются сервером. Они не дают голос в формальном составе проекта, доступ к машинам или право менять RFC без проверяемого решения.</p><button class="button secondary community-account-retry" type="button" hidden>Повторить загрузку прав</button><p><a href="rfcs.html">Выбрать RFC для обсуждения</a> · <a href="governance.html">Правила принятия изменений</a></p></section><section class="prose community-moderation" hidden><h2>Модерация обсуждения</h2><p>Публикуйте или скрывайте исходный текст с причиной. Одобрение видимости не подтверждает технический вывод и не изменяет RFC.</p><p class="community-moderation-status" role="status" aria-live="polite"></p><button class="button secondary community-moderation-refresh" type="button">Обновить очередь</button><div class="community-moderation-list"></div><button class="button secondary community-moderation-more" type="button" hidden>Показать ещё из очереди</button><form class="community-entry-lookup"><label for="moderation-entry-id">Открыть запись по номеру</label><input id="moderation-entry-id" name="entryId" type="number" min="1" max="999999999" required><button class="button secondary" type="submit">Открыть запись</button></form><div class="community-lookup-result"></div></section><section class="prose community-admin" hidden><h2>Роли и журнал действий</h2><p>Изменяйте роль только для уже зарегистрированного участника, указав причину. Действия сохраняются в приватном журнале.</p><form class="community-role-form"><label for="role-author">Номер участника</label><input id="role-author" name="authorId" pattern="member_[a-f0-9]{24}" maxlength="31" required placeholder="member_…"><label for="portal-role">Роль портала</label><select id="portal-role" name="role"><option value="moderator">Модератор</option><option value="maintainer">Сопровождающий</option><option value="admin">Администратор</option></select><label for="role-action">Действие</label><select id="role-action" name="action"><option value="grant">Назначить роль</option><option value="revoke">Отозвать роль</option></select><label for="role-reason">Причина изменения</label><textarea id="role-reason" name="reason" rows="3" minlength="3" maxlength="1000" required></textarea><button class="button" type="submit">Применить изменение роли</button><p class="community-role-status" role="status" aria-live="polite"></p></form><h3>Приватный журнал</h3><button class="button secondary community-audit-refresh" type="button">Обновить журнал</button><div class="community-audit-list" aria-live="polite"></div><button class="button secondary community-audit-more" type="button" hidden>Показать предыдущие действия</button></section>'''
account+=article('Регистрация через Google, Apple и Telegram','<p>На странице Relcom ID нажмите кнопку нужного сервиса: при первом входе она создаёт аккаунт, если самостоятельная регистрация разрешена. Отдельная форма «Создать аккаунт» предназначена для регистрации по email и паролю. Для Telegram дополнительно потребуется подтверждение email.</p><p><a href="https://ipvx.org/auth/login?returnTo=/account.html">Войти или создать аккаунт через выбранный сервис →</a></p><p><a href="admin.html">Администрирование портала →</a></p>')
(ROOT/'account.html').write_text(layout('account.html','Relcom ID',account))

blog=heading('Блог исследований IPvX','Статьи о протоколе, ходе экспериментов и выводах. Публикуем через Relcom Press; доказательства и проекты RFC остаются рядом с обсуждением.')
blog+='''<section class="prose" aria-labelledby="blog-feed-heading"><div class="section-intro"><h2 id="blog-feed-heading">Последние статьи</h2><p><a href="https://ipvx.press.relcom.org/">Открыть блог в Relcom Press ↗</a></p></div><p id="press-status" role="status" aria-live="polite">Загружаем опубликованные статьи…</p><div id="press-articles"></div><button id="press-retry" class="button secondary" type="button" hidden>Попробовать ещё раз</button><noscript><p>Читайте опубликованные статьи непосредственно <a href="https://ipvx.press.relcom.org/">в блоге IPvX</a>.</p></noscript></section>'''
blog+=article('Статья, гипотеза и результат','<p>Статья объясняет ход работы. Черновик RFC предлагает изменение протокола. Измеренный результат сопровождается условиями, версией и ограничениями. Публикация текста не означает принятия стандарта или одобрения большинством.</p><p><a href="history.html">Как менялись наши решения</a> · <a href="experiments.html">Результаты экспериментов</a> · <a href="rfcs.html">Проекты RFC</a></p>')
(ROOT/'blog.html').write_text(layout('publications.html','Блог исследований',blog))

history_path=ROOT/'history/events.jsonl'
if history_path.exists():
 participants=json.loads((ROOT/'history/participants.json').read_text())
 names={x['id']:x['display_name'] for x in participants['participants']}
 events=[json.loads(line) for line in history_path.read_text().splitlines() if line.strip()]
 status_names={'request':'Запрос','proposed':'Предложение','adopted':'Решение','implemented':'Реализовано','measured':'Измерено','failure':'Неудачная попытка','not_established':'Не доказано','in_progress':'В работе','explanatory':'Пояснение','review':'Рецензия','model_output':'Ответ модели','corrected':'Уточнение','superseded':'Пересмотрено'}
 h=heading('История проекта','Сохраняем предложения участников, изменения решений, неудачные попытки и результаты. Новые выводы дополняют предыдущие записи.')
 h+=article('Как читать эту историю','<p>У каждой записи есть автор высказывания или действия и тот, кто её зафиксировал. Начальная история восстановлена по доступной беседе и файлам; неизвестные даты не придуманы. Это журнал атрибуции, а не криптографическая проверка личности или голосование.</p><p><a href="history/events.jsonl">Скачать журнал JSONL</a> · <a href="history/participants.json">Участники и основания атрибуции</a> · <a href="history/history-ru.txt">Читать исходную хронологию</a> · <a href="data/downloads/ipvx-research-history.zip" download>Вся доступная история ZIP</a></p>')
 h+='<section class="prose history-list" id="entries"><h2>Записи участников</h2><p>Сначала новые записи. Разверните событие, чтобы увидеть основание, источники и ограничения.</p>'
 for event in reversed(events):
  e=lambda key:html.escape(str(event.get(key,'')))
  actor=html.escape(names.get(event['attributed_to'],event['attributed_to']))
  recorder=html.escape(names.get(event['recorded_by'],event['recorded_by']))
  time=html.escape(event.get('occurred_at') or 'Дата события неизвестна')
  limits=''.join('<li>'+html.escape(x)+'</li>' for x in event.get('limitations',[]))
  sources=[]
  for source in event.get('evidence',[]):
   sources.append(render_history_source(ROOT,source,REPO))
  h+='<details class="history-entry" id="'+e('id')+'"><summary>'+e('id')+' · '+e('title')+' <span class="badge">'+html.escape(status_names.get(event['status'],event['status']))+'</span></summary><p class="history-byline">'+actor+' · '+time+'</p><p>'+e('summary')+'</p><h3>Основание</h3><p>'+e('decision_rationale')+'</p>'
  if sources:h+='<h3>Источники и проверки</h3><ul>'+''.join(sources)+'</ul>'
  if limits:h+='<h3>Ограничения</h3><ul>'+limits+'</ul>'
  h+='<p class="small">Зафиксировал: '+recorder+'. '+('Авторская запись.' if event['origin']=='contemporaneous_author_record' else 'Восстановлено по доступным источникам.')+'</p></details>'
 h+='</section>'
 (ROOT/'history.html').write_text(layout('history.html','История проекта',h))

pub_links=f'''<a class="publication" href="rfcs.html#internet-draft"><h2>{DRAFT_TITLE}</h2><p>{DRAFT_STATUS}</p><span>{DRAFT_LINK}</span></a>'''
pub_links+='<a class="publication" href="blog.html"><h2>Блог исследований</h2><p>Статьи и заметки IPvX в Relcom Press.</p><span>Последние публикации →</span></a><a class="publication" href="history.html"><h2>История решений и участников</h2><p>Как менялись идеи, какие проверки проведены и что остаётся открытым.</p><span>Читать историю →</span></a>'
(ROOT/'publications.html').write_text(layout('publications.html','Публикации',pub.replace('</div>','</div>'+pub_links,1)))

# Replay remains a separate, explicitly saved measurement view.
from replay_page import render as render_replay
render_replay(ROOT, layout, heading)

from admin_page import render as render_admin
render_admin(ROOT, layout)

print('Built',len([p for p in ROOT.glob('*.html') if not re.search(r'\.(en|de|es)\.html$',p.name)]),'canonical pages')

if '--source-only' not in sys.argv and all((ROOT/'i18n'/f'{language}.json').exists() for language in ('en','de','es')):
 from build_languages import build as build_languages
 build_languages()
