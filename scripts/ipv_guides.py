"""Two dated IPvX diagrams. Captions describe the evidence independently of the images."""

from html import escape

TEXT = {
    'ru': (
        'Как работает IPvX', 'Открыть крупно', 'Скачать PDF', 'Язык схем',
        'От включения узла до квитанции',
        'Узел A выбирает путь через R. Получатель B проверяет данные и отправляет квитанцию. На 28 декабря 2026 года NET-002-T шёл на виртуальных машинах поверх IP. Проверка двух кабелей без IP в NET-003 запланирована.',
        'Пакет от A через R к B и обратная квитанция по двум участкам Ethernet.',
        'Как устроен адрес IPvX',
        'В этом примере узел 125 отправляет пакет узлу 789 через маршрутизатор 500. На каждом кабеле меняется адрес соседа, а конечный получатель остаётся тем же.',
        'Путь 125 → 500 → 789. Получатель на обоих участках — узел 789.',
    ),
    'en': (
        'How IPvX works', 'View full size', 'Download PDF', 'Diagram language',
        'From power-on to receipt',
        'Node A chooses a path through R. B checks the data and returns a receipt. On 28 December 2026, NET-002-T was running on virtual machines over IP. NET-003 is a planned test over two cables without IP.',
        'A packet travels from A through R to B. The receipt returns over the two Ethernet links.',
        'Inside an IPvX address',
        'In this example, node 125 sends a packet to node 789 through router 500. The next neighbour changes on each link. The final destination stays the same.',
        'Path 125 → 500 → 789. Node 789 remains the destination on both links.',
    ),
    'de': (
        'So funktioniert IPvX', 'Großansicht', 'PDF herunterladen', 'Sprache der Grafiken',
        'Vom Start bis zur Empfangsbestätigung',
        'Knoten A wählt einen Weg über R. B prüft die Daten und bestätigt den Empfang. Am 28. Dezember 2026 lief NET-002-T auf virtuellen Maschinen über IP. Für NET-003 sind zwei Kabel ohne IP vorgesehen. Grafik auf Englisch.',
        'Ein Paket gelangt von A über R zu B. Die Bestätigung kommt über beide Ethernet-Verbindungen zurück.',
        'Aufbau einer IPvX-Adresse',
        'In diesem Beispiel sendet Knoten 125 ein Paket über Router 500 an Knoten 789. Auf jedem Kabel ändert sich der nächste Nachbar. Das Ziel bleibt gleich. Grafik auf Englisch.',
        'Weg 125 → 500 → 789. Knoten 789 bleibt auf beiden Abschnitten das Ziel.',
    ),
    'es': (
        'Cómo funciona IPvX', 'Ver a tamaño completo', 'Descargar PDF', 'Idioma de los gráficos',
        'Del inicio del nodo al acuse de recibo',
        'El nodo A elige una ruta por R. B comprueba los datos y confirma la recepción. El 28 de diciembre de 2026, NET-002-T se ejecutaba en máquinas virtuales sobre IP. NET-003 prevé una prueba con dos cables sin IP. Gráfico en inglés.',
        'Un paquete viaja de A a B por R. El acuse vuelve por los dos enlaces Ethernet.',
        'Cómo se forma una dirección IPvX',
        'En este ejemplo, el nodo 125 envía un paquete al nodo 789 por el router 500. El vecino cambia en cada enlace y el destino final sigue siendo el mismo. Gráfico en inglés.',
        'Ruta 125 → 500 → 789. El destino en ambos enlaces es el nodo 789.',
    ),
}


def render_guides(language='ru'):
    title, enlarge, download, label, *items = map(escape, TEXT[language])
    edition = 'ru' if language == 'ru' else 'en'
    links = []
    for code, name, page in [('ru', 'Русский', 'index.html'), ('en', 'English', 'index.en.html')]:
        current = ' aria-current="true"' if language == code else ''
        links.append(f'<a lang="{code}" hreflang="{code}" href="{page}#how-ipvx-works"{current}>{name}</a>')
    cards = []
    for slug, offset in [('net-003', 0), ('125-500-789', 3)]:
        heading, summary, alt = items[offset:offset+3]
        path = f'assets/guides/ipvx-{slug}-{edition}'
        cards.append(f'''<article class="ipv-guide" aria-labelledby="guide-{slug}">
<a class="ipv-print" href="{path}.png" hreflang="{edition}"><img width="2700" height="3819" decoding="async" src="{path}.png" alt="{alt}"></a>
<div><h3 id="guide-{slug}">{heading}</h3><p>{summary}</p>
<div class="ipv-actions"><a href="{path}.png" hreflang="{edition}" aria-label="{enlarge} · {heading}">{enlarge}</a>
<a href="{path}.pdf" hreflang="{edition}" aria-label="{download} · {heading}" download>{download}</a></div>
</div></article>''')
    return f'''<section data-i18n-fixed="true" id="how-ipvx-works" aria-labelledby="ipv-guides-title">
<div class="ipv-guides-head"><h2 id="ipv-guides-title">{title}</h2>
<nav aria-label="{label}">{''.join(links)}</nav></div>
<div class="ipv-guides-grid">{''.join(cards)}</div></section>'''
