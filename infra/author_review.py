"""A private two-person review. No participant, draft or answers in public files."""
from contextlib import closing
from datetime import datetime, timezone
from hashlib import sha256
from html import escape
from pathlib import Path
from urllib.parse import parse_qsl
import hmac
import json
import os
import re
import sqlite3

from cryptography.fernet import Fernet, InvalidToken

BASE = '/community/v1/author-review'
ROUTES = {BASE, BASE + '/style', BASE + '/en', BASE + '/ru'}
FIELDS = {
    'author': ('Авторство и текст', 'Я прочитал английскую редакцию, включая подготовленные с помощью ИИ части. Проверил имя, организацию, открытый адрес и указание вклада других участников.'),
    'source': ('Происхождение материалов', 'Я проверил разрешения на используемые материалы, включая ранние публикации и заимствованные фрагменты.'),
    'public': ('Допустимость публикации', 'Я проверил отсутствие ограничений на распространение, конфиденциальных сведений, заведомо ложных и незаконных материалов. Учёл охраняемые названия.'),
    'terms': ('Условия передачи текста', 'Я ознакомился с Note Well и BCP 78. Мне понятны условия публикации, перевода и переработки текста.'),
}
PERMISSION = {
    'confirmed': 'Полномочия на передачу текста по BCP 78 подтверждены',
    'pending': 'Жду подтверждения от компании',
    'question': 'Нужно уточнить объём разрешения',
}
# Form editions protect writes; the document and stored response keys stay stable.
FORM_EDITION = '3'
OPINION_COUNT = 8
OPINION_CHOICES = {
    'support': 'Поддерживаю',
    'discuss': 'Нужно обсудить',
    'oppose': 'Не поддерживаю',
}
QUESTIONS = {
    'concept': (
        'Кто разработал исходную концепцию IPvX?',
        {
            'joint': 'А. {first} и {second} разработали концепцию совместно.',
            'first': 'Б. Первоначальную идею предложил {first}, затем работа шла совместно.',
            'second': 'В. Первоначальную идею предложил {second}, затем работа шла совместно.',
            'others': 'Г. В создании исходной концепции участвовали и другие люди.',
        },
        'Выберите А, если это соответствует вашему опыту. Ранние работы подписаны обоими авторами. В создании концепции могли участвовать и другие люди.',
    ),
    'rights': (
        'Кому принадлежат права?',
        {
            'text': 'А. Авторы — {first} и {second}. Имущественные права на текст первого документа принадлежат {company}.',
            'all': 'Б. Компании {company} принадлежат права на текст и на все разработки IPvX.',
            'distributed': 'В. Права распределены между несколькими правообладателями.',
            'contracts': 'Г. Нужно проверить договоры.',
        },
        'Уточнению о правах компании на текст соответствует А. Права на код и другие результаты разработки нужно проверять отдельно.',
    ),
    'patents': (
        'Какие патенты, полезные модели или заявки, относящиеся к архитектуре, вам лично известны?',
        {
            'unknown': 'А. Мне не известны права, требующие раскрытия.',
            'granted': 'Б. Мне известны выданные патенты или зарегистрированные полезные модели.',
            'applications': 'В. Мне известны заявки, в том числе неопубликованные.',
            'check': 'Г. Нужно уточнить.',
            'known': 'Д. Такие права известны, проверяем раскрытие. В этом ответе вид права не указан.',
            'both': 'Е. Мне известны и выданные патенты или полезные модели, и заявки.',
        },
        'Выберите А только по своей личной осведомлённости, при сомнениях — Г. Учтите должностные обязанности, права работодателя и спонсора, а также случаи, когда вы сами указаны изобретателем. Реквизиты заявок здесь не требуются.',
    ),
    'strategy': (
        'Как поступить с патентованием ещё не опубликованных решений?',
        {
            'none': 'А. Отказаться от патентования.',
            'royalties': 'Б. Патентовать решения и взимать роялти за их использование.',
            'royaltyfree': 'В. Патентовать отдельные решения и предложить всем производителям использование без роялти.',
            'consult': 'Г. Сначала проконсультироваться с патентным поверенным.',
        },
        'Начните с Г. После консультации рассмотрите В с учётом цели открытого стандарта. Условия утверждает правообладатель. Ответ выражает ваше мнение и сам по себе не создаёт обязательств.',
    ),
    'thirdparty': (
        'Могут ли третьи лица иметь права на материалы первого документа?',
        {
            'company': 'А. У компании {company} есть все необходимые права.',
            'cleared': 'Б. Разрешения на сторонние материалы получены.',
            'needed': 'В. Нужно получить разрешения на сторонние материалы.',
            'audit': 'Г. Нужна окончательная проверка источников.',
        },
        'Если проверка ещё идёт, выберите Г. Сверьте § 4.3 и условия ранних публикаций, затем укажите фактический ответ.',
    ),
}
NO_STORE = [('Cache-Control', 'private, no-store, max-age=0'), ('Vary', 'Cookie'),
            ('Pragma', 'no-cache'), ('X-Robots-Tag', 'noindex, nofollow, noarchive')]


def _response(status, body='', kind='text/plain', location=None):
    headers = NO_STORE + [('Content-Type', kind + '; charset=utf-8')]
    if location:
        headers.append(('Location', location))
    return status, headers, body.encode()


def settings():
    # An optional systemd credential is provisioned out of band by the operator.
    root = os.environ.get('CREDENTIALS_DIRECTORY')
    if not root:
        return None
    path = Path(root) / 'ipvx-author-review'
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 450000:
        return None
    cfg = json.loads(path.read_bytes())
    if not isinstance(cfg, dict) or set(cfg) != {'digest','version','company','authors','ru','en'}:
        return None
    authors = cfg['authors']
    if (not isinstance(authors, list) or len(authors) != 2 or
            not re.fullmatch(r'[0-9a-f]{64}', cfg['digest']) or
            not re.fullmatch(r'draft-[a-z0-9-]{1,80}-[0-9]{2}', cfg['version'])):
        return None
    for person in authors:
        if (set(person) != {'email','name'} or not 1 <= len(person['name']) <= 90
                or not re.fullmatch(r'[!-~]{1,100}@[a-z0-9.-]{3,150}', person['email'])):
            return None
    if authors[0]['email'].lower() == authors[1]['email'].lower():
        return None
    if not isinstance(cfg['company'], str) or not 1 <= len(cfg['company']) <= 128:
        return None
    if not all(isinstance(cfg[k],str) and 0 < len(cfg[k].encode()) <= 125000 for k in ('en','ru')):
        return None
    path = Path(root) / 'ipvx-author-review-opinions'
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 32768:
        return None
    rows = json.loads(path.read_bytes())
    if not isinstance(rows, list) or len(rows) != OPINION_COUNT:
        return None
    opinions = {}
    titles = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {'title', 'text'}:
            return None
        title, text = row['title'], row['text']
        if (not isinstance(title, str) or not title.strip() or len(title) > 160
                or not isinstance(text, str) or not text.strip() or len(text) > 1000 or title in titles):
            return None
        titles.add(title)
        # Bind a choice to its exact proposition, independently of display order.
        content = json.dumps([title, text], ensure_ascii=False, separators=(',', ':')).encode()
        opinions['opinion_' + sha256(content).hexdigest()] = (title, text)
    cfg['opinions'] = opinions
    return cfg


def _timestamp(row):
    return datetime.fromtimestamp(row['when'], timezone.utc).strftime('%d.%m.%Y · %H:%M UTC')


def _options(group, variants, current):
    return ''.join(
        '<label class="choice"><input type="radio" name="' + group + '" value="' +
        key + ('" checked>' if current == key else '">') + '<span>' + escape(caption) + '</span></label>'
        for key, caption in variants.items())


def render(cfg, index, mine, other, csrf):
    author, peer = [escape(cfg['authors'][i]['name']) for i in (index, 1-index)]
    names = dict(first=cfg['authors'][0]['name'], second=cfg['authors'][1]['name'], company=cfg['company'])
    choices = {k: {value: label.format(**names) for value, label in variants.items()}
               for k, (_, variants, _) in QUESTIONS.items()}
    blocks = []
    for number, (key, (title, _, recommendation)) in enumerate(QUESTIONS.items(), 1):
        extra = ''
        if key == 'patents':
            extra = ('<details><summary>Что проверить в архитектуре</summary>'
                     '<p>§ 3.1 — идентификаторы и согласия. §§ 3.3–3.5 — выбор пути, отзыв разрешений и запуск без IP. '
                     '§ 4.3 — обработка пакетов и квитанций.</p>'
                     '<a href="https://www.rfc-editor.org/rfc/rfc8179.html#section-5" target="_blank" rel="noopener noreferrer">BCP 79 ↗</a></details>')
        blocks.append(f'<fieldset><legend>{number}. {escape(title)}</legend>'
                      + _options(key, choices[key], mine.get(key))
                      + f'<p><strong>Рекомендация.</strong> {escape(recommendation)}</p>{extra}</fieldset>')
    opinions = cfg['opinions']
    opinion_blocks = [
        f'<fieldset><legend>{escape(title)}</legend><p>{escape(text)}</p>'
        + _options(key, OPINION_CHOICES, mine.get(key)) + '</fieldset>'
        for key, (title, text) in opinions.items()
    ]
    was_saved = mine['revision'] > 0
    completed = sum(mine.get(k)=='yes' for k in FIELDS) + sum(bool(mine.get(k)) for k in ('permission', *QUESTIONS, *opinions))
    status = ('Обновлено ' + _timestamp(mine)) if was_saved else 'Ответов пока нет'
    if mine.get('share') == 'yes':
        status += ' · Видно соавтору'
    elif was_saved:
        status += ' · Личный черновик'
    checks = ''.join(
        '<label class="choice"><input type="checkbox" name="' + k + '" value="yes"' +
        (' checked' if mine.get(k) == 'yes' else '') +
        '><span><b>' + title + '</b>' + expl + '</span></label>' for k, (title, expl) in FIELDS.items())
    shared = '<p>Соавтор пока не открыл вам ответы.</p>'
    if other and other.get('share') == 'yes':
        shared = '<p>' + _timestamp(other) + '</p><dl>'
        for k, (title, _) in FIELDS.items():
            shared += '<dt>' + title + '</dt><dd>' + ('Отмечено' if other.get(k)=='yes' else 'Без отметки') + '</dd>'
        shared += '<dt>Полномочия от компании</dt><dd>' + escape(PERMISSION.get(other.get('permission'), 'Нет ответа')) + '</dd>'
        for key, (title, _, _) in QUESTIONS.items():
            answer = choices[key].get(other.get(key), 'Нет ответа')
            shared += '<dt>' + escape(title) + '</dt><dd>' + escape(answer) + '</dd>'
        shared += '</dl><h3>Стратегия IPvX · Личное мнение соавтора</h3><dl>'
        for key, (title, _) in opinions.items():
            shared += '<dt>' + escape(title) + '</dt><dd>' + OPINION_CHOICES.get(other.get(key), 'Нет ответа') + '</dd>'
        shared += '</dl>'
    return f"""<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex,nofollow">
<title>IPvX · Проверка прав авторами</title><link rel="stylesheet" href="{BASE}/style"></head>
<body><main><nav><strong>IPvX <span>/</span> IETF</strong><a href="/account.html">Мой аккаунт</a></nav>
<header><div class="sup">Закрытая страница авторов</div>
<h1>Права на текст и патенты</h1><p class="lead">IPvX Network Architecture</p>
<p class="who"><b>Авторы</b> {escape(cfg['authors'][0]['name'])} и {escape(cfg['authors'][1]['name'])}<br>
<b>Правообладатель текста</b> {escape(cfg['company'])}</p>
<p class="links"><a target="_blank" rel="noopener noreferrer" href="{BASE}/en">Английский текст ↗</a>
<a target="_blank" rel="noopener noreferrer" href="{BASE}/ru">Русский перевод ↗</a></p>
<details><summary>Проверяемая редакция</summary><code>{escape(cfg['version'])}</code>
<small>SHA-256 файла XML</small><code>{cfg['digest']}</code></details></header>
<div class="account"><div><div class="sup">Мои ответы</div><h2>{author}</h2><p>{status}</p></div>
<span class="count"><small>Сохранено</small>{completed} / {len(FIELDS) + 1 + len(QUESTIONS) + len(opinions)}</span></div>
<form method="post" action="{BASE}" autocomplete="off">
<input type="hidden" name="edition" value="{FORM_EDITION}">
<input type="hidden" name="revision" value="{mine['revision']}">
<input type="hidden" name="token" value="{csrf}">
<fieldset><legend>Текст и авторство</legend>
<p>Отметьте то, что вы уже проверили. Неотмеченные пункты останутся без ответа.</p>{checks}
<details><summary>Какие материалы сверить</summary><p>Проверьте формулировки в § 4.3 о сообщениях HELLO и ROUTE из прежнего текста IPvX Research. Сверьте права на использованные фрагменты ранних работ IPvX Ecosystem и Rapid distributed IPvX resolver.</p></details>
<p class="links"><a target="_blank" rel="noopener noreferrer" href="https://www.ietf.org/about/note-well/">Note Well ↗</a>
<a target="_blank" rel="noopener noreferrer" href="https://www.rfc-editor.org/rfc/rfc5378.html#section-5.3">BCP 78 ↗</a></p></fieldset>
<fieldset><legend>Полномочия от компании</legend>
<p>Права на текст принадлежат компании. Может ли автор предоставить IETF Trust бессрочную безотзывную неисключительную лицензию на этот текст, включая право на перевод и переработку?</p>
{_options('permission',PERMISSION,mine.get('permission'))}</fieldset>
<h2>Пять вопросов авторам</h2><p>Выберите ответы за себя. Рекомендации приведены для справки. Любой вопрос можно оставить без ответа и вернуться к нему позже.</p>
{''.join(blocks)}
<h2>Стратегия IPvX</h2>
<p>Здесь вы выражаете личное мнение. Ваши ответы не предоставляют лицензий, не передают права и не разрешают подачу в IETF.</p>
{''.join(opinion_blocks)}
<div class="submit"><label class="choice"><input name="share" type="checkbox" value="yes"{' checked' if mine.get('share')=='yes' else ''}>
<span><b>Показать ответы соавтору</b>{peer} сможет прочитать сохранённую версию. Снимите отметку и сохраните снова, чтобы закрыть доступ.</span></label>
<button type="submit">Сохранить ответы</button>
<p>Можно сохранить часть ответов и вернуться позже. Сохранение не является подписью, согласием на подачу или раскрытием сведений в IETF.</p></div></form>
<section><div class="sup">Ответы соавтора · Только чтение</div><h2>{peer}</h2>{shared}</section>
<footer>При изменении редакции потребуется новая проверка.</footer></main></body></html>"""


def parse(body, opinions):
    fields = {}
    for key, value in parse_qsl(body.decode('ascii'), keep_blank_values=True, max_num_fields=len(FIELDS) + len(QUESTIONS) + len(opinions) + 5,
                                strict_parsing=True, errors='strict'):
        if key in fields:
            raise ValueError()
        fields[key] = value
    allowed = {k:{'yes'} for k in (*FIELDS,'share')}
    allowed['permission'] = PERMISSION
    allowed.update({name: variants for name, (_, variants, _) in QUESTIONS.items()})
    allowed.update(dict.fromkeys(opinions, OPINION_CHOICES))
    edition = fields.pop('edition', None)
    revision = fields.pop('revision')
    csrf = fields.pop('token')
    if (not re.fullmatch(r'0|[1-9][0-9]{0,9}',revision) or not re.fullmatch('[a-f0-9]{64}',csrf)
            or any(k not in allowed or v not in allowed[k] for k,v in fields.items())):
        raise ValueError()
    return edition, int(revision), csrf, fields


def _review_db(path):
    if path.is_symlink():
        raise ValueError()
    fd=os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    return sqlite3.connect(path, timeout=4)


def _pin(data, slot, actor):
    data.execute('CREATE TABLE IF NOT EXISTS reviewers (slot TEXT PRIMARY KEY, actor TEXT UNIQUE NOT NULL)')
    data.execute('INSERT OR IGNORE INTO reviewers VALUES (?,?)', (slot,actor))
    return data.execute('SELECT actor FROM reviewers WHERE slot=?',(slot,)).fetchone() == (actor,)


def _process(service, method, path, headers, body):
    if path not in ROUTES:
        return _response(404)
    if headers.get('Host','').lower() != 'ipvx.org':
        return _response(400)
    if method not in ('GET','POST') or (method == 'POST' and path != BASE):
        return _response(405)
    if (method=='GET' and body) or len(body)>2048:
        return _response(400)
    if method == 'POST' and (headers.get('Origin') != 'https://ipvx.org'
                             or headers.get('Sec-Fetch-Site','same-origin')!='same-origin'
                             or headers.get('Content-Type','').split(';',1)[0].lower()!='application/x-www-form-urlencoded'):
        return _response(403)
    cfg = settings()
    if not cfg or service.community is None:
        return _response(404)
    key, session = service._session(headers)
    if not key or not session:
        if method=='GET' and path != BASE + '/style':
            return _response(303,location='/auth/login?returnTo=%2Fcommunity%2Fv1%2Fauthor-review')
        return _response(401,'Сеанс завершён. Откройте страницу и войдите снова. Ответы не сохранены.')
    user = session['user']
    email = user.get('email','')
    if user.get('emailVerified') is not True or not email.isascii():
        return _response(403)
    allowed = [x['email'].lower() for x in cfg['authors']]
    if email.lower() not in allowed:
        return _response(403,'Страница доступна только авторам. Проверьте, с каким адресом вы вошли в Relcom ID.')
    index = allowed.index(email.lower())
    community = service.community
    actor = community._principal(user)
    if not actor:
        return _response(403)
    # Pin a verified identity to the configured author. Never take a name or seat from the form.
    seat = sha256((service.binding + ':' + email.lower()).encode()).hexdigest()
    document = sha256(json.dumps([service.binding, cfg['digest'], cfg['version'], cfg['company'],
                                  cfg['authors']], sort_keys=True).encode()).hexdigest()
    directory = service.database.parent
    with community._db() as members:
        members.execute('BEGIN IMMEDIATE')
        if community._blocked(members,actor):
            return _response(403)
        with closing(_review_db(directory / 'author-review.sqlite3')) as db, db:
            db.execute('BEGIN IMMEDIATE')
            if not _pin(db, seat, actor):
                return _response(403)
            if path==BASE+'/style':
                return _response(200,Path(__file__).with_name('author_review.css').read_text(),'text/css')
            if path in (BASE+'/ru',BASE+'/en'):
                return _response(200,cfg[path[-2:]])
            db.execute('CREATE TABLE IF NOT EXISTS responses (doc TEXT, position INTEGER, payload BLOB NOT NULL, PRIMARY KEY(doc,position))')
            # Dedicated answer key, kept with the auth service's private state across releases.
            token_path = directory / 'author-review.key'
            if token_path.is_symlink():
                raise ValueError()
            if not token_path.exists():
                if db.execute('SELECT 1 FROM responses LIMIT 1').fetchone():
                    raise InvalidToken()
                with os.fdopen(os.open(token_path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600),'wb') as f:
                    f.write(Fernet.generate_key())
            cipher=Fernet(token_path.read_bytes())
            def read(i):
                found = db.execute('SELECT payload FROM responses WHERE doc=? AND position=?',(document,i)).fetchone()
                if not found:
                    return {'revision':0}
                payload=json.loads(cipher.decrypt(found[0]))
                if payload['doc'] != document or payload['position']!=i:
                    raise InvalidToken()
                return payload
            mine = read(index)
            opinions = cfg['opinions']
            form_key = ':'.join(['ipvx-review', FORM_EDITION, document, actor, str(index), str(mine['revision']), *opinions])
            mac = hmac.new(key.encode(), form_key.encode(), sha256).hexdigest()
            if method == 'GET':
                return _response(200,render(cfg,index,mine,read(1-index),mac),'text/html')
            try:
                edition, version, csrf, values = parse(body, opinions)
            except (KeyError,UnicodeError,ValueError):
                return _response(400,'Некорректные поля. Откройте анкету заново.')
            if edition != FORM_EDITION:
                return _response(409,'Форма обновлена. Откройте её заново. Сохранённые ответы не изменены.')
            if version != mine['revision']:
                return _response(409,'Есть более новая запись. Откройте страницу заново. Сохранённые ответы не изменены.')
            if not hmac.compare_digest(mac,csrf):
                return _response(403,'Сеанс или редакция изменились. Откройте анкету заново.')
            # Keep historical answers to withdrawn propositions out of the current form.
            values.update({k: v for k, v in mine.items() if k.startswith('opinion_') and k not in opinions})
            record=dict(values,revision=version+1,when=int(service.clock()),doc=document,position=index)
            blob=cipher.encrypt(json.dumps(record).encode())
            db.execute('INSERT OR REPLACE INTO responses VALUES (?,?,?)',(document,index,blob))
    return _response(303,location=BASE)


def handle(service, method, path, headers, body):
    try:
        return _process(service,method,path,headers,body)
    except (OSError,ValueError,TypeError,KeyError,InvalidToken,sqlite3.Error):
        return _response(503,'Анкета временно недоступна. Сохранение не подтверждено.')
