(() => {
  'use strict';

  // ROUTE-005, evidence/{full,primary,both}/node-1.json. The second scheduled
  // DATA choice and the matching RECEIPT at node 1 use microseconds from start.
  const runs = {
    full: {
      path: [1, 3, 4, 7, 13, 19, 22, 2], cost: 7, count: 12, skipped: [],
      choose: 10407824, receipt: 10427330,
      title: 'Основной путь',
      reason: 'По каждой ветви пришли сведения о шести путях. Узел 1 выбрал самый дешёвый из двенадцати и получил квитанцию от узла 2.'
    },
    primary: {
      path: [1, 23, 24, 27, 33, 39, 42, 2], cost: 14, count: 6, skipped: [3],
      choose: 10403169, receipt: 10426161,
      title: 'Запасной путь',
      reason: 'Узел 3 не переслал новые объявления. Старые записи о шести путях через него устарели. Узел 1 отправил пакет через узел 23 и получил квитанцию.'
    },
    both: {
      path: [], cost: null, count: 0, skipped: [3, 23],
      choose: 10413133, receipt: null,
      title: 'Отправка остановлена',
      reason: 'Узлы 3 и 23 не переслали новые объявления. Срок хранения всех двенадцати путей истёк. Узел 1 отказался отправлять пакет, хотя линии работали.'
    }
  };

  const byId = id => document.getElementById(id);
  const map = byId('map');
  const drawing = byId('drawing');
  const play = byId('play');
  const controls = document.querySelectorAll('[data-mode]');
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
  let run = runs.full;
  let trail;
  let frame;

  function add(tag, attributes, text) {
    const element = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
    if (text !== undefined) element.textContent = text;
    drawing.append(element);
    return element;
  }

  function stop() {
    cancelAnimationFrame(frame);
    byId('packet')?.remove();
    play.textContent = 'Показать ход пакета';
  }

  function draw() {
    stop();
    drawing.replaceChildren();
    const width = Math.max(288, Math.round(map.clientWidth));
    const radius = width < 440 ? 12 : 16;
    const inset = radius + 5;
    const dx = (width - 2 * inset) / 7;
    const nodes = new Map();
    const edges = new Map();
    const x = i => inset + i * dx;
    map.setAttribute('viewBox', '0 0 ' + width + ' 566');
    nodes.set(1, [x(0), 283]);
    nodes.set(2, [x(7), 283]);

    // Same topology as experiments/route-003/topology.py:path, reused by
    // experiments/route-005/profile5.py. Shared links are drawn only once.
    for (const base of [3, 23]) {
      const top = base === 3;
      const stale = run.skipped.includes(base);
      const mid = top ? 153 : 413;
      const y = top ? 25 : 550;
      add('text', {x: 6, y, class: 'branch'}, top ? 'Основная ветвь' : 'Запасная ветвь');
      add('text', {x: width - 6, y, class: 'count', 'text-anchor': 'end'},
        stale ? '0 из 6 путей' : '6 из 6 путей');
      nodes.set(base, [x(1), mid]);
      nodes.set(base + 19, [x(6), mid]);
      for (let j = 0; j < 6; j++) {
        const q = Math.floor(j / 2);
        const row = mid + (j - 2.5) * 38;
        const pair = mid + (q - 1) * 76;
        const path = [1, base, base + 1 + q, base + 4 + j, base + 10 + j,
          base + 16 + q, base + 19, 2];
        nodes.set(path[2], [x(2), pair]);
        nodes.set(path[3], [x(3), row]);
        nodes.set(path[4], [x(4), row]);
        nodes.set(path[5], [x(5), pair]);
        for (let i = 1; i < path.length; i++) {
          const a = path[i - 1], b = path[i];
          edges.set(a + '-' + b, {a, b, stale});
        }
      }
    }

    for (const {a, b, stale} of edges.values()) {
      const [x1, y1] = nodes.get(a), [x2, y2] = nodes.get(b);
      add('line', {x1, y1, x2, y2, class: stale ? 'edge old' : 'edge'});
    }
    trail = null;
    if (run.path.length) {
      const points = run.path.map(n => nodes.get(n).join(' '));
      trail = add('path', {d: 'M' + points.join(' L'), class: 'chosen'});
      const y = nodes.get(run.path[3])[1];
      add('path', {d: 'M' + (width / 2 - 4) + ' ' + (y - 6) + 'l9 6 -9 6z', class: 'arrow'});
    }

    for (const [n, [cx, cy]] of nodes) {
      const end = n <= 2;
      const type = end ? 'end' : run.skipped.includes(n) ? 'omitted' :
        run.path.includes(n) ? 'selected' : '';
      add('circle', {cx, cy, r: end ? radius + 2 : radius, class: 'node ' + type});
      add('text', {x: cx, y: cy, 'text-anchor': 'middle', 'dominant-baseline': 'central',
        'font-size': radius + 1, class: end ? 'end-label' : 'label'}, n);
    }
  }

  function select(mode) {
    run = runs[mode];
    for (const button of controls) {
      button.setAttribute('aria-pressed', String(button.dataset.mode === mode));
    }
    byId('decision').textContent = run.title;
    byId('reason').textContent = run.reason;
    byId('available').textContent = run.count + ' из 12';
    byId('cost').textContent = run.cost ?? '—';
    byId('receipt').textContent = run.receipt === null ? '—' :
      ((run.receipt - run.choose) / 1000).toFixed(3).replace('.', ',') + ' мс';
    const route = run.path.length ? run.path.join(' → ') : 'Пакет остался у узла 1.';
    byId('itinerary').textContent = route;
    byId('map-desc').textContent = run.reason + ' ' + route;
    play.hidden = !run.path.length;
    draw();
  }

  play.addEventListener('click', () => {
    if (byId('packet')) return stop();
    if (!trail || reduced.matches) return;
    const marker = add('circle', {id: 'packet', r: 6});
    const length = trail.getTotalLength();
    const start = performance.now();
    play.textContent = 'Остановить показ';
    function move(now) {
      const fraction = Math.max(0, (now - start) / 3200);
      if (fraction >= 1 || reduced.matches) return stop();
      const p = trail.getPointAtLength(fraction * length);
      marker.setAttribute('cx', p.x);
      marker.setAttribute('cy', p.y);
      frame = requestAnimationFrame(move);
    }
    move(start);
  });

  for (const button of controls) {
    button.addEventListener('click', () => select(button.dataset.mode));
  }
  document.querySelector('.controls').hidden = false;
  document.querySelector('.board').hidden = false;
  select('full');
  window.addEventListener('resize', draw);
})();
