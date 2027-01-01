"""Build the IPvX developer lab from the local kit and reviewed summaries.

Import render_lab(root, language) from the portal build and build_languages.
For a standalone preview run python3 tools/developer_lab.py. The optional
--shell-dir names a directory of built downloads[.xx].html portal templates.
"""
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import re

TEXT = json.loads(Path(__file__).with_suffix(".json").read_text(encoding="utf-8"))
KIT = "data/downloads/ipvx-node-003-lab.zip"
# First-block data hops by router, final sender/receiver counters and result.
# These are summaries of the two checked local runs, never private traces.
CASES = {
    "clean": ("R", 265, 265, "COMPLETE"),
    "one": ("RS", 265, 265, "COMPLETE"),
    "two": ("RSR", 265, 265, "COMPLETE"),
    "three": ("RSR", 0, 128, "INCONCLUSIVE"),
    "withdraw": ("R", 0, 128, "POLICY_DENIED"),
}
EXTRA = ("cap", "suspend", "blocked", "expired", "restart", "late")


def suffix(language):
    return "" if language == "ru" else "." + language


def lab_title(language):
    return TEXT[language]["title"]


def steps(t, case):
    hops, confirmed, stored, outcome = CASES[case]
    rows = []
    for i, via in enumerate(hops):
        received = confirmed > 0 and i == len(hops) - 1
        detail = ("retry" if i else "first") if received else ("lost" if i else "dropped")
        rows.append(dict(via=via, path=f"A → {via} → B",
                         tag=f"{t['cycle']} {i + 1}",
                         title=t["ack" if received else "loss"],
                         text=t[detail].format(via=via),
                         confirmed=128 if received else 0, stored=128))
    title, detail = {
        "COMPLETE": ("finished", "final"),
        "INCONCLUSIVE": ("stop", "unseen"),
        "POLICY_DENIED": ("blocked", "revoked"),
    }[outcome]
    rows.append(dict(via="R" if confirmed else "none",
                     path="A → R → B" if confirmed else "—",
                     tag=t["end"], title=t[title], text=t[detail],
                     confirmed=confirmed, stored=stored))
    return rows


def replay(t):
    current = steps(t, "one")[0]
    options = []
    for name, label in zip(CASES, t["modes"], strict=True):
        records = escape(json.dumps(steps(t, name), ensure_ascii=False, separators=(",", ":")))
        pressed = "true" if name == "one" else "false"
        options.append(f'<button type="button" aria-pressed="{pressed}" data-case="{name}" '
                       f'data-records="{records}" aria-controls="lab-readout">{label}</button>')
    nodes = "".join(
        f'<div class="dl-node dl-{key}"><strong>{key}</strong><span>{label}</span></div>'
        for key, label in (("A", t["a"]), ("R", t["main"]), ("S", t["alt"]), ("B", t["b"])))
    def count(key):
        label = t["saved" if key == "stored" else key]
        return (
            f'<div><dt>{label}</dt><dd><strong data-{key}>{current[key]}</strong> {t["bytes"]}</dd></div>')
    return f'''<section class="dl-panel" id="node-003" aria-labelledby="dl-trial">
<div class="dl-line"><h2 id="dl-trial">{t["label"]}</h2><span>{t["scope"]}</span></div>
<p class="dl-scope">{t["m"]}</p>
<div class="dl-options" role="group" aria-label="{t["scenario"]}" hidden>{"".join(options)}</div>
<noscript><p>{t["nojs"]}</p></noscript>
<div class="dl-replay" id="lab-readout" data-via="R">
<div class="dl-map" aria-hidden="true">
<svg viewBox="0 0 600 300" preserveAspectRatio="none" focusable="false">
<g class="dl-path-R">
<path d="M66 150 V74 Q66 39 100 39 H500 Q534 39 534 74 V150"></path>
<path class="dl-arrow" d="M176 30 L189 39 L176 48 M412 30 L425 39 L412 48"></path></g>
<g class="dl-path-S">
<path d="M66 150 V226 Q66 261 100 261 H500 Q534 261 534 226 V150"></path>
<path class="dl-arrow" d="M176 252 L189 261 L176 270 M412 252 L425 261 L412 270"></path></g>
</svg>{nodes}
<div class="dl-center"><span>{t["path"]}</span><b data-route>{current["path"]}</b></div>
</div>
<div class="dl-report">
<div aria-live="polite" aria-atomic="true">
<div class="dl-line dl-marker"><code>python -IB lab.py <span data-name>one</span></code><span>{t["step"]} <span data-progress>1 / 3</span></span></div>
<h3 data-title>{current["title"]}</h3>
<p data-detail>{current["text"]}</p>
<span class="sr-only" data-announce>{current["path"]}</span>
<dl class="dl-bytes">{count("confirmed")}{count("stored")}</dl>
</div>
<div class="dl-pager" hidden>
<button type="button" class="button secondary" data-back disabled>{t["prev"]}</button>
<button type="button" class="button" data-next data-again="{t["again"]}" data-forward="{t["next"]}">{t["next"]}</button>
</div></div></div>
<div class="dl-pair dl-caption"><p><strong>A → R → B · {t["cost"]} 2 &nbsp; / &nbsp; A → S → B · {t["cost"]} 4</strong><br>{t["wait"]}</p><p>{t["desc"]}</p></div>
</section>'''


def evidence(t):
    rows = []
    for (name, (via, a, b, result)), label in zip(CASES.items(), t["modes"], strict=True):
        rows.append(f'<tr><th scope="row"><code>{name}</code><span>{label}</span></th>'
                    f'<td>{" → ".join(via)}</td><td>{a}</td><td>{b}</td><td><code>{result}</code></td></tr>')
    return f'''<section class="dl-panel" id="results" aria-labelledby="dl-evidence">
<h2 id="dl-evidence">{t["proof"]}</h2>
<div class="dl-pair"><p>{t["record"]}</p><p>{t["rule"]}</p></div>
<p class="dl-cue">{t["cue"]}</p>
<div class="dl-table" role="region" aria-labelledby="dl-evidence" tabindex="0">
<table><thead><tr><th scope="col">{t["scenario"]}</th><th scope="col">{t["recordlabel"]}</th>
<th scope="col">{t["confirmed"]}, {t["bytes"]}</th><th scope="col">{t["saved"]}, {t["bytes"]}</th><th scope="col">{t["end"]}</th></tr></thead>
<tbody>{"".join(rows)}</tbody></table></div>
<p class="dl-result-note">{t["expect_case"]}</p>
<div class="dl-actions">
<a href="https://github.com/relcom-technologies/ipvx-research/tree/main/experiments/developer-lab">{t["source"]}</a>
<a href="https://github.com/relcom-technologies/ipvx-research/blob/main/experiments/developer-lab/results.json">{t["data"]}</a>
</div></section>'''


def setup(t, zipped, digest, size):
    displayed_size = f"{size:,}".replace(",", " ")

    def commands(script):
        return (f'<div class="dl-snippet"><pre><code>{escape(script)}</code></pre>'
                f'<button type="button" class="dl-copy" data-copied="{t["copied"]}" '
                f'data-fallback="{t["fallback"]}" hidden>{t["copy"]}</button></div>')
    def disclosure(key, value):
        return f'<details><summary>{t[key]}</summary><p>{t[value]}</p></details>'
    examples = "".join(f"<dt><code>{name}</code></dt><dd>{description}</dd>"
                       for name, description in zip(EXTRA, t["otherCases"], strict=True))
    unpack = "unzip ipvx-node-003-lab.zip && cd ipvx-node-003 && shasum -a 256 -c SHA256SUMS"
    install = ("python3.13 -m venv .venv && . .venv/bin/activate &&\n"
               "python -m pip install -r requirements.lock &&\n"
               "python -IB ipvx-node.pyz doctor")
    return f'''<section class="dl-panel" id="start" aria-labelledby="dl-install">
<div class="dl-line"><h2 id="dl-install">{t["setup"]}</h2>
<span>macOS · ARM64 · Python 3.13.1 · ≥ 5 GiB</span></div>
<div class="dl-install"><div>
<p>{t["req"]}</p>
<a class="button" href="{zipped}" download="ipvx-node-003-lab.zip">{t["download"]} · ZIP</a>
<p class="dl-digest"><code>ipvx-node-003-lab.zip</code> · {displayed_size} {t["bytes"]}<br>SHA-256 <code>{digest}</code></p>
{disclosure("contents", "inside")}{disclosure("limits", "note")}
{disclosure("trouble", "help")}{disclosure("extra", "clean")}
</div><div>
<h3>{t["verify"]}</h3><p>{t["check"]}</p>
{commands("df -h / && shasum -a 256 ipvx-node-003-lab.zip")}
<h3>{t["prepare"]}</h3>{commands(unpack)}
<p>{t["read"]}</p>{commands(install)}
<h3>{t["run"]}</h3>{commands("python -IB lab.py one")}
<h3>{t["ok"]}</h3>
<pre><code>PASS one first block R -&gt; S | A 265 B 265 | COMPLETE</code></pre>
<p>{t["expect"]}</p>
<details><summary>{t["examples"]}</summary><dl class="dl-more">{examples}</dl></details>
</div></div></section>'''


def roadmap(t, language):
    if len(t["items"]) != 10:
        raise ValueError("Incomplete developer milestones")
    rows = "".join(f'<li><code>NODE-{index:03d}</code><span>{label}</span>'
                   f'<span>{t["local" if index < 3 else "ready" if index == 3 else "future"]}</span></li>'
                   for index, label in enumerate(t["items"], 1))
    return f'''<section class="dl-panel" id="roadmap" aria-labelledby="dl-plan">
<div class="dl-line"><h2 id="dl-plan">{t["plan"]}</h2>
<a href="rfcs{suffix(language)}.html#internet-draft">{t["more"]}</a></div>
<p class="dl-scope">{t["roadinfo"]}</p>
<ol class="dl-plan">{rows}</ol>
<p><a href="experiments{suffix(language)}.html#node-004-usb">{t["usb"]}</a></p>
<p><a href="experiments{suffix(language)}.html#linux-relay">{t["relay"]}</a></p></section>'''


def render_lab(root, language):
    t = {key: escape(value) if isinstance(value, str) else [escape(x) for x in value]
         for key, value in TEXT[language].items()}
    zipped = Path(root) / KIT
    if zipped.is_symlink() or not zipped.resolve().is_relative_to(Path(root).resolve()):
        raise ValueError("Untrusted package path")
    data = zipped.read_bytes()
    return f'''<div id="developer-lab" data-i18n-fixed="">
<div class="dl-panel dl-intro"><div><h1>{t["title"]}</h1><p>{t["lead"]}</p></div>
<div class="dl-actions"><a class="button" href="#start">{t["quick"]}</a>
<a href="#results">{t["proof"]}</a><a href="#roadmap">{t["plan"]}</a>
<a href="experiments{suffix(language)}.html#city-001">{t["city"]}</a></div></div>
{replay(t)}
{evidence(t)}
{setup(t, KIT, sha256(data).hexdigest(), len(data))}
{roadmap(t, language)}
<script src="assets/developer-lab.js" defer></script></div>'''


def preview(root, shell_dir):
    for language in TEXT:
        loc = suffix(language)
        shell = (shell_dir / f"downloads{loc}.html").read_text(encoding="utf-8")
        prefix, content = shell.split('<main id="main">', 1)
        _, footer = content.split("</main>", 1)
        notice = content.split("</aside>", 1)[0] + "</aside>" if content.startswith("<aside") else ""
        prefix = re.sub("<title>.*?</title>", f"<title>{escape(lab_title(language))} · IPvX Research</title>", prefix)
        prefix = prefix.replace("</head>", '<link rel="stylesheet" href="assets/developer-lab.css"></head>')
        head = re.sub(r'\bdownloads(?=(?:\.(?:de|en|es))?\.html)', 'developers', prefix + '<main id="main">' + notice)
        page = head + render_lab(root, language) + "</main>" + footer
        for path in ("assets/developer-lab.css", "assets/developer-lab.js", KIT):
            version = sha256((root / path).read_bytes()).hexdigest()[:16]
            page = page.replace(f'"{path}"', f'"{path}?v={version}"')
        (root / f"developers{loc}.html").write_text(page, encoding="utf-8")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shell-dir", type=Path)
    args = parser.parse_args()
    base = Path(__file__).resolve().parents[1]
    preview(base, args.shell_dir or base)
