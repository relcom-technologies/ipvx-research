"""Public CITY-005–011 reader pages, blog entry points and enlarged figures."""
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
SITE = 'https://ipvx.org/'
PAGES = {'ru': 'city-005-011.html', 'en': 'city-005-011.en.html'}
FIGURES = ('01-retry', '02-receipts', '03-name', '04-routes', '05-browser')
PRIVATE = r'@|[a-f0-9]{32}|/Users/|/private/|\.jsonl|\.pcap|PRIVATE KEY'


def versioned(path):
    return path + '?v=' + sha256((ROOT / path).read_bytes()).hexdigest()[:16]


class Page(HTMLParser):
    """Parse the portal's HTML, including unclosed void elements."""

    def __init__(self, source):
        super().__init__()
        self.tree = ET.TreeBuilder()
        self.feed(source)
        self.close()
        self.root = self.tree.close()

    def handle_starttag(self, tag, attrs):
        self.tree.start(tag, dict(attrs))
        if tag in ('area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link',
                   'meta', 'param', 'source', 'track', 'wbr'):
            self.tree.end(tag)

    def handle_startendtag(self, tag, attrs):
        self.tree.start(tag, dict(attrs))
        self.tree.end(tag)

    def handle_endtag(self, tag):
        self.tree.end(tag)

    def handle_data(self, text):
        self.tree.data(text)


class CityArticle(unittest.TestCase):
    def test_blog_entry(self):
        for lang, page in PAGES.items():
            with self.subTest(lang=lang):
                blog = 'blog.html' if lang == 'ru' else 'blog.en.html'
                main = Page((ROOT / blog).read_text()).root.find('.//main')
                items = list(main.iter())
                status = main.find('.//*[@id="press-status"]')
                links = [a for a in items[:items.index(status)] if a.tag == 'a' and a.get('href') == page]
                self.assertTrue(any(''.join(a.itertext()).strip() and 'hidden' not in a.attrib
                                    and a.get('aria-hidden') != 'true' for a in links))

    def test_reader(self):
        for lang, page in PAGES.items():
            with self.subTest(lang=lang):
                source = (ROOT / page).read_text()
                self.assertNotIn('noindex', source.lower())
                doc = Page(source).root
                self.assertEqual(doc.get('lang'), lang)
                self.assertEqual(doc.find('head/link[@rel="canonical"]').get('href'), SITE + page)
                self.assertIn(versioned('assets/city-read/article.css'),
                              [a.get('href') for a in doc.findall('head/link[@rel="stylesheet"]')])
                alternates = {a.get('hreflang'): a.get('href')
                              for a in doc.findall('head/link[@rel="alternate"]')}
                switch = doc.find('.//*[@class="language-switch"]')
                links = list(switch.iter('a'))
                self.assertCountEqual([a.get('hreflang') for a in links], list(PAGES))
                for a in links:
                    target = a.get('hreflang')
                    self.assertEqual(a.get('href'), PAGES[target])
                    self.assertEqual(alternates[target], SITE + PAGES[target])
                    self.assertEqual(a.get('aria-current') == 'page', lang == target)

                article, = doc.findall('.//main//article[@class="ipvx-city"]')
                self.assertEqual(article.get('lang'), lang)
                self.assertNotRegex(ET.tostring(article, encoding='unicode'), PRIVATE)
                text = ' '.join(' '.join(article.itertext()).split())
                for word in ('CITY-008', '96', '80', '336', 'Один оператор' if lang == 'ru' else 'One operator'):
                    self.assertIn(word, text)
                self.assertRegex(text, r'71[,.]4\s*%')
                targets = [a.get('href') for a in article.iter('a')]
                suffix = '' if lang == 'ru' else '.en'
                self.assertIn(SITE + 'experiments' + suffix + '.html#city-005-011', targets)
                self.assertIn(SITE + 'data/city-005-011.json', targets)
                for node in article.iter():
                    self.assertNotIn(node.tag, ('script', 'style', 'iframe', 'object', 'embed', 'form', 'svg'))
                    self.assertFalse(any(k.startswith('on') or k in ('style', 'srcset') for k in node.attrib))
                    for key in ('href', 'src'):
                        if key in node.attrib:
                            self.assertTrue(node.get(key).startswith(('https://', f'assets/city-read/{lang}/')))
                figures = list(article.iter('figure'))
                self.assertEqual(len(figures), len(FIGURES))
                for figure, name in zip(figures, FIGURES):
                    with self.subTest(figure=name):
                        self.check_figure(figure, f'assets/city-read/{lang}/{name}.svg')

    def check_figure(self, figure, path):
        url = versioned(path)
        link, = figure.iter('a')
        image, = link.iter('img')
        self.assertEqual(link.get('href'), url)
        self.assertEqual(image.get('src'), url)
        self.assertTrue(''.join(figure.find('figcaption').itertext()).strip())
        data = (ROOT / path).read_text()
        self.assertNotRegex(data, PRIVATE)
        svg = ET.fromstring(data)
        self.assertTrue(svg.findtext('{*}title', '').strip())
        description = svg.findtext('{*}desc', '').strip()
        self.assertTrue(description)
        self.assertEqual(image.get('alt'), description)
        if path.endswith('05-browser.svg'):
            self.assertIn('560', description)
        for node in svg.iter():
            self.assertIn(node.tag.split('}')[-1], {'svg', 'title', 'desc', 'rect', 'text', 'path', 'circle'})
            for key, value in node.attrib.items():
                self.assertFalse(key.lower().startswith('on') or key.endswith('href') or key == 'style'
                                 or re.search(r'url\s*\(', value, re.I))


if __name__ == '__main__':
    unittest.main()
