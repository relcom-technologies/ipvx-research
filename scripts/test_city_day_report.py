"""Rendered links and illustrated January 2 report in every portal language."""
from hashlib import sha256
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]


class CityDay(unittest.TestCase):
    def test_pages(self):
        for lang in ('ru', 'en', 'de', 'es'):
            suffix = '' if lang == 'ru' else '.' + lang
            page = 'experiments' + suffix + '.html'
            for source in ('index', 'history', 'reproduce'):
                self.assertIn(page + '#city-005-011', (ROOT / (source + suffix + '.html')).read_text())
            html = (ROOT / page).read_text()
            report = html.split('id="city-005-011"', 1)[1].split('</section>', 1)[0]
            for n in range(5, 12):
                self.assertEqual(html.count(f'id="city-{n:03}"'), 1)
            for key in ('CITY-005', 'CITY-006', 'CITY-007', 'CITY-008', 'CITY-009', 'CITY-010',
                        'CITY-011', '560', '336', '140', '144', '112', 'IXN2', 'IPv6', '1 → R4 → 7'):
                self.assertIn(key, report)
            self.assertEqual(report.count('href="data/city-005-011.json"'), 2)
            self.assertEqual(report.count('<details'), 8)
            self.assertEqual(report.count('<img '), 2)
            self.assertNotRegex(report, r'@|[a-f0-9]{32}|/Users/|\.jsonl|\.pcap')
            if lang != 'ru':
                self.assertNotRegex(report, '[А-Яа-яЁё]')
            for name in ('routes', 'retry'):
                url = f'assets/city-day/city-{name}-{lang}.svg'
                data = (ROOT / url).read_bytes()
                revision = sha256(data).hexdigest()[:16]
                self.assertIn(f'src="{url}?v={revision}"', report)
                self.assertIn(f'href="{url}?v={revision}"', report)
                root = ET.fromstring(data)
                self.assertEqual(root.get('{http://www.w3.org/XML/1998/namespace}lang'), lang)
                self.assertEqual(root.get('viewBox'), '0 0 720 648')
                self.assertTrue(root.find('{*}title').text)
                self.assertTrue(root.find('{*}desc').text)
                for node in root.iter():
                    self.assertIn(node.tag.split('}')[-1],
                                  {'svg','title','desc','rect','text','path','line','g','tspan','circle','polygon'})
                    for k,v in node.attrib.items():
                        self.assertFalse(k.lower().startswith('on') or k.endswith('href') or k == 'style'
                                         or re.search(r'url\s*\(',v,re.I))


if __name__ == '__main__':
    unittest.main()
