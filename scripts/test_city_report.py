"""Only the four public summaries and aggregate counters belong in this report."""
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
NAME = 'data/city-002-004.json'
REPORT = 'docs/city-2027-01-01-ru.md'


class CityReport(unittest.TestCase):
    def test_visit_and_frame_counts(self):
        data = json.loads((ROOT / NAME).read_bytes())
        self.assertEqual(set(data), {'date_utc', 'scope', 'setup', 'CITY-002', 'CITY-003', 'CITY-004'})
        for k in ('CITY-002','CITY-003','CITY-004'):
            self.assertEqual(data[k]['runs'], 2)
        q, n, r = (data['CITY-00'+i] for i in '234')
        self.assertEqual(q['scenarios'], q['prices_accepted'] + q['revoked_scenarios_without_acceptance'])
        self.assertEqual(n['decisions'], n['html_responses'] + n['other_expected_outcomes'])
        self.assertEqual(r['visits'], 210)
        self.assertEqual(r['visits'], r['html_responses'] + r['absent'] + r['old_proof_rejected'])
        self.assertEqual(r['restored_nodes'], data['setup']['linux_vms'])
        self.assertEqual(r['delivered_data'], r['network_receipts'])
        f = r['switch_ingress']
        self.assertEqual(f['total'], sum(v for k,v in f.items() if k != 'total'))
        self.assertEqual((f['route'], f['total']), (6776, 10589))
        self.assertEqual(f['data'], 2*r['delivered_data'])
        self.assertEqual(f['receipt'], 2*r['network_receipts'])
        self.assertNotRegex(json.dumps(data), r'@|[a-f0-9]{32}|/Users/|\.jsonl|\.pcap')

    def test_report_and_navigation(self):
        self.assertTrue((ROOT / REPORT).is_file())
        for lang in ('', '.en', '.de', '.es'):
            page = 'experiments'+lang+'.html'
            home = (ROOT / ('index'+lang+'.html')).read_text()
            self.assertIn(page+'#city-report', home)
            html = (ROOT / page).read_text()
            for section in ('report','002','003','004','next'):
                self.assertEqual(html.count('id="city-'+section+'"'), 1)
            part = html.split('id="city-report"',1)[1].split('</section>',1)[0]
            self.assertIn('href="#city-001"', part)
            self.assertIn('href="'+NAME+'"', part)
            self.assertIn('ipvx-research/blob/main/'+REPORT, part)
            for s in ('2027','24','11','14','120','H4','210','168','28','64','IPv4','IPv6','ARP','DNS','HTML'):
                self.assertIn(s,part)
            if lang:
                self.assertNotRegex(part,'[А-Яа-яЁё]')
            self.assertNotRegex(part,r'@|[a-f0-9]{32}|/Users/|\.jsonl|\.pcap')
