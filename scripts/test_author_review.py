"""Private author review through both loopback services, using synthetic accounts."""
import json
import os
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

import test_community_adapter as adapter
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'infra'))
from author_review import BASE, QUESTIONS, FIELDS

FORM = {'Content-Type':'application/x-www-form-urlencoded', 'Origin':'https://ipvx.org',
        'Sec-Fetch-Site':'same-origin'}


class Review(unittest.TestCase):
    def setUp(self):
        self.stack=adapter.CommunityAdapter()
        self.stack.setUp()
        self.addCleanup(self.stack.tearDown)
        self.request=self.stack.raw
        self.config=self.stack.root/'ipvx-author-review'
        self.data={'version':'draft-test-review-00', 'digest':'4'*64,'company':'Example Co.',
              'authors':[{'name':'Test A','email':'first@example.invalid'},
                         {'name':'Test B','email':'second@example.invalid'}],
              'en':'Private English', 'ru':'Закрытая версия'}
        self.opinions = [{'title': f'Private topic {i}', 'text': f'Private proposal {i}'} for i in range(8)]
        self.opinion_file = self.stack.root/'ipvx-author-review-opinions'
        self.opinion_file.write_text(json.dumps(self.opinions))
        self.config.write_text(json.dumps(self.data))
        p=patch.dict(os.environ, {'CREDENTIALS_DIRECTORY':str(self.stack.root)})
        p.start()
        self.addCleanup(p.stop)
        self.one=self.login('user1','first@example.invalid')
        self.two=self.login('user2','second@example.invalid')

    def login(self,uid,email):
        original=self.stack.provider.exchange
        def issue(*args):
            self.stack.provider.overrides.update(email=email)
            return original(*args)
        with patch.object(self.stack.provider,'exchange',side_effect=issue):
            return self.stack.sign_in(uid)

    def form(self,cookie):
        status,headers,html=self.request('GET',BASE,cookie)
        self.assertEqual(status,200)
        self.assertIn('no-store',dict(headers)['Cache-Control'])
        self.assertIn(('X-Robots-Tag','noindex, nofollow, noarchive'),headers)
        self.assertIn(('Referrer-Policy','no-referrer'),headers)
        return html.decode(),dict(re.findall(r'type="hidden" name="(\w+)" value="(\w+)"',html.decode()))

    def save(self,cookie,fields,headers=None):
        return self.request('POST',BASE,cookie,urlencode(fields),FORM if headers is None else headers)[0]

    def test_exact_access(self):
        for suffix in ('','/ru','/en','/style'):
            code,h,body=self.request('GET',BASE+suffix)
            self.assertIn(code,(303,401))
            self.assertNotIn(b'Example Co.',body)
            self.assertNotIn(b'Private proposal',body)
            for who in (self.stack.owner,self.stack.alice):
                self.assertEqual(self.request('GET',BASE+suffix,who)[0],403)
            self.assertEqual(self.request('GET',BASE+suffix,self.one)[0],200)
        self.assertEqual(self.request('GET',BASE+'/ru',self.two)[2].decode(),self.data['ru'])
        self.assertEqual(self.request('GET',BASE+'/en',self.two)[2].decode(),self.data['en'])
        self.assertEqual(self.request('GET',BASE+'?author=0',self.one)[0],400)
        self.assertEqual(self.request('GET',BASE+'/other',self.one)[0],404)
        self.assertEqual(self.request('GET',BASE,self.one,headers={'Host':'www.ipvx.org'})[0],400)
        self.assertEqual(self.request('GET',BASE,self.login('new','first@example.invalid'))[0],403)
        self.assertEqual(self.request('GET',BASE,self.login('user1','second@example.invalid'))[0],403)
        self.config.unlink()
        self.assertEqual(self.request('GET',BASE,self.one)[0],404)

    def test_independent_persistence_and_consent(self):
        form,fields=self.form(self.one)
        self.assertNotIn(' checked',form)
        self.assertIn('0 / 18',form)
        self.assertEqual(self.save(self.one,dict(fields,author='yes',patents='known')),303)
        self.assertEqual(self.save(self.one,fields),409)
        self.assertNotIn('<dd>',self.form(self.two)[0])
        updated,current=self.form(self.one)
        self.assertIn('2 / 18',updated)
        self.assertIn('value="known" checked',updated)
        self.assertEqual(self.save(self.one,dict(current,author='yes',patents='known',share='yes')),303)
        peer,other=self.form(self.two)
        self.assertIn('0 / 18',peer)
        self.assertIn('<dd>Д. Такие права известны',peer)
        self.assertNotIn(' checked',peer)
        self.assertEqual(self.save(self.two,dict(other,permission='pending')),303)
        self.assertNotIn('value="pending" checked',self.form(self.one)[0])
        self.assertEqual(self.save(self.one,dict(self.form(self.one)[1],terms='yes')),303)
        self.assertNotIn('<dd>',self.form(self.two)[0])
        # Reconstruct the identity handler as a new release would do.
        from test_auth import auth
        restarted = auth.AuthService('client-1','pool-1',self.stack.root/'auth',
            provider=self.stack.provider, clock=lambda:self.stack.provider.clock(),
            community=self.stack.community)
        result=restarted.handle('GET',BASE,{'Host':'ipvx.org','Cookie':self.two})
        self.assertEqual(result.status,200)
        self.assertIn('value="pending" checked',result.body.decode())
        other_session=self.login('user2','second@example.invalid')
        self.assertIn('value="pending" checked',self.form(other_session)[0])
        self.data['digest']='8'*64
        self.config.write_text(json.dumps(self.data))
        self.assertIn('0 / 18',self.form(self.one)[0])
        self.assertNotIn(' checked',self.form(self.two)[0])
        db=(self.stack.root/'auth'/'author-review.sqlite3').read_bytes()
        for word in (b'pending',b'known',b'first@example.invalid',b'second@example.invalid'):
            self.assertNotIn(word,db)

    def test_five_choices_are_optional_private_and_independent(self):
        page, hidden = self.form(self.one)
        self.assertNotIn(' checked', page)
        self.assertEqual(page.count('<strong>Рекомендация.</strong>'), 5)
        for key, (_, choices, _) in QUESTIONS.items():
            displayed = re.findall(f'type="radio" name="{key}" value="([^"]+)"', page)
            self.assertEqual(displayed, list(choices))
        self.assertIn('Первоначальную идею предложил Test B', page)
        self.assertIn('текст первого документа принадлежат Example Co.', page)
        answers = dict(concept='second', rights='contracts', patents='applications',
                       strategy='consult', thirdparty='audit', permission='pending')
        answers.update(dict.fromkeys(FIELDS, 'yes'))
        self.assertEqual(self.save(self.one, dict(hidden, **answers, share='yes')), 303)
        mine, current = self.form(self.one)
        self.assertIn('10 / 18', mine)
        for key, val in answers.items():
            self.assertIn(f'name="{key}" value="{val}" checked', mine)
        peer, peer_form = self.form(self.two)
        self.assertIn('<dd>В. Первоначальную идею предложил Test B', peer)
        self.assertIn('<dd>В. Мне известны заявки', peer)
        self.assertNotIn(' checked', peer)
        self.assertEqual(self.save(self.two, dict(peer_form, strategy='none')), 303)
        self.assertEqual(self.save(self.one, dict(current, **answers)), 303)
        peer, _ = self.form(self.two)
        self.assertNotIn('<dd>', peer)
        self.assertIn('name="strategy" value="none" checked', peer)

    def test_separate_opinions_and_sharing(self):
        page, hidden = self.form(self.one)
        pattern = r'name="(opinion_[a-f0-9]{64})" value="([^"]+)"'
        choices = re.findall(pattern, page)
        keys = list(dict.fromkeys(k for k, _ in choices))
        self.assertEqual(len(keys), 8)
        self.assertNotIn(' checked', page)
        for key in keys:
            self.assertEqual([v for k, v in choices if k == key], ['support', 'discuss', 'oppose'])
        personal = {keys[0]: 'discuss', keys[-1]: 'support', 'strategy': 'consult'}
        self.assertEqual(self.save(self.one, dict(hidden, **personal)), 303)
        mine, latest = self.form(self.one)
        self.assertIn('3 / 18', mine)
        self.assertNotIn('<dd>', self.form(self.two)[0])
        self.assertEqual(self.save(self.one, dict(latest, **personal, share='yes')), 303)
        peer, peer_hidden = self.form(self.two)
        self.assertIn('0 / 18', peer)
        self.assertNotIn(' checked', peer)
        self.assertIn('<dt>Private topic 0</dt><dd>Нужно обсудить</dd>', peer)
        self.assertIn('<dt>Private topic 1</dt><dd>Нет ответа</dd>', peer)
        self.assertEqual(self.save(self.two, dict(peer_hidden, **{keys[0]:'oppose'})), 303)
        new_session = self.login('user2', 'second@example.invalid')
        self.assertIn(f'name="{keys[0]}" value="oppose" checked', self.form(new_session)[0])
        mine, latest = self.form(self.one)
        self.assertIn(f'name="{keys[0]}" value="discuss" checked', mine)
        self.assertNotIn('<dd>', mine)
        full = dict.fromkeys(keys, 'support')
        full.update(dict.fromkeys(FIELDS, 'yes'))
        full.update(concept='joint', rights='text', patents='check', strategy='consult',
                    thirdparty='audit', permission='pending', share='yes')
        self.assertEqual(self.save(self.one, dict(latest, **full)), 303)
        page, latest = self.form(self.one)
        self.assertIn('18 / 18', page)
        self.assertEqual(self.save(self.one, dict(latest, **personal)), 303)
        self.assertNotIn('<dd>', self.form(new_session)[0])

    def test_changed_proposition_cannot_inherit_an_opinion(self):
        page, hidden = self.form(self.one)
        first = re.search(r'name="(opinion_[a-f0-9]{64})"', page)[1]
        self.assertEqual(self.save(self.one, dict(hidden, **{first:'oppose'})), 303)
        _, old = self.form(self.one)
        self.opinions[0]['text'] += ' revised'
        self.opinion_file.write_text(json.dumps(self.opinions))
        self.assertNotEqual(self.save(self.one, old), 303)
        page, new = self.form(self.one)
        self.assertNotIn(first, page)
        self.assertNotIn(' checked', page)
        self.assertEqual(self.save(self.one, dict(new, rights='text')), 303)
        self.opinions[0]['text'] = 'Private proposal 0'
        self.opinion_file.write_text(json.dumps(list(reversed(self.opinions))))
        self.assertIn(f'name="{first}" value="oppose" checked', self.form(self.one)[0])
        self.opinion_file.unlink()
        self.assertEqual(self.request('GET', BASE, self.one)[0], 404)

    def test_older_form_cannot_replace_answers(self):
        _, hidden = self.form(self.one)
        self.assertEqual(self.save(self.one, dict(hidden, concept='joint', patents='known')), 303)
        _, current = self.form(self.one)
        old = {k: v for k, v in current.items() if k != 'edition'}
        self.assertEqual(self.save(self.one, dict(old, permission='confirmed')), 409)
        self.assertEqual(self.save(self.one, dict(old, edition='1')), 409)
        self.assertEqual(self.save(self.one, hidden), 409)
        still, after = self.form(self.one)
        self.assertEqual(after, current)
        self.assertIn('name="concept" value="joint" checked', still)
        self.assertIn('name="patents" value="known" checked', still)
        self.assertNotIn('name="permission" value="confirmed" checked', still)

    def test_identity_state_and_form_validation(self):
        fields=self.form(self.one)[1]
        self.assertEqual(self.save(self.two,fields),403)
        self.assertEqual(self.save(None,fields),401)
        self.assertEqual(self.save(self.one,dict(fields,uid='other')),400)
        self.assertEqual(self.save(self.one,dict(fields,patents='freeform')),400)
        self.assertEqual(self.save(self.one,dict(fields,share='1')),400)
        self.assertEqual(self.save(self.one,fields,{}),403)
        self.assertEqual(self.save(self.one,fields,dict(FORM,Origin='https://example.invalid')),403)
        self.assertEqual(self.request('POST',BASE,self.one,urlencode(fields)+'&revision=1',FORM)[0],400)
        self.assertEqual(self.request('POST',BASE,self.one,'x'*2500,FORM)[0],400)
        self.assertEqual(self.request('POST',BASE+'/en',self.one,urlencode(fields),FORM)[0],404)
        actor=self.stack.community._actor('user1')
        with self.stack.community._db() as db:
            db.execute('INSERT OR REPLACE INTO member_state(actor,blocked) VALUES (?,1)',(actor,))
        self.assertEqual(self.save(self.one,fields),403)
        self.assertEqual(self.request('GET',BASE,self.one)[0],403)
        self.assertEqual(self.request('GET',BASE+'/ru',self.one)[0],403)

    def test_expiry_and_configuration_failure(self):
        self.form(self.one)
        self.stack.provider.clock=lambda:2_000_004_000
        self.assertEqual(self.request('GET',BASE,self.one)[0],303)
        self.data['authors'][0]['email']=self.data['authors'][1]['email']
        self.config.write_text(json.dumps(self.data))
        self.assertEqual(self.request('GET',BASE,self.two)[0],404)


if __name__ == '__main__':
    unittest.main()
