# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mahdi Habibi and ORVIX contributors
import sys
from pathlib import Path
import unittest
from contextvars import copy_context

APP = Path(__file__).resolve().parents[1] / 'app'
sys.path.insert(0, str(APP))
import orvix_lang as lang


class LocaleTests(unittest.TestCase):
    def test_plan_identity_not_guessed_from_text(self):
        for language, title in [('en', 'Trial'), ('fa', 'آزمایشی')]:
            lang.select({'Cookie': 'orvix_lang='+language})
            self.assertEqual(lang.display_plan('@trial'), title)
            self.assertEqual(lang.plan_key(title, '@trial', {'@trial'}), '@trial')
            self.assertEqual(lang.audit_detail('مدیر: A · @trial', 'plan').split(' · ')[1], title)
            for custom in ('آزمایشی', 'Trial', 'گروهی'):
                self.assertEqual(lang.display_plan(custom), custom)
                self.assertEqual(lang.plan_key(custom, '', set()), custom)
                self.assertTrue(lang.audit_detail('مدیر: A · '+custom, 'plan').endswith(' · '+custom))
            for duplicate in ('آزمایشی', 'Trial', 'trial'):
                with self.assertRaises(ValueError):
                    lang.plan_key(duplicate, '', {'@trial'})

    def test_disconnect_history_changes_language_not_storage(self):
        lang.select({'Cookie': 'orvix_lang=en'})
        detail = lang.disconnect_message(dict(disconnect='confirmed', matched=True, access='unchanged'))
        self.assertIn('تأیید شد', detail)
        peer = 'مدیر: Tester · '+detail
        self.assertIn('Selected sessions ended.', lang.audit_detail(peer, 'kickall'))
        lang.select({'Cookie': 'orvix_lang=fa'})
        self.assertEqual(lang.audit_detail(peer, 'kickall'), peer)

    def test_sign_in_language_and_direction(self):
        for browser, cookie, english in [
            ('', '', False), ('en-GB,en;q=0.9', '', True),
            ('fa-IR', 'orvix_lang=en', True), ('en', 'orvix_lang=fa', False),
            ('en;q=0,fa;q=0.3', '', False), ('de,fa;q=0.2,en-US;q=0.9', '', True),
            ('fa', 'orvix_lang=other', False), ('en', 'orvix_lang=other', True),
        ]:
            with self.subTest(browser=browser,cookie=cookie):
                lang.select({'Cookie': cookie, 'Accept-Language': browser})
                self.assertIs(lang.en(),english)
                page=lang.document(lang.login((APP/'login.html').read_text(),''))
                self.assertIn('lang="en" dir="ltr"' if english else 'lang="fa" dir="rtl"', page)
                self.assertIn('Admin sign-in' if english else 'ورود به پنل مدیریت',page)
                self.assertEqual(page.count('class="langSwitch"'),1)
                self.assertIn('name="otp"', page)

    def test_filter_controls_keep_their_contract(self):
        import dnschoices as dc
        import tempfile
        old = dc.PREF, dc.ROOT
        with tempfile.TemporaryDirectory() as folder:
            try:
                dc.PREF = Path(folder)/'prefs.json'
                dc.ROOT = Path(folder)
                (dc.ROOT/'settings.json').write_text('{"enabled": true}')
                for language, heading, button in [('en','My filters','Save permissions'),('fa','فیلترهای من','ذخیرهٔ اختیار مشترک‌ها')]:
                    lang.select({'Cookie':'orvix_lang='+language})
                    form=lambda op: '<form data-op="'+op+'">'
                    view=dc.user_ui('Tester', form, False)
                    self.assertIn(heading, view)
                    self.assertIn(button, dc.policy_ui(form))
                    self.assertIn('id="dns_ir"', view)
                    self.assertIn('value=default', view)
            finally:
                dc.PREF,dc.ROOT=old

    def test_renewal_policy_is_not_service_health(self):
        lang.select({'Accept-Language': 'en'})
        for mode in ['auto', 'http', 'tls-alpn', 'private', 'self-signed']:
            self.assertIn('Automatic', lang.renewal_policy(mode))
        self.assertIn('Manual', lang.renewal_policy('provided'))
        self.assertEqual('Unknown', lang.renewal_policy(''))
        lang.select({})
        self.assertIn('خودکار', lang.renewal_policy('tls-alpn'))
        self.assertIn('دستی', lang.renewal_policy('provided'))

    def test_script_nonce_never_rewrites_account_values(self):
        markup = '<bdi>u__NONCE__</bdi><script nonce="__NONCE__">run()</script>'
        self.assertEqual(lang.bind_nonce(markup, 'fresh'),
                         '<bdi>u__NONCE__</bdi><script nonce="fresh">run()</script>')

    def test_language_isolated(self):
        lang.select({'Cookie':'orvix_lang=fa'})
        copy_context().run(lang.select,{'Cookie':'orvix_lang=en'})
        self.assertFalse(lang.en())
        lang.select({'Cookie':'orvix_lang=en'})
        self.assertEqual(lang.T('خوب','OK'),'OK')
        lang.select({})
        self.assertFalse(lang.en())
