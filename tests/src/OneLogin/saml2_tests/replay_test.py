# -*- coding: utf-8 -*-

import unittest

from onelogin.saml2.replay import OneLogin_Saml2_InMemoryReplayStore


class OneLogin_Saml2_Replay_Test(unittest.TestCase):
    def testExpiredAssertionsAreCleanedUp(self):
        store = OneLogin_Saml2_InMemoryReplayStore()

        self.assertTrue(store.consume("_assertion", 100, now=90))
        self.assertTrue(store.is_used("_assertion", now=99))

        store.clear_expired(now=100)
        self.assertFalse(store.is_used("_assertion", now=100))
        self.assertTrue(store.consume("_assertion", 200, now=100))

    def testAssertionCanOnlyBeConsumedOnce(self):
        store = OneLogin_Saml2_InMemoryReplayStore()

        self.assertTrue(store.consume("_assertion", 200, now=100))
        self.assertFalse(store.consume("_assertion", 200, now=101))
