# -*- coding: utf-8 -*-

import json
from os.path import dirname, exists, join
import unittest

from onelogin.saml2.auth import OneLogin_Saml2_Auth
from onelogin.saml2.utils import OneLogin_Saml2_Utils

try:
    from urllib.parse import parse_qs, urlparse
except ImportError:
    from urlparse import parse_qs, urlparse


class OneLogin_Saml2_Redirect_Test(unittest.TestCase):
    settings_path = join(dirname(dirname(dirname(dirname(__file__)))), "settings")

    def loadSettingsJSON(self, name="settings1.json"):
        filename = join(self.settings_path, name)
        if exists(filename):
            with open(filename, "r") as stream:
                return json.load(stream)
        raise Exception("Settings json file does not exist")

    def get_request(self):
        return {"http_host": "example.com", "script_name": "/index.html", "get_data": {}}

    def testRedirectToUntrustedRelayStateFallsBackToDefaultUrl(self):
        request_data = self.get_request()
        request_data["get_data"]["RelayState"] = "https://attacker.example/login"
        auth = OneLogin_Saml2_Auth(request_data, old_settings=self.loadSettingsJSON())

        self.assertEqual(auth.redirect_to(), "http://example.com/index.html")

    def testRedirectToProtocolRelativeRelayStateIsRejected(self):
        request_data = self.get_request()
        request_data["get_data"]["RelayState"] = "//attacker.example/login"
        auth = OneLogin_Saml2_Auth(request_data, old_settings=self.loadSettingsJSON())

        self.assertEqual(auth.redirect_to(), "http://example.com/index.html")

    def testRedirectToUserInfoRelayStateIsRejected(self):
        request_data = self.get_request()
        request_data["get_data"]["RelayState"] = "https://example.com@attacker.example/login"
        auth = OneLogin_Saml2_Auth(request_data, old_settings=self.loadSettingsJSON())

        self.assertEqual(auth.redirect_to(), "http://example.com/index.html")

    def testRedirectToSameHostSubdomainAndPortIsAllowed(self):
        request_data = self.get_request()
        request_data["get_data"]["RelayState"] = "https://app.example.com:8443/deep/link"
        auth = OneLogin_Saml2_Auth(request_data, old_settings=self.loadSettingsJSON())

        self.assertEqual(auth.redirect_to(), "https://app.example.com:8443/deep/link")

    def testRedirectToRelativeUrlUsesRequestHost(self):
        request_data = self.get_request()
        request_data["get_data"]["RelayState"] = "/deep/link?value=1"
        auth = OneLogin_Saml2_Auth(request_data, old_settings=self.loadSettingsJSON())

        self.assertEqual(auth.redirect_to(), "http://example.com/deep/link?value=1")

    def testRedirectToConfiguredTrustedDomain(self):
        settings = self.loadSettingsJSON()
        settings["security"]["trustedDomains"] = ["trusted.example"]
        request_data = self.get_request()
        request_data["get_data"]["RelayState"] = "https://app.trusted.example:9443/deep/link"
        auth = OneLogin_Saml2_Auth(request_data, old_settings=settings)

        self.assertEqual(auth.redirect_to(), "https://app.trusted.example:9443/deep/link")

    def testRedirectToUntrustedExplicitUrlFallsBackToDefaultUrl(self):
        auth = OneLogin_Saml2_Auth(self.get_request(), old_settings=self.loadSettingsJSON())

        self.assertEqual(auth.redirect_to("https://attacker.example/login"), "http://example.com/index.html")

    def testLoginAndLogoutRejectUntrustedReturnTo(self):
        auth = OneLogin_Saml2_Auth(self.get_request(), old_settings=self.loadSettingsJSON())

        login_relay_state = parse_qs(urlparse(auth.login("https://attacker.example/login"))[4])["RelayState"][0]
        logout_relay_state = parse_qs(urlparse(auth.logout("https://attacker.example/login"))[4])["RelayState"][0]

        self.assertEqual(login_relay_state, "http://example.com/index.html")
        self.assertEqual(logout_relay_state, "http://example.com/index.html")

    def testTrustedDomainsCanBeConfiguredAtTopLevel(self):
        settings = self.loadSettingsJSON()
        settings["trustedDomains"] = "trusted.example"
        auth = OneLogin_Saml2_Auth(self.get_request(), old_settings=settings)

        self.assertTrue(OneLogin_Saml2_Utils.is_safe_redirect_url("https://trusted.example/path", self.get_request(), auth.get_trusted_domains()))
