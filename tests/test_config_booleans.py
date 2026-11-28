#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
# Licensed under the GNU Affero General Public License v3.
# See LICENSE for details.
#

"""A switch in config.toml written in quotes.

``bool("false")`` is True. Read that way, ``stdio_allow_raw_json = "false"``
allowed raw_json, ``[oauth].dynamic_registration_enabled = "false"`` kept
open client registration, ``[admin].enabled = "false"`` started the portal
(and created its first user) and ``is_active = "false"`` left a token the
operator revoked by hand working. The words mean what they say now;
anything that is no spelling of a boolean is refused by the loader and
taken on the closed side by the token store and the portal switch.
"""

from __future__ import annotations

import logging
import os
import tempfile

import unittest

from zabbix_mcp.config import AppConfig, ConfigError, load_config, tomllib
from zabbix_mcp.token_store import TokenStore

SRV = '[zabbix.lab]\nurl = "http://zabbix.example.com"\napi_token = "tok"\n'


def _write(body: str) -> str:
    with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
        f.write(body)
        return f.name


def _load(body: str) -> AppConfig:
    path = _write(body)
    try:
        return load_config(path)
    finally:
        os.unlink(path)


class TestQuotedFalseIsFalse(unittest.TestCase):

    def setUp(self):
        logging.disable(logging.WARNING)

    def tearDown(self):
        logging.disable(logging.NOTSET)

    def test_server_section(self):
        cfg = _load('[server]\nstdio_allow_raw_json = "false"\n' + SRV)
        self.assertIs(cfg.server.stdio_allow_raw_json, False)

    def test_zabbix_entry(self):
        cfg = _load(SRV + 'read_only = "false"\nverify_ssl = "false"\nskip_version_check = "false"\n')
        srv = cfg.zabbix_servers["lab"]
        self.assertEqual((srv.read_only, srv.verify_ssl, srv.skip_version_check), (False, False, False))

    def test_oauth(self):
        cfg = _load(SRV + '[oauth]\nenabled = "false"\ndynamic_registration_enabled = "false"\n')
        self.assertIs(cfg.oauth.enabled, False)
        self.assertIs(cfg.oauth.dynamic_registration_enabled, False)

    def test_admin_ai_and_mail(self):
        cfg = _load(SRV + '[admin.ai]\nenabled = "false"\n[reporting.email]\nenabled = "false"\n'
                    'use_starttls = "false"\nuse_ssl = "false"\nverify_tls = "false"\n')
        self.assertIs(cfg.admin_ai.enabled, False)
        mail = cfg.reporting.email
        self.assertEqual((mail.enabled, mail.use_starttls, mail.use_ssl, mail.verify_tls),
                         (False, False, False, False))

    def test_token_revoked_by_hand_stays_revoked(self):
        store = TokenStore()
        store.load_from_config({"t": {"token_hash": "sha256:00", "is_active": "false",
                                      "read_only": "true"}})
        token = store.get_token("t")
        self.assertTrue(token.revoked)
        self.assertTrue(token.read_only)

    def test_admin_portal_stays_off(self):
        from zabbix_mcp.admin_bootstrap import bootstrap_admin_if_needed
        path = _write(SRV + '[admin]\nenabled = "false"\n')
        try:
            bootstrap_admin_if_needed(path)
            with open(path, "rb") as f:
                doc = tomllib.load(f)
        finally:
            os.unlink(path)
        self.assertNotIn("users", doc["admin"], "no first user for a portal that is off")


class TestWhatWorkedStillWorks(unittest.TestCase):

    def setUp(self):
        logging.disable(logging.WARNING)

    def tearDown(self):
        logging.disable(logging.NOTSET)

    def test_plain_booleans_and_defaults(self):
        cfg = _load('[server]\nstdio_allow_raw_json = true\n' + SRV + '[oauth]\nenabled = false\n')
        self.assertIs(cfg.server.stdio_allow_raw_json, True)
        self.assertIs(cfg.oauth.enabled, False)
        self.assertIs(cfg.oauth.dynamic_registration_enabled, True)
        srv = cfg.zabbix_servers["lab"]
        self.assertEqual((srv.read_only, srv.verify_ssl, srv.skip_version_check), (True, True, False))
        self.assertIs(cfg.reporting.email.use_starttls, True)

    def test_quoted_true_and_numbers_keep_their_meaning(self):
        cfg = _load('[server]\nstdio_allow_raw_json = "true"\n' + SRV + 'read_only = 0\n'
                    '[admin.ai]\nenabled = 1\n')
        self.assertIs(cfg.server.stdio_allow_raw_json, True)
        self.assertIs(cfg.zabbix_servers["lab"].read_only, False)
        self.assertIs(cfg.admin_ai.enabled, True)

    def test_token_plain_booleans(self):
        store = TokenStore()
        store.load_from_config({"a": {"token_hash": "sha256:01", "is_active": True, "read_only": False},
                                "b": {"token_hash": "sha256:02"}})
        a, b = store.get_token("a"), store.get_token("b")
        self.assertEqual((a.revoked, a.read_only, b.revoked, b.read_only), (False, False, False, True))


class TestNonsenseIsNotTrue(unittest.TestCase):

    def setUp(self):
        logging.disable(logging.WARNING)

    def tearDown(self):
        logging.disable(logging.NOTSET)

    def test_loader_refuses(self):
        with self.assertRaises(ConfigError) as ctx:
            _load('[server]\nstdio_allow_raw_json = "maybe"\n' + SRV)
        self.assertIn("stdio_allow_raw_json", str(ctx.exception))

    def test_bad_zabbix_switch_skips_only_that_entry(self):
        cfg = _load(SRV + 'read_only = "nope"\n[zabbix.ok]\nurl = "http://z2.example.com"\napi_token = "t"\n')
        self.assertIn("lab", cfg.skipped_zabbix_servers)
        self.assertIn("ok", cfg.zabbix_servers)

    def test_token_store_takes_the_closed_side(self):
        store = TokenStore()
        store.load_from_config({"t": {"token_hash": "sha256:03", "is_active": "maybe", "read_only": 2}})
        token = store.get_token("t")
        self.assertTrue(token.revoked)
        self.assertTrue(token.read_only)


if __name__ == "__main__":
    unittest.main()
