#
# Zabbix MCP Server
# Copyright (C) 2026 initMAX s.r.o.
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Affero General Public License as published by the Free
# Software Foundation, version 3.
#

"""The AI providers of the report template editor: which model is used when none
is entered, what is sent, and what an administrator reads when it fails."""

import io
import json
import re
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.error import HTTPError

from zabbix_mcp.admin import ai_template
from zabbix_mcp.admin.ai_template import PROVIDER_DEFAULTS, AIProviderError, get_provider
from zabbix_mcp.config import AdminAIConfig

ROOT = Path(ai_template.__file__).parent


def _provider(name: str, **options):
    return get_provider(SimpleNamespace(admin_ai=AdminAIConfig(
        provider=name, api_key="k", api_base="https://x.openai.azure.com/openai/deployments/d" if "azure" in name else "",
        **options)))


def _answer(provider, body=None, status=200):
    """(what the provider was sent, the result) with *body* as the answer."""
    sent = []

    def opened(request, *_args):
        sent.append(json.loads(request.data))
        if status != 200:
            raise HTTPError(request.full_url, status, "no", {}, io.BytesIO(b"{}"))
        return mock.MagicMock(__enter__=lambda s: io.BytesIO(json.dumps(body).encode()))
    with mock.patch.object(ai_template, "_open", opened):
        return sent, provider.generate("system", "user")


class TestModels(unittest.TestCase):

    def test_no_page_names_a_model_of_its_own(self):
        """A model that is switched off is corrected in PROVIDER_DEFAULTS, and nowhere else."""
        named = re.compile(r"claude-(opus|sonnet|haiku|fable)-\d|gpt-\d|gemini-\d|llama-?\d|GPT-\d")
        for path in [*ROOT.glob("templates/**/*.html"), ROOT.parent / "config.py"]:
            self.assertIsNone(named.search(path.read_text(encoding="utf-8")), path.name)

    def test_the_default_is_used_when_none_is_entered(self):
        for name, (_base, model) in PROVIDER_DEFAULTS.items():
            self.assertEqual(_provider(name).model, model)
            self.assertEqual(_provider(name, model="own").model, "own")


class TestAnswers(unittest.TestCase):

    def test_azure_is_sent_the_limit_reasoning_models_take(self):
        sent, text = _answer(_provider("azure-openai"), {"choices": [{"message": {"content": "ok"}}]})
        self.assertEqual((text, sent[0]["max_completion_tokens"]), ("ok", 16000))
        self.assertNotIn("max_tokens", sent[0])

    def test_an_answer_that_takes_too_long_says_what_to_change(self):
        config = SimpleNamespace(admin_ai=AdminAIConfig(provider="ollama", timeout=7))
        with mock.patch.object(ai_template, "_open", side_effect=TimeoutError("The read operation timed out")):
            with self.assertRaisesRegex(AIProviderError, "within 7 seconds. Raise Timeout"):
                ai_template.generate_template(config, "a report of the availability of all hosts")

    def test_a_model_that_is_gone(self):
        for name in PROVIDER_DEFAULTS:
            with self.assertRaisesRegex(AIProviderError, "HTTP 404.*switched off.*Clear the Model field"):
                _answer(_provider(name), status=404)

    def test_a_template_that_was_cut_off_is_not_returned(self):
        cut = {"anthropic": {"stop_reason": "max_tokens", "content": [{"type": "text", "text": "<ht"}]},
               "gemini": {"candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": [{"text": "<ht"}]}}]}}
        for name in PROVIDER_DEFAULTS:
            body = cut.get(name, {"choices": [{"finish_reason": "length", "message": {"content": "<ht"}}]})
            with self.assertRaisesRegex(AIProviderError, "Raise Max Tokens"):
                _answer(_provider(name), body)


if __name__ == "__main__":
    unittest.main()
