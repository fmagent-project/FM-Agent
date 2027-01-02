"""Unit tests for the known LLM providers and the wizard's live model list."""

import io
import json
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from src import configure_llm, llm_client, llm_providers, opencode_trace

TRUSTEDROUTER = "https://api.trustedrouter.com/v1"
MARTLLM = "https://api.martllm.com/v1"
OPENROUTER = "https://openrouter.ai/api/v1"


def serve(payload, status=200):
    """Patch urlopen to answer with ``payload``; the mock records the request."""
    if status != 200:
        error = urllib.error.HTTPError("https://x", status, "refused", {}, io.BytesIO(b""))
        return mock.patch("urllib.request.urlopen", side_effect=error)
    response = mock.MagicMock(status=200)
    response.__enter__.return_value = response
    response.read.return_value = json.dumps(payload).encode("utf-8")
    return mock.patch("urllib.request.urlopen", return_value=response)


class ListModelsTest(unittest.TestCase):
    def test_whole_list_less_models_without_tools(self):
        # As long as the real list, so that a cut would show.
        entries = [
            {"id": f"vendor/model-{n:04}", "supported_parameters": ["tools"] if n % 4 else ["seed"]}
            for n in range(1200, 0, -1)
        ]
        with serve({"data": entries + [{"id": "vendor/says-nothing"}, {}]}) as urlopen:
            models = llm_providers.list_models(TRUSTEDROUTER + "/")

        self.assertEqual(len(models), 901)
        self.assertEqual(models, sorted(models))
        self.assertIn("vendor/says-nothing", models)
        self.assertNotIn("vendor/model-0004", models)
        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, "https://api.trustedrouter.com/v1/models")
        self.assertFalse(request.has_header("Authorization"))

    def test_reasons_for_no_list(self):
        for patched, reason in (
            (serve({}, status=401), "needs an API key"),
            (serve({}, status=503), "HTTP 503"),
            (serve({"data": []}), "listed no models"),
            (serve(["unexpected"]), "listed no models"),
        ):
            with self.subTest(reason=reason), patched, self.assertRaisesRegex(RuntimeError, reason):
                llm_providers.list_models(OPENROUTER)


class ProviderHeadersTest(unittest.TestCase):
    def test_only_trustedrouter_gets_the_app_title(self):
        self.assertEqual(llm_providers.provider_headers(TRUSTEDROUTER), {"X-Title": "FM-Agent"})
        for url in (OPENROUTER, "https://api.trustedrouter.com.example.net/v1", ""):
            self.assertEqual(llm_providers.provider_headers(url), {})

    def test_martllm_gets_the_app_title(self):
        self.assertEqual(llm_providers.provider_headers(MARTLLM), {"X-Title": "FM-Agent"})
        self.assertEqual(llm_providers.provider_headers("https://api.martllm.com.example.net/v1"), {})

    def test_opencode_block_carries_it(self):
        for url, expected in ((TRUSTEDROUTER, {"X-Title": "FM-Agent"}), (OPENROUTER, None)):
            llm = opencode_trace.settings.llm.model_copy(
                update={"api_key": "k", "provider": "p", "base_url": url}
            )
            with self.subTest(url=url), mock.patch.object(opencode_trace.settings, "llm", llm):
                options = opencode_trace._opencode_provider_config()["provider"]["p"]["options"]
                self.assertEqual(options.get("headers"), expected)

    def test_native_messages_request_carries_it(self):
        for url, expected in ((TRUSTEDROUTER, "FM-Agent"), (OPENROUTER, None)):
            with (
                self.subTest(url=url),
                mock.patch.object(llm_client, "LLM_API_BASE_URL", url),
                serve({"content": [{"type": "text", "text": "ok"}]}) as urlopen,
            ):
                llm_client._anthropic_create("anthropic/claude-sonnet-4.6", [{"role": "user", "content": "hi"}])
                self.assertEqual(urlopen.call_args.args[0].get_header("X-title"), expected)


class WizardTest(unittest.TestCase):
    def run_prompts(self, answers):
        output = io.StringIO()
        with (
            mock.patch("builtins.input", side_effect=answers),
            mock.patch.object(configure_llm, "getpass", return_value="secret"),
            redirect_stdout(output),
        ):
            config, _validate = configure_llm.prompt_for_config()
        return config, output.getvalue()

    def test_trustedrouter_fills_in_its_name_and_base_url(self):
        for protocol, style in (("1", "openai"), ("2", "anthropic")):
            config, _ = self.run_prompts(["trustedrouter", "", protocol, "", "deepseek/deepseek-v4-flash", ""])
            self.assertEqual(
                (config.provider_name, config.api_style, config.base_url, config.model_id),
                ("TrustedRouter", style, TRUSTEDROUTER, "deepseek/deepseek-v4-flash"),
            )

    def test_martllm_fills_in_its_name_and_base_url(self):
        config, _ = self.run_prompts(["martllm", "", "1", "", "deepseek/deepseek-v4-flash", ""])
        self.assertEqual(
            (config.provider_name, config.api_style, config.base_url, config.model_id),
            ("MartLLM", "openai", MARTLLM, "deepseek/deepseek-v4-flash"),
        )

    def test_martllm_has_no_anthropic_base_url(self):
        config, _ = self.run_prompts(["martllm", "", "2", "", "a/model", ""])
        self.assertEqual(config.base_url, "https://api.anthropic.com/v1")

    def test_other_defaults_are_unchanged(self):
        for provider, protocol, base_url in (
            ("", "1", OPENROUTER),
            ("", "2", "https://api.anthropic.com/v1"),
            ("custom", "1", OPENROUTER),
        ):
            config, _ = self.run_prompts([provider, "", protocol, "", "a/model", ""])
            self.assertEqual(config.base_url, base_url)

    def test_model_can_be_searched_and_picked_by_number(self):
        with serve({"data": [{"id": "z/one"}, {"id": "a/Sonnet-2"}, {"id": "a/sonnet-1"}]}) as urlopen:
            config, output = self.run_prompts(["trustedrouter", "", "1", "", "?", "sonnet?", "2", ""])
        self.assertEqual(config.model_id, "a/sonnet-1")
        self.assertIn("3 of 3 models", output)
        self.assertIn("2 of 3 models", output)
        self.assertEqual(urlopen.call_count, 1)

    def test_model_can_be_typed_when_the_list_fails(self):
        with serve({}, status=401):
            config, output = self.run_prompts(["custom", "", "1", "", "?", "any/model", ""])
        self.assertEqual(config.model_id, "any/model")
        self.assertIn("needs an API key", output)


class ModelsCommandTest(unittest.TestCase):
    def run_models(self, *argv, toml=""):
        output, errors = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "fm-agent.toml").write_text(toml, encoding="utf-8")
            args = configure_llm._parse_args(["models", *argv])
            with (
                mock.patch.dict("os.environ", {}, clear=True),
                mock.patch.object(configure_llm.Path, "home", return_value=root),
                serve({"data": [{"id": "a/x"}, {"id": "b/y"}]}) as urlopen,
                redirect_stdout(output),
                redirect_stderr(errors),
            ):
                code = configure_llm.run_model_list(root, args.search, args.provider)
        return code, output.getvalue(), urlopen.call_args.args[0].full_url

    def test_lists_the_configured_provider(self):
        toml = '[llm]\nbase_url = "https://gateway.example/v1"\n'
        self.assertEqual(self.run_models(toml=toml), (0, "a/x\nb/y\n", "https://gateway.example/v1/models"))

    def test_searches_a_known_provider(self):
        self.assertEqual(
            self.run_models("B/", "--provider", "trustedrouter"),
            (0, "b/y\n", f"{TRUSTEDROUTER}/models"),
        )

    def test_lists_martllm(self):
        self.assertEqual(self.run_models("--provider", "martllm"), (0, "a/x\nb/y\n", f"{MARTLLM}/models"))

    def test_no_match_is_an_error(self):
        with self.assertRaisesRegex(configure_llm.ConfigWizardError, "No model of .* matches 'nope'"):
            self.run_models("nope")


if __name__ == "__main__":
    unittest.main()
