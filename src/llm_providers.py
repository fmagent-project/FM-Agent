"""LLM providers the configuration wizard knows by id, and their live model lists.

Standard library only: ``configure_llm.py`` runs before FM-Agent is configured,
so this must not import ``config``.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import urlparse

_MODEL_LIST_TIMEOUT_S = 30


@dataclass(frozen=True)
class KnownProvider:
    name: str
    # API style -> base URL, for the styles this provider is offered with.
    base_urls: dict[str, str]
    # Sent with FM-Agent's own requests to this provider's host, and to no other.
    headers: dict[str, str] = field(default_factory=dict)


KNOWN_PROVIDERS = {
    "openrouter": KnownProvider(
        name="OpenRouter",
        base_urls={"openai": "https://openrouter.ai/api/v1"},
    ),
    "trustedrouter": KnownProvider(
        name="TrustedRouter",
        base_urls={
            "openai": "https://api.trustedrouter.com/v1",
            "anthropic": "https://api.trustedrouter.com/v1",
        },
        headers={"X-Title": "FM-Agent"},
    ),
    "martllm": KnownProvider(
        name="MartLLM",
        base_urls={"openai": "https://api.martllm.com/v1"},
        headers={"X-Title": "FM-Agent"},
    ),
}


def provider_headers(base_url: str) -> dict[str, str]:
    """Extra headers for requests to ``base_url``; empty for most providers.

    Matched on the host rather than the provider id, because the id is the
    user's to choose and may point anywhere.
    """
    host = urlparse(base_url).hostname
    for provider in KNOWN_PROVIDERS.values():
        if host in {urlparse(url).hostname for url in provider.base_urls.values()}:
            return dict(provider.headers)
    return {}


def list_models(base_url: str) -> list[str]:
    """Return every model id ``base_url`` lists that FM-Agent can use, sorted.

    FM-Agent runs the model as an agent, so an entry that says which parameters
    it takes is left out unless ``tools`` is one of them. Most providers don't
    say, and all of theirs are kept. No API key is sent.
    """
    request = urllib.request.Request(
        base_url.rstrip("/") + "/models",
        headers={"Accept": "application/json", "User-Agent": "FM-Agent"},
    )
    try:
        with urllib.request.urlopen(request, timeout=_MODEL_LIST_TIMEOUT_S) as response:
            payload = json.loads(response.read())
    except urllib.error.HTTPError as exc:
        hint = " (this provider needs an API key to list them)" if exc.code in (401, 403) else ""
        raise RuntimeError(f"HTTP {exc.code}{hint}") from exc
    except (OSError, ValueError) as exc:
        raise RuntimeError(str(exc)) from exc

    entries = payload.get("data") if isinstance(payload, dict) else None
    models = set()
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            continue
        parameters = entry.get("supported_parameters")
        if not isinstance(parameters, list) or "tools" in parameters:
            models.add(entry["id"])
    if not models:
        raise RuntimeError("the provider listed no models")
    return sorted(models)
