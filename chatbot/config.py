"""Settings for the chatbot, read from chatbot/.env without third-party packages.

Real environment variables win over values in .env. Validation errors name the
variable, never its value, so a key can never end up in an error message.
"""

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

ENV_PATH = Path(__file__).resolve().parent / ".env"
MODES = ("mock", "real")
LLM_MODES = ("mock", "real", "offline", "auto")
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")
KEYS = (
    "COMPILER_MODE",
    "LLM_MODE",
    "LLM_BASE_URL",
    "LLM_API_KEY",
    "LLM_MODEL",
    "LLM_TEMPERATURE",
    "TF_API_KEY",
    "TF_BASE_URL",
    "TF_MODEL",
    "SUBQ_API_KEY",
    "SUBQ_BASE_URL",
    "SUBQ_MODEL",
)
# Explicit LLM_* values win; TF_* (Nebius) and SUBQ_* are accepted aliases.
ALIASES = (
    ("LLM_BASE_URL", ("TF_BASE_URL", "SUBQ_BASE_URL")),
    ("LLM_API_KEY", ("TF_API_KEY", "SUBQ_API_KEY")),
    ("LLM_MODEL", ("TF_MODEL", "SUBQ_MODEL")),
)
REQUIRED_FOR_REAL_LLM = tuple(target for target, _ in ALIASES)
MAX_TEMPERATURE = 2.0


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Settings:
    compiler_mode: str = "mock"
    llm_mode: str = "mock"
    llm_base_url: str = ""
    llm_model: str = ""
    llm_api_key: str = field(default="", repr=False)  # never shown in repr/logs
    llm_temperature: float = 0.0


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse simple KEY=VALUE lines. Comments, blank lines and unknown keys are ignored."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().removeprefix("export ").strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key in KEYS:
            values[key] = value
    return values


def _check_base_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ConfigError("LLM_BASE_URL cannot contain credentials, query or fragment")
    if parsed.scheme == "https" and parsed.hostname:
        return
    if parsed.scheme == "http" and parsed.hostname in LOCAL_HOSTS:
        return
    raise ConfigError("LLM_BASE_URL must be https (http is allowed only for 127.0.0.1/localhost)")


def _read_values(env_path: Path, environ) -> dict[str, str]:
    # The organizer's root .env is also supported. The chatbot .env and
    # process environment take precedence. Explicit test paths stay isolated.
    values = parse_env_file(ENV_PATH.parent.parent / ".env") if env_path == ENV_PATH else {}
    values.update(parse_env_file(env_path))
    for key in KEYS:
        if environ.get(key) is not None:
            values[key] = environ[key]
    return values


def _apply_aliases(values: dict[str, str]) -> None:
    for target, aliases in ALIASES:
        if not values.get(target, "").strip():
            values[target] = next((values[a] for a in aliases if values.get(a, "").strip()), "")


def _mode(values: dict[str, str], key: str) -> str:
    value = values.get(key, "").strip().lower() or "mock"
    modes = LLM_MODES if key == "LLM_MODE" else MODES
    if value not in modes:
        raise ConfigError(f"{key} must be one of: {', '.join(modes)}")
    return value


def _llm_mode(values: dict[str, str]) -> str:
    """LLM_MODE with "auto" resolved: real when the provider is fully configured."""
    mode = _mode(values, "LLM_MODE")
    if mode != "auto":
        return mode
    configured = all(values.get(k, "").strip() for k in REQUIRED_FOR_REAL_LLM)
    return "real" if configured else "offline"


def _temperature(values: dict[str, str]) -> float:
    raw = values.get("LLM_TEMPERATURE", "").strip()
    try:
        temperature = float(raw) if raw else 0.0
    except ValueError:
        raise ConfigError("LLM_TEMPERATURE must be a number") from None
    if not 0.0 <= temperature <= MAX_TEMPERATURE:
        raise ConfigError("LLM_TEMPERATURE must be between 0 and 2")
    return temperature


def _check_real_llm(settings: Settings) -> None:
    provided = (settings.llm_base_url, settings.llm_api_key, settings.llm_model)
    missing = [key for key, value in zip(REQUIRED_FOR_REAL_LLM, provided) if not value]
    if missing:
        raise ConfigError("LLM_MODE=real needs: " + ", ".join(missing))
    _check_base_url(settings.llm_base_url)


def load_settings(env_path: Path = ENV_PATH, environ=None) -> Settings:
    values = _read_values(env_path, os.environ if environ is None else environ)
    _apply_aliases(values)
    llm_mode = _llm_mode(values)
    temperature = _temperature(values)
    settings = Settings(
        compiler_mode=_mode(values, "COMPILER_MODE"),
        llm_mode=llm_mode,
        llm_base_url=values.get("LLM_BASE_URL", "").strip().rstrip("/"),
        llm_model=values.get("LLM_MODEL", "").strip(),
        llm_api_key=values.get("LLM_API_KEY", "").strip(),
        llm_temperature=temperature,
    )
    if settings.llm_mode == "real":
        _check_real_llm(settings)
    return settings
