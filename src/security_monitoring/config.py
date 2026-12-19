"""Configuration loading for the security monitoring demo."""

import json
import logging
import os
from copy import deepcopy
from pathlib import Path

LOGGER = logging.getLogger(__name__)

DEFAULT_CONFIG = {
    "vulners": {
        "base_url": "https://vulners.com/api/v3/search/id/",
        "timeout_seconds": 10,
        "max_retries": 1,
        "api_key_env": "VULNERS_API_KEY",
    },
    "virustotal": {
        "base_url": "https://www.virustotal.com/api/v3",
        "timeout_seconds": 10,
        "max_retries": 1,
        "api_key_env": "VT_API_KEY",
        "max_ips_per_run": 4,
        "min_interval_seconds": 15,
    },
    "analysis": {
        "cvss_threshold": 7.0,
        "frequency_reference": 5,
        "risk_thresholds": {
            "low": 25.0,
            "medium": 50.0,
            "high": 75.0,
        },
    },
    "paths": {
        "log_file": "logs/monitor.log",
        "output_dir": "reports",
        "vulners_cache": "data/vulners_cache.json",
        "virustotal_cache": "data/virustotal_cache.json",
    },
}


def _load_dotenv_file():
    """Load simple KEY=VALUE pairs from project-root .env without overriding OS vars."""
    env_path = Path(__file__).resolve().parents[2] / ".env"
    if not env_path.exists():
        return
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip("\"").strip("\'")
            if key and key not in os.environ:
                os.environ[key] = value
    except OSError as exc:
        LOGGER.warning("Cannot read optional .env file: %s", exc)


def load_config(config_path=None):
    """Load JSON settings and merge them with safe defaults.

    Missing optional config files do not prevent the monitor from starting.
    """
    _load_dotenv_file()
    config = deepcopy(DEFAULT_CONFIG)
    if not config_path:
        return config

    path = Path(config_path)
    if not path.exists():
        LOGGER.warning("Config file %s was not found; defaults will be used", path)
        return config

    try:
        with path.open("r", encoding="utf-8") as file_obj:
            supplied = json.load(file_obj)
        if not isinstance(supplied, dict):
            raise ValueError("The configuration root must be a JSON object")
        _deep_merge(config, supplied)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        LOGGER.error("Cannot read config %s: %s. Defaults will be used", path, exc)

    return config


def _deep_merge(target, supplied):
    for key, value in supplied.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            _deep_merge(target[key], value)
        else:
            target[key] = value


def get_vulners_api_key(config):
    """Read the optional Vulners API key from the environment, never from source."""
    env_name = config.get("vulners", {}).get("api_key_env", "VULNERS_API_KEY")
    return os.getenv(env_name)


def get_virustotal_api_key(config):
    """Read the VirusTotal API key from the environment, never from source."""
    env_name = config.get("virustotal", {}).get("api_key_env", "VT_API_KEY")
    return os.getenv(env_name)
