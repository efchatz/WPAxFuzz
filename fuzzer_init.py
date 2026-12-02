import json
from typing import NamedTuple


class ConfigError(Exception):
    """The configuration file could not be read or parsed."""


class FuzzerConfig(NamedTuple):
    targeted_AP: str
    att_interface: str
    targeted_STA: str
    real_ap_ssid: str


def load_config(path="src/config.json"):
    # Keep the default path relative to the directory the user launched from.
    try:
        with open(path, encoding="utf-8") as config_file:
            config = json.load(config_file)
    except OSError as error:
        raise ConfigError(f"{path}: {error.strerror or error}") from error
    except UnicodeError as error:
        raise ConfigError(f"{path}: expected UTF-8 text") from error
    except json.JSONDecodeError as error:
        raise ConfigError(
            f"{path}:{error.lineno}:{error.colno}: {error.msg}"
        ) from error

    fields = (
        ("AP_info", "AP_MAC_ADDRESS"),
        ("ATT_interface_info", "ATTACKING_INTERFACE"),
        ("STA_info", "TARGETED_STA_MAC_ADDRESS"),
        ("AP_info", "AP_SSID"),
    )
    if not isinstance(config, dict):
        raise ConfigError(f"{path}: expected a JSON object")

    values = []
    for section, key in fields:
        if section not in config:
            raise ConfigError(f"{path}: missing section {section}")
        settings = config[section]
        if not isinstance(settings, dict):
            raise ConfigError(f"{path}: {section} must be a JSON object")
        if key not in settings:
            raise ConfigError(f"{path}: missing field {section}.{key}")
        value = settings[key]
        if not isinstance(value, str):
            raise ConfigError(f"{path}: {section}.{key} must be a string")
        values.append(value)

    return FuzzerConfig(*values)
