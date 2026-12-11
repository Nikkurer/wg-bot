"""Загрузка и валидация конфигурации wg-bot."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

import yaml

# Обязательные ключи в config.yaml (секреты — только через env)
REQUIRED_KEYS = ("WG_SUBNET", "ALLOWED_USERS")

# Пути по умолчанию внутри контейнера (стандартный docker-compose mount)
DEFAULT_CLIENT_DIR = "/var/lib/wg/clients"
DEFAULT_USERS_FILE = "/app/state/users.json"
DEFAULT_WG_ADMIN_SOCKET = "/run/wg-admin/wg-admin.sock"

ENV_OVERRIDES = {
    "TELEGRAM_TOKEN": "TELEGRAM_TOKEN",
    "USERS_FILE": "USERS_FILE",
    "WG_ADMIN_SOCKET": "WG_ADMIN_SOCKET",
}


class ConfigError(Exception):
    """Ошибка загрузки или валидации конфигурации."""


@dataclass(frozen=True)
class BotConfig:
    """Конфигурация бота."""

    client_dir: str
    wg_subnet: str
    telegram_token: str
    allowed_users: List[int]

    wg_interface: Optional[str] = None  # из wg-admin при старте

    users_file: str = "users.json"
    wg_config_dir: Optional[str] = None
    server_public_key: Optional[str] = None
    server_ip: Optional[str] = None

    # v2 / wg-install RU
    wg_admin_socket: str = "/run/wg-admin/wg-admin.sock"
    wg_subnet_v6: Optional[str] = None
    server_endpoint: Optional[str] = None
    wg_client_port: int = 443
    wg_mtu: int = 1420
    wg_dns: str = "10.66.66.1"
    client_allowed_ips: str = "0.0.0.0/0, ::/0"
    persistent_keepalive: int = 25
    status_online_threshold_sec: int = 180
    client_profile_template: Optional[str] = None
    wg_backend: str = "wireguard"
    wg_mon_socket: Optional[str] = None

    def as_dict(self) -> dict:
        """Словарь для обратной совместимости с handlers v1."""
        return {
            "WG_INTERFACE": self.wg_interface,
            "CLIENT_DIR": self.client_dir,
            "WG_SUBNET": self.wg_subnet,
            "TELEGRAM_TOKEN": self.telegram_token,
            "ALLOWED_USERS": self.allowed_users,
            "USERS_FILE": self.users_file,
            "WG_CONFIG_DIR": self.wg_config_dir,
            "SERVER_PUBLIC_KEY": self.server_public_key,
            "SERVER_IP": self.server_ip,
            "WG_ADMIN_SOCKET": self.wg_admin_socket,
            "WG_SUBNET_V6": self.wg_subnet_v6,
            "SERVER_ENDPOINT": self.server_endpoint,
            "WG_CLIENT_PORT": self.wg_client_port,
            "WG_MTU": self.wg_mtu,
            "WG_DNS": self.wg_dns,
            "CLIENT_ALLOWED_IPS": self.client_allowed_ips,
            "PERSISTENT_KEEPALIVE": self.persistent_keepalive,
            "STATUS_ONLINE_THRESHOLD_SEC": self.status_online_threshold_sec,
        }

    def endpoint_host(self) -> str:
        """Hostname или IP для client Endpoint (SERVER_ENDPOINT или SERVER_IP)."""
        return self.server_endpoint or self.server_ip or ""

    def client_endpoint(self) -> str:
        """Endpoint, который попадёт в клиентский профиль."""
        if self.client_profile_template is not None:
            section = ""
            for raw in self.client_profile_template.splitlines():
                line = raw.partition("#")[0].strip()
                if line.startswith("["):
                    section = line
                key, separator, value = line.partition("=")
                if section == "[Peer]" and separator and key.strip().lower() == "endpoint":
                    return value.strip()
            return ""
        host = self.endpoint_host()
        if not host:
            return ""
        return f"{host}:{self.wg_client_port}"


def load_config(path: str, *, check_client_dir: bool = True) -> BotConfig:
    """Загружает конфигурацию из YAML с env overrides.

    Args:
        path: Путь к config.yaml.
        check_client_dir: Если True, CLIENT_DIR должен существовать.

    Raises:
        ConfigError: Невалидный или неполный конфиг.
    """
    if not path or not os.path.exists(path):
        raise ConfigError(f"Config file not found: {path}")

    if os.path.isdir(path):
        raise ConfigError(
            f"Config path is a directory, not a file: {path}. "
            "Docker создаёт каталог, если файла на хосте не было при первом запуске — "
            "удалите его, положите config.yaml и используйте mount каталога (HOST_CONFIG_DIR)."
        )

    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
    except IsADirectoryError as e:
        raise ConfigError(
            f"Config path is a directory: {path}. "
            "Проверьте HOST_CONFIG_DIR и наличие config.yaml на хосте."
        ) from e

    if not isinstance(raw, dict):
        raise ConfigError("Config root must be a mapping")

    for key in REQUIRED_KEYS:
        if key not in raw:
            raise ConfigError(f"Missing required config key: {key}")

    allowed = raw["ALLOWED_USERS"]
    if not isinstance(allowed, list) or not allowed:
        raise ConfigError("ALLOWED_USERS must be a non-empty list")

    try:
        allowed_users = [int(uid) for uid in allowed]
    except (TypeError, ValueError) as e:
        raise ConfigError(f"ALLOWED_USERS must contain integers: {e}") from e

    token = os.environ.get("TELEGRAM_TOKEN") or _optional_str(raw.get("TELEGRAM_TOKEN"))
    if not token or str(token).startswith("REPLACE"):
        raise ConfigError("Set TELEGRAM_TOKEN in environment (recommended for Docker)")

    client_dir = str(raw.get("CLIENT_DIR", DEFAULT_CLIENT_DIR))
    if check_client_dir and not os.path.isdir(client_dir):
        raise ConfigError(f"CLIENT_DIR not found: {client_dir}")

    backend = raw.get("WG_BACKEND", "wireguard")
    if backend not in ("wireguard", "amneziawg-docker"):
        raise ConfigError("WG_BACKEND must be wireguard or amneziawg-docker")
    cfg = BotConfig(
        client_dir=client_dir,
        wg_subnet=str(raw["WG_SUBNET"]),
        telegram_token=str(token),
        allowed_users=allowed_users,
        users_file=str(raw.get("USERS_FILE", DEFAULT_USERS_FILE)),
        wg_config_dir=_optional_str(raw.get("WG_CONFIG_DIR")),
        server_public_key=_optional_str(raw.get("SERVER_PUBLIC_KEY")),
        server_ip=_optional_str(raw.get("SERVER_IP")),
        wg_admin_socket=str(raw.get("WG_ADMIN_SOCKET", DEFAULT_WG_ADMIN_SOCKET)),
        wg_subnet_v6=_optional_str(raw.get("WG_SUBNET_V6")),
        server_endpoint=_optional_str(raw.get("SERVER_ENDPOINT")),
        wg_client_port=int(raw.get("WG_CLIENT_PORT", 443)),
        wg_mtu=int(raw.get("WG_MTU", 1420)),
        wg_dns=str(raw.get("WG_DNS", "10.66.66.1")),
        client_allowed_ips=str(raw.get("CLIENT_ALLOWED_IPS", "0.0.0.0/0, ::/0")),
        persistent_keepalive=int(raw.get("PERSISTENT_KEEPALIVE", 25)),
        status_online_threshold_sec=int(raw.get("STATUS_ONLINE_THRESHOLD_SEC", 180)),
        client_profile_template=_load_profile_template(path, raw.get("CLIENT_PROFILE_TEMPLATE")),
        wg_backend=backend,
        wg_mon_socket=os.environ.get("WG_MON_SOCKET") or _optional_str(raw.get("WG_MON_SOCKET")),
    )

    for cfg_field, env_name in ENV_OVERRIDES.items():
        env_val = os.environ.get(env_name)
        if not env_val:
            continue
        if cfg_field == "TELEGRAM_TOKEN":
            object.__setattr__(cfg, "telegram_token", env_val)
        elif cfg_field == "USERS_FILE":
            object.__setattr__(cfg, "users_file", env_val)
        elif cfg_field == "WG_ADMIN_SOCKET":
            object.__setattr__(cfg, "wg_admin_socket", env_val)

    return cfg


def _optional_str(value) -> Optional[str]:
    if value is None:
        return None
    s = str(value).strip()
    return s or None


def _load_profile_template(config_path: str, value) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ConfigError("CLIENT_PROFILE_TEMPLATE must be a file path")
    try:
        return (Path(config_path).parent / value).read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ConfigError("Could not read CLIENT_PROFILE_TEMPLATE") from exc
