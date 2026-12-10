"""Локальное управление client keys, IP и файлами (.conf / .json)."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from wg_bot.config import BotConfig
from wg_bot.messages import CLIENT_ALREADY_EXISTS, CLIENT_NOT_FOUND, INVALID_CLIENT_NAME

NAME_PATTERN = re.compile(r"^[a-z0-9_-]+$")
PRIVATE_TOKEN = "__WGCTL_PRIVATE_KEY__"
ADDRESS_TOKEN = "__WGCTL_ADDRESS__"
SERVER_TOKEN = "__WGCTL_SERVER_PUBLIC_KEY__"
PROFILE_SLOTS = {
    ("[Interface]", "privatekey"): PRIVATE_TOKEN,
    ("[Interface]", "address"): ADDRESS_TOKEN,
    ("[Peer]", "publickey"): SERVER_TOKEN,
}


class ClientManagerError(Exception):
    """Ошибка client_manager."""


@dataclass
class ClientRecord:
    name: str
    pubkey: str
    client_ip: str
    conf_path: str
    client_ip_v6: Optional[str] = None
    created_at: Optional[str] = None
    owner: Optional[int] = None


@dataclass
class ProfileIssue:
    name: str
    actor_id: int
    private_key: str = field(repr=False)
    public_key: str
    old_public_key: Optional[str] = None
    peer_applied: bool = False
    document_sent: bool = False
    reissue: bool = False


class ClientManager:
    """Keygen, IP allocation, client conf и файлы в CLIENT_DIR."""

    def __init__(
        self,
        cfg: BotConfig,
        logger: Optional[logging.Logger] = None,
        *,
        verify_dir: bool = True,
    ):
        self.cfg = cfg
        self.client_dir = cfg.client_dir
        self.wg_subnet = ipaddress.ip_network(cfg.wg_subnet)
        self.wg_subnet_v6 = (
            ipaddress.ip_network(cfg.wg_subnet_v6) if cfg.wg_subnet_v6 else None
        )
        self.logger = logger or logging.getLogger("client_manager")

        os.makedirs(self.client_dir, exist_ok=True)
        if verify_dir:
            self._check_client_dir()
        if cfg.client_profile_template is not None:
            self._validate_profile_template(cfg.client_profile_template)

    def _check_client_dir(self) -> None:
        uid = os.getuid()
        st = os.stat(self.client_dir)
        if st.st_uid != uid:
            raise ClientManagerError(f"CLIENT_DIR must be owned by UID {uid}")
        if st.st_mode & 0o077:
            raise ClientManagerError(
                "CLIENT_DIR must not be group/other writable/readable"
            )

    @staticmethod
    def validate_name(name: str) -> None:
        if not name or not NAME_PATTERN.fullmatch(name.lower()):
            raise ClientManagerError(INVALID_CLIENT_NAME)

    def name_exists(self, name: str) -> bool:
        self.validate_name(name)
        return os.path.exists(self._meta_path(name)) or os.path.exists(
            self._conf_path(name)
        )

    def generate_keypair(self) -> Tuple[str, str]:
        """wg genkey / wg pubkey без sudo."""
        try:
            priv = subprocess.run(
                ["wg", "genkey"],
                capture_output=True,
                text=True,
                check=True,
                env={"PATH": "/usr/bin:/bin"},
            ).stdout.strip()
            pub = subprocess.run(
                ["wg", "pubkey"],
                input=priv + "\n",
                capture_output=True,
                text=True,
                check=True,
                env={"PATH": "/usr/bin:/bin"},
            ).stdout.strip()
        except subprocess.CalledProcessError as e:
            raise ClientManagerError("Failed to generate WireGuard keypair") from e
        self.logger.debug("Generated keypair for new client")
        return priv, pub

    def parse_peer_ips(self, allowed_ips: List[str]) -> Tuple[str, Optional[str]]:
        """Разбирает allowed_ips peer-а из wg-admin на IPv4 и IPv6 для client conf."""
        ipv4 = []
        ipv6 = []
        for cidr in allowed_ips:
            try:
                iface = ipaddress.ip_interface(cidr)
            except ValueError:
                continue
            addresses = ipv4 if iface.version == 4 else ipv6
            addresses.append(cidr)
        if not ipv4 and not ipv6:
            raise ClientManagerError("Peer has no address in allowed_ips")
        return ", ".join(ipv4), ", ".join(ipv6) or None

    def derive_ipv6_from_ipv4(self, client_ip: str) -> Optional[str]:
        """Строит IPv6 клиента по последнему октету IPv4 (fd66:66::N/128)."""
        if not self.wg_subnet_v6:
            return None
        host = client_ip.split(",", 1)[0].split("/")[0]
        last = int(host.split(".")[-1])
        v6 = ipaddress.ip_address(int(self.wg_subnet_v6.network_address) + last)
        if v6 not in self.wg_subnet_v6:
            raise ClientManagerError(f"IPv6 {v6} is outside configured subnet")
        return f"{v6}/128"

    def build_client_conf(
        self,
        private_key: str,
        client_ip: str,
        client_ip_v6: Optional[str] = None,
        *,
        server_public_key: Optional[str] = None,
    ) -> str:
        cfg = self.cfg
        server_public_key = server_public_key or cfg.server_public_key
        if not server_public_key:
            raise ClientManagerError("SERVER_PUBLIC_KEY not configured")

        addresses = ", ".join(filter(None, (client_ip, client_ip_v6)))

        if cfg.client_profile_template is not None:
            return (
                cfg.client_profile_template.replace(PRIVATE_TOKEN, private_key)
                .replace(ADDRESS_TOKEN, addresses)
                .replace(SERVER_TOKEN, server_public_key)
            )

        endpoint = cfg.client_endpoint()
        if not endpoint:
            raise ClientManagerError("SERVER_ENDPOINT or SERVER_IP not configured")

        lines = [
            "[Interface]",
            f"PrivateKey = {private_key}",
            f"Address = {addresses}",
            f"DNS = {cfg.wg_dns}",
            f"MTU = {cfg.wg_mtu}",
            "",
            "[Peer]",
            f"PublicKey = {server_public_key}",
            f"AllowedIPs = {cfg.client_allowed_ips}",
            f"Endpoint = {endpoint}",
            f"PersistentKeepalive = {cfg.persistent_keepalive}",
            "",
        ]
        return "\n".join(lines)

    @staticmethod
    def _validate_profile_template(template: str) -> None:
        remaining = dict(PROFILE_SLOTS)
        sections = set()
        section = ""
        for raw in template.splitlines():
            line = raw.partition("#")[0].strip()
            if not line:
                continue
            if line.startswith("["):
                if line not in ("[Interface]", "[Peer]") or line in sections:
                    raise ClientManagerError("Invalid section in client profile template")
                sections.add(line)
                section = line
                continue
            key, equals, value = line.partition("=")
            key = key.strip().lower()
            if not section or not equals or not key or not value.strip():
                raise ClientManagerError("Invalid field in client profile template")
            if key in ("privatekey", "address", "publickey"):
                token = remaining.pop((section, key), None)
                if token is None or value.strip() != token or template.count(token) != 1:
                    raise ClientManagerError("Invalid placeholder in client profile template")
        if remaining:
            raise ClientManagerError("Missing placeholders in client profile template")

    def load_issue(self, name: str) -> Optional[ProfileIssue]:
        path = self._safe_client_path(name, ".issue")
        try:
            with open(path, encoding="utf-8") as file:
                return ProfileIssue(**json.load(file))
        except FileNotFoundError:
            return None

    def list_issues(self) -> list[ProfileIssue]:
        return [
            issue for filename in os.listdir(self.client_dir)
            if filename.endswith(".issue")
            and (issue := self.load_issue(filename[:-6])) is not None
        ]

    def save_issue(self, issue: ProfileIssue) -> None:
        path = self._safe_client_path(issue.name, ".issue")
        self._atomic_write(path, json.dumps(asdict(issue)), durable=True)

    def finish_issue(self, issue: ProfileIssue) -> None:
        path = self._safe_client_path(issue.name, ".issue")
        os.unlink(path)
        self._sync_directory(os.path.dirname(path))

    def save_issued_profile(
        self, issue: ProfileIssue, client_ip: str, client_ip_v6: Optional[str], conf_text: str
    ) -> ClientRecord:
        try:
            previous = self.load_client(issue.name)
        except ClientManagerError as exc:
            if str(exc) != CLIENT_NOT_FOUND or issue.old_public_key:
                raise
            previous = None
        if previous and previous.pubkey not in (issue.old_public_key, issue.public_key):
            raise ClientManagerError("Client public key changed during issuance")
        record = ClientRecord(
            name=issue.name,
            pubkey=issue.public_key,
            client_ip=client_ip,
            conf_path=self._conf_path(issue.name),
            client_ip_v6=client_ip_v6,
            created_at=previous.created_at if previous else datetime.now(timezone.utc).isoformat(),
            owner=previous.owner if previous else issue.actor_id,
        )
        self._atomic_write(record.conf_path, conf_text, durable=True)
        self._atomic_write(self._meta_path(record.name), json.dumps(asdict(record)), durable=True)
        return record

    def save_client(
        self,
        name: str,
        pubkey: str,
        client_ip: str,
        conf_text: str,
        client_ip_v6: Optional[str] = None,
        *,
        owner: int,
    ) -> ClientRecord:
        self.validate_name(name)
        if self.name_exists(name):
            raise ClientManagerError(CLIENT_ALREADY_EXISTS)

        conf_path = self._conf_path(name)
        meta_path = self._meta_path(name)
        created_at = datetime.now(timezone.utc).isoformat()

        meta = {
            "name": name,
            "client_ip": client_ip,
            "pubkey": pubkey,
            "conf_path": conf_path,
            "created_at": created_at,
            "owner": owner,
        }
        if client_ip_v6:
            meta["client_ip_v6"] = client_ip_v6

        self._atomic_write(conf_path, conf_text)
        self._atomic_write(meta_path, json.dumps(meta, indent=2))

        return ClientRecord(
            name=name,
            pubkey=pubkey,
            client_ip=client_ip,
            conf_path=conf_path,
            client_ip_v6=client_ip_v6,
            created_at=created_at,
            owner=owner,
        )

    def load_client(self, name: str) -> ClientRecord:
        self.validate_name(name)
        meta_path = self._meta_path(name)
        if not os.path.exists(meta_path):
            raise ClientManagerError(CLIENT_NOT_FOUND)
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
        meta_name = meta.get("name", name)
        if meta_name != name:
            self.validate_name(meta_name)
        conf_path = self._conf_path(name)
        owner = meta.get("owner")
        if owner is not None:
            owner = int(owner)
        return ClientRecord(
            name=name,
            pubkey=meta.get("pubkey", ""),
            client_ip=meta.get("client_ip", ""),
            conf_path=conf_path,
            client_ip_v6=meta.get("client_ip_v6"),
            created_at=meta.get("created_at"),
            owner=owner,
        )

    def read_conf(self, name: str) -> str:
        record = self.load_client(name)
        with open(record.conf_path, "r", encoding="utf-8") as f:
            return f.read()

    def read_private_key(self, name: str, expected_pubkey: str) -> str:
        section = ""
        for raw in self.read_conf(name).splitlines():
            line = raw.partition("#")[0].strip()
            if line.startswith("["):
                section = line
                continue
            key, _, value = line.partition("=")
            if section == "[Interface]" and key.strip().lower() == "privatekey":
                private_key = value.strip()
                break
        else:
            raise ClientManagerError("Private key missing from profile")
        try:
            result = subprocess.run(
                ["wg", "pubkey"], input=private_key + "\n", capture_output=True,
                text=True, check=True, env={"PATH": "/usr/bin:/bin"},
            )
        except (OSError, subprocess.CalledProcessError) as exc:
            raise ClientManagerError("Cannot verify client private key") from exc
        if result.stdout.strip() != expected_pubkey:
            raise ClientManagerError("Client public key mismatch")
        return private_key

    def update_client_after_rotate(
        self, name: str, new_pubkey: str, conf_text: str
    ) -> ClientRecord:
        self.validate_name(name)
        record = self.load_client(name)
        conf_path = self._conf_path(name)
        self._atomic_write(conf_path, conf_text)
        meta_path = self._meta_path(name)
        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)
        meta["pubkey"] = new_pubkey
        self._atomic_write(meta_path, json.dumps(meta, indent=2))
        return ClientRecord(
            name=record.name,
            pubkey=new_pubkey,
            client_ip=record.client_ip,
            conf_path=conf_path,
            client_ip_v6=record.client_ip_v6,
            created_at=record.created_at,
            owner=record.owner,
        )

    def remove_client_files(self, name: str) -> None:
        self.validate_name(name)
        self.load_client(name)
        conf_path = self._conf_path(name)
        if os.path.exists(conf_path):
            os.remove(conf_path)
        meta_path = self._meta_path(name)
        if os.path.exists(meta_path):
            os.remove(meta_path)

    def list_local_clients(self) -> List[ClientRecord]:
        clients: List[ClientRecord] = []
        if not os.path.isdir(self.client_dir):
            return clients
        for fn in os.listdir(self.client_dir):
            if not fn.endswith(".json"):
                continue
            name = fn[:-5]
            try:
                self.validate_name(name)
            except ClientManagerError:
                self.logger.warning("Skipping client meta with invalid name: %s", fn)
                continue
            try:
                clients.append(self.load_client(name))
            except (ClientManagerError, json.JSONDecodeError):
                continue
        return clients

    def _client_dir_real(self) -> str:
        return os.path.realpath(self.client_dir)

    def _assert_path_inside_client_dir(self, path: str) -> str:
        """Ensure resolved path stays under CLIENT_DIR (defense in depth)."""
        resolved = os.path.realpath(path)
        base = self._client_dir_real()
        if resolved != base and not resolved.startswith(base + os.sep):
            raise ClientManagerError("Path outside CLIENT_DIR")
        return path

    def _safe_client_path(self, name: str, suffix: str) -> str:
        self.validate_name(name)
        path = os.path.join(self.client_dir, f"{name}{suffix}")
        return self._assert_path_inside_client_dir(path)

    def _meta_path(self, name: str) -> str:
        return self._safe_client_path(name, ".json")

    def _conf_path(self, name: str) -> str:
        return self._safe_client_path(name, ".conf")

    def _atomic_write(
        self, path: str, data: str, mode: int = 0o600, *, durable: bool = False
    ) -> None:
        self._assert_path_inside_client_dir(path)
        if os.path.exists(path) and os.path.islink(path):
            raise ClientManagerError("Refusing to overwrite symlink")
        dir_name = os.path.dirname(path) or "."
        base_name = os.path.basename(path)
        fd, tmp_path = tempfile.mkstemp(prefix=base_name, dir=dir_name, text=True)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(data)
                if durable:
                    f.flush()
                    os.fsync(f.fileno())
            os.chmod(tmp_path, mode)
            os.replace(tmp_path, path)
            if durable:
                self._sync_directory(dir_name)
        except Exception:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
            raise

    @staticmethod
    def _sync_directory(directory: str) -> None:
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
