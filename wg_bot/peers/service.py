"""Orchestration: ClientManager + WgAdminClient."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
from collections import Counter
from dataclasses import dataclass, field
from typing import Awaitable, Callable, List, Optional
from weakref import WeakValueDictionary

from wg_bot.peers.listing import client_by_pubkey
from wg_bot.peers.profiles import ClientManager, ClientManagerError, ClientRecord, ProfileIssue
from wg_bot.peers.ownership import can_manage_client
from wg_bot.config import BotConfig
from wg_bot.messages import (
    ACCESS_DENIED,
    CLIENT_ALREADY_EXISTS,
    CLIENT_NOT_FOUND,
    PROFILE_PENDING,
    PROFILE_STALE,
)
from wg_bot.users import UserManager
from wg_bot.wg_admin_client import PeerInfo, WgAdminClient, WgAdminError


class ClientServiceError(Exception):
    """Ошибка операции над клиентом."""


@dataclass
class CreateClientResult:
    record: ClientRecord
    conf_text: str = field(repr=False)
    actor_id: int


class ClientService:
    """Высокоуровневые операции create / delete / rotate."""

    def __init__(
        self,
        cfg: BotConfig,
        wg_admin: WgAdminClient,
        client_manager: Optional[ClientManager] = None,
        logger: Optional[logging.Logger] = None,
    ):
        self.cfg = cfg
        self.wg_admin = wg_admin
        self.clients = client_manager or ClientManager(cfg)
        self.logger = logger or logging.getLogger("client_service")
        self._profile_locks: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()

    def _profile_lock(self, name: str) -> asyncio.Lock:
        lock = self._profile_locks.get(name)
        if lock is None:
            lock = self._profile_locks[name] = asyncio.Lock()
        return lock

    async def create_client(self, name: str, *, actor_id: int) -> CreateClientResult:
        self.clients.validate_name(name)
        async with self._profile_lock(name):
            issue = self.clients.load_issue(name)
            if issue is not None:
                if issue.reissue or issue.old_public_key or issue.actor_id != actor_id:
                    raise ClientServiceError(CLIENT_ALREADY_EXISTS)
            elif self.clients.name_exists(name):
                raise ClientServiceError(CLIENT_ALREADY_EXISTS)
            else:
                issue = await self._start_issue(name, actor_id)
            return await self._resume_issue(issue)

    async def delete_client(self, client: dict, *, actor_id: int, um: UserManager) -> None:
        pubkey = client["pubkey"]
        storage_name = client.get("storage_name")
        if storage_name:
            self.clients.validate_name(storage_name)
        async with self._profile_lock(storage_name or pubkey):
            current = client_by_pubkey(await self.list_clients_merged(), pubkey)
            if not current or not can_manage_client(actor_id, um, current):
                raise ClientServiceError(ACCESS_DENIED)
            if storage_name != current.get("storage_name"):
                raise ClientServiceError(PROFILE_STALE)
            if any(
                issue.public_key == pubkey or issue.old_public_key == pubkey
                for issue in self.clients.list_issues()
            ):
                raise ClientServiceError(PROFILE_PENDING)
            try:
                if current["peer_exists"]:
                    await self.wg_admin.remove_peer(pubkey)
                if storage_name:
                    self.clients.remove_client_files(storage_name)
            except (WgAdminError, OSError, ClientManagerError) as exc:
                raise ClientServiceError(f"Failed to remove client: {exc}") from exc

    async def rotate_client_by_pubkey(
        self, pubkey: str, *, actor_id: int, um: UserManager
    ) -> CreateClientResult:
        for issue in self.clients.list_issues():
            if issue.old_public_key == pubkey:
                return await self.rotate_client(
                    issue.name, actor_id=actor_id, um=um, expected_pubkey=pubkey
                )
        client = client_by_pubkey(await self.list_clients_merged(), pubkey)
        if not client:
            raise ClientServiceError(CLIENT_NOT_FOUND)
        if not can_manage_client(actor_id, um, client):
            raise ClientServiceError(ACCESS_DENIED)
        if not client["storage_name"] or not client["has_local_conf"]:
            raise ClientServiceError(PROFILE_STALE)
        return await self.rotate_client(
            client["storage_name"], actor_id=actor_id, um=um, expected_pubkey=pubkey
        )

    async def rotate_client(
        self, storage_name: str, *, actor_id: int, um: UserManager,
        expected_pubkey: Optional[str] = None,
    ) -> CreateClientResult:
        self.clients.validate_name(storage_name)
        async with self._profile_lock(storage_name):
            record = self.clients.load_client(storage_name)
            if not can_manage_client(actor_id, um, _merge_client(record, None)):
                raise ClientServiceError(ACCESS_DENIED)
            issue = self.clients.load_issue(storage_name)
            if issue:
                if issue.actor_id != actor_id:
                    raise ClientServiceError(ACCESS_DENIED)
                if not issue.old_public_key or expected_pubkey not in (None, issue.old_public_key):
                    raise ClientServiceError(PROFILE_PENDING)
            else:
                if expected_pubkey is not None and record.pubkey != expected_pubkey:
                    raise ClientServiceError(PROFILE_STALE)
                current = client_by_pubkey(await self.list_clients_merged(), record.pubkey)
                if not current or current["storage_name"] != storage_name or not current["peer_exists"]:
                    raise ClientServiceError(PROFILE_STALE)
                issue = await self._start_issue(storage_name, actor_id, record.pubkey)
            return await self._resume_issue(issue)

    async def resume_profile(
        self, name: str, *, actor_id: int, um: UserManager
    ) -> CreateClientResult:
        self.clients.validate_name(name)
        issue = self.clients.load_issue(name)
        if not issue or issue.actor_id != actor_id:
            raise ClientServiceError(CLIENT_NOT_FOUND)
        if issue.reissue:
            return await self.reissue_profile(issue.public_key, actor_id=actor_id, um=um)
        if issue.old_public_key:
            return await self.rotate_client(
                name, actor_id=actor_id, um=um, expected_pubkey=issue.old_public_key
            )
        return await self.create_client(name, actor_id=actor_id)

    async def reissue_profile(
        self, public_key: str, *, actor_id: int, um: UserManager
    ) -> CreateClientResult:
        client = client_by_pubkey(await self.list_clients_merged(), public_key)
        if not client or not can_manage_client(actor_id, um, client):
            raise ClientServiceError(ACCESS_DENIED)
        name = client["storage_name"]
        if not name or not client["has_local_conf"] or not client["peer_exists"]:
            raise ClientServiceError(PROFILE_STALE)
        async with self._profile_lock(name):
            record = self.clients.load_client(name)
            if record.pubkey != public_key or not can_manage_client(
                actor_id, um, _merge_client(record, None)
            ):
                raise ClientServiceError(ACCESS_DENIED)
            issue = self.clients.load_issue(name)
            if issue:
                if not issue.reissue or issue.actor_id != actor_id:
                    raise ClientServiceError(PROFILE_PENDING)
            else:
                private_key = self.clients.read_private_key(name, public_key)
                issue = ProfileIssue(
                    name, actor_id, private_key, public_key, peer_applied=True, reissue=True
                )
                self.clients.save_issue(issue)
            return await self._resume_issue(issue)

    async def _start_issue(
        self, name: str, actor_id: int, old_public_key: Optional[str] = None
    ) -> ProfileIssue:
        await self._server_public_key()
        if self.cfg.client_profile_template is None and not self.cfg.client_endpoint():
            raise ClientServiceError("Client endpoint is missing")
        private_key, public_key = self.clients.generate_keypair()
        issue = ProfileIssue(name, actor_id, private_key, public_key, old_public_key)
        self.clients.save_issue(issue)
        return issue

    async def _server_public_key(self) -> str:
        try:
            status = await self.wg_admin.interface_status()
        except WgAdminError as exc:
            raise ClientServiceError("Failed to read interface status") from exc
        if not status.public_key:
            raise ClientServiceError("Interface has no public key")
        return status.public_key

    async def _resume_issue(self, issue: ProfileIssue) -> CreateClientResult:
        try:
            peer = await self._apply_issue(issue)
            client_ip, client_ip_v6 = self.clients.parse_peer_ips(peer.allowed_ips)
            if not issue.reissue and not issue.old_public_key and self.cfg.wg_subnet_v6 and client_ip and not client_ip_v6:
                ipv6 = self.clients.derive_ipv6_from_ipv4(client_ip)
                await self.wg_admin.update_peer(
                    public_key=issue.public_key, allowed_ips=[*peer.allowed_ips, ipv6]
                )
                peer = await self._get_peer_by_pubkey(issue.public_key)
                client_ip, client_ip_v6 = self.clients.parse_peer_ips(peer.allowed_ips)
            if issue.reissue:
                status = await self.wg_admin.interface_status()
                active = next((item for item in status.peers if item.public_key == issue.public_key), None)
                if status.state != "UP" or not active or _address_set(active.allowed_ips) != _address_set(peer.allowed_ips):
                    raise ClientServiceError(PROFILE_STALE)
                server_key = status.public_key
                if not server_key:
                    raise ClientServiceError(PROFILE_STALE)
            else:
                server_key = await self._server_public_key()
            conf_text = self.clients.build_client_conf(
                issue.private_key, client_ip, client_ip_v6, server_public_key=server_key
            )
            if issue.document_sent and (
                not os.path.isfile(self.clients.load_client(issue.name).conf_path)
                or self.clients.read_conf(issue.name) != conf_text
            ):
                issue.document_sent = False
                self.clients.save_issue(issue)
            record = self.clients.save_issued_profile(issue, client_ip, client_ip_v6, conf_text)
        except (WgAdminError, ClientManagerError, OSError) as exc:
            raise ClientServiceError(f"Failed to issue client profile: {exc}") from exc
        return CreateClientResult(record, conf_text, issue.actor_id)

    async def _apply_issue(self, issue: ProfileIssue) -> PeerInfo:
        peers = {peer.public_key: peer for peer in await self.wg_admin.list_peers()}
        peer = peers.get(issue.public_key)
        if issue.old_public_key in peers and peer is not None:
            raise ClientServiceError(PROFILE_STALE)
        if peer is None:
            if issue.peer_applied or (issue.old_public_key and issue.old_public_key not in peers):
                raise ClientServiceError(PROFILE_STALE)
            if issue.old_public_key:
                await self.wg_admin.rotate_peer(issue.old_public_key, issue.public_key)
            else:
                await self.wg_admin.add_peer(
                    public_key=issue.public_key,
                    description=issue.name,
                    persistent_keepalive=self.cfg.persistent_keepalive,
                )
            peer = await self._get_peer_by_pubkey(issue.public_key)
        if not issue.peer_applied:
            issue.peer_applied = True
            self.clients.save_issue(issue)
        return peer

    async def deliver_profile(
        self, result: CreateClientResult, *,
        send_document: Callable[[CreateClientResult], Awaitable[None]],
        send_qr: Callable[[CreateClientResult], Awaitable[None]],
    ) -> None:
        name = result.record.name
        async with self._profile_lock(name):
            issue = self.clients.load_issue(name)
            if not issue or issue.public_key != result.record.pubkey or issue.actor_id != result.actor_id:
                raise ClientServiceError(PROFILE_STALE)
            result = await self._resume_issue(issue)
            if not issue.document_sent:
                await send_document(result)
                issue.document_sent = True
                self.clients.save_issue(issue)
            await send_qr(result)
            self.clients.finish_issue(issue)

    async def list_clients_merged(self, *, runtime_peers: list[PeerInfo] | None = None) -> List[dict]:
        """Link local profiles to live peers by public key."""
        local = self.clients.list_local_clients()
        try:
            peers = await self.wg_admin.list_peers()
        except WgAdminError as e:
            raise ClientServiceError(f"Failed to list peers: {e}") from e

        by_pub = {p.public_key: p for p in peers}
        runtime = None if runtime_peers is None else {peer.public_key: peer for peer in runtime_peers}
        local_counts = Counter(record.pubkey for record in local)
        issues = {issue.name: issue for issue in self.clients.list_issues()}

        seen = set()
        result = []
        for rec in local:
            if not rec.pubkey or local_counts[rec.pubkey] != 1:
                self.logger.warning("Skipping ambiguous client metadata for %s", rec.name)
                continue
            peer = by_pub.get(rec.pubkey)
            item = _merge_client(rec, peer)
            if runtime is not None and rec.pubkey not in runtime:
                item["profile_status"] = "peer_missing"
            elif runtime is not None and item["profile_status"] == "current":
                if _address_set([rec.client_ip, rec.client_ip_v6]) != _address_set(runtime[rec.pubkey].allowed_ips):
                    item["profile_status"] = "addresses_changed"
            if rec.name in issues:
                item["issuance_pending"] = True
            result.append(item)
            seen.add(rec.pubkey)

        for peer in peers:
            if peer.public_key in seen:
                continue
            result.append(_merge_client(None, peer))

        return result

    async def _get_peer_by_pubkey(self, public_key: str) -> PeerInfo:
        peers = await self.wg_admin.list_peers()
        for peer in peers:
            if peer.public_key == public_key:
                return peer
        raise ClientServiceError(PROFILE_STALE)


def _orphan_display_name(peer: PeerInfo) -> str:
    if peer.description:
        return peer.description
    return peer.public_key[:8] + "..."


def _merge_client(local: Optional[ClientRecord], peer: Optional[PeerInfo]) -> dict:
    pubkey = local.pubkey if local else (peer.public_key if peer else "")
    if local:
        display_name = peer.description if peer and peer.description else local.name
        storage_name = local.name
        has_local_conf = os.path.isfile(local.conf_path)
    else:
        assert peer is not None
        display_name = _orphan_display_name(peer)
        storage_name = None
        has_local_conf = False

    ipv4, ipv6 = _peer_addresses(peer.allowed_ips) if peer else ([], [])
    profile_status = "unavailable"
    if local:
        if peer is None:
            profile_status = "peer_missing"
        elif not has_local_conf:
            profile_status = "file_missing"
        elif _address_set([local.client_ip, local.client_ip_v6]) != _address_set(peer.allowed_ips):
            profile_status = "addresses_changed"
        else:
            profile_status = "current"

    return {
        "name": display_name,
        "display_name": display_name,
        "storage_name": storage_name,
        "ip": ", ".join(ipv4) if peer else local.client_ip,
        "ip_v6": ", ".join(ipv6) if peer else local.client_ip_v6,
        "pubkey": pubkey,
        "endpoint": peer.endpoint if peer else "",
        "latest_handshake": peer.latest_handshake if peer else None,
        "transfer_rx": peer.transfer_rx if peer else 0,
        "transfer_tx": peer.transfer_tx if peer else 0,
        "has_local_conf": has_local_conf,
        "peer_exists": peer is not None,
        "profile_status": profile_status,
        "owner": local.owner if local else None,
    }


def _peer_addresses(allowed_ips: list[str]) -> tuple[list[str], list[str]]:
    ipv4, ipv6 = [], []
    for cidr in allowed_ips:
        addresses = ipv6 if ":" in cidr else ipv4
        addresses.append(cidr)
    return ipv4, ipv6


def _address_set(addresses) -> set:
    result = set()
    for group in filter(None, addresses):
        for address in group.split(","):
            address = address.strip()
            try:
                result.add(ipaddress.ip_interface(address))
            except ValueError:
                result.add(address)
    return result
