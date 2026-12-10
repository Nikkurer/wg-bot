import os
import tempfile
from dataclasses import replace
from unittest.mock import AsyncMock, patch

import pytest

from wg_bot.peers.profiles import ClientManager, ClientManagerError
from wg_bot.messages import INVALID_CLIENT_NAME
from wg_bot.config import BotConfig
from wg_bot.peers.service import ClientService, ClientServiceError
from wg_bot.users import UserManager
from wg_bot.wg_admin_client import InterfaceStatus, PeerInfo, WgAdminClient, WgAdminError


@pytest.fixture
def bot_config(tmp_path):
    client_dir = tmp_path / "clients"
    client_dir.mkdir()
    return BotConfig(
        client_dir=str(client_dir),
        wg_subnet="10.66.66.0/24",
        telegram_token="token",
        allowed_users=[1],
        wg_subnet_v6="fd66:66::/64",
        server_public_key="SERVER_PUB_KEY",
        server_endpoint="vpn.example.com",
    )


@pytest.fixture
def client_manager(bot_config):
    yield ClientManager(bot_config, verify_dir=False)


@pytest.fixture
def wg_admin():
    mock = AsyncMock(spec=WgAdminClient)
    mock.interface_status.return_value = InterfaceStatus("wg0", "LIVE_SERVER_KEY", "UP")
    mock.list_peers.return_value = []

    async def add_peer(*, public_key, description, **kwargs):
        mock.list_peers.return_value.append(PeerInfo(public_key, ["10.66.66.2/32"], description))

    async def update_peer(*, public_key, allowed_ips):
        peers = mock.list_peers.return_value
        for index, peer in enumerate(peers):
            if peer.public_key == public_key:
                peers[index] = replace(peer, allowed_ips=allowed_ips)

    async def rotate_peer(old_public_key, new_public_key):
        peers = mock.list_peers.return_value
        for index, peer in enumerate(peers):
            if peer.public_key == old_public_key:
                peers[index] = replace(peer, public_key=new_public_key)

    mock.add_peer.side_effect = add_peer
    mock.update_peer.side_effect = update_peer
    mock.rotate_peer.side_effect = rotate_peer
    return mock


@pytest.fixture
def service(bot_config, wg_admin, client_manager):
    return ClientService(bot_config, wg_admin, client_manager=client_manager)


ACTOR_ID = 42


@pytest.fixture
def temp_user_file():
    temp_file = tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".json")
    temp_file.write("[]")
    temp_file.close()
    yield temp_file.name
    if os.path.exists(temp_file.name):
        os.remove(temp_file.name)


@pytest.fixture
def um(temp_user_file):
    manager = UserManager(temp_user_file)
    manager.add_user(1, "admin")
    return manager


class TestClientService:
    @pytest.mark.asyncio
    async def test_create_client(self, service, wg_admin):
        with patch.object(
            service.clients, "generate_keypair", return_value=("priv", "pub")
        ):
            result = await service.create_client("alice", actor_id=ACTOR_ID)

        wg_admin.add_peer.assert_awaited_once()
        call = wg_admin.add_peer.await_args
        assert call.kwargs["public_key"] == "pub"
        assert call.kwargs["description"] == "alice"
        assert "allowed_ips" not in call.kwargs
        wg_admin.update_peer.assert_awaited_once()
        assert result.record.name == "alice"
        assert result.record.client_ip == "10.66.66.2/32"
        assert result.record.client_ip_v6 == "fd66:66::2/128"
        assert result.record.owner == ACTOR_ID
        assert "PrivateKey = priv" in result.conf_text
        assert "PublicKey = LIVE_SERVER_KEY" in result.conf_text
        assert service.clients.name_exists("alice")

    @pytest.mark.asyncio
    async def test_create_resumes_after_save_failure(self, service, wg_admin):
        with patch.object(service.clients, "generate_keypair", return_value=("priv", "pub")) as keygen:
            with patch.object(service.clients, "save_issued_profile", side_effect=OSError("disk full")):
                with pytest.raises(ClientServiceError, match="Failed to issue"):
                    await service.create_client("bob", actor_id=ACTOR_ID)
            restarted = ClientService(service.cfg, wg_admin, client_manager=service.clients)
            result = await restarted.create_client("bob", actor_id=ACTOR_ID)
        keygen.assert_called_once()
        wg_admin.add_peer.assert_awaited_once()
        wg_admin.remove_peer.assert_not_awaited()
        assert result.record.pubkey == "pub"

    @pytest.mark.asyncio
    async def test_delete_client_rejects_invalid_name(self, service, um):
        with pytest.raises(ClientManagerError, match=INVALID_CLIENT_NAME):
            await service.delete_client(
                {
                    "pubkey": "pub",
                    "storage_name": "../state/users",
                    "has_local_conf": True,
                    "owner": 1,
                },
                actor_id=1,
                um=um,
            )

    @pytest.mark.asyncio
    async def test_delete_client(self, service, wg_admin, um):
        wg_admin.list_peers.return_value = [
            PeerInfo(public_key="pub", allowed_ips=["10.66.66.2/32"], description="carol")
        ]
        with patch.object(
            service.clients, "generate_keypair", return_value=("priv", "pub")
        ):
            result = await service.create_client("carol", actor_id=1)
        await service.deliver_profile(result, send_document=AsyncMock(), send_qr=AsyncMock())
        items = await service.list_clients_merged()
        await service.delete_client(items[0], actor_id=1, um=um)
        wg_admin.remove_peer.assert_awaited_with("pub")
        assert not service.clients.name_exists("carol")

    @pytest.mark.asyncio
    async def test_delete_orphan_peer_without_local_files(self, service, wg_admin, um):
        wg_admin.list_peers.return_value = [
            PeerInfo(
                public_key="orphanpub",
                allowed_ips=["10.66.66.99/32"],
                description="../state/users",
            )
        ]
        items = await service.list_clients_merged()
        await service.delete_client(items[0], actor_id=1, um=um)
        wg_admin.remove_peer.assert_awaited_once_with("orphanpub")

    @pytest.mark.asyncio
    async def test_rotate_client(self, service, wg_admin, um):
        wg_admin.list_peers.return_value = [
            PeerInfo(public_key="pub1", allowed_ips=["10.66.66.2/32"], description="dave")
        ]
        with patch.object(
            service.clients, "generate_keypair", side_effect=[("priv1", "pub1"), ("priv2", "pub2")]
        ):
            created = await service.create_client("dave", actor_id=1)
        await service.deliver_profile(created, send_document=AsyncMock(), send_qr=AsyncMock())
        wg_admin.rotate_peer.reset_mock()
        with patch.object(
            service.clients, "generate_keypair", return_value=("priv2", "pub2")
        ):
            result = await service.rotate_client("dave", actor_id=1, um=um)
        wg_admin.rotate_peer.assert_awaited_once_with("pub1", "pub2")
        assert result.record.pubkey == "pub2"
        assert "priv2" in result.conf_text

    @pytest.mark.asyncio
    async def test_list_clients_merged_orphan_invalid_description(self, service, wg_admin):
        wg_admin.list_peers.return_value = [
            PeerInfo(
                public_key="orphanpub",
                allowed_ips=["10.66.66.99/32"],
                description="../state/users",
            )
        ]
        items = await service.list_clients_merged()
        assert len(items) == 1
        assert items[0]["display_name"] == "../state/users"
        assert items[0]["storage_name"] is None
        assert items[0]["has_local_conf"] is False

    @pytest.mark.asyncio
    async def test_list_clients_merged_local_has_storage_name(self, service, wg_admin):
        service.clients.save_client("eve", "pub", "10.66.66.10/32", "conf", owner=ACTOR_ID)
        wg_admin.list_peers.return_value = [
            PeerInfo("pub", ["10.66.66.10/32"], description="renamed", transfer_rx=100),
            PeerInfo("other", ["10.66.66.99/32"], description="renamed", transfer_rx=200),
        ]
        items = await service.list_clients_merged()
        assert len(items) == 2
        assert items[0]["display_name"] == "renamed"
        assert items[1]["owner"] is None
        assert items[1]["transfer_rx"] == 200
        assert items[0]["storage_name"] == "eve"
        assert items[0]["owner"] == ACTOR_ID
        assert items[0]["transfer_rx"] == 100

    @pytest.mark.asyncio
    async def test_create_fails_if_wg_admin_fails(self, service, wg_admin):
        wg_admin.add_peer.side_effect = WgAdminError("boom")
        with patch.object(
            service.clients, "generate_keypair", return_value=("priv", "pub")
        ):
            with pytest.raises(ClientServiceError, match="Failed to issue"):
                await service.create_client("fail", actor_id=ACTOR_ID)

    async def test_deleted_or_rotated_peer_does_not_inherit_owner(self, service, wg_admin):
        service.clients.save_client("eve", "old", "10.66.66.10/32", "conf", owner=ACTOR_ID)
        wg_admin.list_peers.return_value = [PeerInfo("new", ["10.66.66.10/32"], "eve")]
        stale, replacement = await service.list_clients_merged()
        assert stale["pubkey"] == "old"
        assert stale["profile_status"] == "peer_missing"
        assert stale["owner"] == ACTOR_ID
        assert replacement["pubkey"] == "new"
        assert replacement["owner"] is None

    async def test_rotation_resumes_qr_after_telegram_failure(self, service, wg_admin, um):
        service.clients.save_client("dave", "old", "10.66.66.3/32", "conf", owner=1)
        wg_admin.list_peers.return_value = [PeerInfo("old", ["10.66.66.4/32"], "dave")]
        send_document = AsyncMock()
        with patch.object(service.clients, "generate_keypair", return_value=("priv", "new")) as keygen:
            first = await service.rotate_client_by_pubkey("old", actor_id=1, um=um)
            with pytest.raises(TimeoutError):
                await service.deliver_profile(first, send_document=send_document,
                                              send_qr=AsyncMock(side_effect=TimeoutError))
            restarted = ClientService(service.cfg, wg_admin, client_manager=service.clients)
            retry = await restarted.rotate_client_by_pubkey("old", actor_id=1, um=um)
            qr = AsyncMock()
            await restarted.deliver_profile(retry, send_document=send_document, send_qr=qr)
        keygen.assert_called_once()
        wg_admin.rotate_peer.assert_awaited_once()
        send_document.assert_awaited_once()
        qr.assert_awaited_once()
        assert "Address = 10.66.66.4/32" in retry.conf_text
        assert first.conf_text == retry.conf_text
        assert service.clients.load_issue("dave") is None

    async def test_reissue_uses_current_addresses_and_preserves_owner(self, service, wg_admin, um):
        service.clients.save_client("client", "pub", "10.66.66.2/32", "old", owner=42)
        peer = PeerInfo("pub", ["10.66.66.8/32"])
        wg_admin.list_peers.return_value = [peer]
        wg_admin.interface_status.return_value = InterfaceStatus("wg0", "server", "UP", [peer])
        um.add_user(42, "user")
        um.add_user(43, "user")
        with pytest.raises(ClientServiceError):
            await service.reissue_profile("pub", actor_id=43, um=um)
        with patch.object(service.clients, "read_private_key", return_value="priv"):
            profile = await service.reissue_profile("pub", actor_id=42, um=um)
        assert profile.record.owner == 42
        assert profile.record.pubkey == "pub"
        assert "10.66.66.8/32" in profile.conf_text
        assert "PublicKey = server" in profile.conf_text
        wg_admin.add_peer.assert_not_awaited()
        wg_admin.rotate_peer.assert_not_awaited()
