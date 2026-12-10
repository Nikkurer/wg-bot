"""Administrative peer, pool and interface commands."""

import base64
import binascii
import ipaddress
import logging

from aiogram.filters import CommandObject
from aiogram.fsm.context import FSMContext
from aiogram.types import (
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)

from wg_bot.peers.service import ClientService, ClientServiceError
from wg_bot.telegram.keyboards import validate_callback_data
from wg_bot.users import UserManager
from wg_bot.wg_admin_client import WgAdminClient, WgAdminError

logger = logging.getLogger("wg_bot_info")
INTERFACE_ACTIONS = {"up", "down", "reload", "restart", "restore", "import"}


def parse_peer_fields(text: str) -> dict:
    """Parse field=value pairs delimited by newlines."""
    params = {}
    for line in text.splitlines():
        field, sep, value = line.partition("=")
        field, value = field.strip(), value.strip()
        if not sep or field in params:
            raise ValueError
        if field == "allowed_ips":
            value = [
                str(ipaddress.ip_network(item.strip(), strict=False))
                for item in value.split(",")
            ]
        elif field == "persistent_keepalive":
            value = int(value)
            if not 0 <= value <= 65535:
                raise ValueError
        elif field not in {"description", "endpoint"}:
            raise ValueError
        params[field] = value
    return params


async def cmd_peer_admin(
    message: Message, command: CommandObject, api: WgAdminClient, um: UserManager
):
    if not um.is_admin(message.from_user.id):
        await message.answer("Доступ запрещён.")
        return
    public_key, _, fields = (command.args or "").partition("\n")
    public_key = public_key.strip()
    register = command.command.lower() == "peeradd"
    try:
        raw = base64.b64decode(public_key, validate=True)
        if len(raw) != 32 or base64.b64encode(raw).decode() != public_key:
            raise ValueError
        params = parse_peer_fields(fields.strip())
        if not register and not params:
            raise ValueError
    except (ValueError, binascii.Error):
        await message.answer(
            f"Использование: /{'peeradd' if register else 'peeredit'} <публичный ключ>\n"
            "Укажите каждое поле с новой строки. Доступны description, allowed_ips "
            "(через запятую), persistent_keepalive и endpoint. Пустой endpoint очищает поле."
        )
        return
    try:
        if register:
            await api.add_peer(public_key, **params)
        else:
            await api.update_peer(public_key, **params)
        peer = next(
            (p for p in await api.list_peers() if p.public_key == public_key), None
        )
    except WgAdminError as exc:
        logger.warning("Peer admin command failed: %s", exc)
        await message.answer(
            "Проверьте поля и состояние пира через /listclients. Операция не подтверждена."
        )
        return
    if peer is None:
        await message.answer("Пир отсутствует после операции.")
        return
    await message.answer(
        f"Пир {peer.public_key}\nАдреса: {', '.join(peer.allowed_ips)}"
    )


async def cmd_ippool(message: Message, api: WgAdminClient, um: UserManager):
    if not um.is_admin(message.from_user.id):
        await message.answer("Доступ запрещён.")
        return
    try:
        report = await api.list_allocated_ips()
    except WgAdminError as exc:
        logger.warning("IP pool failed: %s", exc)
        await message.answer("Не удалось прочитать пул адресов.")
        return
    header = f"Пул: {report.pool}\nСервер: {', '.join(report.server) or '—'}"
    page = header
    for peer in report.peers:
        line = f"\n{peer.public_key} · {', '.join(peer.allowed_ips)}"
        for start in range(0, len(line), 3000):
            chunk = line[start : start + 3000]
            if len(page) + len(chunk) > 3500:
                await message.answer(page)
                page = header
            page += chunk
    await message.answer(page)


async def cmd_interface(
    message: Message,
    command: CommandObject,
    state: FSMContext,
    service: ClientService,
    um: UserManager,
):
    if not um.is_admin(message.from_user.id):
        await message.answer("Доступ запрещён.")
        return
    action, _, backup = (command.args or "").strip().partition(" ")
    backup = backup.strip()
    if action not in INTERFACE_ACTIONS or (backup and action != "restore"):
        usage = "/interface up|down|restart|reload|restore [имя бэкапа]"
        if service.cfg.wg_backend == "wireguard":
            usage += "\n/interface import"
        await message.answer(usage)
        return
    if action == "import" and service.cfg.wg_backend != "wireguard":
        await message.answer("Импорт из работающего интерфейса доступен для WireGuard.")
        return
    prompt = await message.answer(
        f"Операция {action}"
        + (f" · {backup or 'последний бэкап'}" if action == "restore" else ""),
        reply_markup=InlineKeyboardMarkup(
            inline_keyboard=[
                [
                    InlineKeyboardButton(
                        text="Подтвердить",
                        callback_data=validate_callback_data("interface:confirm"),
                    ),
                    InlineKeyboardButton(
                        text="Отмена",
                        callback_data=validate_callback_data("interface:cancel"),
                    ),
                ]
            ]
        ),
    )
    await state.update_data(interface_action=(prompt.message_id, action, backup))


async def cb_interface(
    callback: CallbackQuery, state: FSMContext, service: ClientService, um: UserManager
):
    if not um.is_admin(callback.from_user.id):
        await callback.answer("Доступ запрещён.", show_alert=True)
        return
    message = callback.message
    pending = (await state.get_data()).get("interface_action")
    if not message or not pending or pending[0] != message.message_id:
        await callback.answer("Подтверждение устарело.", show_alert=True)
        return
    await state.update_data(interface_action=None)
    await callback.answer()
    if callback.data == "interface:cancel":
        await message.edit_text("Операция отменена.")
        return
    _, action, backup = pending
    await message.edit_text(f"Выполняется {action}…")
    try:
        report = await run_interface_action(service, action, backup)
    except (WgAdminError, ClientServiceError) as exc:
        logger.warning("Interface operation %s: %s", action, exc)
        report = "Операция не подтверждена. Проверьте /status и /drift."
    await message.edit_text(report)


async def run_interface_action(
    service: ClientService, action: str, backup: str = ""
) -> str:
    api = service.wg_admin
    if action == "import":
        if service.cfg.wg_backend != "wireguard":
            raise ClientServiceError("Import requires WireGuard")
        imported, updated = await api.import_peers()
        drift = await api.detect_drift()
        verification = (
            "Данные совпадают."
            if drift.in_sync
            else "Остаются расхождения. См. /drift."
        )
        return (
            f"Импортировано: {len(imported)}. Обновлено: {len(updated)}. {verification}"
        )
    if action == "restore":
        restored = await api.restore_config(backup)
        status = await api.interface_status()
        profiles = await service.list_clients_merged(
            runtime_peers=status.peers if status.state == "UP" else None
        )
        stale = sum(
            p["storage_name"] is not None and p["profile_status"] != "current"
            for p in profiles
        )
        drift = await api.detect_drift()
        verification = (
            "Данные совпадают."
            if drift.in_sync
            else "Есть расхождения с хранилищем. См. /drift."
        )
        return f"Восстановлен {restored}. Устаревших локальных профилей: {stale}. {verification}"
    await api.interface_action(action)
    status = await api.interface_status()
    expected = "DOWN" if action == "down" else "UP"
    if status.state != expected:
        raise ClientServiceError(f"Expected {expected}, received {status.state}")
    if action == "reload" and not (await api.detect_drift()).in_sync:
        return f"{status.name}: UP. После reload остались расхождения. См. /drift."
    return f"{status.name}: {status.state}. Операция {action} завершена."
