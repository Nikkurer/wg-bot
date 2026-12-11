"""Telegram commands and dialogs for managing peers."""

import asyncio
import datetime
import logging
import traceback
from collections.abc import Awaitable, Callable
from typing import Optional

import httpx
from aiogram.filters import CommandObject
from aiogram.fsm.context import FSMContext
from aiogram.types import (
    BufferedInputFile,
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)

from wg_bot.peers.listing import (
    CLIENTS_PAGE_SIZE,
    client_by_name,
    client_by_pubkey,
    paginate_clients,
    sort_clients,
)
from wg_bot.peers.ownership import (
    can_manage_client,
    can_view_client,
    filter_clients_for_actor,
    format_owner_label,
)
from wg_bot.peers.profiles import ClientManagerError
from wg_bot.peers.service import ClientService, ClientServiceError
from wg_bot.telegram.delivery import send_client_profile
from wg_bot.telegram.error_messages import (
    GENERIC_CALLBACK_ALERT,
    user_facing_error,
)
from wg_bot.telegram.keyboards import (
    ADMIN_MENU_BUTTONS,
    BTN_ADD_CLIENT,
    BTN_CLIENTS,
    CB_CLIENTS_PAGE,
    CB_REMOVE_ASK,
    CB_REMOVE_CANCEL,
    CB_REMOVE_CONFIRM,
    CB_ROTATE_ASK,
    CB_ROTATE_CANCEL,
    CB_ROTATE_CONFIRM,
    CB_STATS,
    add_client_cancel_keyboard,
    client_actions_keyboard,
    clients_pagination_keyboard,
    build_callback_data,
    parse_callback_index,
    parse_callback_suffix,
    remove_confirm_keyboard,
    rotate_confirm_keyboard,
)
from wg_bot.telegram.states import AddClientStates
from wg_bot.traffic import (
    CHART_MAX_BARS,
    DETAIL_BUCKETS,
    DETAIL_VIEWS,
    PERIOD_LABELS,
    REPORT_LABELS,
    fetch_traffic,
    traffic_chart,
)
from wg_bot.users import UserManager

infoLog = logging.getLogger("wg_bot_info")


def format_bytes(val: int) -> str:
    """Форматирует количество байт в человекочитаемый вид."""
    units = ["B", "KiB", "MiB", "GiB", "TiB"]
    size = float(val)
    for u in units:
        if size < 1024:
            return f"{size:.2f} {u}"
        size /= 1024
    return f"{size:.2f} PiB"


def format_handshake(ts: Optional[int]) -> str:
    """Преобразует timestamp последнего handshake в человекочитаемый вид."""
    if not ts:
        return "never"
    dt = datetime.datetime.fromtimestamp(ts)
    ago = datetime.datetime.now() - dt
    minutes, seconds = divmod(ago.seconds, 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours}h {minutes}m ago"
    return f"{minutes}m {seconds}s ago"


async def create_and_send_client(
    message: Message, name: str, service: ClientService, *, actor_id: int
) -> None:
    """Создаёт клиента и отправляет .conf + QR."""
    try:
        res = await service.create_client(name, actor_id=actor_id)
        await send_client_profile(message, service, res)
    except ClientServiceError as e:
        infoLog.error("ClientServiceError: %s", e)
        await message.answer(user_facing_error(e))
    except ClientManagerError as e:
        await message.answer(user_facing_error(e))
    except Exception:
        infoLog.exception("Profile delivery failed")
        await message.answer(f"Выдача не завершилась. Повторите /resumeprofile {name}")


async def cmd_resumeprofile(
    message: Message, command: CommandObject, service: ClientService, um: UserManager
):
    actor_id = message.from_user.id
    if not um.is_user(actor_id):
        await message.answer("Access denied.")
        return
    name = (command.args or "").strip()
    if not name:
        await message.answer("Использование: /resumeprofile <имя>")
        return
    try:
        result = await service.resume_profile(name, actor_id=actor_id, um=um)
        await send_client_profile(message, service, result)
    except (ClientServiceError, ClientManagerError) as exc:
        infoLog.error("Profile resume failed: %s", exc)
        await message.answer(user_facing_error(exc))
    except Exception:
        infoLog.exception("Profile delivery failed")
        await message.answer(f"Выдача не завершилась. Повторите /resumeprofile {name}")


async def prompt_add_client(message: Message, state: FSMContext):
    """Запускает диалог добавления клиента (FSM)."""
    await state.set_state(AddClientStates.waiting_for_name)
    await message.answer(
        "Введите имя нового клиента.\n"
        "Допустимы: латиница, цифры, `-`, `_` (например: `alice` или `phone-2`).",
        reply_markup=add_client_cancel_keyboard(),
    )


async def sorted_clients(service: ClientService) -> list:
    return sort_clients(await service.list_clients_merged())


async def find_client_by_pubkey(service: ClientService, pubkey: str) -> dict | None:
    return client_by_pubkey(await sorted_clients(service), pubkey)


def format_client_card(c: dict, *, owner_label: str | None = None) -> str:
    label = c.get("display_name", c["name"])
    ip_display = c["ip"]
    if c.get("ip_v6"):
        ip_display = f"{c['ip']}, {c['ip_v6']}"
    local_mark = {
        "peer_missing": " ⚠️ Профиль устарел: ключ отсутствует на сервере",
        "addresses_changed": " ⚠️ Профиль устарел: адреса изменились",
        "file_missing": " ⚠️ Локальный файл профиля отсутствует",
        "unavailable": " ⚠️ Локального профиля нет",
    }.get(c.get("profile_status"), "")
    if c.get("issuance_pending"):
        local_mark += " ⚠️ Выдача профиля не завершена"
    text = f"• {label} — {ip_display} (pubkey: {c['pubkey'][:8]}...){local_mark}\n"
    if owner_label is not None:
        text += f"  👤 Владелец: {owner_label}\n"
    return text


async def send_clients_page(
    message: Message,
    service: ClientService,
    um: UserManager,
    page: int = 0,
    *,
    actor_id: int,
    search: str = "",
):
    """Отправляет страницу списка клиентов с пагинацией."""
    all_clients = await sorted_clients(service)
    clients = filter_clients_for_actor(all_clients, actor_id, um)
    if search:
        match = search.casefold()
        clients = [
            client for client in clients
            if any(match in str(client.get(field) or "").casefold()
                   for field in ("display_name", "storage_name", "pubkey", "ip", "ip_v6"))
        ]
        if not clients:
            await message.answer("Пиры не найдены.")
            return
    if not clients:
        empty = "Нет ваших клиентов." if not um.is_admin(actor_id) else "Нет клиентов."
        await message.answer(empty)
        return

    page_clients, page, total_pages = paginate_clients(clients, page)
    show_owner = um.is_admin(actor_id)

    for c in page_clients:
        owner_label = format_owner_label(c.get("owner"), um) if show_owner else None
        can_manage = can_manage_client(actor_id, um, c) and not c.get(
            "issuance_pending"
        )
        await message.answer(
            format_client_card(c, owner_label=owner_label),
            reply_markup=client_actions_keyboard(
                c["pubkey"],
                can_manage=can_manage,
                has_local_conf=c["has_local_conf"],
                peer_exists=c["peer_exists"],
                can_reissue=can_manage and bool(c["storage_name"]),
            ),
        )

    if search:
        if total_pages > 1:
            await message.answer(f"Показаны первые {CLIENTS_PAGE_SIZE} из {len(clients)}. Уточните запрос.")
        return
    nav = clients_pagination_keyboard(page, total_pages)
    if nav:
        await message.answer(
            f"Клиенты — страница {page + 1}/{total_pages} "
            f"(всего {len(clients)}, по {CLIENTS_PAGE_SIZE})",
            reply_markup=nav,
        )


async def prompt_rotate(
    message: Message,
    service: ClientService,
    pubkey: str,
    um: UserManager,
    *,
    actor_id: int,
):
    """Запрос подтверждения ротации ключей клиента."""
    client = await find_client_by_pubkey(service, pubkey)
    if not client:
        await message.answer("Client not found.")
        return
    if not can_manage_client(actor_id, um, client):
        await message.answer("Access denied.")
        return
    name = client.get("display_name", client["name"])
    if not client["peer_exists"]:
        await message.answer("Профиль устарел: ключ отсутствует на сервере.")
        return
    if not client.get("has_local_conf") or not client.get("storage_name"):
        await message.answer(
            f"⚠️ У клиента '{name}' нет локального conf — ротация недоступна."
        )
        return
    await message.answer(
        f"⚠️ Ротация ключей для клиента '{name}'?\n\n"
        "После подтверждения старый .conf и QR перестанут работать.",
        reply_markup=rotate_confirm_keyboard(pubkey),
    )


async def prompt_remove(
    message: Message,
    service: ClientService,
    pubkey: str,
    um: UserManager,
    *,
    actor_id: int,
):
    """Запрос подтверждения удаления клиента."""
    client = await find_client_by_pubkey(service, pubkey)
    if not client:
        await message.answer("Client not found.")
        return
    if not can_manage_client(actor_id, um, client):
        await message.answer("Access denied.")
        return
    name = client.get("display_name", client["name"])
    files_note = (
        "Peer будет снят с сервера, локальные файлы удалены."
        if client["storage_name"]
        else "Peer будет снят с сервера (локальных файлов нет)."
    )
    if not client["peer_exists"]:
        files_note = "Будут удалены локальные файлы устаревшего профиля."
    await message.answer(
        f"⚠️ Удалить клиента '{name}'?\n\n{files_note}",
        reply_markup=remove_confirm_keyboard(pubkey),
    )


async def prompt_rotate_by_name(
    message: Message,
    service: ClientService,
    um: UserManager,
    name: str,
    *,
    actor_id: int,
):
    try:
        service.clients.validate_name(name)
    except ClientManagerError:
        await message.answer(f"Invalid client name: {name!r}")
        return
    clients = filter_clients_for_actor(await sorted_clients(service), actor_id, um)
    client = client_by_name(clients, name)
    if client is None:
        await message.answer(
            "Имя отсутствует или неоднозначно. Выберите клиента в списке."
        )
        return
    await prompt_rotate(message, service, client["pubkey"], um, actor_id=actor_id)


async def prompt_remove_by_name(
    message: Message,
    service: ClientService,
    um: UserManager,
    name: str,
    *,
    actor_id: int,
):
    try:
        service.clients.validate_name(name)
    except ClientManagerError:
        await message.answer(f"Invalid client name: {name!r}")
        return
    clients = filter_clients_for_actor(await sorted_clients(service), actor_id, um)
    client = client_by_name(clients, name)
    if client is None:
        await message.answer(
            "Имя отсутствует или неоднозначно. Выберите клиента в списке."
        )
        return
    await prompt_remove(message, service, client["pubkey"], um, actor_id=actor_id)


async def cb_stats(callback: CallbackQuery, service: ClientService, um: UserManager):
    """Обработчик callback для просмотра статистики клиента."""
    if not um.is_user(callback.from_user.id):
        await callback.answer("Access denied.", show_alert=True)
        return

    try:
        pubkey = parse_callback_suffix(callback.data, CB_STATS)
        pubkey, _, period = pubkey.partition(":")
        period, _, mode = period.partition(":")
        bucket = mode if (period, mode) in DETAIL_BUCKETS else None
        regular_report = period in PERIOD_LABELS and mode in ("", "text")
        if (period or mode) and (
            not service.cfg.wg_mon_socket or not (regular_report or bucket)
        ):
            await callback.answer(GENERIC_CALLBACK_ALERT, show_alert=True)
            return
        client = await find_client_by_pubkey(service, pubkey)
        if not client:
            await callback.answer("Client not found.", show_alert=True)
            return
        if not can_view_client(callback.from_user.id, um, client):
            await callback.answer("Access denied.", show_alert=True)
            return
        if period:
            await callback.answer()
            await send_traffic_report(
                callback.message, service.cfg.wg_mon_socket, pubkey, period,
                text_only=mode == "text", bucket=bucket,
            )
            return
        name = client.get("display_name", client["name"])
        ip_display = client["ip"]
        if client.get("ip_v6"):
            ip_display = f"{client['ip']}, {client['ip_v6']}"
        text = (
            f"📊 Статистика для {name}:\n\n"
            f"Endpoint: {client['endpoint'] or '—'}\n"
            f"IP: {ip_display}\n"
            f"Handshake: {format_handshake(client['latest_handshake'])}\n"
            f"RX (текущий счётчик): {format_bytes(client['transfer_rx'])}\n"
            f"TX (текущий счётчик): {format_bytes(client['transfer_tx'])}\n"
        )
        keyboard = None
        if service.cfg.wg_mon_socket:
            rows = [
                [
                    InlineKeyboardButton(
                        text=f"{label} · текст",
                        callback_data=build_callback_data(CB_STATS, pubkey, window, "text"),
                    ),
                    InlineKeyboardButton(
                        text="График", callback_data=build_callback_data(CB_STATS, pubkey, window),
                    ),
                ]
                for window, label in PERIOD_LABELS.items()
            ]
            keyboard = InlineKeyboardMarkup(inline_keyboard=rows)
        if keyboard:
            await callback.message.answer(text, reply_markup=keyboard)
        else:
            await callback.message.answer(text)
        await callback.answer()
    except ClientServiceError as e:
        infoLog.error("Stats failed: %s", e)
        await callback.answer(user_facing_error(e), show_alert=True)
    except Exception:
        infoLog.error("Stats failed: %s", traceback.format_exc())
        await callback.answer(GENERIC_CALLBACK_ALERT, show_alert=True)


async def send_traffic_report(message, socket_path, pubkey, period, *, text_only=False, bucket=None):
    try:
        report = await fetch_traffic(
            socket_path, pubkey, period, **({"bucket": bucket} if bucket else {}),
        )
    except httpx.HTTPStatusError as exc:
        if bucket and exc.response.status_code == 400:
            await message.answer("Такая детализация недоступна. Выберите другой интервал.")
        else:
            await message.answer("История трафика временно недоступна.")
        return
    except (httpx.HTTPError, ValueError):
        await message.answer("История трафика временно недоступна.")
        return
    if report is None:
        await message.answer("Первый замер для этого клиента ещё не получен.")
        return
    started = datetime.datetime.fromtimestamp(
        report["accounting_started_at"], datetime.timezone.utc,
    ).strftime("%Y-%m-%d %H:%M UTC")
    end = datetime.datetime.fromtimestamp(
        report["end"], datetime.timezone.utc,
    ).strftime("%Y-%m-%d %H:%M UTC")
    totals = report["totals"]
    coverage = "Полный период" if report["complete"] else "Неполный период, показан учтённый трафик"
    caption = (
        f"Трафик за период «{REPORT_LABELS[period]}»\n"
        f"RX (от клиента) — {format_bytes(totals['rx'])}\n"
        f"TX (к клиенту) — {format_bytes(totals['tx'])}\n"
        f"Начало учёта — {started}\nДо {end}\n{coverage}"
    )
    if report["uncertain_intervals"]:
        caption += "\nТрафик с неизвестным временем внутри пропуска может входить в итог."
    if text_only or not report["series"]:
        await message.answer(caption)
        return
    chart = await asyncio.to_thread(traffic_chart, report["series"], format_bytes)
    group_size = (len(report["series"]) + CHART_MAX_BARS - 1) // CHART_MAX_BARS
    minutes = report["resolution"] * group_size // 60
    duration = f"{minutes} мин" if minutes % 60 else f"{minutes // 60} ч"
    caption += f"\nШаг графика — {duration}"
    buttons = [
        InlineKeyboardButton(text=label, callback_data=build_callback_data(CB_STATS, pubkey, window, detail))
        for window, detail, label in DETAIL_VIEWS.get(period, ())
        if (window, detail) != (period, bucket)
    ]
    if bucket:
        overview = "24h" if period == "1h" else period
        buttons.append(InlineKeyboardButton(
            text="К обзору", callback_data=build_callback_data(CB_STATS, pubkey, overview),
        ))
    markup = InlineKeyboardMarkup(inline_keyboard=[[button] for button in buttons]) if buttons else None
    await message.answer_photo(
        BufferedInputFile(chart, filename="traffic.png"), caption=caption, reply_markup=markup,
    )


async def cmd_addclient(
    message: Message, command: CommandObject, service: ClientService, um: UserManager
):
    """Обработчик команды /addclient.

    Создаёт нового клиента WireGuard и отправляет конфигурационный файл
    и QR-код пользователю.

    Args:
        message (Message): Сообщение от пользователя.
        command (CommandObject): Объект команды с аргументами.
        service (ClientService): Сервис управления клиентами через wg-admin.
        um (UserManager): Менеджер пользователей для проверки доступа.
    """
    if not um.is_user(message.from_user.id):
        await message.answer("Access denied.")
        return
    if not command.args:
        await message.answer(
            f"Usage: /addclient <name>\nИли нажмите {BTN_ADD_CLIENT} в меню."
        )
        return
    name = command.args.strip()
    await create_and_send_client(message, name, service, actor_id=message.from_user.id)


async def fsm_addclient_name(
    message: Message,
    state: FSMContext,
    service: ClientService,
    um: UserManager,
    handle_menu: Callable[[Message, FSMContext], Awaitable[None]],
):
    """Принимает имя клиента в диалоге добавления."""
    if not um.is_user(message.from_user.id):
        await state.clear()
        await message.answer("Access denied.")
        return

    if message.text in ADMIN_MENU_BUTTONS:
        await state.clear()
        await handle_menu(message, state)
        return

    name = message.text.strip()
    try:
        service.clients.validate_name(name)
    except ClientManagerError:
        await message.answer(
            "Неверное имя. Допустимы: латиница, цифры, `-`, `_`.\n"
            "Попробуйте ещё раз или нажмите ❌ Отмена."
        )
        return

    await state.clear()
    await create_and_send_client(message, name, service, actor_id=message.from_user.id)


async def cb_addclient_cancel(
    callback: CallbackQuery, state: FSMContext, um: UserManager
):
    """Отмена диалога добавления клиента."""
    if not um.is_user(callback.from_user.id):
        await callback.answer("Access denied.", show_alert=True)
        return
    await state.clear()
    await callback.message.edit_text("Добавление клиента отменено.")
    await callback.answer()


async def cmd_removeclient(
    message: Message, command: CommandObject, service: ClientService, um: UserManager
):
    """Обработчик команды /removeclient.

    Удаляет клиента WireGuard по имени.

    Args:
        message (Message): Сообщение от пользователя.
        command (CommandObject): Объект команды с аргументами.
        service (ClientService): Сервис управления клиентами через wg-admin.
        um (UserManager): Менеджер пользователей для проверки доступа.
    """
    if not um.is_user(message.from_user.id):
        await message.answer("Access denied.")
        return
    if not command.args:
        await message.answer(
            "Usage: /removeclient <name>\n"
            f"Или откройте {BTN_CLIENTS} и нажмите 🗑 Удалить на карточке клиента."
        )
        return
    name = command.args.strip()
    await prompt_remove_by_name(
        message, service, um, name, actor_id=message.from_user.id
    )


async def cmd_listclients(message: Message, service: ClientService, um: UserManager):
    """Обработчик команды /listclients."""
    if not um.is_user(message.from_user.id):
        await message.answer("Access denied.")
        return
    try:
        await send_clients_page(message, service, um, actor_id=message.from_user.id)
    except ClientServiceError as e:
        infoLog.error("List clients failed: %s", e)
        await message.answer(user_facing_error(e))


async def cb_clients_page(
    callback: CallbackQuery, service: ClientService, um: UserManager
):
    """Переключение страницы списка клиентов."""
    if not um.is_user(callback.from_user.id):
        await callback.answer("Access denied.", show_alert=True)
        return
    page = parse_callback_index(callback.data, CB_CLIENTS_PAGE)
    try:
        await send_clients_page(
            callback.message, service, um, page=page, actor_id=callback.from_user.id
        )
        await callback.answer()
    except ClientServiceError as e:
        infoLog.error("Clients page failed: %s", e)
        await callback.answer(user_facing_error(e), show_alert=True)


async def cmd_rotateclient(
    message: Message, command: CommandObject, service: ClientService, um: UserManager
):
    """Обработчик команды /rotateclient — запрос подтверждения."""
    if not um.is_user(message.from_user.id):
        await message.answer("Access denied.")
        return
    if not command.args:
        await message.answer(
            "Usage: /rotateclient <name>\n"
            f"Или откройте {BTN_CLIENTS} и нажмите 🔄 Ротация на карточке клиента."
        )
        return
    name = command.args.strip()
    await prompt_rotate_by_name(
        message, service, um, name, actor_id=message.from_user.id
    )


async def cb_rotate_ask(
    callback: CallbackQuery, service: ClientService, um: UserManager
):
    """Кнопка «Ротация» на карточке клиента — показать confirm."""
    if not um.is_user(callback.from_user.id):
        await callback.answer("Access denied.", show_alert=True)
        return
    pubkey = parse_callback_suffix(callback.data, CB_ROTATE_ASK)
    await prompt_rotate(
        callback.message, service, pubkey, um, actor_id=callback.from_user.id
    )
    await callback.answer()


async def cb_rotate(callback: CallbackQuery, service: ClientService, um: UserManager):
    """Подтверждение или отмена ротации ключей."""
    actor_id = callback.from_user.id
    if not um.is_user(actor_id):
        await callback.answer("Access denied.", show_alert=True)
        return

    if callback.data == CB_ROTATE_CANCEL:
        await callback.message.edit_text("Ротация отменена.")
        await callback.answer()
        return

    if not callback.data.startswith(f"{CB_ROTATE_CONFIRM}:"):
        await callback.answer()
        return

    pubkey = parse_callback_suffix(callback.data, CB_ROTATE_CONFIRM)
    try:
        res = await service.rotate_client_by_pubkey(pubkey, actor_id=actor_id, um=um)
        await send_client_profile(callback.message, service, res)
    except (ClientManagerError, ClientServiceError) as exc:
        infoLog.error("Rotate failed: %s", exc)
        await callback.answer(user_facing_error(exc), show_alert=True)
    except Exception:
        infoLog.exception("Rotate delivery failed")
        await callback.answer(
            "Не удалось закончить выдачу. Нажмите «Подтвердить» ещё раз.",
            show_alert=True,
        )
    else:
        await callback.answer()
        await callback.message.edit_text(
            f"✅ Ключи клиента '{res.record.name}' обновлены.\n"
            "Используйте новый .conf или QR-код."
        )


async def cb_remove(callback: CallbackQuery, service: ClientService, um: UserManager):
    """Запрос, подтверждение или отмена удаления клиента."""
    actor_id = callback.from_user.id
    if not um.is_user(actor_id):
        await callback.answer("Access denied.", show_alert=True)
        return

    if callback.data == CB_REMOVE_CANCEL:
        await callback.message.edit_text("Удаление отменено.")
        await callback.answer()
        return

    if callback.data.startswith(f"{CB_REMOVE_ASK}:"):
        pubkey = parse_callback_suffix(callback.data, CB_REMOVE_ASK)
        await prompt_remove(callback.message, service, pubkey, um, actor_id=actor_id)
        await callback.answer()
        return

    if not callback.data.startswith(f"{CB_REMOVE_CONFIRM}:"):
        await callback.answer()
        return

    pubkey = parse_callback_suffix(callback.data, CB_REMOVE_CONFIRM)
    client = await find_client_by_pubkey(service, pubkey)
    if not client:
        await callback.answer("Client not found.", show_alert=True)
        return
    if not can_manage_client(actor_id, um, client):
        await callback.answer("Access denied.", show_alert=True)
        return
    name = client.get("display_name", client["name"])
    try:
        await service.delete_client(client, actor_id=actor_id, um=um)
        await callback.message.edit_text(f"✅ Client '{name}' removed.")
        await callback.answer()
    except ClientServiceError as e:
        infoLog.error("Remove failed for %s: %s", name, e)
        await callback.answer(user_facing_error(e), show_alert=True)
    except Exception:
        infoLog.error("Remove failed for %s: %s", name, traceback.format_exc())
        await callback.answer(GENERIC_CALLBACK_ALERT, show_alert=True)

async def cmd_findpeer(message: Message, command: CommandObject, service: ClientService, um: UserManager):
    actor_id = message.from_user.id
    if not um.is_user(actor_id):
        await message.answer("Доступ запрещён.")
        return
    query = (command.args or "").strip()
    if not query:
        await message.answer("/findpeer <имя, адрес или публичный ключ>")
        return
    try:
        await send_clients_page(message, service, um, actor_id=actor_id, search=query)
    except ClientServiceError as exc:
        infoLog.warning("Peer search failed: %s", exc)
        await message.answer(user_facing_error(exc))


async def cb_reissue(callback: CallbackQuery, service: ClientService, um: UserManager):
    actor_id = callback.from_user.id
    if not um.is_user(actor_id):
        await callback.answer("Доступ запрещён.", show_alert=True)
        return
    public_key = parse_callback_suffix(callback.data, "profile")
    try:
        result = await service.reissue_profile(public_key, actor_id=actor_id, um=um)
        await send_client_profile(callback.message, service, result)
    except (ClientManagerError, ClientServiceError) as exc:
        infoLog.warning("Profile reissue failed: %s", exc)
        await callback.answer(user_facing_error(exc), show_alert=True)
        return
    except Exception:
        infoLog.exception("Profile delivery failed")
        await callback.answer("Выдача прервалась. Нажмите «Профиль» ещё раз.", show_alert=True)
        return
    await callback.answer()
