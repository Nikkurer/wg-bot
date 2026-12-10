"""Start, help and reply-menu routing."""

from aiogram.fsm.context import FSMContext
from aiogram.types import (
    Message,
)

from wg_bot.config import BotConfig
from wg_bot.peers.service import ClientService
from wg_bot.telegram.handlers.operators import cmd_listusers
from wg_bot.telegram.handlers.peers import cmd_listclients, prompt_add_client
from wg_bot.telegram.handlers.status import cmd_drift, cmd_status
from wg_bot.telegram.keyboards import (
    BTN_ADD_CLIENT,
    BTN_CLIENTS,
    BTN_DRIFT,
    BTN_HELP,
    BTN_OPERATORS,
    BTN_STATUS,
    main_menu,
)
from wg_bot.users import UserManager
from wg_bot.wg_admin_client import WgAdminClient


async def cmd_start(message: Message, um: UserManager):
    """Приветствие и reply-меню по роли."""
    if not um.is_user(message.from_user.id):
        await message.answer(
            "Access denied.\nОбратитесь к администратору, чтобы получить доступ к боту."
        )
        return
    user = message.from_user
    um.update_user_profile(
        user.id,
        first_name=user.first_name,
        last_name=user.last_name,
        username=user.username,
    )
    is_admin = um.is_admin(message.from_user.id)
    await message.answer(
        "WireGuard management bot.\n\n"
        "Используйте кнопки меню ниже или команду /help.\n"
        "Если меню пропало — отправьте /start.",
        reply_markup=main_menu(is_admin=is_admin, is_user=True),
    )


async def handle_menu(
    message: Message,
    state: FSMContext,
    wg_admin: WgAdminClient,
    cfg: BotConfig,
    service: ClientService,
    um: UserManager,
):
    """Маршрутизация нажатий reply-меню к существующим handlers."""
    if not um.is_user(message.from_user.id):
        await message.answer("Access denied.")
        return

    text = message.text
    await state.clear()

    if text == BTN_STATUS:
        await cmd_status(message, wg_admin, cfg, service, um)
    elif text == BTN_CLIENTS:
        await cmd_listclients(message, service, um)
    elif text == BTN_HELP:
        await cmd_help(message, um)
    elif text == BTN_ADD_CLIENT:
        if not um.is_user(message.from_user.id):
            await message.answer("Access denied.")
            return
        await prompt_add_client(message, state)
    elif text == BTN_DRIFT:
        await cmd_drift(message, wg_admin, um)
    elif text == BTN_OPERATORS:
        await cmd_listusers(message, um)


async def cmd_help(message: Message, um: UserManager):
    """Обработчик команды /help."""
    if not um.is_user(message.from_user.id):
        await message.answer("Access denied.")
        return
    lines = [
        "WireGuard management bot:\n",
        "Меню:",
        f"  {BTN_STATUS} — статус VPN-сервера и сводка по клиентам",
        f"  {BTN_CLIENTS} — список клиентов (на карточке — статистика)",
        f"  {BTN_HELP} — эта справка",
        f"  {BTN_ADD_CLIENT} — создать нового клиента",
    ]
    if um.is_admin(message.from_user.id):
        lines += [
            f"  {BTN_DRIFT} — проверка drift wg-admin vs WireGuard",
            f"  {BTN_OPERATORS} — список операторов (добавить / удалить; контакт или picker)",
            "",
            "На карточке клиента (admin): 🔄 Ротация, 🗑 Удалить; у user — только свои клиенты",
            "",
            "Slash-команды (fallback):",
            "  /addclient <name> — создать клиента",
            "  /resumeprofile <name> — завершить выдачу профиля",
            "  /findpeer <запрос> — поиск по имени, адресу или ключу",
            "  /peeradd <key> — зарегистрировать публичный ключ",
            "  /peeredit <key> — изменить поля пира",
            "  /ippool — посмотреть занятые адреса",
            "  /interface — управление интерфейсом и восстановление",
            "  /removeclient <name> — удалить клиента",
            "  /rotateclient <name> — ротация ключей",
            "  /adduser <id> <admin|user> — добавить оператора (admin — только superadmin)",
            "  /removeuser <id> — удалить оператора",
        ]
    else:
        lines += [
            "",
            "На карточке своего клиента: 🔄 Ротация, 🗑 Удалить",
            "",
            "Slash-команды (fallback):",
            "  /addclient <name> — создать клиента",
            "  /resumeprofile <name> — завершить выдачу профиля",
            "  /findpeer <запрос> — поиск по имени, адресу или ключу",
            "  /removeclient <name> — удалить своего клиента",
            "  /rotateclient <name> — ротация ключей своего клиента",
        ]
    lines += ["", "Если кнопки меню не видны — отправьте /start."]
    is_admin = um.is_admin(message.from_user.id)
    await message.answer(
        "\n".join(lines), reply_markup=main_menu(is_admin=is_admin, is_user=True)
    )
