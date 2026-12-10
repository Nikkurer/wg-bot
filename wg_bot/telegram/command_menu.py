"""Telegram command scopes by operator role."""

import logging

from aiogram import Bot
from aiogram.exceptions import TelegramBadRequest
from aiogram.types import (
    BotCommand,
    BotCommandScopeChat,
    BotCommandScopeDefault,
)

from wg_bot.users import UserManager

debugLog = logging.getLogger("wg_bot_debug")


# Команды для обычных пользователей (роль user) и всех незарегистрированных.
VIEWER_COMMANDS = [
    BotCommand(command="status", description="Показать статус WireGuard"),
    BotCommand(command="listclients", description="Показать список клиентов"),
    BotCommand(command="help", description="Справка по командам"),
]

# Полный набор для admin/superadmin (без команд с параметрами — они через кнопки/slash).
ADMIN_COMMANDS = [
    BotCommand(command="status", description="Показать статус WireGuard"),
    BotCommand(command="listclients", description="Показать список клиентов"),
    BotCommand(command="drift", description="Проверить drift storage vs WireGuard"),
    BotCommand(command="listusers", description="Показать пользователей"),
    BotCommand(command="help", description="Справка по командам"),
]


async def apply_command_menus(bot: Bot, um: UserManager):
    """Устанавливает меню команд по ролям через Telegram command scopes.

    Глобальный дефолт — минимальный набор (VIEWER_COMMANDS). Для каждого
    известного оператора задаётся персональный scope в его личном чате:
    admin/superadmin видят полный список, user — набор для просмотра.

    Args:
        bot (Bot): Экземпляр Telegram бота.
        um (UserManager): Менеджер пользователей для определения ролей.
    """
    await bot.set_my_commands(VIEWER_COMMANDS, scope=BotCommandScopeDefault())
    for u in um.list_users():
        cmds = (
            ADMIN_COMMANDS if u["role"] in ("admin", "superadmin") else VIEWER_COMMANDS
        )
        try:
            await bot.set_my_commands(cmds, scope=BotCommandScopeChat(chat_id=u["id"]))
        except TelegramBadRequest:
            # Чат с ботом ещё не открыт — персональный scope применится
            # при следующем рестарте/adduser после того, как юзер нажмёт /start.
            debugLog.debug("Skip command scope for chat %s (not started)", u["id"])
