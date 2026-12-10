import argparse
import logging
import os
import sys
from functools import partial

from aiogram import Bot, Dispatcher, F
from aiogram.filters import Command, StateFilter
from aiogram.fsm.storage.memory import MemoryStorage, SimpleEventIsolation

from wg_bot.bootstrap import enrich_from_wg_admin
from wg_bot.config import ConfigError, load_config
from wg_bot.peers.service import ClientService
from wg_bot.telegram.command_menu import apply_command_menus
from wg_bot.telegram.handlers.admin import (
    cb_interface,
    cmd_interface,
    cmd_ippool,
    cmd_peer_admin,
)
from wg_bot.telegram.handlers.common import (
    cmd_help,
    cmd_start,
    handle_menu,
)
from wg_bot.telegram.handlers.operators import (
    cb_useradd,
    cb_userremove,
    cmd_adduser,
    cmd_listusers,
    cmd_removeuser,
    fsm_adduser_contact,
    fsm_adduser_id,
    fsm_adduser_shared,
    fsm_adduser_user_shared,
)
from wg_bot.telegram.handlers.peers import (
    cb_addclient_cancel,
    cb_clients_page,
    cb_reissue,
    cb_remove,
    cb_rotate,
    cb_rotate_ask,
    cb_stats,
    cmd_addclient,
    cmd_findpeer,
    cmd_listclients,
    cmd_removeclient,
    cmd_resumeprofile,
    cmd_rotateclient,
    fsm_addclient_name,
)
from wg_bot.telegram.handlers.status import (
    cmd_drift,
    cmd_status,
)
from wg_bot.telegram.keyboards import (
    ADMIN_MENU_BUTTONS,
    CB_ADDCLIENT_CANCEL,
    CB_CLIENTS_PAGE,
    CB_ROTATE_ASK,
)
from wg_bot.telegram.private_chat import PrivateChatMiddleware
from wg_bot.telegram.states import AddClientStates, AddUserStates
from wg_bot.users import UserManager
from wg_bot.wg_admin_client import WgAdminClient

infoLog = logging.getLogger("wg_bot_info")
debugLog = logging.getLogger("wg_bot_debug")


def _debug_from_env() -> bool:
    return os.environ.get("DEBUG", "").strip().lower() in ("1", "true", "yes", "on")


def setup_logging(verbosity):
    """Настраивает систему логирования для бота.

    Создаёт два обработчика:
    - StreamHandler для вывода INFO и выше в stdout
    - FileHandler для записи DEBUG и выше в файл wg_bot_debug.log

    Args:
        verbosity (int): Уровень детализации логирования:
            0 - INFO и выше (по умолчанию)
            1 - INFO и выше (то же самое)
            2+ - DEBUG и выше
            Также DEBUG=1 в окружении даёт уровень 2+.
    """
    # Определяем уровни логирования
    # По умолчанию (verbosity=0) выводим INFO, чтобы видеть основные события
    console_level = (
        logging.DEBUG
        if verbosity >= 2
        else logging.INFO  # По умолчанию INFO, а не WARNING
    )
    file_level = logging.DEBUG

    formatter = logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
    )

    # Настраиваем root логгер
    root = logging.getLogger()
    root.setLevel(logging.DEBUG)  # Всегда DEBUG для root, фильтрация на уровне handlers

    # Удаляем существующие обработчики, чтобы избежать дублирования
    root.handlers.clear()

    # Обработчик для консоли
    ch_console = logging.StreamHandler(sys.stdout)
    ch_console.setLevel(console_level)
    ch_console.setFormatter(formatter)
    root.addHandler(ch_console)

    # Обработчик для файла (не падаем, если volume недоступен для записи)
    log_dir = os.environ.get("WGBOT_LOG_DIR", ".")
    log_path = os.path.join(log_dir, "wg_bot_debug.log")
    try:
        os.makedirs(log_dir, exist_ok=True)
        fh = logging.FileHandler(log_path)
        fh.setLevel(file_level)
        fh.setFormatter(formatter)
        root.addHandler(fh)
    except OSError as e:
        print(
            f"Warning: file logging disabled ({log_path}): {e}",
            file=sys.stderr,
        )

    # Настраиваем конкретные логгеры
    infoLog.setLevel(logging.DEBUG)
    debugLog.setLevel(logging.DEBUG)
    infoLog.propagate = True
    debugLog.propagate = True


def mask_secret(s, keep=4):
    """Маскирует секретную строку, оставляя видимыми только начало и конец.

    Args:
        s (str): Секретная строка для маскировки.
        keep (int, optional): Количество символов для отображения в начале
            и конце. По умолчанию 4.

    Returns:
        str: Маскированная строка в формате "XXXX...XXXX" или "<REDACTED>"
            если строка слишком короткая, или "<empty>" если пустая.
    """
    if not s:
        return "<empty>"
    if len(s) <= keep * 2:
        return "<REDACTED>"
    return s[:keep] + "..." + s[-keep:]


async def main():
    """Главная функция бота.

    Инициализирует логирование, загружает конфигурацию, создаёт менеджеры
    и запускает Telegram бота с регистрацией всех обработчиков команд.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("-c", "--config", default="config.yaml")
    parser.add_argument("-v", action="count", default=0)
    args = parser.parse_args()

    verbosity = max(args.v, 2 if _debug_from_env() else 0)
    setup_logging(verbosity)

    try:
        bot_cfg = load_config(args.config)
    except ConfigError as e:
        infoLog.error(f"Config error: {e}")
        sys.exit(1)

    infoLog.info("Config loaded")
    debugLog.debug(
        f"Config details: WG={bot_cfg.wg_interface or '?'} DIR={bot_cfg.client_dir} "
        f"SUBNET={bot_cfg.wg_subnet} TOKEN={mask_secret(bot_cfg.telegram_token)}"
    )

    um = UserManager(bot_cfg.users_file, superadmins=bot_cfg.allowed_users)
    wg_admin = WgAdminClient(bot_cfg.wg_admin_socket)
    try:
        bot_cfg = await enrich_from_wg_admin(bot_cfg, wg_admin, logger=infoLog)
    except ConfigError as e:
        infoLog.error(f"Bootstrap error: {e}")
        await wg_admin.close()
        sys.exit(1)
    service = ClientService(bot_cfg, wg_admin)

    bot = Bot(token=bot_cfg.telegram_token)
    dp = Dispatcher(storage=MemoryStorage(), events_isolation=SimpleEventIsolation())
    dp.message.outer_middleware(PrivateChatMiddleware())
    dp.callback_query.outer_middleware(PrivateChatMiddleware())

    dp.message.register(partial(cmd_start, um=um), Command("start"))
    dp.message.register(partial(cmd_help, um=um), Command("help"))
    dp.message.register(
        partial(cmd_status, wg_admin=wg_admin, cfg=bot_cfg, service=service, um=um),
        Command("status"),
    )
    dp.message.register(
        partial(cmd_addclient, service=service, um=um), Command("addclient")
    )
    dp.message.register(
        partial(cmd_resumeprofile, service=service, um=um), Command("resumeprofile")
    )
    dp.message.register(
        partial(cmd_removeclient, service=service, um=um), Command("removeclient")
    )
    dp.message.register(
        partial(cmd_listclients, service=service, um=um), Command("listclients")
    )
    dp.message.register(partial(cmd_drift, wg_admin=wg_admin, um=um), Command("drift"))
    dp.message.register(
        partial(cmd_rotateclient, service=service, um=um), Command("rotateclient")
    )

    dp.message.register(partial(cmd_listusers, um=um), Command("listusers"))
    dp.message.register(partial(cmd_adduser, um=um), Command("adduser"))
    dp.message.register(partial(cmd_removeuser, um=um), Command("removeuser"))

    dp.message.register(
        partial(cmd_peer_admin, api=wg_admin, um=um), Command("peeradd", "peeredit")
    )
    dp.message.register(partial(cmd_ippool, api=wg_admin, um=um), Command("ippool"))
    dp.message.register(
        partial(cmd_interface, service=service, um=um), Command("interface")
    )
    dp.message.register(
        partial(cmd_findpeer, service=service, um=um), Command("findpeer")
    )
    dp.callback_query.register(
        partial(cb_interface, service=service, um=um),
        F.data.in_({"interface:confirm", "interface:cancel"}),
    )
    dp.callback_query.register(
        partial(cb_reissue, service=service, um=um), F.data.startswith("profile:")
    )

    menu_handler = partial(
        handle_menu, wg_admin=wg_admin, cfg=bot_cfg, service=service, um=um
    )

    dp.message.register(
        partial(
            fsm_addclient_name,
            um=um,
            service=service,
            handle_menu=menu_handler,
        ),
        StateFilter(AddClientStates.waiting_for_name),
        F.text,
    )

    dp.message.register(
        partial(
            fsm_adduser_id,
            um=um,
            handle_menu=menu_handler,
        ),
        StateFilter(AddUserStates.waiting_for_id),
        F.text,
    )

    dp.message.register(
        partial(
            fsm_adduser_contact,
            um=um,
        ),
        StateFilter(AddUserStates.waiting_for_id),
        F.contact,
    )

    dp.message.register(
        partial(
            fsm_adduser_shared,
            um=um,
        ),
        StateFilter(AddUserStates.waiting_for_id),
        F.users_shared,
    )

    dp.message.register(
        partial(
            fsm_adduser_user_shared,
            um=um,
        ),
        StateFilter(AddUserStates.waiting_for_id),
        F.user_shared,
    )

    dp.message.register(
        menu_handler,
        F.text.in_(ADMIN_MENU_BUTTONS),
    )

    dp.callback_query.register(
        partial(cb_stats, service=service, um=um), F.data.startswith("stats:")
    )
    dp.callback_query.register(
        partial(cb_clients_page, service=service, um=um),
        F.data.startswith(f"{CB_CLIENTS_PAGE}:"),
    )
    dp.callback_query.register(
        partial(cb_rotate_ask, service=service, um=um),
        F.data.startswith(f"{CB_ROTATE_ASK}:"),
    )
    dp.callback_query.register(
        partial(cb_rotate, service=service, um=um), F.data.startswith("rotate:")
    )
    dp.callback_query.register(
        partial(cb_remove, service=service, um=um), F.data.startswith("remove:")
    )
    dp.callback_query.register(
        partial(cb_addclient_cancel, um=um), F.data == CB_ADDCLIENT_CANCEL
    )
    dp.callback_query.register(
        partial(cb_useradd, um=um), F.data.startswith("useradd:")
    )
    dp.callback_query.register(
        partial(cb_userremove, um=um), F.data.startswith("userremove:")
    )

    await apply_command_menus(bot, um)
    infoLog.info("Bot starting...")
    try:
        await dp.start_polling(bot)
    finally:
        await wg_admin.close()
