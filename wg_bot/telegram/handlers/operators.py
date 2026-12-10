"""Telegram commands and dialogs for managing operators."""

import logging
from collections.abc import Awaitable, Callable

from aiogram import Bot
from aiogram.exceptions import TelegramBadRequest
from aiogram.filters import CommandObject
from aiogram.fsm.context import FSMContext
from aiogram.types import (
    BotCommandScopeChat,
    CallbackQuery,
    Message,
    ReplyKeyboardRemove,
)

from wg_bot.operator_add import (
    ADD_USER_REQUEST_ID,
    contact_user_id_or_error,
    format_operator_display,
    format_person_name,
    pending_profile_from_fsm,
)
from wg_bot.telegram.command_menu import apply_command_menus
from wg_bot.telegram.error_messages import (
    user_facing_error,
)
from wg_bot.telegram.keyboards import (
    ADMIN_MENU_BUTTONS,
    BTN_OPERATORS,
    CB_USER_ADD_CANCEL,
    CB_USER_ADD_ROLE,
    CB_USER_ADD_START,
    CB_USER_REMOVE_ASK,
    CB_USER_REMOVE_CANCEL,
    CB_USER_REMOVE_CONFIRM,
    add_user_cancel_keyboard,
    add_user_pick_keyboard,
    add_user_role_keyboard,
    main_menu,
    operator_remove_confirm_keyboard,
    operator_row_keyboard,
    operators_footer_keyboard,
)
from wg_bot.telegram.states import AddUserStates
from wg_bot.users import UserManager

infoLog = logging.getLogger("wg_bot_info")
debugLog = logging.getLogger("wg_bot_debug")


async def resolve_operator_label(bot: Bot, um: UserManager, user: dict) -> str:
    """Подпись оператора: сохранённый профиль, иначе get_chat, иначе id."""
    if user.get("first_name") or user.get("last_name") or user.get("username"):
        return format_operator_display(user)
    try:
        chat = await bot.get_chat(user["id"])
        if user.get("role") != "superadmin":
            um.update_user_profile(
                user["id"],
                first_name=chat.first_name,
                last_name=chat.last_name,
                username=chat.username,
            )
        return format_person_name(
            first_name=chat.first_name,
            last_name=chat.last_name,
            username=chat.username,
            user_id=user["id"],
        )
    except TelegramBadRequest:
        return str(user["id"])


async def do_add_user(
    bot: Bot,
    um: UserManager,
    user_id: int,
    role: str,
    actor_id: int,
    *,
    first_name: str | None = None,
    last_name: str | None = None,
    username: str | None = None,
) -> None:
    """Добавляет оператора и обновляет меню команд."""
    um.add_user(
        user_id,
        role,
        actor_id=actor_id,
        first_name=first_name,
        last_name=last_name,
        username=username,
    )
    await apply_command_menus(bot, um)


async def do_remove_user(
    bot: Bot, um: UserManager, user_id: int, *, actor_id: int
) -> None:
    """Удаляет оператора и сбрасывает его меню команд."""
    um.remove_user(user_id, actor_id=actor_id)
    try:
        await bot.delete_my_commands(scope=BotCommandScopeChat(chat_id=user_id))
    except TelegramBadRequest:
        pass


async def prompt_add_user(message: Message, state: FSMContext):
    """Запускает диалог добавления оператора (FSM)."""
    await state.set_state(AddUserStates.waiting_for_id)
    await message.answer(
        "Добавление оператора — выберите способ:\n"
        "• нажмите «👤 Выбрать пользователя»\n"
        "• или 📎 → Контакт → выберите человека\n"
        "• или введите числовой Telegram ID",
        reply_markup=add_user_cancel_keyboard(),
    )
    await message.answer(
        "Выбор из Telegram:",
        reply_markup=add_user_pick_keyboard(),
    )


async def prompt_add_user_role(
    message: Message,
    state: FSMContext,
    um: UserManager,
    user_id: int,
    display: str | None = None,
    *,
    first_name: str | None = None,
    last_name: str | None = None,
    username: str | None = None,
):
    """Снимает picker-клавиатуру и предлагает выбрать роль."""
    if not (first_name or last_name or username):
        try:
            chat = await message.bot.get_chat(user_id)
            first_name = chat.first_name
            last_name = chat.last_name
            username = chat.username
        except TelegramBadRequest:
            pass

    await state.set_state(AddUserStates.waiting_for_role)
    await state.update_data(
        pending_user_id=user_id,
        pending_first_name=first_name,
        pending_last_name=last_name,
        pending_username=username,
    )
    label = display or format_operator_display(
        {
            "id": user_id,
            "first_name": first_name,
            "last_name": last_name,
            "username": username,
        }
    )
    await message.answer("Пользователь выбран.", reply_markup=ReplyKeyboardRemove())
    await message.answer(
        f"Выберите роль для оператора {label}:",
        reply_markup=add_user_role_keyboard(
            user_id, allow_admin=um.is_superadmin(message.from_user.id)
        ),
    )


async def restore_admin_menu(
    message: Message,
    um: UserManager,
    text: str,
    *,
    user_id: int | None = None,
):
    """Восстанавливает reply-меню после диалога добавления оператора."""
    operator_id = user_id if user_id is not None else message.from_user.id
    is_admin = um.is_admin(operator_id)
    await message.answer(text, reply_markup=main_menu(is_admin=is_admin, is_user=True))


async def prompt_remove_user(
    message: Message, bot: Bot, um: UserManager, user_id: int, *, actor_id: int
):
    """Запрос подтверждения удаления оператора."""
    user = next((u for u in um.list_users() if u["id"] == user_id), {"id": user_id})
    if not um.can_manage_operator(actor_id, user):
        await message.answer("Недостаточно прав для удаления этого оператора.")
        return
    label = await resolve_operator_label(bot, um, user)
    await message.answer(
        f"⚠️ Удалить оператора {label}?\n\nПользователь потеряет доступ к боту.",
        reply_markup=operator_remove_confirm_keyboard(user_id),
    )


async def cmd_listusers(message: Message, um: UserManager):
    """Список операторов с inline-кнопками управления."""
    if not um.is_admin(message.from_user.id):
        await message.answer("Access denied.")
        return
    users = um.list_users()
    if not users:
        await message.answer(
            "Нет операторов.",
            reply_markup=operators_footer_keyboard(),
        )
        return
    actor_id = message.from_user.id
    for u in users:
        label = await resolve_operator_label(message.bot, um, u)
        text = f"👤 {label} — {u['role']}"
        kb = operator_row_keyboard(
            u["id"], u["role"], allow_remove=um.can_manage_operator(actor_id, u)
        )
        await message.answer(text, reply_markup=kb)
    await message.answer(
        "Управление операторами:",
        reply_markup=operators_footer_keyboard(),
    )


async def cmd_adduser(message: Message, command: CommandObject, um: UserManager):
    """Обработчик команды /adduser.

    Добавляет нового пользователя бота с указанной ролью.

    Args:
        message (Message): Сообщение от пользователя.
        command (CommandObject): Объект команды с аргументами (id и роль).
        um (UserManager): Менеджер пользователей.
    """
    if not um.is_admin(message.from_user.id):
        await message.answer("Access denied.")
        return
    if not command.args:
        await message.answer(
            "Usage: /adduser <id> <role>\n"
            f"Или откройте {BTN_OPERATORS} и нажмите ➕ Добавить оператора."
        )
        return
    parts = command.args.split(maxsplit=1)
    if len(parts) != 2:
        await message.answer(
            "Usage: /adduser <id> <role>\n"
            f"Или откройте {BTN_OPERATORS} и нажмите ➕ Добавить оператора."
        )
        return
    user_id_str, role = parts
    try:
        await do_add_user(message.bot, um, int(user_id_str), role, message.from_user.id)
        await message.answer(f"✅ Пользователь {user_id_str} добавлен с ролью {role}.")
    except ValueError:
        await message.answer("❌ Ошибка: ID должен быть числом.")
    except Exception as e:
        infoLog.error("adduser failed: %s", e)
        await message.answer(f"❌ {user_facing_error(e)}")


async def fsm_adduser_id(
    message: Message,
    state: FSMContext,
    um: UserManager,
    handle_menu: Callable[[Message, FSMContext], Awaitable[None]],
):
    """Принимает Telegram ID в диалоге добавления оператора."""
    if not um.is_admin(message.from_user.id):
        await state.clear()
        await message.answer("Access denied.")
        return

    if message.text in ADMIN_MENU_BUTTONS:
        await state.clear()
        await handle_menu(message, state)
        return

    text = message.text.strip()
    if not text.isdigit():
        await message.answer(
            "Введите числовой Telegram ID.\nПопробуйте ещё раз или нажмите ❌ Отмена."
        )
        return

    user_id = int(text)
    await prompt_add_user_role(message, state, um, user_id)


async def fsm_adduser_contact(
    message: Message,
    state: FSMContext,
    um: UserManager,
):
    """Принимает контакт в диалоге добавления оператора."""
    if not um.is_admin(message.from_user.id):
        await state.clear()
        await message.answer("Access denied.")
        return

    user_id, error = contact_user_id_or_error(message.contact.user_id)
    if error:
        await message.answer(
            f"{error}\nПопробуйте другой способ или нажмите ❌ Отмена."
        )
        return

    display = format_person_name(
        first_name=message.contact.first_name,
        last_name=message.contact.last_name,
        user_id=user_id,
    )
    await prompt_add_user_role(
        message,
        state,
        um,
        user_id,
        display,
        first_name=message.contact.first_name,
        last_name=message.contact.last_name,
    )


async def fsm_adduser_shared(
    message: Message,
    state: FSMContext,
    um: UserManager,
):
    """Принимает пользователя из Telegram user picker (request_users)."""
    if not um.is_admin(message.from_user.id):
        await state.clear()
        await message.answer("Access denied.")
        return

    shared = message.users_shared
    if not shared or shared.request_id != ADD_USER_REQUEST_ID:
        return
    if not shared.users:
        await message.answer("Пользователь не выбран. Попробуйте ещё раз.")
        return

    user = shared.users[0]
    display = format_person_name(
        first_name=user.first_name,
        last_name=user.last_name,
        username=user.username,
        user_id=user.user_id,
    )
    await prompt_add_user_role(
        message,
        state,
        um,
        user.user_id,
        display,
        first_name=user.first_name,
        last_name=user.last_name,
        username=user.username,
    )


async def fsm_adduser_user_shared(
    message: Message,
    state: FSMContext,
    um: UserManager,
):
    """Fallback для user picker, если клиент прислал user_shared без имён."""
    if not um.is_admin(message.from_user.id):
        await state.clear()
        await message.answer("Access denied.")
        return

    shared = message.user_shared
    if not shared or shared.request_id != ADD_USER_REQUEST_ID:
        return

    await prompt_add_user_role(message, state, um, shared.user_id)


async def cb_useradd(callback: CallbackQuery, state: FSMContext, um: UserManager):
    """Старт, выбор роли или отмена добавления оператора."""
    if not um.is_admin(callback.from_user.id):
        await callback.answer("Access denied.", show_alert=True)
        return

    if callback.data == CB_USER_ADD_CANCEL:
        await state.clear()
        await callback.message.edit_text("Добавление оператора отменено.")
        await restore_admin_menu(
            callback.message,
            um,
            "Меню восстановлено.",
            user_id=callback.from_user.id,
        )
        await callback.answer()
        return

    if callback.data == CB_USER_ADD_START:
        await prompt_add_user(callback.message, state)
        await callback.answer()
        return

    if callback.data.startswith(f"{CB_USER_ADD_ROLE}:"):
        payload = callback.data[len(f"{CB_USER_ADD_ROLE}:") :]
        user_id_str, role = payload.split(":", 1)
        user_id = int(user_id_str)
        data = await state.get_data()
        profile = pending_profile_from_fsm(data, user_id)
        try:
            await do_add_user(
                callback.message.bot,
                um,
                user_id,
                role,
                callback.from_user.id,
                first_name=profile.get("first_name"),
                last_name=profile.get("last_name"),
                username=profile.get("username"),
            )
            await state.clear()
            added = next(u for u in um.list_users() if u["id"] == user_id)
            label = format_operator_display(added)
            await callback.message.edit_text(
                f"✅ Оператор {label} добавлен с ролью {role}."
            )
            await restore_admin_menu(
                callback.message,
                um,
                "Новому оператору нужно написать боту /start.",
                user_id=callback.from_user.id,
            )
        except Exception as e:
            infoLog.error("add operator failed: %s", e)
            await callback.message.edit_text(f"❌ {user_facing_error(e)}")
        await callback.answer()
        return

    await callback.answer()


async def cb_userremove(callback: CallbackQuery, um: UserManager):
    """Запрос, подтверждение или отмена удаления оператора."""
    if not um.is_admin(callback.from_user.id):
        await callback.answer("Access denied.", show_alert=True)
        return

    if callback.data == CB_USER_REMOVE_CANCEL:
        await callback.message.edit_text("Удаление оператора отменено.")
        await callback.answer()
        return

    if callback.data.startswith(f"{CB_USER_REMOVE_ASK}:"):
        user_id = int(callback.data.split(":", 2)[2])
        await prompt_remove_user(
            callback.message,
            callback.message.bot,
            um,
            user_id,
            actor_id=callback.from_user.id,
        )
        await callback.answer()
        return

    if not callback.data.startswith(f"{CB_USER_REMOVE_CONFIRM}:"):
        await callback.answer()
        return

    user_id = int(callback.data.split(":", 2)[2])
    try:
        user = next((u for u in um.list_users() if u["id"] == user_id), {"id": user_id})
        label = await resolve_operator_label(callback.message.bot, um, user)
        await do_remove_user(
            callback.message.bot, um, user_id, actor_id=callback.from_user.id
        )
        await callback.message.edit_text(f"✅ Оператор {label} удалён.")
        await callback.answer()
    except Exception as e:
        infoLog.error("remove operator failed: %s", e)
        await callback.message.edit_text(f"❌ {user_facing_error(e)}")
        await callback.answer()


async def cmd_removeuser(message: Message, command: CommandObject, um: UserManager):
    """Обработчик команды /removeuser.

    Удаляет пользователя из списка пользователей бота.

    Args:
        message (Message): Сообщение от пользователя.
        command (CommandObject): Объект команды с аргументом (id пользователя).
        um (UserManager): Менеджер пользователей.
    """
    if not um.is_admin(message.from_user.id):
        await message.answer("Access denied.")
        return
    if not command.args:
        await message.answer(
            "Usage: /removeuser <id>\n"
            f"Или откройте {BTN_OPERATORS} и нажмите 🗑 Удалить на карточке оператора."
        )
        return
    try:
        removed_id = int(command.args.strip())
        await prompt_remove_user(
            message, message.bot, um, removed_id, actor_id=message.from_user.id
        )
    except ValueError:
        await message.answer("❌ Ошибка: ID должен быть числом.")
