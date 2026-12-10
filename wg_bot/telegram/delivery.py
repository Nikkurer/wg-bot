"""Send a client profile and its QR code to Telegram."""

import io

import qrcode
from aiogram.types import (
    BufferedInputFile,
    Message,
)

from wg_bot.peers.service import ClientService, CreateClientResult


async def send_client_profile(
    message: Message, service: ClientService, result: CreateClientResult
):
    async def send_document(profile: CreateClientResult):
        name = profile.record.name
        await message.answer_document(
            document=BufferedInputFile(
                profile.conf_text.encode(), filename=f"{name}.conf"
            ),
            caption=f"Профиль '{name}' — {profile.record.client_ip}",
        )

    async def send_qr(profile: CreateClientResult):
        name = profile.record.name
        qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M)
        qr.add_data(profile.conf_text)
        qr.make(fit=True)
        img = qr.make_image(fill_color="black", back_color="white")
        bio = io.BytesIO()
        img.save(bio, "PNG")
        photo_file = BufferedInputFile(bio.getvalue(), filename=f"{name}.png")
        await message.answer_photo(photo=photo_file, caption=f"QR для клиента '{name}'")

    await service.deliver_profile(result, send_document=send_document, send_qr=send_qr)
