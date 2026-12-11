"""Fetch history from the local collector and render a PNG for Telegram."""

from datetime import datetime, timezone
from io import BytesIO
import math

import httpx
from PIL import Image, ImageDraw

PERIOD_LABELS = {"24h": "24 часа", "7d": "7 дней", "30d": "30 дней", "all": "Всё время"}


DETAIL_VIEWS = {
    "all": [("30d", "hour", "30 дней · подробнее")],
    "30d": [("7d", "hour", "7 дней · по часам")],
    "7d": [("24h", "10min", "24 часа · по 10 мин")],
    "24h": [("24h", "10min", "24 часа · по 10 мин"), ("1h", "minute", "1 час · по минутам")],
}
DETAIL_BUCKETS = {
    (period, bucket) for views in DETAIL_VIEWS.values() for period, bucket, _ in views
}
REPORT_LABELS = {**PERIOD_LABELS, "1h": "1 час"}
CHART_MAX_BARS = 240


async def fetch_traffic(socket_path, public_key, period, *, bucket=None):
    params = {"public_key": public_key, "period": period}
    if bucket:
        params["bucket"] = bucket
    async with httpx.AsyncClient(
        transport=httpx.AsyncHTTPTransport(uds=socket_path), timeout=5,
    ) as client:
        response = await client.get(
            "http://wg-mon/v1/traffic", params=params,
        )
    if response.status_code == 404:
        return None
    response.raise_for_status()
    return response.json()


def traffic_chart(series, format_bytes):
    image = Image.new("RGB", (900, 340), "#ffffff")
    draw = ImageDraw.Draw(image)
    colors = {"rx": "#2356b6", "tx": "#128059"}
    draw.text((100, 18), "RX  Client to server", fill=colors["rx"])
    draw.text((260, 18), "TX  Server to client", fill=colors["tx"])
    draw.text((430, 18), "Gray background: incomplete interval", fill="#505963")
    left, top, right, bottom = 100, 48, 875, 280
    # Bound the number of bars for an all-time report spanning years.
    step = max(1, math.ceil(len(series) / CHART_MAX_BARS))
    groups = [series[index:index + step] for index in range(0, len(series), step)]
    bars = [
        (
            {key: sum(point[key] or 0 for point in group) for key in colors},
            any(point["flags"] or point["rx"] is None for point in group),
        )
        for group in groups
    ]
    maximum = max((value for totals, _ in bars for value in totals.values()), default=0)
    for index in range(5):
        y = bottom - index * (bottom - top) / 4
        draw.line((left, y, right, y), fill="#dde2e8")
        draw.text((8, y - 6), format_bytes(maximum * index / 4), fill="#26313f")
    width = (right - left) / max(1, len(bars))
    for index, (totals, incomplete) in enumerate(bars):
        x = left + index * width
        if incomplete:
            draw.rectangle((x, top, x + width - 1, bottom), fill="#e6e9ed")
        for offset, (key, color) in enumerate(colors.items()):
            if totals[key]:
                height = max(1, totals[key] / maximum * (bottom - top))
                start = x + offset * width / 2
                draw.rectangle((start, bottom - height, start + width / 2 - 0.5, bottom), fill=color)
    if series:
        for index in sorted({0, len(groups) // 2, len(groups) - 1}):
            time = datetime.fromtimestamp(groups[index][0]["start"], timezone.utc)
            x = min(right - 92, left + index * width)
            if len(groups) < 3 and index:
                x = right - 92
            draw.text((x, 292), time.strftime("%m-%d %H:%M"), fill="#26313f")
    draw.text((left, 315), "UTC", fill="#26313f")
    output = BytesIO()
    image.save(output, format="PNG")
    return output.getvalue()
