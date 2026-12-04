import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import logging
import re
import threading
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

import requests

log = logging.getLogger("ecoflow")

_PROM_LINE_RE = re.compile(
    r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([-+]?[0-9]*\.?[0-9]+(?:[eE][-+]?[0-9]+)?|NaN|[+-]?Inf)"
)
_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"')


class EcoflowError(RuntimeError):
    pass


@dataclass
class EcoflowConfig:
    enabled: bool = True
    metrics_url: str = "http://127.0.0.1:2112/metrics"
    device_sn: str = ""
    name: str = "Delta2"
    low_battery_percent: int = 20
    notify_admins: bool = True
    timeout_sec: float = 3.0


def build_ecoflow_config(raw_cfg: Optional[Dict[str, Any]]) -> Optional[EcoflowConfig]:
    if not raw_cfg or raw_cfg.get("enabled") is False:
        return None
    url = str(raw_cfg.get("metrics_url") or "").strip()
    if not url:
        return None
    return EcoflowConfig(
        enabled=True,
        metrics_url=url,
        device_sn=str(raw_cfg.get("device_sn") or "").strip(),
        name=str(raw_cfg.get("name") or "Delta2").strip() or "Delta2",
        low_battery_percent=max(0, min(95, int(raw_cfg.get("low_battery_percent", 20)))),
        notify_admins=bool(raw_cfg.get("notify_admins", True)),
        timeout_sec=max(1.0, float(raw_cfg.get("timeout_sec", 3.0))),
    )


def parse_prometheus_metrics(text: str, device_sn: str = "") -> Dict[str, float]:
    """
    Parse Prometheus text exposition output from go-ecoflow-exporter.
    Filters by device/sn/serial label when device_sn is specified.
    """
    metrics: Dict[str, float] = {}
    sn_low = device_sn.strip().lower()
    detected_sns: List[str] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = _PROM_LINE_RE.match(line)
        if not m:
            continue
        name, raw_labels, raw_val = m.groups()
        try:
            val = float(raw_val)
        except ValueError:
            continue
        if val != val:  # NaN check
            continue

        labels: Dict[str, str] = {}
        if raw_labels:
            for lk, lv in _LABEL_RE.findall(raw_labels):
                labels[lk] = lv

        row_sn = (
            labels.get("device")
            or labels.get("sn")
            or labels.get("serial")
            or labels.get("serial_number")
            or labels.get("device_sn")
            or ""
        ).strip()
        if row_sn and row_sn.lower() not in detected_sns:
            detected_sns.append(row_sn.lower())

        if sn_low and row_sn and row_sn.lower() != sn_low:
            continue
        if not sn_low and len(detected_sns) > 1 and row_sn and row_sn.lower() != detected_sns[0]:
            continue

        metrics[name.lower()] = val

    return metrics


def _pick_metric(metrics: Dict[str, float], exact_candidates: Tuple[str, ...], suffix_candidates: Tuple[str, ...] = ()) -> Optional[float]:
    for cand in exact_candidates:
        if cand in metrics:
            return metrics[cand]
    for suf in suffix_candidates:
        for k, v in metrics.items():
            if k.endswith(suf):
                return v
    return None


def _pick_valid_remain(
    metrics: Dict[str, float],
    exact_candidates: Tuple[str, ...],
    suffix_candidates: Tuple[str, ...] = (),
) -> Optional[float]:
    """Return the first remaining-time metric strictly within (0, 60000) minutes."""
    for cand in exact_candidates:
        val = metrics.get(cand)
        if val is not None and 0 < val < 60000:
            return val
    for suf in suffix_candidates:
        for k, val in metrics.items():
            if k.endswith(suf) and 0 < val < 60000:
                return val
    return None


class EcoflowClient:
    """Client for reading EcoFlow Delta 2 (+ Extra Battery) metrics from go-ecoflow-exporter."""

    def __init__(self, cfg: EcoflowConfig):
        self.cfg = cfg
        self._lock = threading.Lock()
        self._session = requests.Session()
        self._last_data: Optional[Dict[str, Any]] = None
        self._last_fetched_mono: float = 0.0
        self._bg_task: Optional[asyncio.Task] = None
        self._stop_event: Optional[asyncio.Event] = None

    def close(self) -> None:
        """Close the underlying HTTP session."""
        with self._lock:
            try:
                self._session.close()
            except Exception:
                pass

    def fetch_sync(self, force: bool = False, max_age_sec: float = 3.0) -> Dict[str, Any]:
        with self._lock:
            now_m = time.monotonic()
            if (
                not force
                and self._last_data is not None
                and (now_m - self._last_fetched_mono) <= max_age_sec
            ):
                return dict(self._last_data)

            try:
                resp = self._session.get(self.cfg.metrics_url, timeout=self.cfg.timeout_sec)
                resp.raise_for_status()
            except requests.RequestException as exc:
                raise EcoflowError(f"Нет связи с go-ecoflow-exporter ({self.cfg.metrics_url}): {exc}") from exc

            raw_text = resp.text

        metrics = parse_prometheus_metrics(raw_text, device_sn=self.cfg.device_sn)
        if not metrics:
            raise EcoflowError("go-ecoflow-exporter вернул пустые метрики (ожидается подключение к EcoFlow)")

        # Combined display SoC (Delta 2 + Extra Battery)
        soc = _pick_metric(
            metrics,
            (
                "ecoflow_ems_f32_lcd_show_soc",
                "ecoflow_bms_ems_status_f32_lcd_show_soc",
                "ecoflow_ems_lcd_show_soc",
                "ecoflow_pd_soc",
                "ecoflow_soc",
            ),
            ("_f32_lcd_show_soc", "_lcd_show_soc", "_pd_soc"),
        )
        main_soc = _pick_metric(
            metrics,
            (
                "ecoflow_bms_master_f32_show_soc",
                "ecoflow_bms_bms_status_f32_show_soc",
                "ecoflow_bms_master_soc",
                "ecoflow_bms_bms_status_soc",
            ),
            ("_bms_master_soc", "_bms_status_soc"),
        )
        extra_soc = _pick_metric(
            metrics,
            (
                "ecoflow_bms_slave_f32_show_soc",
                "ecoflow_bms_slave_soc",
                "ecoflow_bms_slave_1_soc",
                "ecoflow_bms_slave_1_f32_show_soc",
            ),
            ("_bms_slave_soc", "_bms_slave_1_soc", "_slave_f32_show_soc"),
        )

        if soc is None and main_soc is not None:
            soc = main_soc

        in_w = _pick_metric(
            metrics,
            ("ecoflow_pd_watts_in_sum", "ecoflow_watts_in_sum", "ecoflow_inv_input_watts"),
            ("_watts_in_sum", "_input_watts"),
        )
        if in_w is None:
            ac_in = _pick_metric(metrics, ("ecoflow_inv_ac_in_watts",), ("_ac_in_watts",))
            pv_in = _pick_metric(metrics, ("ecoflow_mppt_in_watts",), ("_mppt_in_watts",))
            if ac_in is not None or pv_in is not None:
                in_w = (ac_in or 0.0) + (pv_in or 0.0)

        out_w = _pick_metric(
            metrics,
            ("ecoflow_pd_watts_out_sum", "ecoflow_watts_out_sum", "ecoflow_inv_output_watts"),
            ("_watts_out_sum", "_output_watts"),
        )

        in_val = int(round(in_w)) if in_w is not None else 0
        out_val = int(round(out_w)) if out_w is not None else 0
        if in_val > out_val and in_val > 5:
            state = "charging"
        elif out_val > 5:
            state = "discharging"
        else:
            state = "idle"

        pd_remain = _pick_metric(
            metrics,
            ("ecoflow_pd_remain_time", "ecoflow_remain_time"),
            ("_pd_remain_time",),
        )
        remain_min: Optional[float] = None
        if pd_remain is not None and 0 < abs(pd_remain) < 60000:
            if state == "discharging" or (pd_remain < 0 and state != "charging"):
                remain_min = abs(pd_remain)
            elif state == "charging" and pd_remain > 0:
                remain_min = pd_remain

        if remain_min is None:
            if state == "charging":
                remain_min = _pick_valid_remain(
                    metrics,
                    ("ecoflow_ems_chg_remain_time", "ecoflow_bms_ems_status_chg_remain_time"),
                    ("_chg_remain_time",),
                )
            elif state == "discharging":
                remain_min = _pick_valid_remain(
                    metrics,
                    ("ecoflow_ems_dsg_remain_time", "ecoflow_bms_ems_status_dsg_remain_time"),
                    ("_dsg_remain_time",),
                )
            elif state == "idle":
                remain_min = _pick_valid_remain(
                    metrics,
                    ("ecoflow_ems_dsg_remain_time", "ecoflow_bms_ems_status_dsg_remain_time"),
                    ("_dsg_remain_time",),
                )

        temp_c = _pick_metric(
            metrics,
            ("ecoflow_bms_master_temp", "ecoflow_bms_bms_status_temp", "ecoflow_inv_out_temp"),
            ("_bms_master_temp", "_bms_status_temp"),
        )

        rem_val = int(round(remain_min)) if remain_min is not None and 0 < remain_min < 60000 else None

        data: Dict[str, Any] = {
            "name": self.cfg.name,
            "soc": round(max(0.0, min(100.0, soc)), 1) if soc is not None else None,
            "main_soc": round(max(0.0, min(100.0, main_soc)), 1) if main_soc is not None else None,
            "extra_soc": round(max(0.0, min(100.0, extra_soc)), 1) if extra_soc is not None else None,
            "in_w": in_val if in_w is not None else None,
            "out_w": out_val if out_w is not None else None,
            "remain_min": rem_val,
            "temp_c": int(round(temp_c)) if temp_c is not None else None,
            "state": state,
            "checked_ts": int(time.time()),
        }
        with self._lock:
            self._last_data = data
            self._last_fetched_mono = time.monotonic()
            return dict(data)

    def get_miniapp_snapshot(self, force: bool = False) -> Dict[str, Any]:
        try:
            data = self.fetch_sync(force=force, max_age_sec=3.0)
            return {"configured": True, "ok": True, **data}
        except Exception as exc:
            return {"configured": True, "ok": False, "name": self.cfg.name, "error": str(exc)}

    @staticmethod
    def _format_remain(mins: Optional[int]) -> str:
        if mins is None or mins <= 0:
            return "—"
        h, m = divmod(int(mins), 60)
        if h >= 24:
            d, h2 = divmod(h, 24)
            return f"{d}д {h2}ч"
        if h > 0:
            return f"{h}ч {m}м"
        return f"{m}м"

    def format_chat_message(self, data: Optional[Dict[str, Any]] = None) -> str:
        if data is None:
            data = self.fetch_sync(force=True)
        soc = data.get("soc")
        soc_str = f"{soc:g}%" if soc is not None else "—"
        state_lbl = {
            "charging": "⚡ Заряжается",
            "discharging": "🔋 Питает нагрузку",
            "idle": "⏸️ Ожидание",
        }.get(data.get("state") or "", "🔋 Онлайн")

        lines = [
            f"🔋 {data.get('name', 'Delta2')}: {soc_str} ({state_lbl})",
            f"🔌 Вход: {data.get('in_w') if data.get('in_w') is not None else '—'} Вт • "
            f"Выход: {data.get('out_w') if data.get('out_w') is not None else '—'} Вт",
            f"⏱ Осталось: {self._format_remain(data.get('remain_min'))}",
        ]
        if data.get("main_soc") is not None or data.get("extra_soc") is not None:
            m_s = f"{data['main_soc']:g}%" if data.get("main_soc") is not None else "—"
            e_s = f"{data['extra_soc']:g}%" if data.get("extra_soc") is not None else "—"
            lines.append(f"🪫 Батареи: основная {m_s} • доп. {e_s}")
        if data.get("temp_c") is not None:
            lines.append(f"🌡️ Температура: {data['temp_c']}°C")
        return "\n".join(lines)

    def start_background_monitor(
        self,
        executor: ThreadPoolExecutor,
        on_low_battery: Optional[Callable[[Dict[str, Any]], Awaitable[None]]] = None,
    ) -> None:
        if self._bg_task is not None or not self.cfg.notify_admins or self.cfg.low_battery_percent <= 0:
            return
        self._stop_event = asyncio.Event()
        self._bg_task = asyncio.create_task(self._monitor_loop(executor, on_low_battery))

    async def stop_background_monitor(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
        if self._bg_task is not None:
            self._bg_task.cancel()
            try:
                await self._bg_task
            except asyncio.CancelledError:
                pass
            self._bg_task = None

    async def _monitor_loop(
        self,
        executor: ThreadPoolExecutor,
        on_low_battery: Optional[Callable[[Dict[str, Any]], Awaitable[None]]],
    ) -> None:
        loop = asyncio.get_running_loop()
        alerted_low = False
        thresh = self.cfg.low_battery_percent

        while self._stop_event is not None and not self._stop_event.is_set():
            try:
                data = await loop.run_in_executor(executor, lambda: self.fetch_sync(force=True))
                soc = data.get("soc")
                if soc is not None:
                    if soc <= thresh and data.get("state") == "discharging" and not alerted_low:
                        alerted_low = True
                        if on_low_battery is not None:
                            await on_low_battery(data)
                    elif soc >= min(100, thresh + 5):
                        alerted_low = False
            except asyncio.CancelledError:
                break
            except Exception as exc:
                log.debug("EcoFlow background poll skipped: %s", exc)

            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=15.0)
            except asyncio.TimeoutError:
                pass
