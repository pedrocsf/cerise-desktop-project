import threading
import time
from typing import Dict, Optional, Tuple

from android_sandbox.domain.errors import EmulatorControlError
from android_sandbox.domain.repositories import AdbControlGateway, EmulatorRuntimeGateway

ANDROID_KEYCODES: Dict[str, int] = {
    "home": 3,
    "back": 4,
    "recents": 187,
    "power": 26,
    "volume_up": 24,
    "volume_down": 25,
    "enter": 66,
    "delete": 67,
}
MIN_CAPTURE_INTERVAL_SECONDS = 0.4
DEFAULT_SWIPE_DURATION_MS = 220
MIN_SWIPE_DURATION_MS = 40
MAX_SWIPE_DURATION_MS = 3000


class AndroidScreenGateway:
    def __init__(self, runtime: EmulatorRuntimeGateway, adb: AdbControlGateway):
        self._runtime = runtime
        self._adb = adb
        self._lock = threading.Lock()
        self._cached_png: bytes = b""
        self._cached_at: float = 0.0

    def capture_frame(self, force: bool = False) -> bytes:
        serial = self._runtime.get_serial()
        if not serial or not self._runtime.is_running():
            raise EmulatorControlError("Android emulator is not running")
        now = time.monotonic()
        with self._lock:
            if not force and self._cached_png and now - self._cached_at < MIN_CAPTURE_INTERVAL_SECONDS:
                return self._cached_png
        png = self._adb.capture_screenshot(serial)
        with self._lock:
            self._cached_png = png
            self._cached_at = time.monotonic()
        return png

    def dispatch_input(self, action: str, params: Optional[Dict[str, object]] = None) -> None:
        serial = self._runtime.get_serial()
        if not serial or not self._runtime.is_running():
            raise EmulatorControlError("Android emulator is not running")
        data = params or {}
        if action in ANDROID_KEYCODES:
            self._adb.send_keyevent(serial, ANDROID_KEYCODES[action])
            return
        if action == "tap":
            self._adb.send_tap(serial, int(data["x"]), int(data["y"]))
            return
        if action == "swipe":
            coords: Tuple[int, int, int, int] = (
                int(data["x1"]),
                int(data["y1"]),
                int(data["x2"]),
                int(data["y2"]),
            )
            duration_ms = int(data.get("duration_ms") or DEFAULT_SWIPE_DURATION_MS)
            duration_ms = max(MIN_SWIPE_DURATION_MS, min(MAX_SWIPE_DURATION_MS, duration_ms))
            self._adb.send_swipe(serial, coords, duration_ms)
            return
        if action == "text":
            self._adb.send_text(serial, str(data.get("text") or ""))
            return
        raise EmulatorControlError(f"Unsupported Android input action: {action}")
