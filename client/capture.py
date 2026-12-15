"""OpenCV webcam capture and JPEG compression (640x480 @ 15-20 FPS)."""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable

import cv2
import numpy as np


class VideoCaptureWorker:
    """Captures 640x480 frames via ``cv2.VideoCapture`` and JPEG-encodes them."""

    def __init__(
        self,
        camera_index: int = 0,
        width: int = 640,
        height: int = 480,
        target_fps: float = 18.0,
        jpeg_quality: int = 65,
        allow_synthetic_fallback: bool = True,
        label: str = "DuoLane Cam",
    ) -> None:
        self.camera_index = camera_index
        self.width = width
        self.height = height
        self.target_fps = max(1.0, min(30.0, target_fps))
        self.jpeg_quality = jpeg_quality
        self.allow_synthetic_fallback = allow_synthetic_fallback
        self.label = label

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._on_frame: Callable[[bytes, float], None] | None = None
        self.using_synthetic: bool = False

    def start(self, on_frame: Callable[[bytes, float], None], force_synthetic: bool = False) -> None:
        """Start capture loop in a background thread, invoking ``on_frame(jpeg_bytes, fps)``."""
        if self._thread and self._thread.is_alive():
            return
        self._on_frame = on_frame
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            args=(force_synthetic,),
            daemon=True,
            name="DuoLaneVideoCapture",
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None

    def _run_loop(self, force_synthetic: bool) -> None:
        cap = None
        if not force_synthetic:
            cap = cv2.VideoCapture(self.camera_index)
            if cap is not None and cap.isOpened():
                cap.set(cv2.CAP_PROP_FRAME_WIDTH, self.width)
                cap.set(cv2.CAP_PROP_FRAME_HEIGHT, self.height)
                self.using_synthetic = False
            else:
                if cap is not None:
                    cap.release()
                    cap = None
                if not self.allow_synthetic_fallback:
                    return
                self.using_synthetic = True
        else:
            self.using_synthetic = True

        interval = 1.0 / self.target_fps
        frame_count = 0
        fps_window_start = time.monotonic()
        fps_frames = 0
        measured_fps = 0.0

        try:
            while not self._stop_event.is_set():
                t0 = time.monotonic()
                if cap is not None:
                    ok, frame = cap.read()
                    if not ok or frame is None:
                        if self.allow_synthetic_fallback:
                            frame = self._generate_synthetic_frame(frame_count)
                        else:
                            time.sleep(0.02)
                            continue
                    elif frame.shape[1] != self.width or frame.shape[0] != self.height:
                        frame = cv2.resize(frame, (self.width, self.height))
                else:
                    frame = self._generate_synthetic_frame(frame_count)

                ok, encoded = cv2.imencode(
                    ".jpg", frame, [int(cv2.IMWRITE_JPEG_QUALITY), self.jpeg_quality]
                )
                frame_count += 1
                if ok and self._on_frame is not None:
                    fps_frames += 1
                    elapsed_fps = time.monotonic() - fps_window_start
                    if elapsed_fps >= 1.0:
                        measured_fps = fps_frames / elapsed_fps
                        fps_frames = 0
                        fps_window_start = time.monotonic()
                    self._on_frame(encoded.tobytes(), measured_fps)

                spent = time.monotonic() - t0
                if spent < interval:
                    self._stop_event.wait(interval - spent)
        finally:
            if cap is not None:
                cap.release()

    def _generate_synthetic_frame(self, idx: int) -> np.ndarray:
        """Generate a 640x480 test video frame when no webcam hardware is present."""
        img = np.zeros((self.height, self.width, 3), dtype=np.uint8)
        img[:, :] = (236, 243, 247)  # cream (BGR)
        cx = int(self.width / 2 + 180 * math.sin(idx * 0.12))
        cy = int(self.height / 2 + 110 * math.cos(idx * 0.09))
        cv2.circle(img, (cx, cy), 42, (158, 127, 91), -1)  # slate blue
        cv2.rectangle(img, (20, 20), (self.width - 20, self.height - 20), (156, 183, 201), 3)  # tan border
        cv2.putText(
            img,
            f"{self.label} | 640x480 | Frame #{idx}",
            (36, 60),
            cv2.FONT_HERSHEY_SIMPLEX,
            0.75,
            (86, 64, 45),  # navy
            2,
        )
        cv2.putText(
            img,
            time.strftime("%H:%M:%S"),
            (36, 100),
            cv2.FONT_HERSHEY_SIMPLEX,
            0.7,
            (121, 100, 69),  # slate deep
            2,
        )
        return img
