"""PyQt6 DuoLane Client UI bridging asyncio networking and OpenCV video."""

from __future__ import annotations

import asyncio
import html
import sys
import threading
import time
from pathlib import Path
from typing import Any

from PyQt6 import QtCore, QtGui, QtWidgets, uic

from client.capture import VideoCaptureWorker
from client.net import DuoLaneClient, ClientState, PacketRecord
from common import theme
from common.protocol import DEFAULT_TCP_PORT, DEFAULT_UDP_PORT

UI_DIR = Path(__file__).resolve().parent


class _ClientBridge(QtCore.QObject):
    """Thread-safe signals from asyncio client thread + capture thread to GUI."""

    state_changed = QtCore.pyqtSignal(str)
    chat_received = QtCore.pyqtSignal(str, str, str, float)
    peers_updated = QtCore.pyqtSignal(list)
    transfer_updated = QtCore.pyqtSignal(dict)
    remote_video_frame = QtCore.pyqtSignal(str, bytes, int)
    local_video_frame = QtCore.pyqtSignal(bytes, float)
    packet_inspected = QtCore.pyqtSignal(object)
    log_message = QtCore.pyqtSignal(str)


class _AsyncClientThread:
    """Runs DuoLaneClient in a dedicated asyncio event-loop thread."""

    def __init__(self, bridge: _ClientBridge) -> None:
        self.bridge = bridge
        self.loop: asyncio.AbstractEventLoop | None = None
        self.client: DuoLaneClient | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True, name="DuoLaneClientLoop")
        self._thread.start()
        self._ready.wait(timeout=3.0)

    def _run(self) -> None:
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        self.client = DuoLaneClient()
        self.client.on_state_changed = lambda st: self.bridge.state_changed.emit(st.value)
        self.client.on_chat_received = lambda f, t, txt, ts: self.bridge.chat_received.emit(
            f, t, txt, ts
        )
        self.client.on_peers_updated = lambda p: self.bridge.peers_updated.emit(p)
        self.client.on_transfer_updated = lambda d: self.bridge.transfer_updated.emit(d)
        self.client.on_video_frame = lambda sid, jpg, fid: self.bridge.remote_video_frame.emit(
            sid, jpg, fid
        )
        self.client.on_packet_inspected = lambda rec: self.bridge.packet_inspected.emit(rec)
        self.client.on_log = lambda m: self.bridge.log_message.emit(m)

        self._ready.set()
        self.loop.run_forever()
        if self.client is not None:
            self.loop.run_until_complete(self.client.disconnect())
        self.loop.close()

    def submit(self, coro: Any) -> None:
        if self.loop and self.loop.is_running():
            asyncio.run_coroutine_threadsafe(coro, self.loop)

    def stop(self) -> None:
        if self.loop and self.loop.is_running():
            self.loop.call_soon_threadsafe(self.loop.stop)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)


class ClientWindow(theme.GinghamBackdrop, QtWidgets.QMainWindow):
    """PyQt6 DuoLane Client Node GUI."""

    def __init__(self) -> None:
        super().__init__()
        uic.loadUi(str(UI_DIR / "client_window.ui"), self)
        qss_path = UI_DIR / "styles.qss"
        if qss_path.exists():
            self.setStyleSheet(theme.load_qss(qss_path))

        theme.make_scrollable(self)
        theme.fit_to_screen(self)
        self.setAcceptDrops(True)
        self.bridge = _ClientBridge(self)
        self.runner = _AsyncClientThread(self.bridge)
        self.runner.start()

        self.video_worker: VideoCaptureWorker | None = None
        self._transfer_rows: dict[str, int] = {}
        self._remote_fps_start = time.monotonic()
        self._remote_fps_count = 0
        self._remote_fps = 0.0
        self._tele_last_bytes = 0
        self._tele_last_t = time.monotonic()
        self._tele_timer = QtCore.QTimer(self)
        self._tele_timer.timeout.connect(self._refresh_telemetry)
        self._tele_timer.start(1000)

        # Configure tables & collapsible packet inspector
        self.inspectorGroup.setVisible(False)
        self.transfersTable.setColumnCount(6)
        self.transfersTable.setHorizontalHeaderLabels(
            ["File ID", "Dir", "Filename", "Progress", "Chunks", "Status"]
        )
        self.transfersTable.horizontalHeader().setStretchLastSection(True)
        self.transfersTable.verticalHeader().setVisible(False)
        self.inspectorTable.verticalHeader().setVisible(False)

        self.inspectorTable.setColumnCount(7)
        self.inspectorTable.setHorizontalHeaderLabels(
            ["Time", "Dir", "Chan", "TypeFlag", "Seq ID", "Payload Len", "CRC32"]
        )
        self.inspectorTable.horizontalHeader().setStretchLastSection(True)

        self.chatTargetCombo.addItem("Broadcast (All)", "all")
        self.fileTargetCombo.addItem("Server (received_files/)", "server")

        # Wire UI controls
        self.connectButton.clicked.connect(self._on_connect)
        self.disconnectButton.clicked.connect(self._on_disconnect)
        self.toggleInspectorButton.clicked.connect(self._on_toggle_inspector)
        self.sendChatButton.clicked.connect(self._on_send_chat)
        self.chatInput.returnPressed.connect(self._on_send_chat)
        self.chooseFileButton.clicked.connect(self._on_choose_file)
        self.pauseTransferButton.clicked.connect(self._on_pause_transfer)
        self.resumeTransferButton.clicked.connect(self._on_resume_transfer)
        self.cancelTransferButton.clicked.connect(self._on_cancel_transfer)
        self.killDropButton.clicked.connect(self._on_kill_drop)
        self.startVideoButton.clicked.connect(self._on_start_video)
        self.stopVideoButton.clicked.connect(self._on_stop_video)

        # Wire bridge signals
        self.bridge.state_changed.connect(self._on_state_changed)
        self.bridge.chat_received.connect(self._on_chat_received)
        self.bridge.peers_updated.connect(self._on_peers_updated)
        self.bridge.transfer_updated.connect(self._on_transfer_updated)
        self.bridge.remote_video_frame.connect(self._on_remote_video)
        self.bridge.local_video_frame.connect(self._on_local_video)
        self.bridge.packet_inspected.connect(self._on_packet_inspected)
        self.bridge.log_message.connect(self._on_log_message)

        self._update_stepper(ClientState.DISCONNECTED.value)

    def dragEnterEvent(self, event: QtGui.QDragEnterEvent) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self, event: QtGui.QDropEvent) -> None:
        for url in event.mimeData().urls():
            local = url.toLocalFile()
            if local and Path(local).is_file():
                self._send_file_path(Path(local))

    def _on_connect(self) -> None:
        assert self.runner.client is not None
        host = self.hostEdit.text().strip() or "127.0.0.1"
        tcp_port = int(self.tcpPortSpin.value())
        udp_port = int(self.udpPortSpin.value())
        nick = self.nickEdit.text().strip() or "peer"
        self.connectButton.setEnabled(False)
        self.runner.submit(self.runner.client.connect(host, tcp_port, udp_port, nick))

    def _on_disconnect(self) -> None:
        self._on_stop_video()
        assert self.runner.client is not None
        self.runner.submit(self.runner.client.disconnect())

    def _on_toggle_inspector(self) -> None:
        vis = not self.inspectorGroup.isVisible()
        self.inspectorGroup.setVisible(vis)
        self.toggleInspectorButton.setText(
            "Hide Packet Inspector" if vis else "Show Packet Inspector"
        )

    def _on_send_chat(self) -> None:
        text = self.chatInput.text().strip()
        if not text or self.runner.client is None:
            return
        target = self.chatTargetCombo.currentData() or "all"
        self.chatInput.clear()
        self.runner.submit(self.runner.client.send_chat(text, target=str(target)))

    def _on_choose_file(self) -> None:
        path_str, _ = QtWidgets.QFileDialog.getOpenFileName(
            self, "Select File to Send (Resumable 64 KB Chunks)"
        )
        if path_str:
            self._send_file_path(Path(path_str))

    def _send_file_path(self, file_path: Path) -> None:
        if self.runner.client is None or self.runner.client.state != ClientState.REGISTERED:
            self.statusBar.showMessage("Connect and register before sending files", 4000)
            return
        target = str(self.fileTargetCombo.currentData() or "server")
        self.runner.submit(self._async_start_file(file_path, target))

    async def _async_start_file(self, file_path: Path, target: str) -> None:
        assert self.runner.client is not None
        self.runner.client.chunk_delay = 0.03 if self.slowSendCheck.isChecked() else 0.0
        self.runner.client.start_file_transfer(file_path, target_id=target)

    def _selected_file_id(self) -> str | None:
        row = self.transfersTable.currentRow()
        if row < 0:
            return None
        item = self.transfersTable.item(row, 0)
        return item.data(QtCore.Qt.ItemDataRole.UserRole) if item else None

    def _on_pause_transfer(self) -> None:
        fid = self._selected_file_id()
        if fid and self.runner.client and self.runner.loop:
            self.runner.loop.call_soon_threadsafe(self.runner.client.pause_transfer, fid)

    def _on_resume_transfer(self) -> None:
        fid = self._selected_file_id()
        if fid and self.runner.client:
            self.runner.submit(self.runner.client.resume_transfer(fid))

    def _on_cancel_transfer(self) -> None:
        fid = self._selected_file_id()
        if fid and self.runner.client:
            self.runner.submit(self.runner.client.cancel_transfer(fid))

    def _on_kill_drop(self) -> None:
        if self.runner.client:
            self.runner.submit(self.runner.client.kill_connection_mid_transfer())

    def _on_start_video(self) -> None:
        if self.video_worker is not None:
            return
        nick = self.nickEdit.text().strip() or "DuoLane"
        self.video_worker = VideoCaptureWorker(label=nick, target_fps=18.0)
        self.video_worker.start(
            on_frame=lambda jpg, fps: self._dispatch_local_frame(jpg, fps),
            force_synthetic=self.syntheticCamCheck.isChecked(),
        )
        self.startVideoButton.setEnabled(False)
        self.stopVideoButton.setEnabled(True)

    def _on_stop_video(self) -> None:
        if self.video_worker is not None:
            self.video_worker.stop()
            self.video_worker = None
        self.startVideoButton.setEnabled(True)
        self.stopVideoButton.setEnabled(False)
        self.localFpsLabel.setText("Local Feed: Stopped (0.0 FPS)")

    def _dispatch_local_frame(self, jpg: bytes, fps: float) -> None:
        self.bridge.local_video_frame.emit(jpg, fps)
        if self.runner.client and self.runner.loop and self.runner.loop.is_running():
            self.runner.loop.call_soon_threadsafe(
                self.runner.client.send_video_frame, jpg
            )

    @QtCore.pyqtSlot(str)
    def _on_state_changed(self, state_val: str) -> None:
        self._update_stepper(state_val)
        connected = state_val != ClientState.DISCONNECTED.value
        self.connectButton.setEnabled(not connected)
        self.disconnectButton.setEnabled(connected)
        self.statusBar.showMessage(f"State: {state_val}")

    def _update_stepper(self, state_val: str) -> None:
        order = [
            (ClientState.DISCONNECTED.value, self.stepDisconnected, theme.BAD),
            (ClientState.HANDSHAKING.value, self.stepHandshaking, theme.WARN),
            (ClientState.SECURE.value, self.stepSecure, theme.SLATE_DEEP),
            (ClientState.REGISTERED.value, self.stepRegistered, theme.GOOD),
        ]
        active_idx = next((i for i, (s, _, _) in enumerate(order) if s == state_val), 0)
        for i, (_, lbl, color) in enumerate(order):
            if i == active_idx:
                lbl.setStyleSheet(
                    f"background-color: {color}; color: {theme.PAPER}; font-weight: 700; "
                    "border-radius: 12px; padding: 6px 12px;"
                )
            elif i < active_idx and active_idx > 0:
                lbl.setStyleSheet(
                    f"background-color: {theme.PAPER}; color: {theme.GOOD}; border: 1.5px solid {theme.GOOD}; "
                    "border-radius: 12px; padding: 6px 12px;"
                )
            else:
                lbl.setStyleSheet(
                    f"background-color: {theme.SAND}; color: {theme.MUTED}; border: 1px solid {theme.TAN}; "
                    "border-radius: 12px; padding: 6px 12px;"
                )

    @QtCore.pyqtSlot(str, str, str, float)
    def _on_chat_received(self, sender: str, target: str, text: str, ts: float) -> None:
        t_str = time.strftime("%H:%M:%S", time.localtime(ts))
        scope = "ALL" if target == "all" else f"DM→{target}"
        self.chatHistory.append(
            f'<span style="color:{theme.MUTED}">[{t_str}]</span> '
            f'<span style="color:{theme.SLATE}"><b>{html.escape(sender)}</b></span> '
            f'<span style="color:{theme.TAN_DEEP}">({html.escape(scope)}):</span> '
            f'{html.escape(text)}'
        )

    @QtCore.pyqtSlot(list)
    def _on_peers_updated(self, peers: list[dict]) -> None:
        cur_chat = self.chatTargetCombo.currentData()
        cur_file = self.fileTargetCombo.currentData()

        self.chatTargetCombo.clear()
        self.chatTargetCombo.addItem("Broadcast (All)", "all")
        self.fileTargetCombo.clear()
        self.fileTargetCombo.addItem("Server (received_files/)", "server")

        my_id = self.runner.client.client_id if self.runner.client else ""
        for p in peers:
            cid = p["client_id"]
            if cid == my_id:
                continue
            label = f"{p.get('display_name', cid)} ({cid})"
            self.chatTargetCombo.addItem(label, cid)
            self.fileTargetCombo.addItem(label, cid)

        idx_c = self.chatTargetCombo.findData(cur_chat)
        if idx_c >= 0:
            self.chatTargetCombo.setCurrentIndex(idx_c)
        idx_f = self.fileTargetCombo.findData(cur_file)
        if idx_f >= 0:
            self.fileTargetCombo.setCurrentIndex(idx_f)

    @QtCore.pyqtSlot(dict)
    def _on_transfer_updated(self, data: dict) -> None:
        fid = data["file_id"]
        if fid not in self._transfer_rows:
            row_idx = self.transfersTable.rowCount()
            self.transfersTable.insertRow(row_idx)
            self._transfer_rows[fid] = row_idx
            bar = QtWidgets.QProgressBar()
            bar.setRange(0, 100)
            self.transfersTable.setCellWidget(row_idx, 3, bar)
        else:
            row_idx = self._transfer_rows[fid]

        id_item = QtWidgets.QTableWidgetItem(fid[:8])
        id_item.setData(QtCore.Qt.ItemDataRole.UserRole, fid)
        self.transfersTable.setItem(row_idx, 0, id_item)
        self.transfersTable.setItem(row_idx, 1, QtWidgets.QTableWidgetItem(data["direction"]))
        self.transfersTable.setItem(row_idx, 2, QtWidgets.QTableWidgetItem(data["filename"]))
        bar = self.transfersTable.cellWidget(row_idx, 3)
        if isinstance(bar, QtWidgets.QProgressBar):
            bar.setValue(int(data["progress"]))
        self.transfersTable.setItem(row_idx, 4, QtWidgets.QTableWidgetItem(data["chunks"]))
        self.transfersTable.setItem(row_idx, 5, QtWidgets.QTableWidgetItem(data["status"]))

    @QtCore.pyqtSlot(bytes, float)
    def _on_local_video(self, jpg: bytes, fps: float) -> None:
        pix = QtGui.QPixmap()
        if pix.loadFromData(jpg, "JPG"):
            scaled = pix.scaled(
                self.localVideoLabel.size(),
                QtCore.Qt.AspectRatioMode.KeepAspectRatio,
                QtCore.Qt.TransformationMode.FastTransformation,
            )
            self.localVideoLabel.setPixmap(scaled)
        self.localFpsLabel.setText(f"Local Feed: Streaming ({fps:.1f} FPS)")

    def _refresh_telemetry(self) -> None:
        """Once a second: RTT (heartbeat), throughput (wire bytes) and UDP loss."""
        client = self.runner.client
        now = time.monotonic()
        if client is None or client.state == ClientState.DISCONNECTED:
            self.rttValue.setText("- ms")
            self.speedValue.setText("0.0 KB/s")
            self.lossValue.setText("0.0 %")
            self._tele_last_bytes = 0
            self._tele_last_t = now
            return
        total = client.wire_bytes_total
        dt = max(now - self._tele_last_t, 1e-3)
        rate = max(0, total - self._tele_last_bytes) / 1024.0 / dt
        self._tele_last_bytes, self._tele_last_t = total, now
        self.speedValue.setText(f"{rate:,.1f} KB/s")
        self.rttValue.setText("- ms" if client.rtt_ms is None else f"{client.rtt_ms:.1f} ms")
        self.lossValue.setText(f"{client.udp_loss_pct:.1f} %")
        self.framesValue.setText(str(client.reassembler.frames_dropped))

    @QtCore.pyqtSlot(str, bytes, int)
    def _on_remote_video(self, sender_id: str, jpg: bytes, frame_id: int) -> None:
        self._remote_fps_count += 1
        elapsed = time.monotonic() - self._remote_fps_start
        if elapsed >= 1.0:
            self._remote_fps = self._remote_fps_count / elapsed
            self._remote_fps_count = 0
            self._remote_fps_start = time.monotonic()

        pix = QtGui.QPixmap()
        if pix.loadFromData(jpg, "JPG"):
            scaled = pix.scaled(
                self.remoteVideoLabel.size(),
                QtCore.Qt.AspectRatioMode.KeepAspectRatio,
                QtCore.Qt.TransformationMode.FastTransformation,
            )
            self.remoteVideoLabel.setPixmap(scaled)

        dropped = self.runner.client.reassembler.frames_dropped if self.runner.client else 0
        self.remoteFpsLabel.setText(
            f"Remote ({sender_id} #{frame_id}): {self._remote_fps:.1f} FPS | Dropped: {dropped}"
        )

    @QtCore.pyqtSlot(object)
    def _on_packet_inspected(self, rec: PacketRecord) -> None:
        if self.inspectorTable.rowCount() >= 80:
            self.inspectorTable.removeRow(0)
        row_idx = self.inspectorTable.rowCount()
        self.inspectorTable.insertRow(row_idx)
        t_str = time.strftime("%H:%M:%S", time.localtime(rec.timestamp))
        vals = [
            t_str,
            rec.direction,
            rec.channel,
            rec.msg_type,
            str(rec.seq_id),
            f"{rec.payload_len} B",
            f"0x{rec.crc32:08X}",
        ]
        for c, v in enumerate(vals):
            self.inspectorTable.setItem(row_idx, c, QtWidgets.QTableWidgetItem(v))
        self.inspectorTable.scrollToBottom()

    @QtCore.pyqtSlot(str)
    def _on_log_message(self, msg: str) -> None:
        self.chatHistory.append(f'<span style="color:{theme.MUTED}"><i>* {html.escape(msg)}</i></span>')

    def closeEvent(self, event: QtGui.QCloseEvent) -> None:
        self._on_stop_video()
        self.runner.stop()
        super().closeEvent(event)


def run_client_app(
    host: str = "127.0.0.1",
    tcp_port: int = DEFAULT_TCP_PORT,
    udp_port: int = DEFAULT_UDP_PORT,
    nickname: str = "alice",
) -> int:
    app = QtWidgets.QApplication(sys.argv)
    win = ClientWindow()
    win.hostEdit.setText(host)
    win.tcpPortSpin.setValue(tcp_port)
    win.udpPortSpin.setValue(udp_port)
    win.nickEdit.setText(nickname)
    win.show()
    return app.exec()
