"""PyQt6 server operations dashboard window with asyncio background thread."""

from __future__ import annotations

import asyncio
import html
import sys
import threading
import time
from collections import deque
from pathlib import Path

from PyQt6 import QtCore, QtGui, QtWidgets, uic

from common import theme
from common.protocol import DEFAULT_TCP_PORT, DEFAULT_UDP_PORT
from common.transfer import DEFAULT_RECEIVED_DIR
from server.core import TransferRecord
from server.net import DuoLaneServer

UI_DIR = Path(__file__).resolve().parent

# TypeFlag color palette for the live frame console
TYPE_COLORS: dict[str, str] = theme.TYPE_COLORS


def lan_ip() -> str:
    """Best-effort LAN address other laptops can use to reach this server."""
    import socket

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("10.255.255.255", 1))  # no packet is sent
            return probe.getsockname()[0]
    except OSError:
        return "127.0.0.1"


class ThroughputChartWidget(QtWidgets.QWidget):
    """Rolling 60-second dual-line throughput chart (TCP vs UDP bytes/sec)."""

    def __init__(self, parent: QtWidgets.QWidget | None = None) -> None:
        super().__init__(parent)
        self.setMinimumSize(320, 200)
        self.tcp_history: deque[float] = deque([0.0] * 60, maxlen=60)
        self.udp_history: deque[float] = deque([0.0] * 60, maxlen=60)

    def push_sample(self, tcp_bps: float, udp_bps: float) -> None:
        self.tcp_history.append(max(0.0, tcp_bps))
        self.udp_history.append(max(0.0, udp_bps))
        self.update()

    def paintEvent(self, event: QtGui.QPaintEvent) -> None:
        painter = QtGui.QPainter(self)
        painter.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)

        rect = self.rect().adjusted(10, 10, -10, -10)
        painter.setBrush(QtGui.QColor(theme.PAPER))
        painter.setPen(QtGui.QPen(QtGui.QColor(theme.TAN), 1.5))
        painter.drawRoundedRect(rect, 12, 12)

        plot = rect.adjusted(44, 24, -12, -22)
        if plot.width() <= 10 or plot.height() <= 10:
            return

        peak = max(1024.0, max(self.tcp_history), max(self.udp_history))

        # Grid lines
        grid_pen = QtGui.QPen(QtGui.QColor("#E3D9C7"), 1, QtCore.Qt.PenStyle.DashLine)
        painter.setPen(grid_pen)
        for i in range(1, 4):
            y = plot.top() + int(plot.height() * (i / 4.0))
            painter.drawLine(plot.left(), y, plot.right(), y)

        # Peak label & legend
        painter.setPen(QtGui.QColor(theme.MUTED))
        painter.setFont(QtGui.QFont("Consolas", 8))
        painter.drawText(rect.left() + 6, plot.top() + 10, self._fmt_bps(peak))
        painter.drawText(rect.left() + 6, plot.bottom(), "0 B/s")

        cur_tcp = self.tcp_history[-1]
        cur_udp = self.udp_history[-1]
        painter.setPen(QtGui.QColor(theme.TCP_COLOR))
        painter.drawText(plot.left(), rect.top() + 16, f"TCP: {self._fmt_bps(cur_tcp)}")
        painter.setPen(QtGui.QColor(theme.UDP_COLOR))
        painter.drawText(plot.left() + 135, rect.top() + 16, f"UDP: {self._fmt_bps(cur_udp)}")

        self._draw_series(painter, plot, self.tcp_history, peak, QtGui.QColor(theme.TCP_COLOR))
        self._draw_series(painter, plot, self.udp_history, peak, QtGui.QColor(theme.UDP_COLOR))

    @staticmethod
    def _draw_series(
        painter: QtGui.QPainter,
        plot: QtCore.QRect,
        series: deque[float],
        peak: float,
        color: QtGui.QColor,
    ) -> None:
        if len(series) < 2:
            return
        pen = QtGui.QPen(color, 2)
        painter.setPen(pen)
        n = len(series)
        pts: list[QtCore.QPointF] = []
        for idx, val in enumerate(series):
            x = plot.left() + (idx / (n - 1)) * plot.width()
            ratio = min(1.0, val / peak)
            y = plot.bottom() - ratio * plot.height()
            pts.append(QtCore.QPointF(x, y))
        for i in range(len(pts) - 1):
            painter.drawLine(pts[i], pts[i + 1])

    @staticmethod
    def _fmt_bps(bps: float) -> str:
        if bps >= 1024 * 1024:
            return f"{bps / (1024 * 1024):.1f} MB/s"
        if bps >= 1024:
            return f"{bps / 1024:.1f} KB/s"
        return f"{bps:.0f} B/s"


class _ServerBridge(QtCore.QObject):
    """Thread-safe signal bridge from asyncio server thread to PyQt6 GUI thread."""

    clients_updated = QtCore.pyqtSignal(list)
    transfer_updated = QtCore.pyqtSignal(dict)
    log_received = QtCore.pyqtSignal(str, str, int, str, bool)
    throughput_sampled = QtCore.pyqtSignal(float, float)
    server_state_changed = QtCore.pyqtSignal(bool, str)


class _AsyncServerThread:
    """Runs DuoLaneServer inside a dedicated asyncio event-loop thread."""

    def __init__(
        self,
        host: str,
        tcp_port: int,
        udp_port: int,
        bridge: _ServerBridge,
        received_dir: Path = DEFAULT_RECEIVED_DIR,
    ) -> None:
        self.host = host
        self.tcp_port = tcp_port
        self.udp_port = udp_port
        self.bridge = bridge
        self.received_dir = received_dir
        self.loop: asyncio.AbstractEventLoop | None = None
        self.server: DuoLaneServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True, name="DuoLaneServerLoop")
        self._thread.start()

    def _run(self) -> None:
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        self.server = DuoLaneServer(
            host=self.host,
            tcp_port=self.tcp_port,
            udp_port=self.udp_port,
            received_dir=self.received_dir,
        )
        reg = self.server.registry
        reg.on_clients_changed = self._emit_clients
        reg.on_transfer_changed = self._emit_transfer
        reg.on_log_frame = lambda cid, t, seq, msg, err: self.bridge.log_received.emit(
            cid, t, seq, msg, err
        )
        reg.on_throughput_sample = lambda tcp_b, udp_b: self.bridge.throughput_sampled.emit(
            tcp_b, udp_b
        )

        try:
            self.loop.run_until_complete(self.server.start())
            self.bridge.server_state_changed.emit(
                True,
                f"Listening TCP:{self.server.bound_tcp_port} UDP:{self.server.bound_udp_port}"
                f" | clients connect to {lan_ip() if self.host in ('0.0.0.0', '') else self.host}",
            )
            self.loop.run_forever()
        except Exception as exc:
            self.bridge.log_received.emit("server", "Error", 0, f"Server error: {exc}", True)
            self.bridge.server_state_changed.emit(False, f"Error: {exc}")
        finally:
            if self.server is not None:
                self.loop.run_until_complete(self.server.stop())
            self.loop.close()
            self.bridge.server_state_changed.emit(False, "Stopped")

    def _emit_clients(self) -> None:
        if self.server is None:
            return
        now = time.time()
        rows = []
        for s in list(self.server.registry.clients.values()):
            rows.append(
                {
                    "client_id": s.client_id,
                    "tcp": s.tcp_endpoint,
                    "udp": s.udp_endpoint,
                    "state": s.state.value,
                    "connected_at": time.strftime("%H:%M:%S", time.localtime(s.connected_at)),
                    "hb_age": f"{max(0.0, now - s.last_seen):.1f}s",
                    "rtt": "-" if s.rtt_ms is None else f"{s.rtt_ms:.1f} ms",
                    "udp_loss": f"{s.udp_loss_pct:.1f}%" if s.udp_highest_seq else "-",
                    "bytes_sent": s.bytes_sent,
                    "bytes_recv": s.bytes_recv,
                }
            )
        self.bridge.clients_updated.emit(rows)

    def _emit_transfer(self, rec: TransferRecord) -> None:
        resume_label = (
            f"Resumed (@{rec.resumed_from_chunk})" if rec.resumed else "Fresh"
        )
        self.bridge.transfer_updated.emit(
            {
                "file_id": rec.file_id,
                "filename": rec.filename,
                "route": f"{rec.sender_id} -> {rec.target_id}",
                "progress": int(rec.progress_pct),
                "chunks": f"{rec.chunks_done}/{rec.total_chunks}",
                "resume_state": resume_label,
                "status": rec.status,
            }
        )

    def kick_client(self, client_id: str) -> None:
        if self.loop and self.server and self.loop.is_running():
            asyncio.run_coroutine_threadsafe(
                self.server.kick_client(client_id), self.loop
            )

    def stop(self) -> None:
        if self.loop and self.loop.is_running():
            self.loop.call_soon_threadsafe(self.loop.stop)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)


class ServerDashboardWindow(theme.GinghamBackdrop, QtWidgets.QMainWindow):
    """PyQt6 Server Operations Dashboard."""

    def __init__(self, autostart: bool = True) -> None:
        super().__init__()
        uic.loadUi(str(UI_DIR / "server_dashboard.ui"), self)
        qss_path = UI_DIR / "styles.qss"
        if qss_path.exists():
            self.setStyleSheet(theme.load_qss(qss_path))

        theme.make_scrollable(self)
        theme.fit_to_screen(self)
        self.bridge = _ServerBridge(self)
        self._runner: _AsyncServerThread | None = None
        self._log_entries: deque[tuple[str, str, int, str, bool, str]] = deque(maxlen=500)
        self._transfer_rows: dict[str, int] = {}

        # Chart widget
        self.chart_widget = ThroughputChartWidget(self)
        self.chartLayout.addWidget(self.chart_widget)

        # Configure tables
        self.clientsTable.setColumnCount(10)
        self.clientsTable.setHorizontalHeaderLabels(
            ["Client ID", "TCP IP:Port", "UDP Addr", "State", "Connected", "HB Age", "RTT", "UDP Loss (rx)", "Sent (B)", "Recv (B)"]
        )
        self.clientsTable.horizontalHeader().setStretchLastSection(True)
        self.clientsTable.horizontalHeader().setSectionResizeMode(
            QtWidgets.QHeaderView.ResizeMode.ResizeToContents
        )
        self.topSplitter.setSizes([760, 460])
        self.clientsTable.verticalHeader().setVisible(False)
        self.transfersTable.verticalHeader().setVisible(False)

        self.transfersTable.setColumnCount(7)
        self.transfersTable.setHorizontalHeaderLabels(
            ["File ID", "Filename", "Route", "Progress", "Chunks", "Resume State", "Status"]
        )
        self.transfersTable.horizontalHeader().setStretchLastSection(True)

        self.logClientFilter.addItem("All Clients")

        # Wire signals
        self.startButton.clicked.connect(self._on_start_clicked)
        self.stopButton.clicked.connect(self._on_stop_clicked)
        self.kickButton.clicked.connect(self._on_kick_clicked)
        self.clearLogButton.clicked.connect(self._on_clear_logs)
        self.logClientFilter.currentTextChanged.connect(self._rerender_logs)

        self.bridge.clients_updated.connect(self._on_clients_updated)
        self.bridge.transfer_updated.connect(self._on_transfer_updated)
        self.bridge.log_received.connect(self._on_log_received)
        self.bridge.throughput_sampled.connect(self.chart_widget.push_sample)
        self.bridge.server_state_changed.connect(self._on_server_state_changed)

        # Periodic heartbeat age refresh
        self._refresh_timer = QtCore.QTimer(self)
        self._refresh_timer.timeout.connect(self._refresh_client_ages)
        self._refresh_timer.start(1000)

        if autostart:
            self._on_start_clicked()

    def _on_start_clicked(self) -> None:
        if self._runner is not None:
            return
        host = self.hostEdit.text().strip() or "0.0.0.0"
        tcp_port = int(self.tcpPortSpin.value())
        udp_port = int(self.udpPortSpin.value())
        self._runner = _AsyncServerThread(host, tcp_port, udp_port, self.bridge)
        self._runner.start()
        self.startButton.setEnabled(False)
        self.stopButton.setEnabled(True)

    def _on_stop_clicked(self) -> None:
        if self._runner is not None:
            self._runner.stop()
            self._runner = None
        self.startButton.setEnabled(True)
        self.stopButton.setEnabled(False)

    def _on_kick_clicked(self) -> None:
        row = self.clientsTable.currentRow()
        if row < 0 or self._runner is None:
            return
        item = self.clientsTable.item(row, 0)
        if item is not None:
            self._runner.kick_client(item.text())

    def _refresh_client_ages(self) -> None:
        if self._runner is not None:
            self._runner._emit_clients()

    @QtCore.pyqtSlot(bool, str)
    def _on_server_state_changed(self, running: bool, text: str) -> None:
        self.statusBadge.setText(f"Status: {text}")
        self.statusBar.showMessage(text)
        self.startButton.setEnabled(not running)
        self.stopButton.setEnabled(running)

    @QtCore.pyqtSlot(list)
    def _on_clients_updated(self, rows: list[dict]) -> None:
        selected_id = None
        cur_row = self.clientsTable.currentRow()
        if cur_row >= 0 and self.clientsTable.item(cur_row, 0):
            selected_id = self.clientsTable.item(cur_row, 0).text()

        self.clientsTable.setRowCount(len(rows))
        seen_ids = {"All Clients"}
        for r_idx, row in enumerate(rows):
            cid = row["client_id"]
            seen_ids.add(cid)
            vals = [
                cid,
                row["tcp"],
                row["udp"],
                row["state"],
                row["connected_at"],
                row["hb_age"],
                row["rtt"],
                row["udp_loss"],
                f"{row['bytes_sent']:,}",
                f"{row['bytes_recv']:,}",
            ]
            for c_idx, val in enumerate(vals):
                item = QtWidgets.QTableWidgetItem(str(val))
                if c_idx == 3:
                    color = {
                        "Registered": theme.GOOD,
                        "Secure": theme.SLATE_DEEP,
                        "Handshaking": theme.WARN,
                        "Idle": theme.MUTED,
                    }.get(val, theme.NAVY)
                    item.setForeground(QtGui.QColor(color))
                self.clientsTable.setItem(r_idx, c_idx, item)
            if selected_id and cid == selected_id:
                self.clientsTable.selectRow(r_idx)

        # Update filter dropdown without losing selection
        current_filter = self.logClientFilter.currentText()
        existing = {self.logClientFilter.itemText(i) for i in range(self.logClientFilter.count())}
        for cid in sorted(seen_ids):
            if cid not in existing:
                self.logClientFilter.addItem(cid)
        idx = self.logClientFilter.findText(current_filter)
        if idx >= 0:
            self.logClientFilter.setCurrentIndex(idx)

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

        self.transfersTable.setItem(row_idx, 0, QtWidgets.QTableWidgetItem(fid[:8]))
        self.transfersTable.setItem(row_idx, 1, QtWidgets.QTableWidgetItem(data["filename"]))
        self.transfersTable.setItem(row_idx, 2, QtWidgets.QTableWidgetItem(data["route"]))
        bar = self.transfersTable.cellWidget(row_idx, 3)
        if isinstance(bar, QtWidgets.QProgressBar):
            bar.setValue(int(data["progress"]))
        self.transfersTable.setItem(row_idx, 4, QtWidgets.QTableWidgetItem(data["chunks"]))
        self.transfersTable.setItem(row_idx, 5, QtWidgets.QTableWidgetItem(data["resume_state"]))
        self.transfersTable.setItem(row_idx, 6, QtWidgets.QTableWidgetItem(data["status"]))

    @QtCore.pyqtSlot(str, str, int, str, bool)
    def _on_log_received(
        self, client_id: str, type_label: str, seq_id: int, message: str, is_error: bool
    ) -> None:
        ts = time.strftime("%H:%M:%S")
        entry = (client_id, type_label, seq_id, message, is_error, ts)
        self._log_entries.append(entry)
        filt = self.logClientFilter.currentText()
        if filt in ("All Clients", client_id):
            self._append_log_html(entry)

    def _append_log_html(self, entry: tuple[str, str, int, str, bool, str]) -> None:
        client_id, type_label, seq_id, message, is_error, ts = entry
        color = TYPE_COLORS["Error"] if is_error else TYPE_COLORS.get(type_label, theme.NAVY)
        safe_msg = html.escape(message)
        safe_cid = html.escape(client_id)
        safe_type = html.escape(type_label)
        line = (
            f'<span style="color:{theme.MUTED}">[{ts}]</span> '
            f'<span style="color:{theme.SLATE_DEEP}"><b>{safe_cid}</b></span> '
            f'<span style="color:{color}">[{safe_type} seq={seq_id}] {safe_msg}</span>'
        )
        self.logConsole.append(line)

    def _rerender_logs(self) -> None:
        self.logConsole.clear()
        filt = self.logClientFilter.currentText()
        for entry in self._log_entries:
            if filt in ("All Clients", entry[0]):
                self._append_log_html(entry)

    def _on_clear_logs(self) -> None:
        self._log_entries.clear()
        self.logConsole.clear()

    def closeEvent(self, event: QtGui.QCloseEvent) -> None:
        self._on_stop_clicked()
        super().closeEvent(event)


def run_server_dashboard(
    host: str = "0.0.0.0",
    tcp_port: int = DEFAULT_TCP_PORT,
    udp_port: int = DEFAULT_UDP_PORT,
) -> int:
    app = QtWidgets.QApplication(sys.argv)
    win = ServerDashboardWindow(autostart=False)
    win.hostEdit.setText(host)
    win.tcpPortSpin.setValue(tcp_port)
    win.udpPortSpin.setValue(udp_port)
    win.show()
    win._on_start_clicked()
    return app.exec()
