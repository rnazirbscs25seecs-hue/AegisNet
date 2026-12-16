"""Shared DuoLane look: palette constants and the soft gingham window backdrop.

Colours follow the project presentation (cream paper, slate-blue titles, navy
text, tan accents). Qt style sheets live next to each window; the constants here
are for the places that paint or format colours from Python.
"""

from __future__ import annotations

from pathlib import Path

from PyQt6 import QtCore, QtGui

ASSETS = Path(__file__).resolve().parent / "assets"

CREAM = "#F7F3EC"       # window / paper
PAPER = "#FCFAF6"       # cards, inputs
SAND = "#EDE4D6"        # table headers, quiet fills
TAN = "#C9B79C"         # borders
TAN_DEEP = "#9C845F"    # accents, UDP lane
SLATE = "#5B7F9E"       # titles, TCP lane
SLATE_DEEP = "#456479"  # buttons
NAVY = "#2D4056"        # body text
MUTED = "#6F7F8E"       # secondary text
MIST = "#D5E1EC"        # soft blue fills
GINGHAM = "#DCE7F1"     # backdrop stripes

GOOD = "#5E8C6E"        # sage
WARN = "#B8863B"        # honey
BAD = "#B4584F"         # rose brick

TCP_COLOR = "#4D8CB8"
UDP_COLOR = "#B58A4E"

# Log colours by frame type (dark enough to read on PAPER).
TYPE_COLORS = {
    "Handshake": "#456479",
    "Msg": "#3E7C9B",
    "FileChunk": "#5E8C6E",
    "MediaFrame": "#8A6A9C",
    "Heartbeat/Ping": "#8B97A3",
    "ACK/NACK": "#8B97A3",
    "System": "#B8863B",
    "Error": "#B4584F",
}


def load_qss(path: Path) -> str:
    """Read a style sheet, filling in absolute paths for image assets."""
    text = Path(path).read_text(encoding="utf-8")
    return text.replace("@CHECK_ICON@", (ASSETS / "check.png").as_posix())


def fit_to_screen(window, width: int = 1260, height: int = 860) -> None:
    """Size a window to the usable screen so it is never taller than the display."""
    screen = window.screen()
    if screen is None:
        window.resize(width, height)
        return
    avail = screen.availableGeometry()
    w = min(width, avail.width() - 24)
    h = min(height, avail.height() - 70)  # room for the title bar
    window.resize(max(640, w), max(480, h))
    window.move(avail.left() + max(0, (avail.width() - w) // 2), avail.top() + 8)


def make_scrollable(window) -> None:
    """Wrap a window's central widget in a scroll area, so a small screen scrolls
    instead of cutting the bottom off."""
    from PyQt6 import QtWidgets

    central = window.takeCentralWidget()
    scroll = QtWidgets.QScrollArea()
    scroll.setObjectName("pageScroll")
    scroll.setWidgetResizable(True)
    scroll.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
    scroll.setHorizontalScrollBarPolicy(QtCore.Qt.ScrollBarPolicy.ScrollBarAsNeeded)
    scroll.viewport().setAutoFillBackground(False)
    scroll.setWidget(central)
    window.setCentralWidget(scroll)


def gingham_pixmap(cell: int = 14) -> QtGui.QPixmap:
    """A small tileable blue gingham, soft enough to sit behind cream cards."""
    size = cell * 2
    pix = QtGui.QPixmap(size, size)
    pix.fill(QtGui.QColor(CREAM))
    painter = QtGui.QPainter(pix)
    stripe = QtGui.QColor(GINGHAM)
    stripe.setAlpha(190)
    painter.fillRect(0, 0, cell, size, stripe)       # vertical band
    painter.fillRect(0, 0, size, cell, stripe)       # horizontal band
    painter.end()
    return pix


class GinghamBackdrop:
    """Mixin for a QMainWindow: tile the gingham behind the cream cards."""

    def paintEvent(self, event: QtGui.QPaintEvent) -> None:  # noqa: N802 (Qt API)
        painter = QtGui.QPainter(self)
        painter.drawTiledPixmap(self.rect(), gingham_pixmap())
        painter.end()
        super().paintEvent(event)
