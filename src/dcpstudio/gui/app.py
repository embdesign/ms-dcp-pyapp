"""Application bootstrap."""

from __future__ import annotations

import sys

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import QApplication

from .. import APP_NAME, __version__
from .main_window import MainWindow

#: Accent colour of the stylesheet (``main_window.STYLESHEET``); the window icon
#: reuses it so the taskbar/dock icon matches the primary buttons and tabs.
BRAND_COLOR = "#0b6bcb"


def build_window_icon() -> QIcon:
    """Paint the window icon so the application needs no asset files."""
    size = 64
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    try:
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setBrush(QColor(BRAND_COLOR))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.drawRoundedRect(2, 2, size - 4, size - 4, 14, 14)
        painter.setPen(QColor("#ffffff"))
        font = QFont()
        font.setPixelSize(22)
        font.setBold(True)
        painter.setFont(font)
        painter.drawText(pixmap.rect(), Qt.AlignmentFlag.AlignCenter, "DCP")
    finally:
        painter.end()
    return QIcon(pixmap)


def create_application(argv: list[str] | None = None) -> QApplication:
    app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(__version__)
    app.setOrganizationName("DCP Studio")
    app.setOrganizationDomain("dcp-studio.local")
    app.setWindowIcon(build_window_icon())
    app.setStyle("Fusion")
    font = QFont("Segoe UI")
    font.setStyleHint(QFont.StyleHint.SansSerif)
    font.setPointSize(10)
    app.setFont(font)
    return app


def run(argv: list[str] | None = None) -> int:
    app = create_application(argv)
    window = MainWindow()
    window.show()
    try:
        return app.exec()
    finally:
        # PySide6 can abort during interpreter finalization when live widgets
        # still exist; close/delete them and flush the event queue first.
        window.close()
        window.deleteLater()
        app.processEvents()
