"""Look and feel: Fusion style, a neutral light palette, a dark slate toolbar."""

from __future__ import annotations

from PyQt5.QtGui import QColor, QFont, QIcon, QPainter, QPalette, QPixmap
from PyQt5.QtWidgets import QApplication

from soc.ui.render import SEVERITY_COLORS

STYLESHEET = """
QMainWindow, QWidget#central { background: #f2f4f7; }
QToolBar { background: #1d2939; border: none; padding: 6px; spacing: 8px; }
QToolBar QLabel { color: #e4e7ec; }
QToolBar QLabel#hint { color: #fec84b; }
QToolBar QToolButton { color: white; background: #344054; border: 1px solid #475467;
                       border-radius: 4px; padding: 4px 10px; }
QToolBar QToolButton:hover { background: #475467; }
QToolBar QComboBox, QToolBar QSpinBox { background: #344054; color: white; border: 1px solid #475467;
                                         border-radius: 4px; padding: 2px 6px; min-height: 20px; }
QToolBar QComboBox QAbstractItemView { background: white; color: #1d2939; }
QToolBar::separator { background: #475467; width: 1px; margin: 4px 6px; }
QToolBar QSpinBox::up-button, QToolBar QSpinBox::down-button { background: #475467; width: 16px;
                                                                border-left: 1px solid #667085; }
QToolBar QSpinBox::up-arrow { border-left: 4px solid none; border-right: 4px solid none;
                              border-bottom: 5px solid #e4e7ec; width: 0; height: 0; }
QToolBar QSpinBox::down-arrow { border-left: 4px solid none; border-right: 4px solid none;
                                border-top: 5px solid #e4e7ec; width: 0; height: 0; }
QLabel.title { font-size: 11pt; font-weight: bold; color: #1d2939; }
QTreeWidget, QTextBrowser, QLineEdit { background: white; border: 1px solid #d0d5dd; border-radius: 6px; }
QTreeWidget { alternate-background-color: #f9fafb; }
QTreeWidget::item { padding: 3px 0; }
QTreeWidget::item:selected { background: #d1e0ff; color: #101828; }
QHeaderView::section { background: #f2f4f7; color: #475467; border: none;
                       border-bottom: 1px solid #d0d5dd; padding: 4px 6px; font-weight: bold; }
QLineEdit { padding: 5px 8px; }
QPushButton { background: #1d5fa7; color: white; border: none; border-radius: 5px; padding: 6px 14px; }
QPushButton:hover { background: #17508f; }
QPushButton:disabled { background: #98a2b3; }
QSplitter::handle { background: #f2f4f7; }
QProgressBar { border: 1px solid #d0d5dd; border-radius: 4px; background: white; text-align: center;
               max-height: 14px; min-width: 180px; }
QProgressBar::chunk { background: #1d5fa7; border-radius: 3px; }
"""


def apply_style(app: QApplication) -> None:
    """Fusion with a fixed light palette, so the app looks the same on every system."""
    app.setStyle("Fusion")
    font = QFont("Segoe UI", 9)  # Windows; Qt picks a similar sans-serif font elsewhere
    font.setStyleHint(QFont.SansSerif)
    app.setFont(font)
    palette = QPalette()
    palette.setColor(QPalette.Window, QColor("#f2f4f7"))
    palette.setColor(QPalette.Base, QColor("#ffffff"))
    palette.setColor(QPalette.AlternateBase, QColor("#f9fafb"))
    palette.setColor(QPalette.Text, QColor("#1d2939"))
    palette.setColor(QPalette.WindowText, QColor("#1d2939"))
    palette.setColor(QPalette.Button, QColor("#ffffff"))
    palette.setColor(QPalette.ButtonText, QColor("#1d2939"))
    palette.setColor(QPalette.Highlight, QColor("#d1e0ff"))
    palette.setColor(QPalette.HighlightedText, QColor("#101828"))
    app.setPalette(palette)
    app.setStyleSheet(STYLESHEET)


_icons: dict[str, QIcon] = {}


def severity_icon(severity: str) -> QIcon:
    """A small rounded square in the severity colour (made once, then reused)."""
    if severity not in _icons:
        pixmap = QPixmap(12, 12)
        pixmap.fill(QColor(0, 0, 0, 0))
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setBrush(QColor(SEVERITY_COLORS.get(severity, "#667085")))
        painter.setPen(QColor(0, 0, 0, 0))
        painter.drawRoundedRect(0, 0, 12, 12, 3, 3)
        painter.end()
        _icons[severity] = QIcon(pixmap)
    return _icons[severity]
