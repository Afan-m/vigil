"""Desktop application entry point."""

from __future__ import annotations

import sys

from PySide6.QtWidgets import QApplication

from .main_window import VigilMainWindow


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("Vigil")
    window = VigilMainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
