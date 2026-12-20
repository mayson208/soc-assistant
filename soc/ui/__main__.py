"""Start the desktop app.

    python -m soc.ui                                    # empty window: use "Load log file…"
    python -m soc.ui data/samples/OpenSSH_2k.log --year 2024   # load a log right away
    python -m soc.ui data/soc.db                        # open a database made by the command line

Loaded logs are stored in data/ui/<log name>-<8 hex>.db (change with --data-dir).
"""

from __future__ import annotations

import argparse
import sys
import traceback

from dotenv import load_dotenv


def main(argv: list[str] | None = None) -> int:
    load_dotenv()  # ANTHROPIC_API_KEY, SOC_LOG_YEAR, SOC_EMBEDDER ...
    parser = argparse.ArgumentParser(prog="python -m soc.ui", description="SOC Assistant desktop app.")
    parser.add_argument("path", nargs="?", help="a .log/.csv file to load, or a .db file to open")
    parser.add_argument("--year", type=int, help="year for syslog lines (default: SOC_LOG_YEAR, else this year)")
    parser.add_argument("--data-dir", default="data/ui", help="where loaded logs are stored (default: %(default)s)")
    parser.add_argument("--embedder", help="search embedder: st:<model> (default) or hash (fast, no download)")
    args = parser.parse_args(argv)

    from PyQt5.QtWidgets import QApplication

    from soc.ui.main_window import MainWindow
    from soc.ui.style import apply_style

    app = QApplication(sys.argv[:1])
    apply_style(app)
    install_excepthook()
    window = MainWindow(data_dir=args.data_dir, embedder=args.embedder, year=args.year)
    window.show()
    if args.path:
        if args.path.lower().endswith(".db"):
            window.open_db(args.path)
        else:
            window.load_log(args.path)
    return app.exec_()


def install_excepthook() -> None:
    """Show unexpected errors in a dialog instead of letting PyQt5 abort the app.

    An exception inside a Qt slot (for example a database error while showing an
    incident) would otherwise end the program with only a console traceback.
    """
    from PyQt5.QtWidgets import QMessageBox

    def hook(kind, value, tb) -> None:
        traceback.print_exception(kind, value, tb)
        QMessageBox.critical(None, "SOC Assistant",
                             f"Unexpected error: {value}\n\nThe details were printed to the console.")

    sys.excepthook = hook


if __name__ == "__main__":
    sys.exit(main())
