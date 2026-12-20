"""Start the desktop app.

    python -m soc.ui                                    # empty window: use "Load log file…"
    python -m soc.ui data/samples/OpenSSH_2k.log --year 2024   # load a log right away
    python -m soc.ui data/soc.db                        # open a database made by the command line

Loaded logs are stored in data/ui/<log name>.db (change with --data-dir).
"""

from __future__ import annotations

import argparse
import sys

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
    window = MainWindow(data_dir=args.data_dir, embedder=args.embedder, year=args.year)
    window.show()
    if args.path:
        if args.path.lower().endswith(".db"):
            window.open_db(args.path)
        else:
            window.load_log(args.path)
    return app.exec_()


if __name__ == "__main__":
    sys.exit(main())
