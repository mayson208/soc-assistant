"""Render README screenshots of the app without showing a window (Fake model, local search).

    python -m soc.ui.screenshots                       # 2k sample -> docs/screenshots/*.png
    python -m soc.ui.screenshots --log other.log --out somewhere/

Uses Qt's offscreen platform, the free FakeLLM and the hash embedder: no
network, no API key, no model download. The log is loaded into a temporary
database that is deleted afterwards.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path

QUESTION = "What did 5.188.10.180 do?"


def _prepare_offscreen() -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    # The offscreen platform has no font list of its own; point it at the system fonts.
    if sys.platform == "win32":
        os.environ.setdefault("QT_QPA_FONTDIR", os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts"))


def canned_answer(prompt: str, incident_ids: set[int]) -> str:
    """A fixed log-search answer for the screenshot that cites shown lines of the selected incident.

    FakeLLM's default answer cites the first line in the prompt, which may lie outside
    every incident; citing the incident's own lines shows the jump into its evidence.
    """
    shown = [int(i) for i in re.findall(r"\[E(\d+)\]", prompt)]
    cited = [i for i in shown if i in incident_ids][:2] or shown[:1]
    return json.dumps({
        "answer": "Canned Fake answer (no model was called). The cited lines are login attempts from this IP.",
        "found": bool(cited),
        "claims": [{"text": "These lines are login attempts from this IP.", "event_ids": cited}],
        "incident_ids": [],
        "next_steps": ["Switch the model to Claude for a real answer."],
    })


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m soc.ui.screenshots", description=__doc__.splitlines()[0])
    parser.add_argument("--log", default="data/samples/OpenSSH_2k.log")
    parser.add_argument("--year", type=int, default=2024)
    parser.add_argument("--out", default="docs/screenshots")
    parser.add_argument("--question", default=QUESTION)
    parser.add_argument("--width", type=int, default=1440)
    parser.add_argument("--height", type=int, default=900)
    args = parser.parse_args(argv)
    if not Path(args.log).is_file():
        print(f"No log at {args.log}. Run python scripts/download_data.py first.", file=sys.stderr)
        return 1

    _prepare_offscreen()
    from PyQt5.QtWidgets import QApplication

    from soc.llm.client import FakeLLM
    from soc.ui.main_window import MainWindow
    from soc.ui.style import apply_style

    app = QApplication(sys.argv[:1])
    apply_style(app)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    saved: list[Path] = []

    def shoot(window, name: str) -> None:
        app.processEvents()
        path = out / name
        window.grab().save(str(path))
        saved.append(path)

    with tempfile.TemporaryDirectory() as data_dir:
        window = MainWindow(data_dir=data_dir, embedder="hash", year=args.year,
                            client_factory=lambda backend: FakeLLM(), run_inline=True)
        errors: list[str] = []
        window.failed.connect(errors.append)
        window.resize(args.width, args.height)
        window.show()

        # 1. Incidents after loading the log; the worst one is selected.
        window.load_log(args.log)
        if errors:
            print(f"Loading failed: {errors[0]}", file=sys.stderr)
            return 1
        shoot(window, "1-incidents.png")  # background noise starts collapsed

        # 2. The AI summary of the selected incident (FakeLLM), with its evidence below.
        if window.noise_group is not None:
            window.noise_group.setExpanded(True)
        window.summarize_selected()
        window.detail.scrollToAnchor("summary")
        shoot(window, "2-summary.png")

        # 3. A question with a cited answer; its first citation is opened.
        evidence = set(window.current_incident.event_ids) if window.current_incident else set()
        window.client_factory = lambda backend: FakeLLM(lambda prompt: canned_answer(prompt, evidence))
        window.question.setText(args.question)
        window.ask_question()
        answer = window.last_answer
        if answer is not None and answer.valid and answer.answer.claims:
            window.jump_to_event(answer.answer.claims[0]["event_ids"][0])
        shoot(window, "3-ask.png")
        window.close()

    for path in saved:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
