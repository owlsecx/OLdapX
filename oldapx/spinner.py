from __future__ import annotations

import concurrent.futures as cf
import sys
import time
from typing import Any

from .colour_design_system import C, color, no_color
from .ui_primitives import info

# ═══════════════════════════════════════════════════════════════
# SPINNER
# ═══════════════════════════════════════════════════════════════


def run_with_spinner(label: str, fn: Any, *a: Any, **kw: Any) -> Any:
    """Run fn in a worker thread while animating a braille spinner."""
    info(label)
    t0 = time.time()
    with cf.ThreadPoolExecutor(max_workers=1) as ex:
        fut = ex.submit(fn, *a, **kw)
        frames = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
        i = 0
        while not fut.done():
            if not no_color():
                sys.stdout.write(f"\r  {color(frames[i % len(frames)], C.CYAN)} "
                                 f"{color(f'working… {time.time()-t0:4.1f}s', C.DIM)}")
                sys.stdout.flush()
            i += 1
            time.sleep(0.1)
        if not no_color():
            sys.stdout.write("\r" + " " * 40 + "\r")
        return fut.result()
