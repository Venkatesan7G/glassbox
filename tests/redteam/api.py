# The shared API helper, so the red-team scripts find it in their own folder.
import os
import runpy

runpy.run_path(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "e2e", "api.py"),
    run_name="__main__",
)
