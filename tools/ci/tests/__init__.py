# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""A unit test never starts the real agent CLI. The author and heal calls now start `claude` through a stream
reader (tools/factory/agentstream.py) rather than subprocess.run, so a test that only patches subprocess.run
would otherwise reach a real `claude` on PATH, and with it the developer's own login. A `claude` that refuses
is put first on PATH for every test; a test that wants a stand-in puts its own directory before it."""
import atexit
import os
import shutil
import tempfile

_GUARD = tempfile.mkdtemp(prefix="no-real-claude-")
atexit.register(shutil.rmtree, _GUARD, True)
with open(os.path.join(_GUARD, "claude"), "w", encoding="utf-8") as _f:
    _f.write("#!/bin/sh\necho 'unit tests never start the real claude: stub it' >&2\nexit 97\n")
os.chmod(os.path.join(_GUARD, "claude"), 0o755)
os.environ["PATH"] = _GUARD + os.pathsep + os.environ.get("PATH", "")
