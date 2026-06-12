import os
import subprocess
import signal
import time
import re
from PyQt6.QtCore import QThread, pyqtSignal

class ExternalProcessThread(QThread):
    """
    Runs a shell command in a background thread, emitting each line of output.
    Strips ANSI color codes. 'stop()' => SIGINT the process group, wait 2s,
    then SIGKILL if needed.

    The child is started in its own session/process group (start_new_session)
    so that signals it sends to its group on shutdown -- driftnet, for example,
    signals its group to tear down its forked display window -- cannot reach
    and kill the GUI.
    """
    output_signal = pyqtSignal(str)
    finished_signal = pyqtSignal(int)

    ANSI_ESCAPE = re.compile(r'\x1B\[[0-?]*[ -/]*[@-~]')

    def __init__(self, cmd_list):
        super().__init__()
        self.cmd_list = cmd_list
        self.proc = None

    def run(self):
        try:
            self.proc = subprocess.Popen(
                self.cmd_list,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                start_new_session=True,
            )
            while True:
                line = self.proc.stdout.readline()
                if not line:
                    break
                clean_line = self.ANSI_ESCAPE.sub('', line)
                self.output_signal.emit(clean_line.rstrip('\n'))
            exit_code = self.proc.wait()
            self.finished_signal.emit(exit_code)
        except Exception as e:
            self.output_signal.emit(f"Error running command: {e}")
            self.finished_signal.emit(-1)

    @staticmethod
    def _killpg(pgid, sig):
        """Signal a process group, ignoring the race where it's already gone."""
        try:
            os.killpg(pgid, sig)
        except (ProcessLookupError, OSError):
            pass

    def stop(self):
        """SIGINT the process group, wait up to 2s, then SIGKILL the group.

        The group id is captured up front (it can't be looked up once the
        leader is reaped) and the final SIGKILL always sweeps the group, so
        forked children that ignore SIGINT or outlive their parent -- e.g.
        driftnet's display window -- are cleaned up too.
        """
        if self.proc and self.proc.poll() is None:
            try:
                pgid = os.getpgid(self.proc.pid)
            except (ProcessLookupError, OSError):
                pgid = None

            if pgid is not None:
                self._killpg(pgid, signal.SIGINT)
                for _ in range(20):  # up to ~2s
                    if self.proc.poll() is not None:
                        break
                    time.sleep(0.1)
                # Final sweep: kill anything still left in the group.
                self._killpg(pgid, signal.SIGKILL)
        self.quit()
        self.wait()
