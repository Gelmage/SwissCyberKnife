import subprocess
import signal
import time
import re
from PyQt6.QtCore import QThread, pyqtSignal
import os
import logging

logger = logging.getLogger('ExternalProcessThread')

class ExternalProcessThread(QThread):
    """
    Runs a shell command in a background thread, emitting each line of output.
    Strips ANSI color codes. 'stop()' => SIGINT, wait 2s, then kill if needed.
    """
    output_signal = pyqtSignal(str)
    finished_signal = pyqtSignal(int, str)
    error_signal = pyqtSignal(str)

    ANSI_ESCAPE = re.compile(r'\x1B\[[0-?]*[ -/]*[@-~]')

    def __init__(self, cmd_list, timeout=300):
        super().__init__()
        self.cmd_list = cmd_list
        self.process = None
        self.timeout = timeout
        self.start_time = None
        self._is_running = False

    def run(self):
        try:
            self._is_running = True
            self.start_time = time.time()
            logger.debug(f"[ExternalProcessThread] Starting process: {' '.join(self.cmd_list)}")
            # Start the process
            self.process = subprocess.Popen(
                self.cmd_list,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                universal_newlines=True
            )
            
            if self.process.stdout is None:
                self.error_signal.emit("Error: Process stdout is None")
                self.finished_signal.emit(-1, " ".join(self.cmd_list))
                return
            
            # Read output while process is running
            while self._is_running and self.process.poll() is None:
                # Check for timeout
                if time.time() - self.start_time > self.timeout:
                    self.error_signal.emit(f"Command timed out after {self.timeout} seconds")
                    logger.warning(f"[ExternalProcessThread] Command timed out, calling stop()")
                    self.stop()
                    break
                    
                # Read output
                output = self.process.stdout.readline()
                if output:
                    self.output_signal.emit(output.strip())
                    
            # Get remaining output
            if self.process and self.process.stdout:
                for output in self.process.stdout:
                    if output:
                        self.output_signal.emit(output.strip())
                        
            # Get exit code
            exit_code = self.process.wait() if self.process else -1
            logger.debug(f"[ExternalProcessThread] Process finished with exit code {exit_code}")
            self.finished_signal.emit(exit_code, " ".join(self.cmd_list))
            
        except Exception as e:
            self.error_signal.emit(f"Process error: {str(e)}")
            logger.error(f"[ExternalProcessThread] Exception: {e}")
            self.finished_signal.emit(-1, " ".join(self.cmd_list))
            
        finally:
            self._is_running = False
            if self.process and self.process.stdout:
                try:
                    self.process.stdout.close()
                except:
                    pass

    def stop(self):
        """Stop the running process"""
        logger.debug(f"[ExternalProcessThread] stop() called for: {' '.join(self.cmd_list)}")
        self._is_running = False
        if self.process:
            try:
                logger.debug(f"[ExternalProcessThread] Attempting graceful terminate...")
                # Try graceful termination first
                self.process.terminate()
                time.sleep(1)
                
                # Force kill if still running
                if self.process.poll() is None:
                    logger.debug(f"[ExternalProcessThread] Process still running, force killing...")
                    self.process.kill()
                else:
                    logger.debug(f"[ExternalProcessThread] Process terminated gracefully.")
            except Exception as e:
                logger.error(f"[ExternalProcessThread] Error during stop(): {e}")
                pass
