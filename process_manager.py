import subprocess
import threading
import queue
import logging
import signal
import os
import time
from typing import Optional, Dict, List, Callable, Any
from PyQt6.QtCore import QObject, pyqtSignal, QTimer

logger = logging.getLogger('ProcessManager')

class ProcessError(Exception):
    """Custom exception for process-related errors"""
    pass

class ProcessManager(QObject):
    """
    Manages external processes with proper resource cleanup and error handling.
    Provides thread-safe process management and monitoring.
    """
    
    # Signals
    process_started = pyqtSignal(str)  # Process ID
    process_finished = pyqtSignal(str, int)  # Process ID, exit code
    process_error = pyqtSignal(str, str)  # Process ID, error message
    process_output = pyqtSignal(str, str)  # Process ID, output line
    
    def __init__(self):
        super().__init__()
        self._processes: Dict[str, subprocess.Popen] = {}
        self._process_threads: Dict[str, threading.Thread] = {}
        self._process_queues: Dict[str, queue.Queue] = {}
        self._process_timeouts: Dict[str, float] = {}
        self._process_lock = threading.Lock()
        self._cleanup_timer = QTimer()
        self._cleanup_timer.timeout.connect(self._cleanup_zombie_processes)
        self._cleanup_timer.start(60000)  # Check every minute
        
    def start_process(self, 
                     process_id: str,
                     command: List[str],
                     timeout: float = 300.0,
                     callback: Optional[Callable[[str, int], None]] = None) -> bool:
        """
        Start a new process with proper resource management.
        
        Args:
            process_id: Unique identifier for the process
            command: Command and arguments as list
            timeout: Process timeout in seconds
            callback: Optional callback function(process_id, exit_code)
            
        Returns:
            True if process started successfully, False otherwise
            
        Raises:
            ProcessError: If process cannot be started
        """
        with self._process_lock:
            if process_id in self._processes:
                raise ProcessError(f"Process {process_id} already exists")
                
            try:
                # Create process with proper pipes
                process = subprocess.Popen(
                    command,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                    universal_newlines=True
                )
                
                # Store process info
                self._processes[process_id] = process
                self._process_timeouts[process_id] = time.time() + timeout
                
                # Create output queue
                output_queue = queue.Queue()
                self._process_queues[process_id] = output_queue
                
                # Start monitoring thread
                monitor_thread = threading.Thread(
                    target=self._monitor_process,
                    args=(process_id, callback),
                    daemon=True
                )
                self._process_threads[process_id] = monitor_thread
                monitor_thread.start()
                
                self.process_started.emit(process_id)
                logger.info(f"Started process {process_id}: {' '.join(command)}")
                return True
                
            except Exception as e:
                logger.error(f"Failed to start process {process_id}: {e}")
                self._cleanup_process(process_id)
                raise ProcessError(f"Failed to start process: {str(e)}")
    
    def stop_process(self, process_id: str, force: bool = False) -> bool:
        """
        Stop a running process.
        
        Args:
            process_id: Process identifier
            force: If True, force kill the process
            
        Returns:
            True if process was stopped, False if not found
        """
        with self._process_lock:
            if process_id not in self._processes:
                return False
                
            process = self._processes[process_id]
            try:
                if force:
                    process.kill()
                else:
                    process.terminate()
                    
                # Wait for process to terminate
                try:
                    process.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    process.kill()
                    
                logger.info(f"Stopped process {process_id}")
                return True
                
            except Exception as e:
                logger.error(f"Error stopping process {process_id}: {e}")
                return False
            finally:
                self._cleanup_process(process_id)
    
    def get_process_status(self, process_id: str) -> Optional[Dict[str, Any]]:
        """
        Get current status of a process.
        
        Args:
            process_id: Process identifier
            
        Returns:
            Dictionary with process status or None if not found
        """
        with self._process_lock:
            if process_id not in self._processes:
                return None
                
            process = self._processes[process_id]
            return {
                'pid': process.pid,
                'returncode': process.returncode,
                'running': process.poll() is None,
                'timeout': self._process_timeouts[process_id]
            }
    
    def _monitor_process(self, process_id: str, callback: Optional[Callable[[str, int], None]]):
        """
        Monitor process output and handle completion.
        
        Args:
            process_id: Process identifier
            callback: Optional callback function
        """
        process = self._processes[process_id]
        output_queue = self._process_queues[process_id]
        
        try:
            # Monitor stdout
            if process.stdout:
                for line in process.stdout:
                    output_queue.put(('stdout', line.strip()))
                    self.process_output.emit(process_id, line.strip())
                
            # Monitor stderr
            if process.stderr:
                for line in process.stderr:
                    output_queue.put(('stderr', line.strip()))
                    self.process_error.emit(process_id, line.strip())
                
            # Wait for process completion
            returncode = process.wait()
            
            # Handle timeout
            if time.time() > self._process_timeouts[process_id]:
                logger.warning(f"Process {process_id} timed out")
                self.process_error.emit(process_id, "Process timed out")
                returncode = -1
                
            # Emit completion signal
            self.process_finished.emit(process_id, returncode)
            
            # Call callback if provided
            if callback:
                callback(process_id, returncode)
                
        except Exception as e:
            logger.error(f"Error monitoring process {process_id}: {e}")
            self.process_error.emit(process_id, str(e))
        finally:
            self._cleanup_process(process_id)
    
    def _cleanup_process(self, process_id: str):
        """Clean up process resources"""
        with self._process_lock:
            try:
                # Stop process if running
                if process_id in self._processes:
                    process = self._processes[process_id]
                    if process.poll() is None:
                        process.terminate()
                        try:
                            process.wait(timeout=5.0)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            
                # Clean up resources
                if process_id in self._processes:
                    del self._processes[process_id]
                if process_id in self._process_threads:
                    del self._process_threads[process_id]
                if process_id in self._process_queues:
                    del self._process_queues[process_id]
                if process_id in self._process_timeouts:
                    del self._process_timeouts[process_id]
                    
            except Exception as e:
                logger.error(f"Error cleaning up process {process_id}: {e}")
    
    def _cleanup_zombie_processes(self):
        """Clean up any zombie processes"""
        with self._process_lock:
            current_time = time.time()
            for process_id in list(self._processes.keys()):
                if current_time > self._process_timeouts[process_id]:
                    logger.warning(f"Cleaning up zombie process {process_id}")
                    self._cleanup_process(process_id)
    
    def cleanup_all(self):
        """Clean up all processes and resources"""
        with self._process_lock:
            for process_id in list(self._processes.keys()):
                self._cleanup_process(process_id)
            self._cleanup_timer.stop() 