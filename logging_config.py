import logging
import os
from datetime import datetime

def configure_logging(log_dir=None, log_level=logging.INFO):
    if log_dir is None:
        log_dir = os.path.expanduser("~/.config/swisscyberknife/logs")
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, f"swisscyberknife_{datetime.now().strftime('%Y%m%d')}.log")

    # Remove all handlers associated with the root logger object
    for handler in logging.root.handlers[:]:
        logging.root.removeHandler(handler)

    logging.basicConfig(
        level=log_level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler(log_file),
            logging.StreamHandler()
        ]
    ) 