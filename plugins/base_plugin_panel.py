from PyQt6.QtWidgets import QWidget

class BasePluginPanel(QWidget):
    """
    Base class for all plugin panels. Plugins must inherit from this and implement required methods.
    """
    plugin_name = "Unnamed Plugin"

    def __init__(self, parent_main=None):
        super().__init__(parent=parent_main)
        self.parent_main = parent_main
        self.init_plugin()

    def init_plugin(self):
        """Initialize the plugin panel (to be implemented by plugin)."""
        raise NotImplementedError("Plugins must implement init_plugin()") 