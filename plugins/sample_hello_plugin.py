from plugins.base_plugin_panel import BasePluginPanel
from PyQt6.QtWidgets import QVBoxLayout, QLabel

class HelloWorldPlugin(BasePluginPanel):
    plugin_name = "Hello World Plugin"

    def init_plugin(self):
        layout = QVBoxLayout(self)
        label = QLabel("Hello from the plugin system!")
        layout.addWidget(label)
        self.setLayout(layout) 