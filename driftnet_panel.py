from tool_panel import CommandListPanel


class DriftnetPanel(CommandListPanel):
    """
    Driftnet image-capture presets.

    Note: driftnet has no "any" interface keyword; omitting -i makes it listen
    on all interfaces, so the "all interfaces" preset drops -i entirely.
    """
    log_method = "log_driftnet"

    commands = [
        ("Capture (selected interface)",
         ["driftnet", "-i", "{iface}"],
         "Capture and display images on the selected interface."),
        ("Capture (all interfaces)",
         ["driftnet"],
         "Listen on all interfaces (driftnet's default), capturing images."),
    ]
