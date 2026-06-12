from tool_panel import CommandListPanel


class DriftnetPanel(CommandListPanel):
    """
    Driftnet image-capture preset.

    Driftnet needs a specific interface with a real link layer (Ethernet/
    802.11). It cannot use the "any"/all-interfaces device, which delivers
    Linux "cooked" (LINUX_SLL) headers that driftnet can't parse -- that
    produces an endless "link-level (LINUX_SLL) header is not supported"
    warning and never extracts images. _pre_run_check blocks that case.
    """
    log_method = "log_driftnet"

    commands = [
        ("Capture (selected interface)",
         ["driftnet", "-i", "{iface}"],
         "Capture and display images on the selected interface (eth0/wlan0)."),
    ]

    def _pre_run_check(self, argv):
        iface = self.parent_main.get_global_interface()
        if iface == "any" or not iface:
            return ("[!] Driftnet needs a specific interface (e.g. eth0 or "
                    "wlan0). It cannot capture on 'any' -- Linux cooked "
                    "(LINUX_SLL) headers are unsupported and no images appear. "
                    "Pick a real interface in the toolbar and try again.")
        return None
