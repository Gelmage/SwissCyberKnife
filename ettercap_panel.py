from tool_panel import CommandListPanel


class EttercapPanel(CommandListPanel):
    """
    Ettercap (text mode) presets. Bridged sniffing uses -B for the second
    interface (the old --iface2 flag does not exist in current ettercap).
    """
    log_method = "log_ettercap"

    commands = [
        ("Unified Sniff",
         ["ettercap", "-T", "-i", "{iface}"],
         "Text-mode sniff on the selected interface (ARP by default)."),
        ("ARP MITM",
         ["ettercap", "-T", "-M", "arp", "-i", "{iface}"],
         "ARP poisoning for MITM on the selected interface."),
        ("Bridged Sniff (2nd iface: wlan0)",
         ["ettercap", "-T", "-q", "-i", "{iface}", "-B", "wlan0"],
         "Bridged sniff across two interfaces (edit wlan0 as needed)."),
        ("DNS Spoof Plugin",
         ["ettercap", "-T", "-i", "{iface}", "-P", "dns_spoof"],
         "Enable the dns_spoof plugin on the selected interface."),
    ]
