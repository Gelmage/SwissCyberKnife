from tool_panel import CommandListPanel


class BettercapPanel(CommandListPanel):
    """
    Bettercap command presets.

    Each preset passes its session commands to -eval as a SINGLE argument
    (e.g. -eval "net.probe on") and binds to the chosen interface via
    {iface_arg}. When "any" is selected, bettercap auto-selects the default
    interface.
    """
    log_method = "log_bettercap"

    commands = [
        ("Net Probe",
         ["bettercap", "{iface_arg}", "-eval", "net.probe on"],
         "Actively probe the network for hidden hosts."),
        ("ARP Spoof",
         ["bettercap", "{iface_arg}", "-eval", "arp.spoof on"],
         "ARP poisoning to intercept traffic (set arp.spoof.targets in-session)."),
        ("DNS Spoof",
         ["bettercap", "{iface_arg}", "-eval", "dns.spoof on"],
         "Redirect DNS queries to a chosen IP."),
        ("Net Sniff",
         ["bettercap", "{iface_arg}", "-eval", "net.sniff on"],
         "Capture packets in real time."),
        ("Any Proxy",
         ["bettercap", "{iface_arg}", "-eval", "any.proxy on"],
         "Intercept TCP/UDP traffic for any protocol."),
        ("HTTP Proxy",
         ["bettercap", "{iface_arg}", "-eval", "http.proxy on"],
         "Intercept/modify HTTP traffic."),
        ("HTTPS Proxy",
         ["bettercap", "{iface_arg}", "-eval", "https.proxy on"],
         "Attempt SSL stripping or intercept TLS traffic."),
        ("Wifi Recon",
         ["bettercap", "{iface_arg}", "-eval", "wifi.recon on"],
         "Scan for nearby Wi-Fi networks/clients (needs a monitor-capable iface)."),
        ("Ticker",
         ["bettercap", "{iface_arg}", "-eval", "ticker on"],
         "Periodically prints a summary of discovered endpoints."),
    ]
