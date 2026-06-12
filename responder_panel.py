from tool_panel import CommandListPanel


class ResponderPanel(CommandListPanel):
    """
    Responder presets.

    Flags validated against current Responder: -A (analyze), -d (DHCP),
    -w (WPAD), -v (verbose), -F (force WPAD auth). The old -r and bare -N
    flags were removed/changed and have been dropped.
    """
    log_method = "log_responder"

    commands = [
        ("Basic",
         ["responder", "-I", "{iface}"],
         "Default LLMNR, NBT-NS, MDNS poisoning on the selected interface."),
        ("Analyze Only (-A)",
         ["responder", "-I", "{iface}", "-A"],
         "Analyze mode: see requests without poisoning."),
        ("DHCP + WPAD + Verbose (-dwv)",
         ["responder", "-I", "{iface}", "-d", "-w", "-v"],
         "Enable DHCP poisoning, WPAD rogue proxy, verbose logging."),
        ("Force WPAD Auth (-Fwv)",
         ["responder", "-I", "{iface}", "-F", "-w", "-v"],
         "Force WPAD authentication with the rogue proxy, verbose logging."),
    ]
