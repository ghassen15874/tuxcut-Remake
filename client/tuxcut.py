#!/usr/bin/env python3
"""
TuxCut Main Launcher.
Launches the wxPython desktop GUI when graphical environment and wxPython are available;
otherwise provides helpful installation hints and automatically falls back to the CLI client.
"""

import sys
import os

try:
    from setproctitle import setproctitle
    setproctitle("tuxcut")
except ImportError:
    pass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def main():
    # If user explicitly requested CLI mode via command line
    if "--cli" in sys.argv:
        sys.argv.remove("--cli")
        from cli import main as cli_main
        cli_main()
        return

    # Check for CLI flags passed directly
    cli_flags = {"--scan", "--cut", "--resume", "--protect", "--unprotect", "--status", "--recover"}
    if any(arg in cli_flags for arg in sys.argv):
        from cli import main as cli_main
        cli_main()
        return

    # Check if graphical display is available
    display = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")

    try:
        import wx
        from main_frame import MainFrameView

        if not display:
            print("[!] No graphical display ($DISPLAY) detected. Launching CLI mode...")
            from cli import main as cli_main
            cli_main()
            return

        app = wx.App(redirect=False)
        frame = MainFrameView(None)
        frame.Show()
        app.MainLoop()

    except ImportError:
        print("=" * 65)
        print("[*] Note: wxPython is not installed in the current environment.")
        print("    To run the Graphical Desktop UI:")
        print("        sudo apt install python3-wxgtk4.0")
        print("    Launching TuxCut in Command-Line (CLI) mode...")
        print("=" * 65)
        from cli import main as cli_main
        cli_main()


if __name__ == "__main__":
    main()
