#!/usr/bin/env python3
"""
TuxCut Main Launcher.
Launches the wxPython desktop GUI when graphical environment and wxPython are available;
otherwise provides helpful installation hints and automatically falls back to the CLI client.
"""

import sys
import os
import signal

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
    cli_flags = {
        "--scan", "--cut", "--resume", "--protect", "--unprotect",
        "--status", "--recover", "--interfaces", "--victims",
        "--change-mac", "--revert-mac", "--bandwidth", "--bandwidth-clear",
        "--help", "-h",
    }
    if any(arg in cli_flags for arg in sys.argv[1:]):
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

        sigint_received = {"flag": False}

        def _handle_sigint(sig, _frame):
            if sigint_received["flag"]:
                os._exit(0)
            sigint_received["flag"] = True
            try:
                wx.CallAfter(frame.Close)
            except Exception:
                sys.exit(0)

        signal.signal(signal.SIGINT, _handle_sigint)

        # Keep Python signal checks responsive while GTK MainLoop is idle
        sig_timer = wx.Timer()
        sig_timer.Bind(wx.EVT_TIMER, lambda e: None)
        sig_timer.Start(300)

        if getattr(frame, "_init_ok", False):
            frame.Show()
            app.MainLoop()
        sig_timer.Stop()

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
    try:
        main()
    except KeyboardInterrupt:
        print("\nExiting TuxCut.")
        sys.exit(0)
