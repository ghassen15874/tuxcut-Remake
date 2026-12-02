"""
Bandwidth Management Dialog for TuxCut Client.
Provides a dedicated wxPython interface for wondershaper / tc traffic shaping,
profile selection (No Shaping, Light, Balanced, Heavy, Custom), dry-run previews, and status inspection.
"""

from threading import Thread
import logging
from typing import Optional, Dict, Any, List

logger = logging.getLogger("tuxcut-bandwidth-dialog")

try:
    import wx
except ImportError:
    wx = None


class BandwidthDialog(wx.Dialog if wx else object):
    def __init__(self, parent, api_client, current_iface: str = ""):
        if not wx:
            raise RuntimeError("wxPython is not installed")
        super(BandwidthDialog, self).__init__(
            parent,
            title="Bandwidth Management & Traffic Shaping",
            size=(560, 480),
            style=wx.DEFAULT_DIALOG_STYLE | wx.RESIZE_BORDER
        )
        self.api = api_client
        self.current_iface = current_iface
        self.profiles: Dict[str, Dict[str, Any]] = {
            "none": {"name": "No Shaping (Unthrottled)", "dl": 0, "ul": 0},
            "light": {"name": "Light Restriction (20 Mbps Down / 5 Mbps Up)", "dl": 20000, "ul": 5000},
            "balanced": {"name": "Balanced Restriction (5 Mbps Down / 1 Mbps Up)", "dl": 5000, "ul": 1000},
            "heavy": {"name": "Heavy Restriction (1 Mbps Down / 256 kbps Up)", "dl": 1000, "ul": 256},
            "custom": {"name": "Custom Bandwidth Limits", "dl": 5000, "ul": 1000},
        }

        self._init_ui()
        self.Centre()
        self.refresh_status()

    def _init_ui(self):
        vbox = wx.BoxSizer(wx.VERTICAL)

        # Title & Description
        header_text = wx.StaticText(
            self,
            label="Bandwidth Control (Wondershaper / Linux Traffic Control)"
        )
        header_font = wx.Font(11, wx.FONTFAMILY_DEFAULT, wx.FONTSTYLE_NORMAL, wx.FONTWEIGHT_BOLD)
        header_text.SetFont(header_font)
        vbox.Add(header_text, 0, wx.ALL, 12)

        # Form Grid
        fgs = wx.FlexGridSizer(rows=5, cols=2, vgap=10, hgap=10)
        fgs.AddGrowableCol(1, 1)

        # 1. Interface
        lbl_iface = wx.StaticText(self, label="Network Interface:")
        self.txt_iface = wx.ComboBox(self, value=self.current_iface, choices=[self.current_iface] if self.current_iface else [], style=wx.CB_DROPDOWN)
        fgs.Add(lbl_iface, 0, wx.ALIGN_CENTER_VERTICAL)
        fgs.Add(self.txt_iface, 1, wx.EXPAND)

        # 2. Profile Choice
        lbl_profile = wx.StaticText(self, label="Profile:")
        profile_names = [v["name"] for v in self.profiles.values()]
        self.choice_profile = wx.Choice(self, choices=profile_names)
        self.choice_profile.SetSelection(2)  # Default: Balanced
        self.choice_profile.Bind(wx.EVT_CHOICE, self.on_profile_change)
        fgs.Add(lbl_profile, 0, wx.ALIGN_CENTER_VERTICAL)
        fgs.Add(self.choice_profile, 1, wx.EXPAND)

        # 3. Download Limit (kbps)
        lbl_dl = wx.StaticText(self, label="Download Limit (kbps):")
        self.txt_dl = wx.TextCtrl(self, value="5000")
        fgs.Add(lbl_dl, 0, wx.ALIGN_CENTER_VERTICAL)
        fgs.Add(self.txt_dl, 1, wx.EXPAND)

        # 4. Upload Limit (kbps)
        lbl_ul = wx.StaticText(self, label="Upload Limit (kbps):")
        self.txt_ul = wx.TextCtrl(self, value="1000")
        fgs.Add(lbl_ul, 0, wx.ALIGN_CENTER_VERTICAL)
        fgs.Add(self.txt_ul, 1, wx.EXPAND)

        # 5. Backend Status
        lbl_backend = wx.StaticText(self, label="Traffic Control Backend:")
        self.lbl_backend_val = wx.StaticText(self, label="Detecting...")
        fgs.Add(lbl_backend, 0, wx.ALIGN_CENTER_VERTICAL)
        fgs.Add(self.lbl_backend_val, 1, wx.EXPAND)

        vbox.Add(fgs, 0, wx.LEFT | wx.RIGHT | wx.EXPAND, 15)

        # Status text area for feedback / dry-run output
        vbox.Add(wx.StaticText(self, label="Status & Feedback:"), 0, wx.TOP | wx.LEFT, 12)
        self.txt_feedback = wx.TextCtrl(
            self,
            style=wx.TE_MULTILINE | wx.TE_READONLY,
            size=(-1, 110)
        )
        vbox.Add(self.txt_feedback, 1, wx.EXPAND | wx.ALL, 12)

        # Action Buttons
        hbox_btns = wx.BoxSizer(wx.HORIZONTAL)
        self.btn_apply = wx.Button(self, label="Apply Limits")
        self.btn_clear = wx.Button(self, label="Clear / Restore")
        self.btn_preview = wx.Button(self, label="Preview / Dry Run")
        btn_close = wx.Button(self, label="Close")

        self.btn_apply.Bind(wx.EVT_BUTTON, self.on_apply)
        self.btn_clear.Bind(wx.EVT_BUTTON, self.on_clear)
        self.btn_preview.Bind(wx.EVT_BUTTON, self.on_preview)
        btn_close.Bind(wx.EVT_BUTTON, lambda e: self.EndModal(wx.ID_OK))

        hbox_btns.Add(self.btn_apply, 0, wx.RIGHT, 6)
        hbox_btns.Add(self.btn_clear, 0, wx.RIGHT, 6)
        hbox_btns.Add(self.btn_preview, 0, wx.RIGHT, 6)
        hbox_btns.AddStretchSpacer(1)
        hbox_btns.Add(btn_close, 0)

        vbox.Add(hbox_btns, 0, wx.EXPAND | wx.LEFT | wx.RIGHT | wx.BOTTOM, 12)
        self.SetSizer(vbox)

    def on_profile_change(self, event):
        idx = self.choice_profile.GetSelection()
        key = list(self.profiles.keys())[idx]
        profile = self.profiles[key]
        if key != "custom":
            self.txt_dl.SetValue(str(profile["dl"]))
            self.txt_ul.SetValue(str(profile["ul"]))

    def append_log(self, msg: str):
        self.txt_feedback.AppendText(f"{msg}\n")

    def refresh_status(self):
        iface_val = self.txt_iface.GetValue().strip()

        def _fetch():
            try:
                ifaces_res = self.api.list_interfaces()
                if ifaces_res.get("status") == "success":
                    iface_names = [i.get("iface") for i in ifaces_res.get("interfaces", []) if i.get("iface")]
                    if iface_names:
                        def _populate_ifaces():
                            cur = self.txt_iface.GetValue().strip()
                            self.txt_iface.SetItems(iface_names)
                            if cur:
                                self.txt_iface.SetValue(cur)
                            elif iface_names:
                                self.txt_iface.SetValue(iface_names[0])
                        wx.CallAfter(_populate_ifaces)

                res = self.api.get_traffic_status(iface_val)
                if res.get("status") == "success":
                    data = res.get("data", {})
                    backend_info = data.get("backend_info", {})
                    backend_name = backend_info.get("active_backend", "none")
                    active = data.get("active", False)
                    status_str = f"{backend_name.upper()} (Active: {active})"

                    def _update_ui():
                        self.lbl_backend_val.SetLabel(status_str)
                        if active and data.get("config"):
                            cfg = data["config"]
                            self.append_log(f"Active shaping: Down {cfg.get('download_kbps')} kbps, Up {cfg.get('upload_kbps')} kbps")
                    wx.CallAfter(_update_ui)
            except Exception as e:
                wx.CallAfter(self.append_log, f"Could not query backend status: {e}")

        Thread(target=_fetch, daemon=True).start()

    def on_apply(self, event):
        iface = self.txt_iface.GetValue().strip()
        try:
            dl = int(self.txt_dl.GetValue().strip())
            ul = int(self.txt_ul.GetValue().strip())
        except ValueError:
            wx.MessageBox("Download and upload limits must be valid integer numbers.", "Validation Error", wx.ICON_ERROR)
            return

        if dl == 0 and ul == 0:
            self.on_clear(event)
            return

        self.append_log(f"Applying limits on {iface}: Down {dl} kbps, Up {ul} kbps...")

        def _do_apply():
            try:
                res = self.api.apply_traffic_shaping(iface, dl, ul, dry_run=False)
                if res.get("status") == "success":
                    wx.CallAfter(self.append_log, f"[+] Success: Traffic limits successfully applied via {res.get('backend')}")
                else:
                    wx.CallAfter(self.append_log, f"[-] Error: {res.get('msg')}")
                wx.CallAfter(self.refresh_status)
            except Exception as e:
                wx.CallAfter(self.append_log, f"[-] Request failed: {e}")

        Thread(target=_do_apply, daemon=True).start()

    def on_preview(self, event):
        iface = self.txt_iface.GetValue().strip()
        try:
            dl = int(self.txt_dl.GetValue().strip())
            ul = int(self.txt_ul.GetValue().strip())
        except ValueError:
            wx.MessageBox("Download and upload limits must be valid numbers.", "Validation Error", wx.ICON_ERROR)
            return

        if dl == 0 and ul == 0:
            self.append_log("--- Dry Run Command Sequence (Clear Shaping) ---")
            self.append_log(f"$ tc qdisc del dev {iface} root")
            self.append_log(f"$ tc qdisc del dev {iface} ingress")
            self.append_log("--- End of Dry Run ---")
            return

        self.append_log(f"Generating preview commands for {iface}...")

        def _do_preview():
            try:
                res = self.api.apply_traffic_shaping(iface, dl, ul, dry_run=True)
                if res.get("status") == "success":
                    cmds = res.get("commands", [])
                    def _update():
                        self.append_log("--- Dry Run Command Sequence ---")
                        for c in cmds:
                            self.append_log(f"$ {c}")
                        self.append_log("--- End of Dry Run ---")
                    wx.CallAfter(_update)
                else:
                    wx.CallAfter(self.append_log, f"[-] Preview error: {res.get('msg')}")
            except Exception as e:
                wx.CallAfter(self.append_log, f"[-] Request failed: {e}")

        Thread(target=_do_preview, daemon=True).start()

    def on_clear(self, event):
        iface = self.txt_iface.GetValue().strip()
        self.append_log(f"Clearing traffic shaping from {iface}...")

        def _do_clear():
            try:
                res = self.api.clear_traffic_shaping(iface)
                if res.get("status") == "success":
                    wx.CallAfter(self.append_log, f"[+] Traffic limits cleared from {iface}")
                else:
                    wx.CallAfter(self.append_log, f"[-] Error: {res.get('msg')}")
                wx.CallAfter(self.refresh_status)
            except Exception as e:
                wx.CallAfter(self.append_log, f"[-] Request failed: {e}")

        Thread(target=_do_clear, daemon=True).start()
