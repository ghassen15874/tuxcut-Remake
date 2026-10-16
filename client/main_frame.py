"""
TuxCut Main Frame - Upgraded Edition.
Provides a responsive, thread-safe wxPython interface with token-authenticated communication,
host inventory display, Bandwidth Management (Wondershaper / tc), ARP defense, and state recovery.
"""

import os
import sys
import logging
from pathlib import Path
import shelve
from threading import Thread
import wx
import wx.adv
import wx.dataview

from gui import MainFrame
import icons
from api_client import TuxCutApiClient
from bandwidth_dialog import BandwidthDialog

APP_DIR = os.path.join(str(Path.home()), ".tuxcut")
if not os.path.isdir(APP_DIR):
    os.makedirs(APP_DIR, exist_ok=True)
    client_log = Path(os.path.join(APP_DIR, "tuxcut.log"))
    client_log.touch(exist_ok=True)
    client_log.chmod(0o666)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("tuxcut-client")
try:
    handler = logging.FileHandler(os.path.join(APP_DIR, "tuxcut.log"))
    formatter = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
    handler.setFormatter(formatter)
    logger.addHandler(handler)
except Exception:
    pass


class MainFrameView(MainFrame):
    def __init__(self, parent):
        super(MainFrameView, self).__init__(parent)
        self.CreateStatusBar()
        self.api = TuxCutApiClient()
        self.setup_toolbar()
        self.Centre()

        try:
            self.SetIcon(icons.ninja_32.GetIcon())
        except Exception:
            pass

        self.aliases = shelve.open(os.path.join(APP_DIR, "aliases.db"))

        self._gw = dict()
        self._my = dict()
        self.live_hosts = list()
        self._offline_hosts = list()

        # Check tuxcut server
        if not self.is_server():
            self.show_dialog(
                "error",
                "TuxCut Server stopped",
                'TuxCut daemon is not running.\nUse "sudo python3 server/tuxcutd.py" or "systemctl start tuxcutd" then restart the application.'
            )
            self.Close()
        else:
            self.get_gw()
            iface = self._gw.get("iface", "")
            if iface:
                self.get_my(iface)

            # setup host_view columns
            self.hosts_view.AppendIconTextColumn("", width=30)
            self.hosts_view.AppendTextColumn("IP Address", width=140)
            self.hosts_view.AppendTextColumn("MAC Address", width=150)
            self.hosts_view.AppendTextColumn("Hostname", width=190)
            self.hosts_view.AppendTextColumn("Alias", width=120)

            self.trigger_thread()

    def setup_toolbar(self):
        tbtn_refresh = self.toolbar.AddTool(-1, "Refresh", icons.refresh_32.GetBitmap(), shortHelp="Refresh hosts list")
        tbtn_cut = self.toolbar.AddTool(-1, "Cut", icons.cut_32.GetBitmap(), shortHelp="Cut connection for selected host")
        tbtn_resume = self.toolbar.AddTool(-1, "Resume", icons.resume_32.GetBitmap(), shortHelp="Resume host connection")
        self.toolbar.AddSeparator()

        # Bandwidth Shaping Tool
        art_speed = wx.ArtProvider.GetBitmap(wx.ART_GO_FORWARD, wx.ART_TOOLBAR, (32, 32))
        tbtn_bandwidth = self.toolbar.AddTool(-1, "Bandwidth", art_speed, shortHelp="Bandwidth Management & Shaping (Wondershaper / tc)")

        tbtn_change_mac = self.toolbar.AddTool(-1, "MAC", icons.mac_32.GetBitmap(), shortHelp="Randomize MAC Address")
        tbtn_alias = self.toolbar.AddTool(-1, "Alias", icons.alias_32.GetBitmap(), shortHelp="Assign alias to host")
        self.toolbar.AddSeparator()

        # System State Recovery Tool
        art_recover = wx.ArtProvider.GetBitmap(wx.ART_UNDO, wx.ART_TOOLBAR, (32, 32))
        tbtn_recover = self.toolbar.AddTool(-1, "Recover", art_recover, shortHelp="Emergency Network State Recovery (undo all TuxCut rules)")

        tbtn_exit = self.toolbar.AddTool(-1, "Exit", icons.exit_32.GetBitmap(), shortHelp="Exit application")

        self.Bind(wx.EVT_TOOL, self.on_refresh, tbtn_refresh)
        self.Bind(wx.EVT_TOOL, self.on_cut, tbtn_cut)
        self.Bind(wx.EVT_TOOL, self.on_resume, tbtn_resume)
        self.Bind(wx.EVT_TOOL, self.on_bandwidth_dialog, tbtn_bandwidth)
        self.Bind(wx.EVT_TOOL, self.on_change_mac, tbtn_change_mac)
        self.Bind(wx.EVT_TOOL, self.on_give_alias, tbtn_alias)
        self.Bind(wx.EVT_TOOL, self.on_recover_state, tbtn_recover)
        self.Bind(wx.EVT_TOOL, self.on_exit, tbtn_exit)

        self.toolbar.Realize()

    def set_status(self, msg: str):
        self.PushStatusText(msg)

    def on_bandwidth_dialog(self, event):
        """Open the dedicated Bandwidth Management Dialog."""
        iface = self._gw.get("iface", "")
        dlg = BandwidthDialog(self, self.api, current_iface=iface)
        dlg.ShowModal()
        dlg.Destroy()

    def on_recover_state(self, event):
        """Confirm and execute emergency state restoration."""
        confirm = wx.MessageBox(
            "This will immediately restore original IP forwarding, un-spoof all victims, "
            "clear traffic shaping, and remove TuxCut firewall rules.\n\nProceed with recovery?",
            "Confirm Network State Recovery",
            wx.YES_NO | wx.ICON_WARNING
        )
        if confirm == wx.YES:
            self.set_status("Restoring network state...")

            def _do_recover():
                try:
                    res = self.api.recover_state()
                    if res.get("status") == "success":
                        wx.CallAfter(self.set_status, "Network state restored successfully")
                        wx.CallAfter(wx.MessageBox, "Network state recovery completed successfully.", "Recovery", wx.OK | wx.ICON_INFORMATION)
                    else:
                        wx.CallAfter(self.set_status, "Recovery encountered issues")
                except Exception as e:
                    wx.CallAfter(self.set_status, f"Recovery failed: {e}")

            Thread(target=_do_recover, daemon=True).start()

    def on_cut(self, event):
        row = self.hosts_view.GetSelectedRow()
        if not row == wx.NOT_FOUND:
            new_victim = {
                "ip": self.hosts_view.GetTextValue(row, 1),
                "mac": self.hosts_view.GetTextValue(row, 2),
                "hostname": self.hosts_view.GetTextValue(row, 3)
            }
            self.set_status(f"Cutting connection for {new_victim['ip']}...")
            Thread(target=self.t_cut, args=(new_victim, row), daemon=True).start()
        else:
            self.set_status("Please select a host from the list to cut")

    def t_cut(self, new_victim, row):
        try:
            res = self.api.cut_victim(new_victim)
            if res.get("status") == "success":
                def update_ui():
                    offline_icon = wx.dataview.DataViewIconText("", icon=icons.offline_24.GetIcon())
                    self.hosts_view.SetValue(offline_icon, row, 0)
                    self.set_status(f"{new_victim['ip']} is now cut (offline)")
                    if new_victim["ip"] not in self._offline_hosts:
                        self._offline_hosts.append(new_victim["ip"])
                wx.CallAfter(update_ui)
            else:
                wx.CallAfter(self.set_status, f"Failed to cut host {new_victim['ip']}")
        except Exception as e:
            logger.error("Error in t_cut: %s", e)
            wx.CallAfter(self.set_status, "Error communicating with daemon")

    def on_resume(self, event):
        row = self.hosts_view.GetSelectedRow()
        if not row == wx.NOT_FOUND:
            victim = {
                "ip": self.hosts_view.GetTextValue(row, 1),
                "mac": self.hosts_view.GetTextValue(row, 2),
                "hostname": self.hosts_view.GetTextValue(row, 3)
            }
            self.set_status(f"Resuming host {victim['ip']}...")
            Thread(target=self.t_resume, args=(victim, row), daemon=True).start()
        else:
            self.set_status("Please select a host from the list to resume")

    def t_resume(self, victim, row):
        try:
            res = self.api.resume_victim(victim)
            if res.get("status") == "success":
                def update_ui():
                    online_icon = wx.dataview.DataViewIconText("", icon=icons.online_24.GetIcon())
                    self.hosts_view.SetValue(online_icon, row, 0)
                    if victim["ip"] in self._offline_hosts:
                        self._offline_hosts.remove(victim["ip"])
                    self.set_status(f"{victim['ip']} is back online")
                wx.CallAfter(update_ui)
            else:
                wx.CallAfter(self.set_status, f"Failed to resume host {victim['ip']}")
        except Exception as e:
            logger.error("Error in t_resume: %s", e)
            wx.CallAfter(self.set_status, "Error communicating with daemon")

    def trigger_thread(self):
        self.PushStatusText("Refreshing hosts list...")
        Thread(target=self.t_get_hosts, daemon=True).start()

    def on_exit(self, event):
        try:
            self.unprotect()
            self.aliases.close()
        except Exception:
            pass
        self.Close()

    def on_refresh(self, event):
        self.trigger_thread()

    def on_change_mac(self, event):
        iface = self._gw.get("iface")
        if not iface:
            self.set_status("No network interface available")
            return
        self.set_status("Changing MAC address...")

        def _do_mac():
            try:
                res = self.api.change_mac(iface)
                data = res.get("result", {})
                if data.get("status") == "success":
                    new_mac = data.get("mac", "")
                    wx.CallAfter(self.set_status, f"MAC Address on {iface} changed to {new_mac}")
                else:
                    wx.CallAfter(self.set_status, f"Couldn't change MAC: {data.get('msg', 'failed')}")
            except Exception as e:
                logger.error("Error changing MAC: %s", e)
                wx.CallAfter(self.set_status, "Error communicating with daemon")

        Thread(target=_do_mac, daemon=True).start()

    def on_give_alias(self, event):
        row = self.hosts_view.GetSelectedRow()
        if row == wx.NOT_FOUND:
            self.show_dialog("error", "No Host Selected", "Please select a computer from the list")
        else:
            mac = self.hosts_view.GetTextValue(row, 2)
            dialog = wx.TextEntryDialog(
                None,
                f'Enter a friendly alias for host with MAC "{mac}":',
                "Host Alias",
                "My Computer",
                style=wx.OK | wx.CANCEL
            )
            if dialog.ShowModal() == wx.ID_OK:
                alias = dialog.GetValue()
                self.aliases[mac] = alias
                self.trigger_thread()
            dialog.Destroy()

    def t_get_hosts(self):
        target = self._my.get("network_cidr") or self._my.get("ip")
        if not target:
            wx.CallAfter(self.set_status, "Cannot scan: local network IP unavailable")
            return
        try:
            res = self.api.scan_network(target)
            result = res.get("result", {})
            if result.get("status") == "success":
                self.live_hosts = result.get("hosts", [])
                wx.CallAfter(self.fill_hosts_view, self.live_hosts)
            else:
                wx.CallAfter(self.set_status, f"Scan error: {result.get('msg', 'unknown error')}")
        except Exception as e:
            logger.error("Error in t_get_hosts: %s", e)
            wx.CallAfter(self.set_status, "Scan failed (daemon unreachable)")

    def fill_hosts_view(self, live_hosts):
        self.hosts_view.DeleteAllItems()
        for host in live_hosts:
            if host["ip"] not in self._offline_hosts:
                host_icon = wx.dataview.DataViewIconText("", icon=icons.online_24.GetIcon())
            else:
                host_icon = wx.dataview.DataViewIconText("", icon=icons.offline_24.GetIcon())
            try:
                alias = self.aliases.get(host["mac"], "")
            except Exception:
                alias = ""
            self.hosts_view.AppendItem([
                host_icon,
                host["ip"],
                host["mac"],
                host.get("hostname", ""),
                alias
            ])

        self.PushStatusText(f"Ready. {len(live_hosts)} hosts online.")

    def is_server(self) -> bool:
        return self.api.is_server_running()

    def get_gw(self):
        try:
            res = self.api.get_gateway()
            if res.get("status") == "success":
                self._gw = res.get("gw", {})
            else:
                self.show_dialog("error", "Error", res.get("msg", "Failed to retrieve gateway"))
                self.Close()
        except Exception as e:
            logger.error("Error in get_gw: %s", e)

    def get_my(self, iface: str):
        try:
            res = self.api.get_my_interface(iface)
            if res.get("status") == "success":
                self._my = res.get("my", {})
            else:
                self.show_dialog("error", "Error", res.get("msg", "Failed to retrieve interface info"))
                self.Close()
        except Exception as e:
            logger.error("Error in get_my: %s", e)

    def toggle_protection(self, event):
        if self.cb_protection.GetValue():
            self.protect()
        else:
            self.unprotect()

    def protect(self):
        """Enable Scoped Protection Mode."""
        gw_ip = self._gw.get("ip")
        gw_mac = self._gw.get("mac")
        if not gw_ip or not gw_mac:
            self.show_dialog("error", "Error", "Gateway IP and MAC address required for protection.")
            self.cb_protection.SetValue(False)
            return

        def _do_protect():
            try:
                res = self.api.enable_protection(gw_ip, gw_mac)
                if res.get("status") == "success":
                    wx.CallAfter(self.set_status, "Scoped ARP Protection Enabled")
                else:
                    wx.CallAfter(self.set_status, f"Protection failed: {res.get('msg')}")
                    wx.CallAfter(self.cb_protection.SetValue, False)
            except Exception as e:
                logger.error("Error enabling protection: %s", e)
                wx.CallAfter(self.set_status, "Error communicating with daemon")
                wx.CallAfter(self.cb_protection.SetValue, False)

        Thread(target=_do_protect, daemon=True).start()

    def unprotect(self):
        """Disable Protection Mode."""
        def _do_unprotect():
            try:
                res = self.api.disable_protection()
                if res.get("status") == "success":
                    wx.CallAfter(self.set_status, "Protection Disabled")
            except Exception as e:
                logger.error("Error disabling protection: %s", e)

        Thread(target=_do_unprotect, daemon=True).start()

    def show_dialog(self, code, title, msg):
        icon = wx.ICON_ERROR if code == "error" else wx.ICON_INFORMATION
        dlg = wx.MessageDialog(None, msg, title, wx.OK | icon)
        dlg.ShowModal()
        dlg.Destroy()
