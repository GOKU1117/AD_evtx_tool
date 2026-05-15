import sys
import os
import re
import json
import csv
import shlex
from datetime import datetime
from collections import defaultdict
from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QLabel, QLineEdit, QTableWidget, QTableWidgetItem,
    QTableView, QHeaderView, QFileDialog, QComboBox, QSplitter, QTextEdit,
    QFrame, QScrollArea, QSizePolicy, QCheckBox, QGroupBox,
    QStatusBar, QProgressBar, QAction, QMenuBar, QToolBar,
    QTabWidget, QListWidget, QListWidgetItem, QAbstractItemView,
    QMessageBox, QDialog, QDialogButtonBox, QGridLayout, QSpinBox,
    QMenu, QSlider, QInputDialog, QColorDialog, QShortcut, QToolButton,
    QStackedWidget, QButtonGroup, QRadioButton, QStyledItemDelegate
)
from PyQt5.QtCore import (
    Qt, QThread, pyqtSignal, QTimer, QAbstractTableModel, QModelIndex,
    QRegExp, QSize, QRect
)
from PyQt5.QtGui import (
    QFont, QColor, QIcon, QPalette, QBrush, QFontDatabase,
    QSyntaxHighlighter, QTextCharFormat, QKeySequence, QPainter,
    QPen, QPixmap
)
from Evtx.Evtx import Evtx
from lxml import etree

APP_VERSION = "1.0.0"
APP_NAME = "EVTX Forensics Studio"
BUILD_DATE = "2026"

SECURITY_EVENT_IDS = {
    "1102": "Audit Log Cleared",
    "4624": "Logon Success",
    "4625": "Logon Failure",
    "4634": "Logoff",
    "4647": "User Initiated Logoff",
    "4648": "Explicit Credentials Logon",
    "4656": "Object Handle Requested",
    "4657": "Registry Value Modified",
    "4660": "Object Deleted",
    "4663": "Object Access Attempt",
    "4670": "Object Permissions Changed",
    "4672": "Special Privileges Assigned",
    "4673": "Privileged Service Called",
    "4674": "Privileged Object Operation",
    "4688": "Process Created",
    "4689": "Process Terminated",
    "4697": "Service Installed",
    "4698": "Scheduled Task Created",
    "4699": "Scheduled Task Deleted",
    "4700": "Scheduled Task Enabled",
    "4701": "Scheduled Task Disabled",
    "4702": "Scheduled Task Updated",
    "4703": "Token Right Adjusted",
    "4704": "User Right Assigned",
    "4705": "User Right Removed",
    "4706": "New Domain Trust",
    "4719": "Audit Policy Changed",
    "4720": "User Account Created",
    "4722": "User Account Enabled",
    "4723": "Password Change Attempt",
    "4724": "Password Reset",
    "4725": "User Account Disabled",
    "4726": "User Account Deleted",
    "4727": "Security Group Created",
    "4728": "Member Added to Security Group",
    "4729": "Member Removed from Security Group",
    "4732": "Member Added to Local Group",
    "4733": "Member Removed from Local Group",
    "4740": "Account Lockout",
    "4741": "Computer Account Created",
    "4743": "Computer Account Deleted",
    "4756": "Member Added to Universal Group",
    "4757": "Member Removed from Universal Group",
    "4765": "SID History Added",
    "4766": "SID History Add Failed",
    "4768": "Kerberos TGT Requested",
    "4769": "Kerberos Service Ticket Requested",
    "4770": "Kerberos Service Ticket Renewed",
    "4771": "Kerberos Pre-Auth Failed",
    "4776": "NTLM Auth Attempted",
    "4778": "Session Reconnected",
    "4779": "Session Disconnected",
    "4781": "Account Name Changed",
    "4798": "User Local Groups Enumerated",
    "4799": "Local Group Membership Enumerated",
    "5136": "Directory Object Modified",
    "5137": "Directory Object Created",
    "5138": "Directory Object Undeleted",
    "5139": "Directory Object Moved",
    "5140": "Network Share Accessed",
    "5141": "Directory Object Deleted",
    "5142": "Network Share Added",
    "5145": "Network Share Object Access Check",
    "7045": "New Service Installed",
}

ATTACK_PRESETS = {
    "AsREP Roasting": {"ids": ["4768"], "color": "#ff4757", "desc": "TGT requests (find PreAuthType=0)"},
    "Kerberoasting": {"ids": ["4769"], "color": "#ff6b35", "desc": "Service ticket requests for SPN accounts"},
    "Pass-the-Hash": {"ids": ["4624", "4625", "4776"], "color": "#ff9f43", "desc": "NTLM lateral movement"},
    "Brute Force": {"ids": ["4625", "4740"], "color": "#ee5a24", "desc": "Failed logins and lockouts"},
    "Golden Ticket": {"ids": ["4624", "4672", "4768"], "color": "#f9ca24", "desc": "Forged Kerberos TGT usage"},
    "Lateral Movement": {"ids": ["4624", "4648", "4778"], "color": "#0652DD", "desc": "Remote logons and reconnections"},
    "Persistence Tasks": {"ids": ["4698", "4699", "4700", "4701", "4702"], "color": "#1289A7", "desc": "Scheduled task manipulation"},
    "Persistence Services": {"ids": ["7045", "4697"], "color": "#12CBC4", "desc": "New service installation"},
    "Account Manipulation": {"ids": ["4720", "4722", "4724", "4725", "4726", "4728", "4732"], "color": "#A3CB38", "desc": "User and group changes"},
    "Privilege Escalation": {"ids": ["4672", "4673", "4674", "4703", "4704"], "color": "#FDA7DF", "desc": "Privilege assignment and use"},
    "Log Tampering": {"ids": ["1102", "4719"], "color": "#ED4C67", "desc": "Audit log cleared or policy changed"},
    "Process Injection": {"ids": ["4688", "4689"], "color": "#C4E538", "desc": "Suspicious process creation"},
    "Network Shares": {"ids": ["5140", "5142", "5145"], "color": "#009432", "desc": "Share access and enumeration"},
    "AD Recon": {"ids": ["4798", "4799", "5136", "5137"], "color": "#9980FA", "desc": "AD enumeration activity"},
}

SEVERITY_MAP = {
    "1102": "critical", "4625": "high", "4740": "high",
    "4728": "high", "4732": "high", "4756": "high",
    "4720": "high", "4726": "high", "4698": "high",
    "7045": "high", "4697": "high", "4719": "high",
    "4704": "high", "4706": "high", "4765": "high",
    "4768": "medium", "4769": "medium", "4771": "medium",
    "4776": "medium", "4672": "medium", "4688": "medium",
    "4648": "medium", "4673": "medium", "4674": "medium",
    "4703": "medium", "5140": "medium", "5145": "medium",
    "4624": "low", "4634": "low", "4663": "low",
    "4778": "low", "4779": "low", "4722": "low",
}

LOGON_TYPES = {
    "2": "Interactive", "3": "Network", "4": "Batch",
    "5": "Service", "7": "Unlock", "8": "NetworkCleartext",
    "9": "NewCredentials", "10": "RemoteInteractive",
    "11": "CachedInteractive", "12": "CachedRemoteInteractive",
}

TICKET_ENCRYPTION = {
    "0x1": "DES-CBC-CRC", "0x3": "DES-CBC-MD5",
    "0x11": "AES128-CTS", "0x12": "AES256-CTS",
    "0x17": "RC4-HMAC (NTLM)", "0x18": "RC4-HMAC-EXP",
    "0x00000017": "RC4-HMAC (NTLM)",
}

TAG_PRESETS = [
    ("IOC", "#ff4757"), ("FP", "#2ed573"), ("Review", "#ffa502"),
    ("Attack", "#ff6b35"), ("Recon", "#a29bfe"), ("Persist", "#fd79a8"),
]

P = {
    "bg0": "#0a0c10", "bg1": "#0d1117", "bg2": "#161b22",
    "bg3": "#21262d", "bg4": "#30363d",
    "border": "#21262d", "border2": "#30363d",
    "text0": "#f0f6fc", "text1": "#c9d1d9", "text2": "#8b949e", "text3": "#484f58",
    "accent": "#58a6ff", "accent2": "#388bfd",
    "green": "#3fb950", "yellow": "#d29922", "orange": "#db6d28",
    "red": "#f85149", "purple": "#bc8cff", "cyan": "#39c5cf",
}

STYLE = f"""
* {{ }}
QMainWindow, QWidget {{ background-color: {P['bg1']}; color: {P['text1']};
    font-family: 'IBM Plex Mono', 'JetBrains Mono', 'Consolas', monospace; font-size: 12px; }}
QMenuBar {{ background-color: {P['bg0']}; border-bottom: 1px solid {P['border']}; color: {P['text2']};
    padding: 2px 4px; font-size: 12px; }}
QMenuBar::item {{ padding: 4px 10px; border-radius: 3px; }}
QMenuBar::item:selected {{ background-color: {P['bg3']}; color: {P['text0']}; }}
QMenu {{ background-color: {P['bg2']}; border: 1px solid {P['border2']}; color: {P['text1']};
    padding: 4px; border-radius: 6px; }}
QMenu::item {{ padding: 6px 20px 6px 10px; border-radius: 4px; }}
QMenu::item:selected {{ background-color: {P['bg3']}; color: {P['accent']}; }}
QMenu::separator {{ height: 1px; background: {P['border']}; margin: 4px 0; }}
QToolBar {{ background-color: {P['bg0']}; border-bottom: 1px solid {P['border']};
    spacing: 4px; padding: 3px 8px; }}
QPushButton {{ background-color: {P['bg3']}; border: 1px solid {P['border2']}; border-radius: 5px;
    color: {P['text1']}; padding: 5px 12px; font-size: 11px; font-family: 'IBM Plex Mono', monospace; }}
QPushButton:hover {{ background-color: {P['bg4']}; border-color: {P['accent']}; color: {P['text0']}; }}
QPushButton:pressed {{ background-color: {P['bg2']}; }}
QPushButton#btnPrimary {{ background-color: {P['accent2']}; border-color: {P['accent']}; color: white; font-weight: 600; }}
QPushButton#btnPrimary:hover {{ background-color: {P['accent']}; }}
QPushButton#btnDanger {{ border-color: {P['red']}; color: {P['red']}; background: transparent; }}
QPushButton#btnDanger:hover {{ background-color: #2d1515; }}
QPushButton#btnSuccess {{ border-color: {P['green']}; color: {P['green']}; background: transparent; }}
QPushButton#btnSuccess:hover {{ background-color: #0d2d16; }}
QPushButton#btnGhost {{ background-color: transparent; border: none; color: {P['text2']}; padding: 4px 8px; }}
QPushButton#btnGhost:hover {{ color: {P['accent']}; background-color: {P['bg3']}; }}
QLineEdit {{ background-color: {P['bg0']}; border: 1px solid {P['border2']}; border-radius: 5px;
    color: {P['text0']}; padding: 5px 10px; font-family: 'IBM Plex Mono', monospace; font-size: 12px;
    selection-background-color: {P['accent2']}; }}
QLineEdit:focus {{ border-color: {P['accent']}; background-color: #0d1520; }}
QComboBox {{ background-color: {P['bg3']}; border: 1px solid {P['border2']}; border-radius: 5px;
    color: {P['text1']}; padding: 5px 8px; font-size: 11px; min-width: 120px; }}
QComboBox:hover {{ border-color: {P['accent']}; }}
QComboBox::drop-down {{ border: none; width: 18px; }}
QComboBox QAbstractItemView {{ background-color: {P['bg2']}; border: 1px solid {P['border2']};
    color: {P['text1']}; selection-background-color: {P['bg3']}; selection-color: {P['accent']}; outline: none; }}
QTableView {{ background-color: {P['bg1']}; alternate-background-color: {P['bg0']}; border: none;
    gridline-color: {P['border']}; color: {P['text1']}; font-family: 'IBM Plex Mono', monospace;
    font-size: 11px; selection-background-color: #1a2840; selection-color: {P['accent']}; outline: none; }}
QTableView::item {{ padding: 3px 8px; border-bottom: 1px solid {P['bg0']}; }}
QHeaderView::section {{ background-color: {P['bg0']}; color: {P['text3']}; border: none;
    border-right: 1px solid {P['border']}; border-bottom: 1px solid {P['border2']};
    padding: 6px 8px; font-size: 10px; font-weight: 600; letter-spacing: 1.2px; text-transform: uppercase; }}
QHeaderView::section:hover {{ color: {P['text1']}; background-color: {P['bg2']}; }}
QTextEdit {{ background-color: {P['bg0']}; border: 1px solid {P['border']}; border-radius: 5px;
    color: {P['text1']}; font-family: 'IBM Plex Mono', monospace; font-size: 11px;
    padding: 8px; selection-background-color: {P['accent2']}; }}
QTabWidget::pane {{ border: 1px solid {P['border']}; background-color: {P['bg1']}; border-top: none; }}
QTabBar::tab {{ background-color: transparent; border: none; border-bottom: 2px solid transparent;
    color: {P['text2']}; padding: 7px 16px; font-size: 11px; margin-right: 2px; }}
QTabBar::tab:selected {{ color: {P['accent']}; border-bottom: 2px solid {P['accent']}; }}
QTabBar::tab:hover:!selected {{ color: {P['text0']}; }}
QTabBar {{ background-color: {P['bg2']}; border-bottom: 1px solid {P['border']}; }}
QGroupBox {{ border: 1px solid {P['border']}; border-radius: 6px; margin-top: 14px; padding-top: 10px;
    color: {P['text3']}; font-size: 9px; font-weight: 700; letter-spacing: 1.5px; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 10px; padding: 0 6px;
    background-color: {P['bg1']}; color: {P['text2']}; }}
QScrollBar:vertical {{ background-color: transparent; width: 8px; border: none; margin: 0; }}
QScrollBar::handle:vertical {{ background-color: {P['bg4']}; border-radius: 4px; min-height: 24px; }}
QScrollBar::handle:vertical:hover {{ background-color: {P['accent']}; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QScrollBar:horizontal {{ background-color: transparent; height: 8px; border: none; }}
QScrollBar::handle:horizontal {{ background-color: {P['bg4']}; border-radius: 4px; min-width: 24px; }}
QScrollBar::handle:horizontal:hover {{ background-color: {P['accent']}; }}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{ width: 0; }}
QSplitter::handle {{ background-color: {P['border']}; }}
QSplitter::handle:hover {{ background-color: {P['accent']}; }}
QSplitter::handle:horizontal {{ width: 2px; }}
QSplitter::handle:vertical {{ height: 2px; }}
QStatusBar {{ background-color: {P['bg0']}; border-top: 1px solid {P['border']};
    color: {P['text3']}; font-size: 10px; padding: 0 8px; }}
QProgressBar {{ background-color: {P['bg3']}; border: none; border-radius: 3px;
    height: 4px; color: transparent; }}
QProgressBar::chunk {{ background-color: {P['accent']}; border-radius: 3px; }}
QCheckBox {{ color: {P['text1']}; font-size: 11px; spacing: 6px; }}
QCheckBox::indicator {{ width: 14px; height: 14px; border: 1px solid {P['border2']};
    border-radius: 3px; background-color: {P['bg3']}; }}
QCheckBox::indicator:checked {{ background-color: {P['accent2']}; border-color: {P['accent']}; }}
QListWidget {{ background-color: {P['bg0']}; border: 1px solid {P['border']}; border-radius: 5px;
    color: {P['text1']}; font-size: 11px; padding: 2px; outline: none; }}
QListWidget::item {{ padding: 3px 8px; border-radius: 3px; }}
QListWidget::item:selected {{ background-color: #1a2840; color: {P['accent']}; }}
QListWidget::item:hover:!selected {{ background-color: {P['bg3']}; }}
QSlider::groove:horizontal {{ border: none; height: 4px; background-color: {P['bg4']}; border-radius: 2px; }}
QSlider::handle:horizontal {{ background-color: {P['accent']}; width: 14px; height: 14px;
    border-radius: 7px; margin: -5px 0; }}
QSlider::sub-page:horizontal {{ background-color: {P['accent2']}; border-radius: 2px; }}
QDialog {{ background-color: {P['bg2']}; border: 1px solid {P['border2']}; }}
"""


def parse_event_xml(xml_str):
    try:
        raw = xml_str.encode("utf-8") if isinstance(xml_str, str) else xml_str
        root = etree.fromstring(raw)
        ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
        system = root.find("e:System", ns)
        event_data = root.find("e:EventData", ns)
        event_id = timestamp = computer = channel = level = provider = record_id = ""
        if system is not None:
            eid = system.find("e:EventID", ns)
            if eid is not None:
                event_id = eid.text or ""
            tc = system.find("e:TimeCreated", ns)
            if tc is not None:
                ts = tc.get("SystemTime", "")
                try:
                    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    timestamp = dt.strftime("%Y-%m-%d %H:%M:%S")
                except:
                    timestamp = ts
            for tag, attr in [("e:Computer", None), ("e:Channel", None), ("e:Level", None)]:
                el = system.find(tag, ns)
                if el is not None:
                    val = el.text or ""
                    if "Computer" in tag:
                        computer = val
                    elif "Channel" in tag:
                        channel = val
                    elif "Level" in tag:
                        level = val
            prov = system.find("e:Provider", ns)
            if prov is not None:
                provider = prov.get("Name", "")
            rid = system.find("e:EventRecordID", ns)
            if rid is not None:
                record_id = rid.text or ""
        data_fields = {}
        if event_data is not None:
            for d in event_data:
                name = d.get("Name", f"Field_{len(data_fields)}")
                data_fields[name] = d.text or ""
        enc = data_fields.get("TicketEncryptionType", "")
        if enc:
            data_fields["_EncTypeName"] = TICKET_ENCRYPTION.get(enc.lower(), enc)
        lt = data_fields.get("LogonType", "")
        if lt:
            data_fields["_LogonTypeName"] = LOGON_TYPES.get(lt, f"Type {lt}")
        return {
            "EventID": event_id, "Timestamp": timestamp, "Computer": computer,
            "Channel": channel, "Level": level, "Provider": provider, "RecordID": record_id,
            "Description": SECURITY_EVENT_IDS.get(event_id, "Unknown Event"),
            "Severity": SEVERITY_MAP.get(event_id, "info"),
            "Data": data_fields, "Tags": [], "Note": "",
            "RawXML": xml_str if isinstance(xml_str, str) else xml_str.decode("utf-8", errors="replace"),
        }
    except:
        return None


class TagDelegate(QStyledItemDelegate):
    def __init__(self, model, parent=None):
        super().__init__(parent)
        self._model = model

    def paint(self, painter, option, index):
        super().paint(painter, option, index)
        if index.column() != 9:
            return
        row = index.row()
        event = self._model.get_event(row)
        if not event or not event.get("Tags"):
            return
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing)
        x = option.rect.left() + 4
        y = option.rect.top() + (option.rect.height() - 16) // 2
        for tag_name, tag_color in event["Tags"]:
            color = QColor(tag_color)
            fm = painter.fontMetrics()
            tw = fm.horizontalAdvance(tag_name) + 10
            bg = QColor(tag_color)
            bg.setAlpha(40)
            painter.setPen(Qt.NoPen)
            painter.setBrush(bg)
            painter.drawRoundedRect(QRect(x, y, tw, 16), 3, 3)
            painter.setPen(color)
            f = painter.font()
            f.setPointSize(9)
            painter.setFont(f)
            painter.drawText(QRect(x, y, tw, 16), Qt.AlignCenter, tag_name)
            x += tw + 4
            if x > option.rect.right() - 4:
                break
        painter.restore()


class EventTableModel(QAbstractTableModel):
    COLUMNS = ["#", "RecID", "Timestamp", "EID", "Description", "Sev", "Computer", "User", "IP / Host", "Tags"]
    TAG_COL = 9

    def __init__(self):
        super().__init__()
        self._data = []
        self._filtered = []
        self._current_filter = {}

    def rowCount(self, parent=QModelIndex()):
        return len(self._filtered)

    def columnCount(self, parent=QModelIndex()):
        return len(self.COLUMNS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return self.COLUMNS[section]
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid() or index.row() >= len(self._filtered):
            return None
        row = self._filtered[index.row()]
        col = index.column()
        if role == Qt.DisplayRole:
            if col == 0:
                return str(index.row() + 1)
            elif col == 1:
                return row.get("RecordID", "")
            elif col == 2:
                return row.get("Timestamp", "")
            elif col == 3:
                return row.get("EventID", "")
            elif col == 4:
                note = row.get("Note", "")
                desc = row.get("Description", "")
                return f"★ {desc}" if note else desc
            elif col == 5:
                return row.get("Severity", "").upper()[:4]
            elif col == 6:
                return row.get("Computer", "")
            elif col == 7:
                d = row.get("Data", {})
                return d.get("SubjectUserName", d.get("TargetUserName", d.get("AccountName", "")))
            elif col == 8:
                d = row.get("Data", {})
                ip = d.get("IpAddress", d.get("ClientAddress", ""))
                if ip in ("::1", "-", ""):
                    ip = d.get("WorkstationName", ip)
                return ip
            elif col == 9:
                tags = row.get("Tags", [])
                return ", ".join(t[0] for t in tags) if tags else ""
        elif role == Qt.BackgroundRole:
            sev = row.get("Severity", "info")
            colors = {
                "critical": QColor(50, 8, 8), "high": QColor(45, 20, 8),
                "medium": QColor(35, 30, 5), "low": QColor(8, 25, 40), "info": QColor(13, 17, 23),
            }
            c = colors.get(sev, QColor(13, 17, 23))
            if index.row() % 2 == 0:
                c = c.lighter(115)
            return QBrush(c)
        elif role == Qt.ForegroundRole:
            sev = row.get("Severity", "info")
            if col == 3:
                sc = {"critical": "#f85149", "high": "#ff7b72", "medium": "#e3b341", "low": "#58a6ff", "info": "#8b949e"}
                return QBrush(QColor(sc.get(sev, "#8b949e")))
            elif col == 5:
                sc = {"critical": "#f85149", "high": "#ff7b72", "medium": "#e3b341", "low": "#58a6ff", "info": "#484f58"}
                return QBrush(QColor(sc.get(sev, "#484f58")))
            elif col == 2:
                return QBrush(QColor("#8b949e"))
            return QBrush(QColor("#c9d1d9"))
        elif role == Qt.FontRole:
            f = QFont("IBM Plex Mono", 10)
            if col == 3:
                f.setBold(True)
            elif col == 2:
                f.setPointSize(9)
            return f
        elif role == Qt.ToolTipRole:
            d = self._filtered[index.row()].get("Data", {})
            note = self._filtered[index.row()].get("Note", "")
            parts = []
            if note:
                parts.append(f"Note: {note}")
            lt = d.get("_LogonTypeName", "")
            if lt:
                parts.append(f"Logon: {lt}")
            enc = d.get("_EncTypeName", "")
            if enc:
                parts.append(f"Enc: {enc}")
            pa = d.get("PreAuthType", "")
            if pa == "0":
                parts.append("⚠ PRE-AUTH DISABLED")
            return "\n".join(parts) if parts else None
        return None

    def get_event(self, row):
        if 0 <= row < len(self._filtered):
            return self._filtered[row]
        return None

    def add_event(self, event):
        self._data.append(event)
        if self._apply_filter(event, self._current_filter):
            pos = len(self._filtered)
            self.beginInsertRows(QModelIndex(), pos, pos)
            self._filtered.append(event)
            self.endInsertRows()

    def apply_filters(self, filters):
        self._current_filter = filters
        self.beginResetModel()
        self._filtered = [e for e in self._data if self._apply_filter(e, filters)]
        self.endResetModel()

    def _apply_filter(self, event, filters):
        if not filters:
            return True
        eids = filters.get("event_ids", [])
        if eids and event.get("EventID", "") not in eids:
            return False
        sev = filters.get("severity", "")
        if sev and event.get("Severity", "") != sev:
            return False
        kw = filters.get("keyword", "").lower()
        if kw:
            d = event.get("Data", {})
            blob = " ".join([
                event.get("EventID", ""), event.get("Description", ""),
                event.get("Computer", ""), event.get("Timestamp", ""),
                event.get("RecordID", ""),
                d.get("SubjectUserName", ""), d.get("TargetUserName", ""),
                d.get("IpAddress", ""), d.get("WorkstationName", ""),
                d.get("ServiceName", ""), d.get("LogonType", ""),
                str(d), event.get("Note", ""),
                " ".join(t[0] for t in event.get("Tags", [])),
            ]).lower()
            if kw not in blob:
                return False
        df = filters.get("date_from", "")
        dt = filters.get("date_to", "")
        ts = event.get("Timestamp", "")
        if df and ts < df:
            return False
        if dt and ts > dt:
            return False
        if filters.get("pre_auth_zero") and event.get("Data", {}).get("PreAuthType", "") != "0":
            return False
        lt = filters.get("logon_type", "")
        if lt and event.get("Data", {}).get("LogonType", "") != lt:
            return False
        for field, key in [("user", None), ("ip", None), ("computer", None), ("status", None)]:
            val = filters.get(field, "").lower()
            if val:
                if field == "user":
                    d = event.get("Data", {})
                    src = (d.get("SubjectUserName", "") + " " + d.get("TargetUserName", "") + " " + d.get("AccountName", "")).lower()
                elif field == "ip":
                    d = event.get("Data", {})
                    src = (d.get("IpAddress", "") + " " + d.get("ClientAddress", "")).lower()
                elif field == "computer":
                    src = event.get("Computer", "").lower()
                elif field == "status":
                    src = event.get("Data", {}).get("Status", "").lower()
                else:
                    src = ""
                if val not in src:
                    return False
        enc = filters.get("encryption", "")
        if enc and event.get("Data", {}).get("TicketEncryptionType", "") != enc:
            return False
        if filters.get("tagged_only") and not event.get("Tags"):
            return False
        if filters.get("noted_only") and not event.get("Note", ""):
            return False
        return True

    def clear(self):
        self.beginResetModel()
        self._data.clear()
        self._filtered.clear()
        self.endResetModel()

    def get_all_data(self):
        return self._filtered

    def get_stats(self):
        stats = defaultdict(int)
        for e in self._filtered:
            stats[e.get("Severity", "info")] += 1
        return dict(stats)

    def get_eid_counts(self):
        counts = defaultdict(int)
        for e in self._filtered:
            counts[e.get("EventID", "?")] += 1
        return dict(sorted(counts.items(), key=lambda x: -x[1]))

    def set_tag(self, row, tags):
        event = self.get_event(row)
        if event:
            event["Tags"] = tags
            idx = self.index(row, self.TAG_COL)
            self.dataChanged.emit(idx, idx)

    def set_note(self, row, note):
        event = self.get_event(row)
        if event:
            event["Note"] = note
            idx = self.index(row, 4)
            self.dataChanged.emit(idx, idx)


class EvtxLoaderThread(QThread):
    progress = pyqtSignal(int, int)
    event_loaded = pyqtSignal(dict)
    finished = pyqtSignal(int)
    error = pyqtSignal(str)

    def __init__(self, filepath):
        super().__init__()
        self.filepath = filepath
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        try:
            total = 0
            with Evtx(self.filepath) as log:
                for _ in log.records():
                    total += 1
            count = 0
            with Evtx(self.filepath) as log:
                for record in log.records():
                    if self._stop:
                        break
                    try:
                        parsed = parse_event_xml(record.xml())
                        if parsed:
                            self.event_loaded.emit(parsed)
                    except:
                        pass
                    count += 1
                    if count % 100 == 0:
                        self.progress.emit(count, total)
            self.finished.emit(count)
        except Exception as e:
            self.error.emit(str(e))


class XmlHighlighter(QSyntaxHighlighter):
    def __init__(self, parent):
        super().__init__(parent)
        self.rules = []
        tag = QTextCharFormat()
        tag.setForeground(QColor("#58a6ff"))
        self.rules.append((QRegExp("</?[\\w:]+"), tag))
        attr = QTextCharFormat()
        attr.setForeground(QColor("#79c0ff"))
        self.rules.append((QRegExp("\\b[\\w:]+(?=\\s*=)"), attr))
        val = QTextCharFormat()
        val.setForeground(QColor("#a5d6ff"))
        self.rules.append((QRegExp('"[^"]*"'), val))
        close = QTextCharFormat()
        close.setForeground(QColor("#58a6ff"))
        self.rules.append((QRegExp(">|/>|</|<"), close))

    def highlightBlock(self, text):
        for pattern, fmt in self.rules:
            idx = pattern.indexIn(text)
            while idx >= 0:
                length = pattern.matchedLength()
                self.setFormat(idx, length, fmt)
                idx = pattern.indexIn(text, idx + length)


class CommandBar(QWidget):
    command_issued = pyqtSignal(dict)
    help_requested = pyqtSignal()

    COMMANDS = {
        "eid": "eid <id,id,...>  —  e.g. eid 4768,4769",
        "sev": "sev <critical|high|medium|low|info>",
        "preset": "preset <name>  —  e.g. preset asrep",
        "filter": "filter <field> <value>  —  fields: user, ip, computer, status",
        "date": "date <from> [to]  —  e.g. date 2024-05-29 2024-05-30",
        "preauth": "preauth 0  —  AsREP candidates (PreAuthType=0)",
        "logon": "logon <type>  —  e.g. logon 3  (network)",
        "ip": "ip <address>",
        "computer": "computer <hostname>",
        "enc": "enc <0x17>  —  ticket encryption type",
        "status": "status <0x0>  —  event status code",
        "tag": "tag only  —  tagged events only",
        "note": "note only  —  noted events only",
        "export": "export csv|json",
        "clear": "clear  —  reset all filters",
        "help": "help  —  show this panel",
    }

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedHeight(34)
        self.setStyleSheet(f"background: {P['bg0']}; border-top: 1px solid {P['border2']};")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(8, 2, 8, 2)
        layout.setSpacing(6)
        prefix = QLabel("›")
        prefix.setStyleSheet(f"color: {P['accent']}; font-size: 16px; font-weight: bold; padding: 0 2px;")
        layout.addWidget(prefix)
        self.input = QLineEdit()
        self.input.setPlaceholderText(
            "Command:  eid 4768  |  preset asrep  |  filter user admin  |  preauth 0  |  sev high  |  date 2024-05-29  |  clear  |  help"
        )
        self.input.setStyleSheet(f"""QLineEdit {{
            background: transparent; border: none; color: {P['text0']};
            font-size: 12px; font-family: 'IBM Plex Mono', monospace; padding: 4px 0;
        }}""")
        self.input.returnPressed.connect(self._execute)
        layout.addWidget(self.input)
        self._history = []
        self._hist_idx = -1

    def keyPressEvent(self, e):
        if e.key() == Qt.Key_Up:
            if self._history and self._hist_idx < len(self._history) - 1:
                self._hist_idx += 1
                self.input.setText(self._history[-(self._hist_idx + 1)])
        elif e.key() == Qt.Key_Down:
            if self._hist_idx > 0:
                self._hist_idx -= 1
                self.input.setText(self._history[-(self._hist_idx + 1)])
            elif self._hist_idx == 0:
                self._hist_idx = -1
                self.input.clear()
        else:
            super().keyPressEvent(e)

    def _execute(self):
        raw = self.input.text().strip()
        if not raw:
            return
        self._history.append(raw)
        self._hist_idx = -1
        self.input.clear()
        self._parse(raw)

    def _parse(self, raw):
        try:
            parts = shlex.split(raw.lower())
        except:
            parts = raw.lower().split()
        if not parts:
            return
        cmd = parts[0]
        args = parts[1:]
        result = {"_cmd": cmd}
        if cmd == "help":
            self.help_requested.emit()
            return
        elif cmd == "clear":
            result["_reset"] = True
        elif cmd == "eid" and args:
            result["event_ids"] = [x.strip() for x in ",".join(args).split(",") if x.strip()]
        elif cmd == "sev" and args:
            result["severity"] = args[0]
        elif cmd == "filter" and len(args) >= 2:
            field = args[0]
            val = " ".join(args[1:])
            field_map = {"user": "user", "ip": "ip", "computer": "computer", "status": "status", "enc": "encryption"}
            if field in field_map:
                result[field_map[field]] = val
            else:
                result["keyword"] = " ".join(args)
        elif cmd == "preset" and args:
            name = " ".join(args).replace("-", "").replace(" ", "")
            for k, v in ATTACK_PRESETS.items():
                if name in k.lower().replace(" ", "").replace("-", ""):
                    result["event_ids"] = v["ids"]
                    result["_preset_name"] = k
                    break
        elif cmd == "date" and args:
            result["date_from"] = args[0]
            result["date_to"] = args[1] if len(args) > 1 else ""
        elif cmd == "preauth" and args and args[0] == "0":
            result["pre_auth_zero"] = True
            result["event_ids"] = ["4768"]
        elif cmd in ("logon", "ip", "computer", "status", "enc") and args:
            key_map = {"logon": "logon_type", "ip": "ip", "computer": "computer", "status": "status", "enc": "encryption"}
            result[key_map[cmd]] = " ".join(args)
        elif cmd == "tag" and args and args[0] == "only":
            result["tagged_only"] = True
        elif cmd == "note" and args and args[0] == "only":
            result["noted_only"] = True
        elif cmd == "export" and args:
            result["_export"] = args[0]
        else:
            result["keyword"] = raw
        self.command_issued.emit(result)


class HelpDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Command Reference")
        self.resize(700, 520)
        self.setStyleSheet(STYLE)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        title = QLabel(f"{APP_NAME}  —  COMMAND REFERENCE  v{APP_VERSION}")
        title.setStyleSheet(f"color: {P['accent']}; font-size: 13px; font-weight: bold; letter-spacing: 1px; padding-bottom: 8px;")
        layout.addWidget(title)
        text = QTextEdit()
        text.setReadOnly(True)
        content = ""
        for cmd, desc in CommandBar.COMMANDS.items():
            content += f'<span style="color:{P["accent"]}">{cmd:12s}</span><span style="color:{P["text1"]}">{desc}</span><br>'
        content += f"""<br><span style="color:{P['yellow']}">EXAMPLES</span><br>
<span style="color:{P['text2']}">eid 4768</span>  Kerberos TGT requests only<br>
<span style="color:{P['text2']}">preset asrep</span>  Load AsREP Roasting preset<br>
<span style="color:{P['text2']}">preauth 0</span>  Accounts with Pre-Auth disabled<br>
<span style="color:{P['text2']}">filter user administrator</span>  Filter by username<br>
<span style="color:{P['text2']}">logon 3</span>  Network logons only<br>
<span style="color:{P['text2']}">enc 0x17</span>  RC4-HMAC (weak) tickets<br>
<span style="color:{P['text2']}">date 2024-05-29 2024-05-30</span>  Time range<br>
<span style="color:{P['text2']}">tag only</span>  Tagged events only<br>
<span style="color:{P['text2']}">export csv</span>  Quick CSV export<br>
<span style="color:{P['text2']}">clear</span>  Reset all filters<br>
<br><span style="color:{P['text3']}">Shortcuts: Ctrl+F focus command  |  Ctrl+O open file  |  Ctrl+T tag row  |  F1 help  |  Ctrl+E export CSV</span>"""
        text.setHtml(f'<div style="font-family:IBM Plex Mono,monospace;color:{P["text1"]};line-height:1.8;padding:8px;">{content}</div>')
        layout.addWidget(text)
        close = QPushButton("Close")
        close.setObjectName("btnPrimary")
        close.clicked.connect(self.close)
        layout.addWidget(close, alignment=Qt.AlignRight)


class TagDialog(QDialog):
    def __init__(self, current_tags=None, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Manage Tags")
        self.resize(400, 340)
        self.setStyleSheet(STYLE)
        self.current_tags = list(current_tags or [])
        self._sel_color = "#ff4757"
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(8)
        hdr = QLabel("TAGS")
        hdr.setStyleSheet(f"color: {P['text2']}; font-size: 10px; letter-spacing: 1.5px; font-weight: 700;")
        layout.addWidget(hdr)
        self.tag_list = QListWidget()
        self.tag_list.setMaximumHeight(120)
        for name, color in self.current_tags:
            item = QListWidgetItem(f"  {name}")
            item.setForeground(QColor(color))
            item.setData(Qt.UserRole, (name, color))
            self.tag_list.addItem(item)
        layout.addWidget(self.tag_list)
        row = QHBoxLayout()
        self.tag_input = QLineEdit()
        self.tag_input.setPlaceholderText("Tag label...")
        row.addWidget(self.tag_input)
        self.color_btn = QPushButton("Color")
        self.color_btn.setFixedWidth(60)
        self._upd_color()
        self.color_btn.clicked.connect(self._pick)
        row.addWidget(self.color_btn)
        layout.addLayout(row)
        preset_lbl = QLabel("QUICK TAGS")
        preset_lbl.setStyleSheet(f"color: {P['text3']}; font-size: 9px; letter-spacing: 1px;")
        layout.addWidget(preset_lbl)
        preset_row = QHBoxLayout()
        preset_row.setSpacing(4)
        for label, color in TAG_PRESETS:
            btn = QPushButton(label)
            btn.setFixedHeight(22)
            btn.setStyleSheet(f"QPushButton {{ border: 1px solid {color}; color: {color}; border-radius: 3px; font-size: 10px; padding: 0 6px; background: transparent; }} QPushButton:hover {{ background: {color}30; }}")
            btn.clicked.connect(lambda checked, l=label, c=color: self._add_item(l, c))
            preset_row.addWidget(btn)
        preset_row.addStretch()
        layout.addLayout(preset_row)
        btn_row = QHBoxLayout()
        add_btn = QPushButton("Add")
        add_btn.setObjectName("btnPrimary")
        add_btn.clicked.connect(self._add)
        del_btn = QPushButton("Remove")
        del_btn.setObjectName("btnDanger")
        del_btn.clicked.connect(self._del)
        btn_row.addWidget(add_btn)
        btn_row.addWidget(del_btn)
        layout.addLayout(btn_row)
        ok = QPushButton("Apply")
        ok.setObjectName("btnSuccess")
        ok.clicked.connect(self.accept)
        layout.addWidget(ok)

    def _upd_color(self):
        self.color_btn.setStyleSheet(f"QPushButton {{ background: {self._sel_color}; border: none; border-radius: 4px; color: white; font-size: 10px; }}")

    def _pick(self):
        c = QColorDialog.getColor(QColor(self._sel_color), self)
        if c.isValid():
            self._sel_color = c.name()
            self._upd_color()

    def _add(self):
        name = self.tag_input.text().strip()
        if name:
            self._add_item(name, self._sel_color)
            self.tag_input.clear()

    def _add_item(self, name, color):
        for i in range(self.tag_list.count()):
            if self.tag_list.item(i).data(Qt.UserRole)[0] == name:
                return
        item = QListWidgetItem(f"  {name}")
        item.setForeground(QColor(color))
        item.setData(Qt.UserRole, (name, color))
        self.tag_list.addItem(item)

    def _del(self):
        for item in self.tag_list.selectedItems():
            self.tag_list.takeItem(self.tag_list.row(item))

    def get_tags(self):
        return [self.tag_list.item(i).data(Qt.UserRole) for i in range(self.tag_list.count())]


class FilterPanel(QWidget):
    filter_changed = pyqtSignal(dict)

    def __init__(self):
        super().__init__()
        self._build()

    def _build(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(6)
        layout.setContentsMargins(10, 10, 10, 10)

        sg = QGroupBox("GLOBAL SEARCH")
        sgl = QVBoxLayout(sg)
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search all fields...")
        self.search_input.textChanged.connect(self._emit)
        sgl.addWidget(self.search_input)
        layout.addWidget(sg)

        pg = QGroupBox("ATTACK PRESETS")
        pgl = QVBoxLayout(pg)
        pgl.setSpacing(2)
        for name, meta in ATTACK_PRESETS.items():
            btn = QPushButton(name)
            btn.setFixedHeight(22)
            color = meta["color"]
            btn.setStyleSheet(f"""QPushButton {{
                border-left: 3px solid {color}; border-top: none; border-right: none; border-bottom: none;
                background: transparent; color: {P['text1']}; text-align: left;
                padding: 1px 8px; font-size: 11px; border-radius: 0;
            }} QPushButton:hover {{ background: {color}18; color: {P['text0']}; }}""")
            btn.setToolTip(meta["desc"])
            btn.clicked.connect(lambda checked, ids=meta["ids"]: self._preset(ids))
            pgl.addWidget(btn)
        layout.addWidget(pg)

        eg = QGroupBox("EVENT ID")
        egl = QVBoxLayout(eg)
        egl.setSpacing(4)
        self.eid_input = QLineEdit()
        self.eid_input.setPlaceholderText("4768, 4769, 4625 ...")
        self.eid_input.textChanged.connect(self._emit)
        egl.addWidget(self.eid_input)
        self.eid_list = QListWidget()
        self.eid_list.setSelectionMode(QAbstractItemView.MultiSelection)
        self.eid_list.setMaximumHeight(150)
        for eid, desc in sorted(SECURITY_EVENT_IDS.items()):
            sev = SEVERITY_MAP.get(eid, "info")
            sc = {"critical": "#f85149", "high": "#ff7b72", "medium": "#e3b341", "low": "#58a6ff", "info": "#484f58"}
            item = QListWidgetItem(f" {eid}  {desc}")
            item.setForeground(QColor(sc.get(sev, "#484f58")))
            item.setData(Qt.UserRole, eid)
            self.eid_list.addItem(item)
        self.eid_list.itemSelectionChanged.connect(self._emit)
        egl.addWidget(self.eid_list)
        clr = QPushButton("Clear Selection")
        clr.setObjectName("btnGhost")
        clr.clicked.connect(self.eid_list.clearSelection)
        egl.addWidget(clr)
        layout.addWidget(eg)

        ag = QGroupBox("ADVANCED")
        agl = QGridLayout(ag)
        agl.setSpacing(4)
        agl.setColumnStretch(1, 1)

        def lbl(t):
            l = QLabel(t)
            l.setStyleSheet(f"color: {P['text3']}; font-size: 10px;")
            return l

        agl.addWidget(lbl("Severity"), 0, 0)
        self.sev_combo = QComboBox()
        self.sev_combo.addItems(["All", "critical", "high", "medium", "low", "info"])
        self.sev_combo.currentIndexChanged.connect(self._emit)
        agl.addWidget(self.sev_combo, 0, 1)

        agl.addWidget(lbl("Logon Type"), 1, 0)
        self.logon_combo = QComboBox()
        self.logon_combo.addItem("Any", "")
        for k, v in LOGON_TYPES.items():
            self.logon_combo.addItem(f"{k} {v}", k)
        self.logon_combo.currentIndexChanged.connect(self._emit)
        agl.addWidget(self.logon_combo, 1, 1)

        agl.addWidget(lbl("Encryption"), 2, 0)
        self.enc_combo = QComboBox()
        self.enc_combo.addItem("Any", "")
        for k, v in TICKET_ENCRYPTION.items():
            self.enc_combo.addItem(f"{k}", k)
        self.enc_combo.currentIndexChanged.connect(self._emit)
        agl.addWidget(self.enc_combo, 2, 1)

        fields = [("User", "user"), ("IP", "ip"), ("Computer", "computer"), ("Status", "status")]
        self._field_inputs = {}
        for i, (label, key) in enumerate(fields):
            agl.addWidget(lbl(label), 3 + i, 0)
            inp = QLineEdit()
            inp.setPlaceholderText(f"{label.lower()}...")
            inp.textChanged.connect(self._emit)
            agl.addWidget(inp, 3 + i, 1)
            self._field_inputs[key] = inp

        agl.addWidget(lbl("Date From"), 7, 0)
        self.date_from = QLineEdit()
        self.date_from.setPlaceholderText("YYYY-MM-DD")
        self.date_from.textChanged.connect(self._emit)
        agl.addWidget(self.date_from, 7, 1)

        agl.addWidget(lbl("Date To"), 8, 0)
        self.date_to = QLineEdit()
        self.date_to.setPlaceholderText("YYYY-MM-DD")
        self.date_to.textChanged.connect(self._emit)
        agl.addWidget(self.date_to, 8, 1)

        layout.addWidget(ag)

        fg = QGroupBox("FLAGS")
        fgl = QVBoxLayout(fg)
        fgl.setSpacing(4)
        self.preauth_check = QCheckBox("PreAuthType = 0  (AsREP target)")
        self.preauth_check.stateChanged.connect(self._emit)
        fgl.addWidget(self.preauth_check)
        self.tagged_check = QCheckBox("Tagged events only")
        self.tagged_check.stateChanged.connect(self._emit)
        fgl.addWidget(self.tagged_check)
        self.noted_check = QCheckBox("Noted events only")
        self.noted_check.stateChanged.connect(self._emit)
        fgl.addWidget(self.noted_check)
        layout.addWidget(fg)

        btn_row = QHBoxLayout()
        apply_btn = QPushButton("Apply")
        apply_btn.setObjectName("btnPrimary")
        apply_btn.clicked.connect(self._emit)
        reset_btn = QPushButton("Reset")
        reset_btn.setObjectName("btnDanger")
        reset_btn.clicked.connect(self.reset)
        btn_row.addWidget(apply_btn)
        btn_row.addWidget(reset_btn)
        layout.addLayout(btn_row)
        layout.addStretch()

    def _preset(self, ids):
        self.eid_input.setText(", ".join(ids))
        self.eid_list.clearSelection()
        for i in range(self.eid_list.count()):
            item = self.eid_list.item(i)
            if item.data(Qt.UserRole) in ids:
                item.setSelected(True)
        self._emit()

    def _emit(self):
        self.filter_changed.emit(self.get_filters())

    def get_filters(self):
        manual = [x.strip() for x in self.eid_input.text().split(",") if x.strip()]
        selected = [self.eid_list.item(i).data(Qt.UserRole)
                    for i in range(self.eid_list.count())
                    if self.eid_list.item(i).isSelected()]
        sev = self.sev_combo.currentText()
        enc = self.enc_combo.currentData()
        logon = self.logon_combo.currentData()
        return {
            "keyword": self.search_input.text().strip(),
            "event_ids": list(set(manual + selected)),
            "severity": "" if sev == "All" else sev,
            "logon_type": logon or "",
            "encryption": enc or "",
            "user": self._field_inputs["user"].text().strip(),
            "ip": self._field_inputs["ip"].text().strip(),
            "computer": self._field_inputs["computer"].text().strip(),
            "status": self._field_inputs["status"].text().strip(),
            "date_from": self.date_from.text().strip(),
            "date_to": self.date_to.text().strip(),
            "pre_auth_zero": self.preauth_check.isChecked(),
            "tagged_only": self.tagged_check.isChecked(),
            "noted_only": self.noted_check.isChecked(),
        }

    def set_filters(self, filters):
        if "event_ids" in filters:
            self.eid_input.setText(", ".join(filters["event_ids"]))
        for key, widget in [("user", self._field_inputs.get("user")),
                             ("ip", self._field_inputs.get("ip")),
                             ("computer", self._field_inputs.get("computer")),
                             ("status", self._field_inputs.get("status"))]:
            if key in filters and widget:
                widget.setText(filters[key])
        if "date_from" in filters:
            self.date_from.setText(filters["date_from"])
        if "date_to" in filters:
            self.date_to.setText(filters["date_to"])
        if filters.get("pre_auth_zero"):
            self.preauth_check.setChecked(True)
        if filters.get("tagged_only"):
            self.tagged_check.setChecked(True)
        if filters.get("noted_only"):
            self.noted_check.setChecked(True)
        if "severity" in filters and filters["severity"]:
            idx = self.sev_combo.findText(filters["severity"])
            if idx >= 0:
                self.sev_combo.setCurrentIndex(idx)

    def reset(self):
        self.search_input.clear()
        self.eid_input.clear()
        self.eid_list.clearSelection()
        self.sev_combo.setCurrentIndex(0)
        self.logon_combo.setCurrentIndex(0)
        self.enc_combo.setCurrentIndex(0)
        for inp in self._field_inputs.values():
            inp.clear()
        self.date_from.clear()
        self.date_to.clear()
        self.preauth_check.setChecked(False)
        self.tagged_check.setChecked(False)
        self.noted_check.setChecked(False)
        self._emit()


class StatsBar(QWidget):
    def __init__(self):
        super().__init__()
        self.setFixedHeight(62)
        self.setStyleSheet(f"background: {P['bg0']}; border-bottom: 1px solid {P['border']};")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 6, 12, 6)
        layout.setSpacing(0)
        self._vals = {}
        specs = [
            ("total", "EVENTS", P['accent']),
            ("critical", "CRITICAL", P['red']),
            ("high", "HIGH", "#ff7b72"),
            ("medium", "MEDIUM", P['yellow']),
            ("low", "LOW", P['green']),
            ("info", "INFO", P['text3']),
        ]
        for key, label, color in specs:
            w = QWidget()
            w.setMinimumWidth(86)
            vl = QVBoxLayout(w)
            vl.setContentsMargins(14, 0, 14, 0)
            vl.setSpacing(0)
            val = QLabel("0")
            val.setStyleSheet(f"color: {color}; font-size: 19px; font-weight: 700; font-family: IBM Plex Mono, monospace;")
            lbl = QLabel(label)
            lbl.setStyleSheet(f"color: {P['text3']}; font-size: 9px; letter-spacing: 1.5px;")
            vl.addWidget(val)
            vl.addWidget(lbl)
            self._vals[key] = val
            layout.addWidget(w)
            if key != "info":
                sep = QFrame()
                sep.setFrameShape(QFrame.VLine)
                sep.setStyleSheet(f"color: {P['border']}; max-width: 1px;")
                layout.addWidget(sep)
        layout.addStretch()
        self.file_lbl = QLabel("No file loaded")
        self.file_lbl.setStyleSheet(f"color: {P['text3']}; font-size: 10px; letter-spacing: 0.5px;")
        layout.addWidget(self.file_lbl)

    def update(self, total, sev_counts, fname=""):
        self._vals["total"].setText(f"{total:,}")
        for s in ["critical", "high", "medium", "low", "info"]:
            self._vals[s].setText(str(sev_counts.get(s, 0)))
        if fname:
            self.file_lbl.setText(f"  {fname}")


class EventDetailPanel(QTabWidget):
    note_saved = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.summary = QTextEdit()
        self.summary.setReadOnly(True)
        self.addTab(self.summary, "Summary")
        self.data_view = QTextEdit()
        self.data_view.setReadOnly(True)
        self.addTab(self.data_view, "Event Data")
        self.xml_view = QTextEdit()
        self.xml_view.setReadOnly(True)
        self.xml_hl = XmlHighlighter(self.xml_view.document())
        self.addTab(self.xml_view, "Raw XML")
        note_w = QWidget()
        nl = QVBoxLayout(note_w)
        nl.setContentsMargins(8, 8, 8, 8)
        lbl = QLabel("ANALYST NOTE")
        lbl.setStyleSheet(f"color: {P['text3']}; font-size: 9px; letter-spacing: 1.5px;")
        nl.addWidget(lbl)
        self.note_edit = QTextEdit()
        self.note_edit.setPlaceholderText("Add investigation notes for this event...")
        nl.addWidget(self.note_edit)
        save_btn = QPushButton("Save Note")
        save_btn.setObjectName("btnSuccess")
        save_btn.clicked.connect(lambda: self.note_saved.emit(self.note_edit.toPlainText()))
        nl.addWidget(save_btn, alignment=Qt.AlignRight)
        self.addTab(note_w, "★ Note")

    def show_event(self, event):
        if not event:
            return
        sev = event.get("Severity", "info").upper()
        sc = {"CRITICAL": "#f85149", "HIGH": "#ff7b72", "MEDIUM": "#e3b341", "LOW": "#56d364", "INFO": "#58a6ff"}
        sev_c = sc.get(sev, "#58a6ff")
        d = event.get("Data", {})
        user = d.get("SubjectUserName", d.get("TargetUserName", d.get("AccountName", "—")))
        ip = d.get("IpAddress", d.get("ClientAddress", "—"))
        lt = d.get("_LogonTypeName", "")
        enc = d.get("_EncTypeName", "")
        pa = d.get("PreAuthType", "")
        pa_c = P['red'] if pa == "0" else P['green']
        pa_warn = "  <span style='color:#f85149;font-weight:bold;'>⚠ PRE-AUTH DISABLED</span>" if pa == "0" else ""

        self.summary.setHtml(f"""<style>
            body {{ margin:0; padding:10px; background:{P['bg0']}; color:{P['text1']};
                    font-family:IBM Plex Mono,monospace; }}
            .hdr {{ color:{sev_c}; font-size:15px; font-weight:700; margin-bottom:8px; }}
            .badge {{ display:inline-block; padding:2px 10px; border-radius:3px;
                border:1px solid {sev_c}; background:{sev_c}20; color:{sev_c};
                font-size:10px; font-weight:700; letter-spacing:1px; }}
            table {{ border-collapse:collapse; width:100%; margin-top:12px; }}
            td {{ padding:5px 10px; border-bottom:1px solid {P['border']}; font-size:11px; }}
            td:first-child {{ color:{P['text3']}; width:140px; font-size:10px; letter-spacing:0.8px; text-transform:uppercase; }}
            td:last-child {{ color:{P['text0']}; }}
        </style>
        <div class="hdr">EID {event.get('EventID','?')} — {event.get('Description','Unknown')}</div>
        <span class="badge">{sev}</span>{pa_warn}
        <table>
            <tr><td>Timestamp</td><td>{event.get('Timestamp','')}</td></tr>
            <tr><td>Record ID</td><td>{event.get('RecordID','')}</td></tr>
            <tr><td>Computer</td><td>{event.get('Computer','')}</td></tr>
            <tr><td>Channel</td><td>{event.get('Channel','')}</td></tr>
            <tr><td>Provider</td><td>{event.get('Provider','')}</td></tr>
            <tr><td>User</td><td>{user}</td></tr>
            <tr><td>Source IP</td><td>{ip}</td></tr>
            {"<tr><td>Logon Type</td><td>" + lt + "</td></tr>" if lt else ""}
            {"<tr><td>Encryption</td><td>" + enc + "</td></tr>" if enc else ""}
            {"<tr><td>PreAuthType</td><td><span style='color:" + pa_c + "'>" + pa + "</span></td></tr>" if pa else ""}
        </table>""")

        rows = ""
        for k, v in d.items():
            if k.startswith("_") or not v:
                continue
            extra = ""
            if k == "PreAuthType" and v == "0":
                extra = f" <span style='color:{P['red']};font-weight:bold;'>⚠ PRE-AUTH DISABLED</span>"
            elif k == "TicketEncryptionType":
                name = TICKET_ENCRYPTION.get(v.lower(), "")
                if name:
                    extra = f" <span style='color:{P['text2']};'>({name})</span>"
                if "17" in v:
                    extra += f" <span style='color:{P['yellow']};'>⚠ WEAK</span>"
            elif k == "LogonType":
                ln = LOGON_TYPES.get(v, "")
                if ln:
                    extra = f" <span style='color:{P['text2']};'>({ln})</span>"
            rows += f"<tr><td>{k}</td><td>{v}{extra}</td></tr>"
        self.data_view.setHtml(f"""<style>
            body {{ margin:0; padding:8px; background:{P['bg0']}; font-family:IBM Plex Mono,monospace; }}
            table {{ border-collapse:collapse; width:100%; }}
            tr:hover {{ background:{P['bg2']}; }}
            td {{ padding:4px 10px; border-bottom:1px solid {P['border']}; font-size:11px; }}
            td:first-child {{ color:{P['cyan']}; width:220px; }}
            td:last-child {{ color:{P['text0']}; word-break:break-all; }}
        </style><table>{rows}</table>""")

        raw = event.get("RawXML", "")
        try:
            pretty = etree.tostring(etree.fromstring(raw.encode()), pretty_print=True).decode()
            self.xml_view.setPlainText(pretty)
        except:
            self.xml_view.setPlainText(raw)

        self.note_edit.setPlainText(event.get("Note", ""))


class FrequencyWidget(QWidget):
    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(4)
        hdr = QLabel("EVENT ID FREQUENCY")
        hdr.setStyleSheet(f"color: {P['text3']}; font-size: 9px; letter-spacing: 1.5px; font-weight: 700;")
        layout.addWidget(hdr)
        self.list = QListWidget()
        self.list.setFont(QFont("IBM Plex Mono", 10))
        layout.addWidget(self.list)

    def update_data(self, counts, total):
        self.list.clear()
        if not counts:
            return
        max_v = max(counts.values()) if counts else 1
        for eid, count in list(counts.items())[:40]:
            desc = SECURITY_EVENT_IDS.get(eid, "Unknown")
            sev = SEVERITY_MAP.get(eid, "info")
            sc = {"critical": "#f85149", "high": "#ff7b72", "medium": "#e3b341", "low": "#58a6ff", "info": "#484f58"}
            bar = int((count / max_v) * 22)
            pct = f"{count/total*100:.1f}%" if total else "0.0%"
            text = f"  {eid:>5}  {'█'*bar}{'░'*(22-bar)}  {count:>5}  {pct:>6}   {desc}"
            item = QListWidgetItem(text)
            item.setForeground(QColor(sc.get(sev, "#484f58")))
            self.list.addItem(item)


class AboutDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle(f"About {APP_NAME}")
        self.setFixedSize(480, 340)
        self.setStyleSheet(STYLE)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(32, 32, 32, 32)
        layout.setSpacing(8)
        QLabel(APP_NAME).setStyleSheet(f"color:{P['accent']};font-size:18px;font-weight:700;letter-spacing:1px;")
        name = QLabel(APP_NAME)
        name.setStyleSheet(f"color:{P['accent']};font-size:18px;font-weight:700;letter-spacing:1px;")
        layout.addWidget(name)
        ver = QLabel(f"Version {APP_VERSION}  ·  {BUILD_DATE}")
        ver.setStyleSheet(f"color:{P['text3']};font-size:11px;")
        layout.addWidget(ver)
        layout.addSpacing(10)
        sep = QFrame()
        sep.setFrameShape(QFrame.HLine)
        sep.setStyleSheet(f"background:{P['border']};")
        layout.addWidget(sep)
        layout.addSpacing(6)
        features = [
            ("EVTX forensics · multi-file support", P['accent']),
            ("14 attack preset detections (AsREP, Kerberoast, PTH…)", P['accent']),
            ("Command-line filter mode with Up/Down history", P['accent']),
            ("Event tagging · custom colors · quick presets", P['accent']),
            ("Analyst notes per event", P['accent']),
            ("Frequency analysis · severity heatmap", P['accent']),
            ("CSV / JSON export with all metadata", P['accent']),
            ("60+ Security Event ID definitions", P['accent']),
        ]
        feat = QLabel("".join(f'<span style="color:{P["accent"]}">▸</span>  <span style="color:{P["text1"]}">{f}</span><br>' for f, c in features))
        feat.setStyleSheet(f"font-size:11px;line-height:1.8;")
        feat.setTextFormat(Qt.RichText)
        layout.addWidget(feat)
        layout.addStretch()
        close = QPushButton("Close")
        close.setObjectName("btnPrimary")
        close.clicked.connect(self.close)
        layout.addWidget(close, alignment=Qt.AlignRight)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"{APP_NAME}  v{APP_VERSION}")
        self.resize(1680, 960)
        self.setMinimumSize(1100, 700)
        self.model = EventTableModel()
        self.loader = None
        self.loaded_files = []
        self._pending = []
        self._current_row = -1
        self._flush_timer = QTimer()
        self._flush_timer.setInterval(150)
        self._flush_timer.timeout.connect(self._flush)
        self._build_menu()
        self._build_toolbar()
        self._build_central()
        self._build_status()
        self._build_shortcuts()
        self.setStyleSheet(STYLE)

    def _build_menu(self):
        mb = self.menuBar()
        fm = mb.addMenu("File")
        for label, sc, slot in [
            ("Open EVTX File(s)…", "Ctrl+O", self.open_files),
            ("Close All", "Ctrl+W", self.clear_events),
        ]:
            a = QAction(label, self)
            if sc:
                a.setShortcut(sc)
            a.triggered.connect(slot)
            fm.addAction(a)
        fm.addSeparator()
        for label, slot in [("Export CSV…", self.export_csv), ("Export JSON…", self.export_json)]:
            a = QAction(label, self)
            a.triggered.connect(slot)
            fm.addAction(a)
        fm.addSeparator()
        q = QAction("Quit", self)
        q.setShortcut("Ctrl+Q")
        q.triggered.connect(self.close)
        fm.addAction(q)
        vm = mb.addMenu("View")
        tp = QAction("Toggle Filter Panel", self)
        tp.setShortcut("Ctrl+B")
        tp.triggered.connect(lambda: self.filter_scroll.setVisible(not self.filter_scroll.isVisible()))
        vm.addAction(tp)
        fc = QAction("Focus Command Bar", self)
        fc.setShortcut("Ctrl+L")
        fc.triggered.connect(lambda: self.cmd_bar.input.setFocus())
        vm.addAction(fc)
        hm = mb.addMenu("Help")
        cr = QAction("Command Reference…", self)
        cr.setShortcut("F1")
        cr.triggered.connect(self._show_help)
        hm.addAction(cr)
        ab = QAction(f"About {APP_NAME}…", self)
        ab.triggered.connect(lambda: AboutDialog(self).exec_())
        hm.addAction(ab)

    def _build_toolbar(self):
        tb = self.addToolBar("Main")
        tb.setMovable(False)
        open_btn = QPushButton("  ⊕  Open EVTX")
        open_btn.setObjectName("btnPrimary")
        open_btn.setFixedHeight(28)
        open_btn.clicked.connect(self.open_files)
        tb.addWidget(open_btn)
        tb.addSeparator()
        self.chip_widget = QWidget()
        self.chip_layout = QHBoxLayout(self.chip_widget)
        self.chip_layout.setContentsMargins(0, 0, 0, 0)
        self.chip_layout.setSpacing(4)
        tb.addWidget(self.chip_widget)
        spacer = QWidget()
        spacer.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        tb.addWidget(spacer)
        self.progress = QProgressBar()
        self.progress.setFixedWidth(180)
        self.progress.setFixedHeight(6)
        self.progress.setTextVisible(False)
        self.progress.setVisible(False)
        tb.addWidget(self.progress)
        tb.addSeparator()
        sl = QLabel("  Zoom ")
        sl.setStyleSheet(f"color:{P['text3']};font-size:10px;")
        tb.addWidget(sl)
        self.scale_slider = QSlider(Qt.Horizontal)
        self.scale_slider.setRange(80, 140)
        self.scale_slider.setValue(100)
        self.scale_slider.setFixedWidth(80)
        self.scale_slider.setFixedHeight(20)
        self.scale_slider.valueChanged.connect(self._scale)
        tb.addWidget(self.scale_slider)
        tb.addSeparator()
        hb = QPushButton("?")
        hb.setObjectName("btnGhost")
        hb.setFixedWidth(28)
        hb.clicked.connect(self._show_help)
        tb.addWidget(hb)
        cb = QPushButton("✕  Clear")
        cb.setObjectName("btnDanger")
        cb.setFixedHeight(28)
        cb.clicked.connect(self.clear_events)
        tb.addWidget(cb)

    def _build_central(self):
        central = QWidget()
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setSpacing(0)
        outer.setContentsMargins(0, 0, 0, 0)
        self.stats_bar = StatsBar()
        outer.addWidget(self.stats_bar)
        h_split = QSplitter(Qt.Horizontal)
        self.filter_scroll = QScrollArea()
        self.filter_scroll.setWidgetResizable(True)
        self.filter_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.filter_scroll.setFixedWidth(258)
        self.filter_scroll.setStyleSheet(f"QScrollArea {{ border: none; background: {P['bg2']}; border-right: 1px solid {P['border']}; }}")
        self.filter_panel = FilterPanel()
        self.filter_panel.filter_changed.connect(self._apply_filters)
        self.filter_scroll.setWidget(self.filter_panel)
        h_split.addWidget(self.filter_scroll)
        right_split = QSplitter(Qt.Vertical)
        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.setAlternatingRowColors(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setSortingEnabled(False)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._context_menu)
        self.table.selectionModel().currentRowChanged.connect(self._on_row)
        self._tag_delegate = TagDelegate(self.model, self.table)
        self.table.setItemDelegateForColumn(EventTableModel.TAG_COL, self._tag_delegate)
        for col, width in enumerate([45, 70, 150, 52, 210, 48, 148, 118, 130, 140]):
            self.table.setColumnWidth(col, width)
        self.table.verticalHeader().setDefaultSectionSize(26)
        right_split.addWidget(self.table)
        bottom = QTabWidget()
        self.detail_panel = EventDetailPanel()
        self.detail_panel.note_saved.connect(self._save_note)
        bottom.addTab(self.detail_panel, "Event Detail")
        self.freq_widget = FrequencyWidget()
        bottom.addTab(self.freq_widget, "Frequency Analysis")
        right_split.addWidget(bottom)
        right_split.setSizes([580, 300])
        h_split.addWidget(right_split)
        h_split.setSizes([258, 1422])
        outer.addWidget(h_split)
        self.cmd_bar = CommandBar()
        self.cmd_bar.command_issued.connect(self._handle_cmd)
        self.cmd_bar.help_requested.connect(self._show_help)
        outer.addWidget(self.cmd_bar)

    def _build_status(self):
        sb = QStatusBar()
        self.setStatusBar(sb)
        self.status_lbl = QLabel("Ready  —  Open an EVTX file to begin analysis")
        self.count_lbl = QLabel("")
        self.count_lbl.setStyleSheet(f"color:{P['accent']};font-weight:600;font-size:10px;")
        sb.addWidget(self.status_lbl)
        sb.addPermanentWidget(self.count_lbl)

    def _build_shortcuts(self):
        QShortcut(QKeySequence("Ctrl+F"), self, lambda: self.cmd_bar.input.setFocus())
        QShortcut(QKeySequence("Escape"), self, lambda: self.table.setFocus())
        QShortcut(QKeySequence("F1"), self, self._show_help)
        QShortcut(QKeySequence("Ctrl+E"), self, self.export_csv)
        QShortcut(QKeySequence("Ctrl+T"), self, self._tag_selected)

    def _scale(self, val):
        self.table.verticalHeader().setDefaultSectionSize(int(26 * val / 100))

    def open_files(self):
        paths, _ = QFileDialog.getOpenFileNames(
            self, "Open EVTX Files", "", "Windows Event Log (*.evtx);;All Files (*)"
        )
        for p in paths:
            self._load_file(p)

    def _load_file(self, path):
        if path in self.loaded_files:
            return
        self.loaded_files.append(path)
        fname = os.path.basename(path)
        chip = QPushButton(f"  {fname}  ✕")
        chip.setFixedHeight(22)
        chip.setStyleSheet(f"""QPushButton {{
            background:{P['bg3']}; border:1px solid {P['border2']}; border-radius:11px;
            color:{P['text2']}; font-size:10px; padding:0 8px;
        }} QPushButton:hover {{ border-color:{P['red']}; color:{P['red']}; }}""")
        chip.clicked.connect(lambda: self._remove_file(path, chip))
        self.chip_layout.addWidget(chip)
        self.progress.setVisible(True)
        self.progress.setRange(0, 0)
        if self.loader and self.loader.isRunning():
            self.loader.stop()
            self.loader.wait()
        self.loader = EvtxLoaderThread(path)
        self.loader.progress.connect(self._on_progress)
        self.loader.event_loaded.connect(self._pending.append)
        self.loader.finished.connect(self._on_done)
        self.loader.error.connect(self._on_error)
        self._flush_timer.start()
        self.loader.start()
        self.status_lbl.setText(f"Loading  {fname} …")

    def _remove_file(self, path, chip):
        if path in self.loaded_files:
            self.loaded_files.remove(path)
        chip.deleteLater()

    def _flush(self):
        if self._pending:
            batch = self._pending[:]
            self._pending.clear()
            for e in batch:
                self.model.add_event(e)
            self._refresh()

    def _on_progress(self, count, total):
        self.progress.setRange(0, total)
        self.progress.setValue(count)
        self.status_lbl.setText(f"Parsing …  {count:,} / {total:,}")

    def _on_done(self, count):
        self._flush_timer.stop()
        self._flush()
        self.progress.setVisible(False)
        fname = os.path.basename(self.loaded_files[-1]) if self.loaded_files else ""
        self.status_lbl.setText(f"Loaded  {count:,} records  ·  {len(self.loaded_files)} file(s)")
        self.stats_bar.file_lbl.setText(f"  {fname}")

    def _on_error(self, err):
        self._flush_timer.stop()
        self.progress.setVisible(False)
        QMessageBox.critical(self, "Load Error", err)

    def _refresh(self):
        total = self.model.rowCount()
        sev = self.model.get_stats()
        fname = os.path.basename(self.loaded_files[-1]) if self.loaded_files else ""
        self.stats_bar.update(total, sev, fname)
        self.count_lbl.setText(f"{total:,} events")
        self.freq_widget.update_data(self.model.get_eid_counts(), total)

    def _on_row(self, current, _):
        event = self.model.get_event(current.row())
        if event:
            self._current_row = current.row()
            self.detail_panel.show_event(event)

    def _save_note(self, note):
        if self._current_row >= 0:
            self.model.set_note(self._current_row, note)
            self.status_lbl.setText("Note saved.")

    def _context_menu(self, pos):
        idx = self.table.indexAt(pos)
        if not idx.isValid():
            return
        row = idx.row()
        event = self.model.get_event(row)
        if not event:
            return
        menu = QMenu(self)
        menu.setStyleSheet(STYLE)
        tag_act = menu.addAction("⊕  Manage Tags…")
        note_act = menu.addAction("★  Edit Note…")
        menu.addSeparator()
        menu.addAction(f"Filter EID {event.get('EventID','')}").triggered.connect(
            lambda: self.filter_panel.eid_input.setText(event.get("EventID", "")))
        d = event.get("Data", {})
        user = d.get("TargetUserName", d.get("SubjectUserName", ""))
        if user:
            menu.addAction(f"Filter User '{user}'").triggered.connect(
                lambda: self.filter_panel._field_inputs["user"].setText(user))
        ip = d.get("IpAddress", "")
        if ip and ip not in ("::1", "-"):
            menu.addAction(f"Filter IP '{ip}'").triggered.connect(
                lambda: self.filter_panel._field_inputs["ip"].setText(ip))
        menu.addSeparator()
        copy_ts = menu.addAction("Copy Timestamp")
        copy_eid = menu.addAction("Copy Event ID")
        copy_xml = menu.addAction("Copy Raw XML")
        action = menu.exec_(self.table.viewport().mapToGlobal(pos))
        cb = QApplication.clipboard()
        if action == tag_act:
            self._tag_row(row, event)
        elif action == note_act:
            text, ok = QInputDialog.getMultiLineText(self, "Edit Note", "Analyst note:", event.get("Note", ""))
            if ok:
                self.model.set_note(row, text)
        elif action == copy_ts:
            cb.setText(event.get("Timestamp", ""))
        elif action == copy_eid:
            cb.setText(event.get("EventID", ""))
        elif action == copy_xml:
            cb.setText(event.get("RawXML", ""))

    def _tag_selected(self):
        idx = self.table.currentIndex()
        if idx.isValid():
            row = idx.row()
            event = self.model.get_event(row)
            if event:
                self._tag_row(row, event)

    def _tag_row(self, row, event):
        dlg = TagDialog(event.get("Tags", []), self)
        if dlg.exec_() == QDialog.Accepted:
            self.model.set_tag(row, dlg.get_tags())

    def _handle_cmd(self, cmd_dict):
        if cmd_dict.get("_reset"):
            self.filter_panel.reset()
            return
        if "_export" in cmd_dict:
            if cmd_dict["_export"] == "csv":
                self.export_csv()
            elif cmd_dict["_export"] == "json":
                self.export_json()
            return
        clean = {k: v for k, v in cmd_dict.items() if not k.startswith("_")}
        if clean:
            current = self.filter_panel.get_filters()
            current.update(clean)
            self.filter_panel.set_filters(clean)
            self._apply_filters(current)
            if "_preset_name" in cmd_dict:
                self.status_lbl.setText(f"Preset: {cmd_dict['_preset_name']}")

    def _apply_filters(self, filters):
        self.model.apply_filters(filters)
        self._refresh()

    def _show_help(self):
        HelpDialog(self).exec_()

    def export_csv(self):
        data = self.model.get_all_data()
        if not data:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export CSV", "events.csv", "CSV (*.csv)")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["RecordID", "Timestamp", "EventID", "Description", "Severity",
                             "Computer", "Channel", "User", "IP", "Tags", "Note", "Data"])
                for e in data:
                    d = e.get("Data", {})
                    user = d.get("SubjectUserName", d.get("TargetUserName", ""))
                    ip = d.get("IpAddress", d.get("ClientAddress", ""))
                    tags = "; ".join(t[0] for t in e.get("Tags", []))
                    extra = {k: v for k, v in d.items() if not k.startswith("_")}
                    w.writerow([e.get("RecordID"), e.get("Timestamp"), e.get("EventID"),
                                e.get("Description"), e.get("Severity"), e.get("Computer"),
                                e.get("Channel"), user, ip, tags, e.get("Note", ""), json.dumps(extra)])
            self.status_lbl.setText(f"Exported {len(data):,} events → {path}")
        except Exception as ex:
            QMessageBox.critical(self, "Export Error", str(ex))

    def export_json(self):
        data = self.model.get_all_data()
        if not data:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export JSON", "events.json", "JSON (*.json)")
        if not path:
            return
        try:
            exportable = [{k: v for k, v in e.items() if k != "RawXML"} for e in data]
            with open(path, "w", encoding="utf-8") as f:
                json.dump(exportable, f, indent=2, ensure_ascii=False)
            self.status_lbl.setText(f"Exported {len(data):,} events → {path}")
        except Exception as ex:
            QMessageBox.critical(self, "Export Error", str(ex))

    def clear_events(self):
        self.model.clear()
        self.loaded_files.clear()
        for i in reversed(range(self.chip_layout.count())):
            w = self.chip_layout.itemAt(i).widget()
            if w:
                w.deleteLater()
        self._refresh()
        self.status_lbl.setText("Cleared")

    def closeEvent(self, event):
        if self.loader and self.loader.isRunning():
            self.loader.stop()
            self.loader.wait()
        event.accept()


def main():
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    app.setStyle("Fusion")
    pal = QPalette()
    pal.setColor(QPalette.Window, QColor(13, 17, 23))
    pal.setColor(QPalette.WindowText, QColor(201, 209, 217))
    pal.setColor(QPalette.Base, QColor(10, 12, 16))
    pal.setColor(QPalette.AlternateBase, QColor(22, 27, 34))
    pal.setColor(QPalette.Text, QColor(201, 209, 217))
    pal.setColor(QPalette.Button, QColor(33, 38, 45))
    pal.setColor(QPalette.ButtonText, QColor(201, 209, 217))
    pal.setColor(QPalette.Highlight, QColor(31, 111, 235))
    pal.setColor(QPalette.HighlightedText, QColor(255, 255, 255))
    pal.setColor(QPalette.ToolTipBase, QColor(22, 27, 34))
    pal.setColor(QPalette.ToolTipText, QColor(201, 209, 217))
    app.setPalette(pal)
    win = MainWindow()
    win.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
