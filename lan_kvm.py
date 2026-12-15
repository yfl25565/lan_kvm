#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LAN KVM —— 透過區網（Wi-Fi）或藍牙，用快捷鍵切換去操控其他 Linux 電腦的鍵盤滑鼠。

  被控端：打開「讓別台控制我」分頁 → 設一組配對密碼 → 按「開始」
  控制端：打開「控制別台電腦」分頁 → 搜尋 → 輸入密碼 → 連線
          Ctrl+Alt+1..9  切到第 N 台；已經在第 N 台時，再按一次切回本機
          Ctrl+Alt+0     直接回到本機
          Scroll Lock    依序輪流切換（本機 → 第1台 → 第2台 → … → 本機）
          Ctrl+Alt+B     目前（或上次）操控的那台，在 Wi-Fi 與藍牙之間切換

  用藍牙前，兩台要先在系統的藍牙設定裡配對一次。

不開視窗、只當被控端：  python3 lan_kvm.py --server --password 你的密碼
  加上 --ac-only        只有插電時才開放，用電池時暫停（筆電省電用）
不開視窗、只當控制端：  python3 lan_kvm.py --connect 位址1 位址2 …（IP 或藍牙位址，斷線會自動重連）

需要 python3-evdev 與 GTK3（python3-gi）；第一次使用請先執行 setup.sh 設定權限。
支援 X11 與 Wayland（直接讀寫 Linux 輸入裝置 /dev/input 與 /dev/uinput）。
"""

import argparse
import errno
import hashlib
import hmac
import html
import json
import math
import os
import re
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

try:
    import evdev
    from evdev import ecodes as E
except ImportError:
    print("找不到 python3-evdev，請先執行：sudo apt install python3-evdev（或執行 setup.sh）")
    sys.exit(1)

# ─────────────────────────── 共用設定 ───────────────────────────

# 連線協定（Wi-Fi 與藍牙相同；改協定時要顧到新舊版互連）：
#   1. 被控端 → hello（含一次性 nonce）；控制端 → auth（用密碼對 nonce 算 HMAC）；被控端 → result
#      前三則都是一行 JSON。result 的 links 帶對方的 Wi-Fi IP 與藍牙位址，舊版沒有這個欄位。
#   2. 之後控制端連續送 EVT（8 bytes）事件。HEARTBEAT_TYPE 是心跳，被控端會原樣回傳；
#      舊版不會回傳，所以只有藍牙（兩邊必為新版）用「沒有回應」判斷斷線。
APP_ID = "lankvm"
PROTOCOL_VERSION = 1
TCP_PORT = 24800
UDP_PORT = 24801
DISCOVER_MAGIC = b"LANKVM_DISCOVER_V1"
VIRTUAL_PREFIX = "LAN-KVM"           # 被控端建立的虛擬裝置名稱開頭（控制端會略過它們）
EVT = struct.Struct("!HHi")          # 每個事件：type, code, value
HEARTBEAT_TYPE = 0xFFFF
HEARTBEAT_INTERVAL = 2.0
WIFI_AWAKE_INTERVAL = 0.05           # 正在用 Wi-Fi 操控時的心跳間隔，讓對方的無線網卡不要進入省電
SERVER_TIMEOUT = 8.0
LINK_TIMEOUT = 5.0                   # 控制端：送出的資料超過這麼久沒被對方收到，就當作斷線
BT_CHANNEL = 24                      # 藍牙 RFCOMM 固定頻道
BT_LINK_TIMEOUT = 6.0                # 控制端：藍牙超過這麼久沒有心跳回應，就當作斷線
BT_SEND_INTERVAL = 0.008             # 藍牙最快多久送一次（期間的滑鼠移動會合併）
BT_ADDR_RE = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
SOL_BLUETOOTH, BT_SECURITY, BT_SECURITY_MEDIUM = 274, 4, 2   # Linux <bluetooth/bluetooth.h>
HOSTNAME = socket.gethostname()

SETUP_HINT = (
    "沒有讀寫鍵盤滑鼠裝置的權限。\n"
    "請在這台電腦執行一次：  bash setup.sh\n"
    "然後「登出再登入」（或重開機）讓權限生效。"
)

KEYBOARD_KEYS = list(range(1, 0x100)) + list(range(E.KEY_OK, E.BTN_TRIGGER_HAPPY))
MOUSE_BUTTONS = list(range(E.BTN_MOUSE, E.BTN_TASK + 1))
KEY_SET = frozenset(KEYBOARD_KEYS + MOUSE_BUTTONS)
REL_CODES = [E.REL_X, E.REL_Y, E.REL_WHEEL, E.REL_HWHEEL]
for _name in ("REL_WHEEL_HI_RES", "REL_HWHEEL_HI_RES"):
    if hasattr(E, _name):
        REL_CODES.append(getattr(E, _name))
REL_SET = frozenset(REL_CODES)

CTRL_KEYS = {E.KEY_LEFTCTRL, E.KEY_RIGHTCTRL}
ALT_KEYS = {E.KEY_LEFTALT, E.KEY_RIGHTALT}
NUMBER_KEYS = {getattr(E, f"KEY_{i}"): i for i in range(10)}
NUMBER_KEYS.update({getattr(E, f"KEY_KP{i}"): i for i in range(10)})
FINGER_TOOLS = {E.BTN_TOOL_FINGER: 1, E.BTN_TOOL_DOUBLETAP: 2, E.BTN_TOOL_TRIPLETAP: 3,
                E.BTN_TOOL_QUADTAP: 4, E.BTN_TOOL_QUINTTAP: 5}


def is_mouse_button(code):
    return E.BTN_MOUSE <= code <= E.BTN_TASK


def make_mac(password, nonce_hex):
    return hmac.new(password.encode(), bytes.fromhex(nonce_hex), hashlib.sha256).hexdigest()


def send_json(sock, obj):
    sock.sendall((json.dumps(obj, ensure_ascii=False) + "\n").encode())


def read_json(f):
    line = f.readline(4096)
    if not line:
        raise ConnectionError("連線被對方關閉")
    return json.loads(line)


def local_ips():
    """本機在區網的 IP（不會真的送出封包）。"""
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(HOSTNAME, None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    ips = sorted(ip for ip in ips if not ip.startswith("127."))
    return ips or ["127.0.0.1"]


# ─────────────────────────── 藍牙 ───────────────────────────

def is_bt(address):
    return BT_ADDR_RE.fullmatch(address) is not None


def link_name(address):
    return "藍牙" if is_bt(address) else "Wi-Fi"


def normalize_address(address):
    address = address.strip()
    return address.upper() if is_bt(address) else address


def bluez_objects(interface):
    """向系統藍牙服務（BlueZ）查詢；沒有藍牙就回傳空清單。"""
    try:
        from gi.repository import Gio
        bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
        objects = bus.call_sync("org.bluez", "/", "org.freedesktop.DBus.ObjectManager",
                                "GetManagedObjects", None, None, Gio.DBusCallFlags.NONE,
                                3000, None).unpack()[0]
    except Exception:   # 沒裝 gi、沒有藍牙服務、逾時…都視為沒有藍牙
        return []
    return [ifaces[interface] for ifaces in objects.values() if interface in ifaces]


def bt_local_address():
    for a in bluez_objects("org.bluez.Adapter1"):
        if a.get("Powered"):
            return a["Address"].upper()
    return None


def bt_paired_computers():
    """已配對的電腦 [(名稱, 藍牙位址), ...]，略過耳機、手機等其他類型。"""
    found = []
    for d in bluez_objects("org.bluez.Device1"):
        major = (d.get("Class", 0) >> 8) & 0x1F
        if d.get("Paired") and major in (0, 1):   # 0 = 未知，1 = 電腦
            found.append((d.get("Alias") or d["Address"], d["Address"].upper()))
    return sorted(found, key=lambda x: x[0].lower())


def bt_socket():
    s = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
    try:
        # 要求配對過並加密
        s.setsockopt(SOL_BLUETOOTH, BT_SECURITY, struct.pack("BB", BT_SECURITY_MEDIUM, 0))
    except OSError:
        s.close()
        raise
    return s


def bt_listen():
    s = bt_socket()
    try:
        s.bind((socket.BDADDR_ANY, BT_CHANNEL))
        s.listen(2)
        s.settimeout(0.5)
    except OSError:
        s.close()
        raise
    return s


def bt_connect(address):
    s = bt_socket()
    try:
        s.settimeout(15)
        s.connect((address, BT_CHANNEL))
        s.settimeout(5)
    except OSError:
        s.close()
        raise
    return s


def desktop_notify(title, body, log=print):
    """在這台電腦跳桌面通知。背景模式沒有視窗，切換連線方式時只寫紀錄使用者看不到。

    用 notify-send 而不是 GTK：背景服務不必載入圖形函式庫，也不需要 DISPLAY。
    在另一條執行緒執行，通知服務沒回應時才不會卡住鍵盤滑鼠。
    """
    def work():
        try:
            # 內文可能被當成標記語言解析，而電腦名稱是對方給的，所以要跳脫；
            # transient：看過就好，不要堆在通知中心
            subprocess.run(["notify-send", "-a", "LAN KVM", "-i", "input-keyboard",
                            "-h", "int:transient:1", "--", title, html.escape(body, quote=False)],
                           check=True, timeout=5, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as ex:
            log(f"ℹ️ 無法顯示桌面通知（{type(ex).__name__}），不影響連線")
    threading.Thread(target=work, daemon=True).start()


# ─────────────────────────── 被控端 ───────────────────────────

class KvmServer:
    """接收控制端送來的鍵盤滑鼠事件，用虛擬裝置（uinput）打進這台電腦。"""

    def __init__(self, password, log=print, on_status=lambda: None):
        if not password:
            raise ValueError("請設定配對密碼")
        self.password = password
        self.log = log
        self.on_status = on_status
        self.running = False
        self.lock = threading.Lock()
        self.clients = {}          # conn -> 顯示名稱
        self.last_link = {}        # 控制端名稱 -> 上次用的連線方式，用來看出對方換了連線方式
        self.kbd = self.mouse = None
        self.tcp = self.udp = self.bt = None

    def start(self):
        try:
            self.kbd = evdev.UInput({E.EV_KEY: KEYBOARD_KEYS}, name=f"{VIRTUAL_PREFIX} keyboard")
            self.mouse = evdev.UInput({E.EV_KEY: MOUSE_BUTTONS, E.EV_REL: REL_CODES},
                                      name=f"{VIRTUAL_PREFIX} mouse")
        except (OSError, evdev.UInputError) as ex:
            self._close_devices()
            raise RuntimeError(f"{SETUP_HINT}\n\n（{ex}）") from ex
        try:
            self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.tcp.bind(("", TCP_PORT))
            self.tcp.listen(5)
            self.tcp.settimeout(0.5)
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.udp.bind(("", UDP_PORT))
            self.udp.settimeout(0.5)
        except OSError as ex:
            self.stop()
            raise RuntimeError(f"無法開啟網路埠 {TCP_PORT}/{UDP_PORT}：{ex}\n是不是已經有另一個 LAN KVM 在跑？") from ex
        try:
            self.bt = bt_listen()
            self.log(f"🔵 藍牙已開放連線（頻道 {BT_CHANNEL}，需先配對）")
        except (OSError, AttributeError) as ex:
            self.log(f"ℹ️ 藍牙無法使用，只開放 Wi-Fi 連線（{ex}）")
        self.running = True
        for listener in (self.tcp, self.bt):
            if listener:
                threading.Thread(target=self._accept_loop, args=(listener,), daemon=True).start()
        threading.Thread(target=self._discover_loop, daemon=True).start()
        self.log(f"🟢 被控端已啟動：{HOSTNAME}（{', '.join(local_ips())}），等待連線…")

    def stop(self):
        was_running = self.running
        self.running = False
        for s in (self.tcp, self.udp, self.bt):
            if s:
                try:
                    s.close()
                except OSError:
                    pass
        for conn in list(self.clients):
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        time.sleep(0.1)
        self._close_devices()
        if was_running:
            self.log("⚪ 被控端已停止")

    def _close_devices(self):
        with self.lock:
            for d in (self.kbd, self.mouse):
                if d:
                    try:
                        d.close()
                    except OSError:
                        pass
            self.kbd = self.mouse = None

    def _accept_loop(self, listener):
        while self.running:
            try:
                conn, addr = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def _discover_loop(self):
        reply = json.dumps({"app": APP_ID, "v": PROTOCOL_VERSION, "name": HOSTNAME,
                            "port": TCP_PORT}, ensure_ascii=False).encode()
        while self.running:
            try:
                data, addr = self.udp.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            if data.strip() == DISCOVER_MAGIC:
                try:
                    self.udp.sendto(reply, addr)
                except OSError:
                    pass

    def _handle(self, conn, addr):
        ip = addr[0]
        held = set()
        peer = ip
        registered = False
        try:
            if not is_bt(ip):
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(10)
            f = conn.makefile("rb")
            nonce = secrets.token_hex(16)
            send_json(conn, {"type": "hello", "app": APP_ID, "v": PROTOCOL_VERSION,
                             "name": HOSTNAME, "nonce": nonce})
            msg = read_json(f)
            mac = str(msg.get("mac", ""))
            if msg.get("type") != "auth" or not hmac.compare_digest(mac, make_mac(self.password, nonce)):
                time.sleep(1)  # 減慢猜密碼的速度
                send_json(conn, {"type": "result", "ok": False, "error": "配對密碼錯誤"})
                self.log(f"⛔ {ip} 嘗試連線，但密碼錯誤")
                return
            # 告訴控制端兩種連線方式的位址，之後才能切換
            send_json(conn, {"type": "result", "ok": True, "links": {
                "wifi": [i for i in local_ips() if not i.startswith("127.")],
                "bt": bt_local_address() if self.bt else None}})
            name = str(msg.get("name") or "?")
            peer = f"{name}（{link_name(ip)} {ip}）"
            self.clients[conn] = peer
            registered = True
            self.log(f"✅ {peer} 已連線，現在可以操控這台電腦")
            self._notify_link_change(name, link_name(ip))
            self.on_status()
            conn.settimeout(SERVER_TIMEOUT)
            self._pump(conn, f, held)
        except socket.timeout:
            self.log(f"⌛ {peer} 太久沒有回應，已中斷")
        except (OSError, ValueError, ConnectionError) as ex:
            if self.running:
                self.log(f"⚠️ {peer} 連線錯誤：{ex}")
        finally:
            self._release(held)
            self.clients.pop(conn, None)
            try:
                conn.close()
            except OSError:
                pass
            if registered:
                self.log(f"👋 {peer} 已離線")
                self.on_status()

    def _notify_link_change(self, name, link):
        """協定沒有「要換連線方式」的訊息（舊版也不會送），所以比對同一台上次用的方式。
        第一次連線和同一種方式的自動重連不通知，免得網路不穩時一直跳。"""
        with self.lock:
            old, self.last_link[name] = self.last_link.get(name), link
        if old and old != link:
            self.log(f"🔄 {name} 的連線方式從{old}改成{link}")
            desktop_notify(f"已改用{link}", f"{name} 現在用{link}操控這台電腦（原本是{old}）", self.log)

    def _pump(self, conn, f, held):
        dirty = set()
        while self.running:
            data = f.read(EVT.size)
            if not data or len(data) < EVT.size:
                return
            t, c, v = EVT.unpack(data)
            if t == HEARTBEAT_TYPE:
                conn.sendall(data)   # 回應心跳，控制端才知道這邊還在
                continue
            with self.lock:
                if not self.kbd:
                    return
                if t == E.EV_SYN:
                    for d in dirty:
                        d.syn()
                    dirty.clear()
                elif t == E.EV_KEY and c in KEY_SET and v in (0, 1):
                    dev = self.mouse if is_mouse_button(c) else self.kbd
                    dev.write(E.EV_KEY, c, v)
                    dirty.add(dev)
                    (held.add if v else held.discard)(c)
                elif t == E.EV_REL and c in REL_SET:
                    self.mouse.write(E.EV_REL, c, v)
                    dirty.add(self.mouse)

    def _release(self, held):
        """斷線時把還按著的鍵放開，避免卡鍵。"""
        with self.lock:
            if not held or not self.kbd:
                return
            try:
                for c in held:
                    (self.mouse if is_mouse_button(c) else self.kbd).write(E.EV_KEY, c, 0)
                self.kbd.syn()
                self.mouse.syn()
            except OSError:
                pass
            held.clear()


# ─────────────────────────── 控制端 ───────────────────────────

def discover(timeout=1.5):
    """在區網廣播，找出有開被控端的電腦。回傳 [(名稱, IP), ...]"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.settimeout(0.2)
    dests = {"255.255.255.255"}
    for ip in local_ips():
        parts = ip.split(".")
        if len(parts) == 4:
            dests.add(".".join(parts[:3] + ["255"]))
    for d in dests:
        try:
            s.sendto(DISCOVER_MAGIC, (d, UDP_PORT))
        except OSError:
            pass
    found = {}
    end = time.time() + timeout
    while time.time() < end:
        try:
            data, addr = s.recvfrom(2048)
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            info = json.loads(data)
        except ValueError:
            continue
        if info.get("app") == APP_ID:
            found[addr[0]] = info.get("name") or addr[0]
    s.close()
    return sorted(((name, ip) for ip, name in found.items()), key=lambda x: x[0].lower())


def merge_moves(payloads):
    """把連續的滑鼠移動加總成一次；按鍵、滾輪等其他事件原樣保留，順序不變。"""
    out = []
    dx = dy = 0

    def flush():
        nonlocal dx, dy
        if dx:
            out.append(EVT.pack(E.EV_REL, E.REL_X, dx))
        if dy:
            out.append(EVT.pack(E.EV_REL, E.REL_Y, dy))
        if dx or dy:
            out.append(EVT.pack(E.EV_SYN, E.SYN_REPORT, 0))
        dx = dy = 0

    for payload in payloads:
        events = list(EVT.iter_unpack(payload))
        if all(t == E.EV_SYN or (t == E.EV_REL and c in (E.REL_X, E.REL_Y)) for t, c, _v in events):
            for t, c, v in events:
                if t == E.EV_REL and c == E.REL_X:
                    dx += v
                elif t == E.EV_REL:
                    dy += v
        else:
            flush()
            out.append(payload)
    flush()
    return b"".join(out)


class Target:
    """一台已經配對成功的被控電腦（走 Wi-Fi 或藍牙，看 host 是哪種位址）。"""

    def __init__(self, host, password, key=None, known_links=None):
        self.host = host
        self.key = key or host        # 最初輸入的位址；換連線方式後也不變
        self.password = password      # 切換連線方式時要重新驗證
        self.bt = is_bt(host)
        sock = bt_connect(host) if self.bt else socket.create_connection((host, TCP_PORT), timeout=5)
        try:
            if not self.bt:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            f = sock.makefile("rb")
            hello = read_json(f)
            if hello.get("app") != APP_ID or "nonce" not in hello:
                raise ConnectionError("對方不是 LAN KVM 被控端")
            send_json(sock, {"type": "auth", "mac": make_mac(password, hello["nonce"]), "name": HOSTNAME})
            res = read_json(f)
            if not res.get("ok"):
                raise PermissionError(res.get("error") or "配對失敗")
            sock.settimeout(3)
            if not self.bt:
                # 網路斷掉時 TCP 預設會重試十幾分鐘；搭配定時心跳，讓系統在幾秒內就回報斷線
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, int(LINK_TIMEOUT * 1000))
        except BaseException:
            sock.close()
            raise
        self.name = hello.get("name") or host
        self.links = self._merge_links(res.get("links") or {}, known_links or {})
        self.sock = sock
        self.send_lock = threading.Lock()
        self.closed = False
        if self.bt:
            self.queue = []
            self.queued = threading.Condition()
            threading.Thread(target=self._bt_sender, daemon=True).start()

    def _merge_links(self, reported, known):
        """這台電腦的 Wi-Fi IP（可能多個）與藍牙位址，確定能用的排前面。"""
        wifi = ([] if self.bt else [self.host]) + known.get("wifi", []) + (reported.get("wifi") or [])
        return {"wifi": list(dict.fromkeys(wifi)),
                "bt": self.host if self.bt else reported.get("bt") or known.get("bt")}

    def send(self, payload):
        if self.bt:
            with self.queued:
                self.queue.append(payload)
                self.queued.notify()
            return
        with self.send_lock:
            self.sock.sendall(payload)

    def _bt_sender(self):
        """藍牙頻寬小：累積一小段時間再送，避免高回報率滑鼠塞車造成延遲。"""
        while True:
            with self.queued:
                while not self.queue and not self.closed:
                    self.queued.wait()
                if self.closed:
                    return
                payloads, self.queue = self.queue, []
            try:
                data = merge_moves(payloads)
                if data:
                    self.sock.sendall(data)
            except OSError:
                try:
                    self.sock.shutdown(socket.SHUT_RDWR)   # 讓 _watch_target 發現並處理斷線
                except OSError:
                    pass
                return
            time.sleep(BT_SEND_INTERVAL)

    def close(self):
        self.closed = True
        if self.bt:
            with self.queued:
                self.queued.notify()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


class TouchpadState:
    def __init__(self, dev):
        def res(code):
            try:
                return dev.absinfo(code).resolution or 0
            except (OSError, KeyError):
                return 0
        self.res_x = res(E.ABS_X) or 12   # 單位 / 毫米
        self.res_y = res(E.ABS_Y) or 12
        self.reset()

    def reset(self):
        self.last_x = self.last_y = None
        self.acc_x = self.acc_y = 0
        self.frac_x = self.frac_y = 0.0
        self.scroll_acc = 0.0
        self.fingers = 0
        self.max_fingers = 0
        self.touch_start = 0.0
        self.moved_mm = 0.0
        self.discard_frame = False
        self.click_map = {}


class DeviceState:
    def __init__(self, dev, kind):
        self.dev = dev
        self.kind = kind
        self.pressed = set()
        self.buf = []
        self.tp = TouchpadState(dev) if kind == "touchpad" else None


def classify(dev):
    caps = dev.capabilities(absinfo=False)
    keys = set(caps.get(E.EV_KEY, []))
    rel = set(caps.get(E.EV_REL, []))
    abs_ = set(caps.get(E.EV_ABS, []))
    if E.KEY_A in keys and E.KEY_SPACE in keys:
        return "keyboard"
    if E.REL_X in rel and E.REL_Y in rel and E.BTN_LEFT in keys:
        return "mouse"
    try:
        props = dev.input_props()
    except OSError:
        props = []
    if (E.ABS_X in abs_ and E.BTN_TOUCH in keys and E.BTN_TOOL_FINGER in keys
            and E.INPUT_PROP_DIRECT not in props):
        return "touchpad"
    return None


class Controller:
    """讀本機的鍵盤滑鼠；切到遠端時獨佔（grab）它們，並把事件送過去。

    執行緒：_input_loop 讀裝置並送事件、_heartbeat_loop 送心跳、每台電腦一條 _watch_target
    偵測斷線；連線與切換方式在呼叫者的背景執行緒。targets／active／devices 的修改都要拿 self.lock，
    而且拿著 lock 時不能做連線這類會等待的事，否則本機鍵鼠會卡住。
    """

    TOUCHPAD_PX_PER_MM = 12.0
    SCROLL_MM_PER_STEP = 2.5

    def __init__(self, log=print, on_change=lambda: None):
        self.log = log
        self.on_change = on_change
        self.targets = []
        self.fixed_hosts = []         # 有設定時，快捷鍵編號固定照這個順序，不受離線影響
        self.links = {}               # key -> 已知的 Wi-Fi／藍牙位址
        self.chosen = {}              # key -> 目前選用的位址（斷線重連時沿用）
        self.last_key = None          # 上次操控的電腦
        self.switching = set()        # 正在換連線方式的 key
        self.active = None            # None = 本機
        self.pending = None           # 等按鍵都放開後才切換：數字、"next"、"link"，
                                      # 或 ("toggle", N) = 快捷鍵的 Ctrl+Alt+N
        self.swallowed = set()
        self.devices = {}             # path -> DeviceState
        self.ignored = {}             # path -> 裝置節點識別；看過而且用不到的裝置（見 _scan）
        self.grabbed = False
        self.running = False
        self.lock = threading.RLock()

    # ── 對外介面 ──
    def ensure_input(self):
        if self.running:
            return
        found = self._scan()
        if not found:
            raise RuntimeError(SETUP_HINT if not self._any_readable() else "找不到鍵盤或滑鼠裝置")
        self.devices.update(found)
        self.log("⌨️ 偵測到輸入裝置：" + "、".join(f"{s.dev.name}（{s.kind}）" for s in found.values()))
        self.running = True
        threading.Thread(target=self._input_loop, daemon=True).start()
        threading.Thread(target=self._heartbeat_loop, daemon=True).start()

    def connect(self, host, password, key=None):
        self.ensure_input()
        host = normalize_address(host)
        key = key or host
        for t in list(self.targets):
            if t.key == key or host in t.links["wifi"] or host == t.links["bt"]:
                raise RuntimeError(f"已經連線到 {t.name}（{link_name(t.host)} {t.host}）")
        target = Target(host, password, key, self.links.get(key))
        with self.lock:
            if any(t.key == key for t in self.targets):
                target.close()
                raise RuntimeError(f"已經連線到 {target.name}")
            self.targets.append(target)
            self._remember(target)
            n = self._number(target)
        threading.Thread(target=self._watch_target, args=(target,), daemon=True).start()
        hk = f"Ctrl+Alt+{n}" if n <= 9 else "Scroll Lock 輪流"
        self.log(f"🔗 已用{link_name(host)}連線 {target.name}（{host}），按 {hk} 切過去")
        self.on_change()
        return target

    def _remember(self, target):
        self.links[target.key] = target.links
        self.chosen[target.key] = target.host

    def switch_link(self, target):
        """Wi-Fi ⇄ 藍牙。先連好新的才關掉舊的；連不上就維持原本的連線。"""
        with self.lock:
            if target.key in self.switching:
                return
            self.switching.add(target.key)
        try:
            other = "Wi-Fi" if target.bt else "藍牙"
            hosts = self._other_hosts(target.links, target.host)
            if not hosts:
                raise RuntimeError(f"不知道 {target.name} 的{other}位址。\n"
                                   f"請確認對方的{other}有開，並更新成新版 LAN KVM，再重新連線一次。")
            self.log(f"🔄 {target.name}：正在改用{other}…")
            new, error = None, None
            for host in hosts:
                try:
                    new = Target(host, target.password, target.key, target.links)
                    break
                except (OSError, ValueError) as ex:
                    self.log(f"⚠️ {target.name}：{other} {host} 連不上（{ex}）")
                    error = ex
            if new is None:
                hint = "\n請確認兩台已經配對，而且藍牙都開著。" if not target.bt else ""
                raise RuntimeError(f"{target.name} 無法改用{other}，維持原本的連線（{error}）{hint}")
            with self.lock:
                if not self.running:
                    new.close()
                    return
                if target in self.targets:
                    self.targets[self.targets.index(target)] = new
                    if self.active is target:
                        self.active = new
                        for st in self.devices.values():
                            st.buf.clear()
                elif any(t.key == new.key for t in self.targets):
                    new.close()       # 切換途中舊連線斷了，而且已經自動重連
                    return
                else:
                    self.targets.append(new)
                self._remember(new)
                target.close()        # 對方會自動放開舊連線還按著的鍵
            threading.Thread(target=self._watch_target, args=(new,), daemon=True).start()
            self.log(f"✅ {new.name}：已改用{other}（{new.host}）")
            desktop_notify(f"已改用{other}", f"和 {new.name} 的連線已換成{other}", self.log)
            self.on_change()
        finally:
            with self.lock:
                self.switching.discard(target.key)

    @staticmethod
    def _other_hosts(links, host):
        if is_bt(host):
            return list(links["wifi"])
        return [links["bt"]] if links["bt"] else []

    def _toggle_link(self):
        """快捷鍵：切換目前操控（或上次操控）那台的連線方式。"""
        key = self.active.key if self.active else self.last_key
        target = next((t for t in self.targets if t.key == key), None)
        if target:
            def work():
                try:
                    self.switch_link(target)
                except RuntimeError as ex:
                    self.log(f"⚠️ {ex}")
                    # 只有快捷鍵在這裡通知；視窗的按鈕失敗時已經會跳錯誤視窗
                    desktop_notify("無法切換連線方式", str(ex), self.log)
            threading.Thread(target=work, daemon=True).start()
            return
        hosts = self._other_hosts(self.links[key], self.chosen[key]) if key in self.fixed_hosts else []
        if hosts:
            self.chosen[key] = hosts[0]
            self.log(f"🔄 {key} 目前離線，之後改用{link_name(hosts[0])}（{hosts[0]}）重連")
            desktop_notify(f"之後改用{link_name(hosts[0])}", f"{key} 目前離線，會改用{link_name(hosts[0])}重連", self.log)
        else:
            self.log("⚠️ 那台電腦目前沒有連線，無法切換連線方式")
            desktop_notify("無法切換連線方式", "那台電腦目前沒有連線", self.log)

    def disconnect(self, target):
        self._lost(target, "已中斷連線", quiet=False)

    def request_switch(self, index_or_next):
        """GUI 或快捷鍵呼叫：0=本機，1..N=第 N 台，'next'=輪流。"""
        with self.lock:
            self.pending = index_or_next

    def _number(self, target):
        """這台電腦的快捷鍵編號（從 1 開始）。"""
        if target.key in self.fixed_hosts:
            return self.fixed_hosts.index(target.key) + 1
        return self.targets.index(target) + 1

    def shutdown(self):
        self.running = False
        with self.lock:
            self._set_grab(False)
            self.active = None
            for t in self.targets:
                t.close()
            self.targets.clear()
            for st in self.devices.values():
                try:
                    st.dev.close()
                except OSError:
                    pass
            self.devices.clear()

    # ── 裝置 ──
    @staticmethod
    def _any_readable():
        return bool(evdev.list_devices())

    def _scan(self):
        """找出還沒在用的鍵盤滑鼠。_input_loop 每 2 秒呼叫一次，期間滑鼠事件送不出去，所以一定要快：
        關閉一個輸入裝置就要好幾毫秒（核心要等所有讀取者結束），每次都把電源鍵、HDMI 音效這些
        用不到的裝置開了又關，加起來約 0.1 秒，操控時就會固定每 2 秒卡一下。所以看過就記住，不再打開。"""
        found, seen = {}, {}
        for path in evdev.list_devices():
            if path in self.devices:
                continue
            try:
                st = os.stat(path)
                # 同一個路徑可能拔掉後換成別的裝置，權限也可能晚一點才設好；這兩種情況 ctime 都會變，要重看
                node = (st.st_ino, st.st_ctime_ns)
                if self.ignored.get(path) == node:
                    seen[path] = node
                    continue
                dev = evdev.InputDevice(path)
            except OSError:
                continue
            kind = None if dev.name.startswith(VIRTUAL_PREFIX) else classify(dev)
            if kind:
                found[path] = DeviceState(dev, kind)
            else:
                dev.close()
                seen[path] = node
        self.ignored = seen           # 已經拔掉的裝置順便忘掉
        return found

    def _remove_device(self, st):
        self.devices.pop(st.dev.path, None)
        try:
            st.dev.close()
        except OSError:
            pass

    def _set_grab(self, on):
        """獨佔／放開本機鍵盤滑鼠，回傳是否成功。

        鍵鼠已被別的程式佔住（例如同時開了兩個 LAN KVM）時不能照樣切換，
        否則本機和遠端會同時收到輸入；這時全部放開並回傳 False。
        """
        if on and self.grabbed:
            return True               # 同一個程式重複獨佔也會得到 EBUSY，遠端之間切換時不能再做一次
        busy = []
        for st in self.devices.values():
            try:
                st.dev.grab() if on else st.dev.ungrab()
            except OSError as ex:
                # 其他錯誤多半是裝置剛被拔掉，_input_loop 會移除它，不必擋住切換
                if on and ex.errno == errno.EBUSY:
                    busy.append(st.dev.name)
        if busy:
            self._set_grab(False)
            self.log("⚠️ 無法獨佔鍵盤滑鼠（" + "、".join(busy) + "），這次不切換。"
                     "可能同時開了兩個 LAN KVM，請只留一個")
            return False
        self.grabbed = on
        return True

    # ── 主迴圈 ──
    def _input_loop(self):
        last_scan = time.monotonic()
        while self.running:
            if time.monotonic() - last_scan > 2.0:
                last_scan = time.monotonic()
                new = self._scan()
                if new:
                    with self.lock:
                        self.devices.update(new)
                        if self.grabbed:
                            for st in new.values():
                                try:
                                    st.dev.grab()
                                except OSError as ex:
                                    self.log(f"⚠️ 無法獨佔新裝置 {st.dev.name}（{ex}），它的輸入也會留在本機")
                    self.log("⌨️ 新裝置：" + "、".join(s.dev.name for s in new.values()))
            fds = {st.dev.fd: st for st in list(self.devices.values())}
            try:
                ready, _, _ = select.select(list(fds), [], [], 0.3)
            except (OSError, ValueError):
                ready = []
            with self.lock:
                for fd in ready:
                    st = fds[fd]
                    try:
                        events = list(st.dev.read())
                    except BlockingIOError:
                        continue
                    except OSError:
                        self._remove_device(st)
                        continue
                    for ev in events:
                        if ev.type == E.EV_SYN and ev.code == E.SYN_DROPPED:
                            self._resync(st)
                            break   # 這批剩下的事件比剛查到的狀態舊，不能再用
                        self._handle(st, ev.type, ev.code, ev.value)
                self._apply_pending()

    def _resync(self, st):
        """系統來不及讀而漏掉事件（SYN_DROPPED）時，重新查詢真正按著的鍵，避免卡鍵。"""
        try:
            held = set(st.dev.active_keys())
        except OSError:
            self._remove_device(st)
            return
        stuck = st.pressed - held
        if stuck:
            self.log(f"🩹 {st.dev.name}：漏掉 {len(stuck)} 個放開按鍵的事件，已補上")
        for c in sorted(stuck):
            self._handle(st, E.EV_KEY, c, 0)
        for c in sorted((held & KEY_SET) - st.pressed):
            self._handle(st, E.EV_KEY, c, 1)
        if st.tp:
            tp = st.tp
            tp.last_x = tp.last_y = None
            tp.acc_x = tp.acc_y = 0
            tp.fingers = max((n for c, n in FINGER_TOOLS.items() if c in held), default=0)
        self._handle(st, E.EV_SYN, E.SYN_REPORT, 0)

    def _handle(self, st, t, c, v):
        if t == E.EV_KEY:
            if c in KEY_SET:
                if v == 1:
                    st.pressed.add(c)
                elif v == 0:
                    st.pressed.discard(c)
            if v == 1 and self._check_hotkey(c):
                self.swallowed.add(c)
                return
            if c in self.swallowed:
                if v == 0:
                    self.swallowed.discard(c)
                return
        if st.kind == "touchpad":
            self._touchpad(st, t, c, v)
        else:
            self._forward(st, t, c, v)

    def _check_hotkey(self, c):
        if c == E.KEY_SCROLLLOCK:
            self.pending = "next"
            return True
        if c in NUMBER_KEYS or (c == E.KEY_B and self.last_key):
            held = set().union(*(s.pressed for s in self.devices.values()))
            if held & CTRL_KEYS and held & ALT_KEYS:
                self.pending = ("toggle", NUMBER_KEYS[c]) if c in NUMBER_KEYS else "link"
                return True
        return False

    def _apply_pending(self):
        if self.pending is None:
            return
        if any(st.pressed for st in self.devices.values()):
            return  # 等所有按鍵放開再切，避免某一邊卡住 Ctrl/Alt
        p, self.pending = self.pending, None
        if p == "link":
            self._toggle_link()
            return
        if isinstance(p, tuple):
            # 只有快捷鍵會「再按一次切回」；視窗的「切換過去」按鈕不會，免得按兩下又跳回來
            p = p[1]
            if self.active and self._number(self.active) == p:
                p = 0
        if p == "next":
            order = [None] + sorted(self.targets, key=self._number)
            target = order[(order.index(self.active) + 1) % len(order)]
        elif p == 0:
            target = None
        else:
            target = next((t for t in self.targets if self._number(t) == p), None)
            if target is None:
                if p <= len(self.fixed_hosts):
                    self.log(f"⚠️ 第 {p} 台（{self.fixed_hosts[p - 1]}）目前沒有連線")
                else:
                    self.log(f"⚠️ 沒有第 {p} 台電腦（目前連線 {len(self.targets)} 台）")
                return
        self._activate(target)

    def _activate(self, target):
        with self.lock:
            if target is self.active:
                return
            if not self._set_grab(target is not None):
                return                # 只有從本機切出去時會失敗，所以仍然停在本機
            self.active = target
            if target:
                self.last_key = target.key
            for st in self.devices.values():
                st.buf.clear()
                if st.tp:
                    st.tp.reset()
        self.log(f"➡️ 現在操控：{target.name if target else '本機'}")
        self.on_change()

    # ── 傳送 ──
    def _forward(self, st, t, c, v):
        if self.active is None:
            return
        if t == E.EV_KEY:
            if c not in KEY_SET or v == 2:   # 不送自動重複，交給對方系統處理
                return
        elif t == E.EV_REL:
            if c not in REL_SET:
                return
        elif t == E.EV_SYN:
            if c == E.SYN_REPORT and st.buf:
                payload = b"".join(st.buf) + EVT.pack(E.EV_SYN, E.SYN_REPORT, 0)
                st.buf.clear()
                self._send(self.active, payload)
            return
        else:
            return
        st.buf.append(EVT.pack(t, c, v))

    def _send(self, target, payload):
        try:
            target.send(payload)
        except OSError as ex:
            self._lost(target, f"傳送失敗（{ex}）")

    def _lost(self, target, reason, quiet=False):
        with self.lock:
            if target not in self.targets:
                return
            if self.active is target:
                self._activate(None)
            self.targets.remove(target)
            target.close()
        self.log(f"🔌 {target.name}：{reason}" + ("，已切回本機" if not quiet else ""))
        self.on_change()

    def _watch_target(self, target):
        """偵測對方關掉程式或斷線。"""
        last_seen = time.monotonic()
        reason = "對方已中斷連線"
        while not target.closed and self.running:
            try:
                r, _, _ = select.select([target.sock], [], [], 1.0)
                if r:
                    if not target.sock.recv(64):
                        break
                    last_seen = time.monotonic()
            except (OSError, ValueError):
                break
            if target.bt and time.monotonic() - last_seen > BT_LINK_TIMEOUT:
                reason = "藍牙沒有回應"
                break
        if not target.closed:
            self._lost(target, reason)

    def _heartbeat_loop(self):
        beat = EVT.pack(HEARTBEAT_TYPE, 0, 0)
        last_all = time.monotonic()
        while self.running:
            active = self.active
            # 筆電的無線網卡閒置約 0.1 秒就會省電打盹，之後第一筆輸入最多晚 0.1 秒才到，
            # 滑鼠一停一動就會一頓一頓。所以操控期間用密集的心跳讓它醒著；
            # 藍牙頻寬小、沒有這個問題，維持原本的間隔。
            awake = active is not None and not active.bt
            time.sleep(WIFI_AWAKE_INTERVAL if awake else 0.2)
            if time.monotonic() - last_all >= HEARTBEAT_INTERVAL:
                last_all = time.monotonic()
                for t in list(self.targets):
                    self._send(t, beat)
            elif awake and self.active is active:
                self._send(active, beat)

    # ── 觸控板：轉成相對移動、兩指捲動、點一下 = 左鍵 ──
    def _touchpad(self, st, t, c, v):
        tp = st.tp
        if t == E.EV_KEY:
            if c == E.BTN_TOUCH:
                if v:
                    tp.touch_start = time.monotonic()
                    tp.moved_mm = 0.0
                    tp.max_fingers = max(1, tp.fingers)
                    tp.last_x = tp.last_y = None
                else:
                    tapped = time.monotonic() - tp.touch_start < 0.2 and tp.moved_mm < 1.5
                    if tapped and not st.pressed & {E.BTN_LEFT, E.BTN_RIGHT, E.BTN_MIDDLE}:
                        btn = {1: E.BTN_LEFT, 2: E.BTN_RIGHT}.get(tp.max_fingers, E.BTN_MIDDLE)
                        for val in (1, 0):
                            self._forward(st, E.EV_KEY, btn, val)
                            self._forward(st, E.EV_SYN, E.SYN_REPORT, 0)
                    tp.last_x = tp.last_y = None
            elif c in FINGER_TOOLS:
                if v:
                    tp.fingers = FINGER_TOOLS[c]
                    tp.max_fingers = max(tp.max_fingers, tp.fingers)
                    tp.last_x = tp.last_y = None
                    tp.discard_frame = True
                elif tp.fingers == FINGER_TOOLS[c]:
                    tp.fingers = 0   # 手指都離開了，別讓下一次輕點沿用舊的指數
            elif c in (E.BTN_LEFT, E.BTN_RIGHT, E.BTN_MIDDLE):
                code = c
                if v == 1:
                    if c == E.BTN_LEFT and tp.fingers == 2:
                        code = E.BTN_RIGHT        # 兩指按下 = 右鍵
                    elif c == E.BTN_LEFT and tp.fingers >= 3:
                        code = E.BTN_MIDDLE
                    tp.click_map[c] = code
                elif v == 0:
                    code = tp.click_map.pop(c, c)
                self._forward(st, E.EV_KEY, code, v)
            return
        if t == E.EV_ABS:
            if c == E.ABS_X:
                if tp.last_x is not None:
                    tp.acc_x += v - tp.last_x
                tp.last_x = v
            elif c == E.ABS_Y:
                if tp.last_y is not None:
                    tp.acc_y += v - tp.last_y
                tp.last_y = v
            return
        if t == E.EV_SYN and c == E.SYN_REPORT:
            dx_mm, dy_mm = tp.acc_x / tp.res_x, tp.acc_y / tp.res_y
            tp.acc_x = tp.acc_y = 0
            if tp.discard_frame:
                tp.discard_frame = False
                dx_mm = dy_mm = 0.0
            tp.moved_mm += math.hypot(dx_mm, dy_mm)
            if tp.fingers >= 2:
                tp.scroll_acc += dy_mm
                step = self.SCROLL_MM_PER_STEP
                while abs(tp.scroll_acc) >= step:
                    direction = 1 if tp.scroll_acc > 0 else -1   # 自然捲動方向
                    self._forward(st, E.EV_REL, E.REL_WHEEL, direction)
                    tp.scroll_acc -= direction * step
            elif tp.fingers == 1:
                tp.frac_x += dx_mm * self.TOUCHPAD_PX_PER_MM
                tp.frac_y += dy_mm * self.TOUCHPAD_PX_PER_MM
                ix, iy = int(tp.frac_x), int(tp.frac_y)
                tp.frac_x -= ix
                tp.frac_y -= iy
                if ix:
                    self._forward(st, E.EV_REL, E.REL_X, ix)
                if iy:
                    self._forward(st, E.EV_REL, E.REL_Y, iy)
            self._forward(st, E.EV_SYN, E.SYN_REPORT, 0)


# ─────────────────────────── 圖形介面（GTK3） ───────────────────────────

def run_gui():
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import GLib, Gtk, Pango

    def ui(fn, *args):
        GLib.idle_add(lambda: (fn(*args), False)[1])

    def bg(fn, *args):
        threading.Thread(target=fn, args=args, daemon=True).start()

    class App(Gtk.Window):
        def __init__(self):
            super().__init__(title="LAN KVM 區網鍵鼠切換器")
            self.set_default_size(660, 720)
            self.set_border_width(10)
            self.server = None
            self.controller = Controller(log=self.log, on_change=lambda: ui(self.refresh))

            root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            self.add(root)
            nb = Gtk.Notebook()
            nb.append_page(self._client_tab(), Gtk.Label(label="🎮 控制別台電腦"))
            nb.append_page(self._server_tab(), Gtk.Label(label="🖥️ 讓別台控制我"))
            root.pack_start(nb, True, True, 0)

            root.pack_start(Gtk.Label(label="紀錄", xalign=0), False, False, 0)
            self.logbuf = Gtk.TextBuffer()
            tv = Gtk.TextView(buffer=self.logbuf, editable=False, cursor_visible=False,
                              wrap_mode=Gtk.WrapMode.WORD_CHAR)
            tv.override_font(Pango.FontDescription("monospace 9"))
            self.logview = tv
            sw = Gtk.ScrolledWindow()
            sw.set_min_content_height(140)
            sw.add(tv)
            root.pack_start(sw, False, True, 0)

            self.connect("destroy", self.on_quit)
            self.refresh()

        # ── 控制端分頁 ──
        def _client_tab(self):
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, border_width=8)

            box.pack_start(self._heading("① 找到電腦（Wi-Fi 或藍牙）"), False, False, 0)
            row = Gtk.Box(spacing=6)
            self.scan_btn = Gtk.Button(label="🔍 搜尋")
            self.scan_btn.connect("clicked", self.on_scan)
            row.pack_start(self.scan_btn, False, False, 0)
            row.pack_start(Gtk.Label(label="（對方要先按「開始」；藍牙要先在系統設定配對）", xalign=0), False, False, 0)
            box.pack_start(row, False, False, 0)

            self.found_store = Gtk.ListStore(str, str, str)
            self.found_view = self._table(self.found_store, ["方式", "電腦名稱", "位址"])
            self.found_view.get_selection().connect("changed", self.on_found_selected)
            self.found_view.connect("row-activated", lambda *a: self.on_connect(None))
            box.pack_start(self._scroll(self.found_view, 110), False, True, 0)

            grid = Gtk.Grid(column_spacing=6, row_spacing=6)
            grid.attach(Gtk.Label(label="位址", xalign=1), 0, 0, 1, 1)
            self.ip_entry = Gtk.Entry(placeholder_text="IP 或藍牙位址，例如 192.168.1.23", hexpand=True)
            grid.attach(self.ip_entry, 1, 0, 1, 1)
            grid.attach(Gtk.Label(label="配對密碼", xalign=1), 0, 1, 1, 1)
            self.cpw_entry = Gtk.Entry(visibility=False, hexpand=True)
            self.cpw_entry.connect("activate", self.on_connect)
            grid.attach(self.cpw_entry, 1, 1, 1, 1)
            self.connect_btn = Gtk.Button(label="🔗 連線")
            self.connect_btn.connect("clicked", self.on_connect)
            grid.attach(self.connect_btn, 2, 0, 1, 2)
            box.pack_start(grid, False, False, 0)

            box.pack_start(self._heading("② 已連線的電腦"), False, False, 0)
            self.status_label = Gtk.Label(xalign=0)
            box.pack_start(self.status_label, False, False, 0)
            self.conn_store = Gtk.ListStore(str, str, str, str)
            self.conn_view = self._table(self.conn_store, ["快捷鍵", "電腦名稱", "方式", "位址"])
            self.conn_view.connect("row-activated", lambda *a: self.on_switch(None))
            box.pack_start(self._scroll(self.conn_view, 110), True, True, 0)

            row = Gtk.Box(spacing=6)
            for label, cb in (("➡️ 切換過去", self.on_switch), ("🏠 回到本機", self.on_local),
                              ("🔄 Wi-Fi ⇄ 藍牙", self.on_link),
                              ("❌ 中斷連線", self.on_disconnect)):
                b = Gtk.Button(label=label)
                b.connect("clicked", cb)
                row.pack_start(b, False, False, 0)
            box.pack_start(row, False, False, 0)

            tips = Gtk.Label(xalign=0, wrap=True)
            tips.set_markup(
                "<b>快捷鍵</b>（在哪台都能按）：\n"
                "  <tt>Ctrl+Alt+1…9</tt>  切到第 N 台，再按一次切回本機　　<tt>Ctrl+Alt+0</tt>  直接回本機\n"
                "  <tt>Scroll Lock</tt>  依序輪流切換　　<tt>Ctrl+Alt+B</tt>  這台改用 Wi-Fi／藍牙\n"
                "<small>切過去後，這台的鍵盤滑鼠會「只」控制對方；斷線會自動切回本機。</small>")
            box.pack_start(tips, False, False, 0)
            return box

        # ── 被控端分頁 ──
        def _server_tab(self):
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, border_width=8)
            info = Gtk.Label(xalign=0, selectable=True)
            info.set_markup(f"這台電腦：<b>{GLib.markup_escape_text(HOSTNAME)}</b>\n"
                            f"IP：<b>{', '.join(local_ips())}</b>")
            box.pack_start(info, False, False, 0)

            row = Gtk.Box(spacing=6)
            row.pack_start(Gtk.Label(label="配對密碼"), False, False, 0)
            self.spw_entry = Gtk.Entry(visibility=False, hexpand=True)
            self.spw_entry.connect("activate", self.on_server_toggle)
            row.pack_start(self.spw_entry, True, True, 0)
            show = Gtk.CheckButton(label="顯示")
            show.connect("toggled", lambda b: self.spw_entry.set_visibility(b.get_active()))
            row.pack_start(show, False, False, 0)
            box.pack_start(row, False, False, 0)

            self.server_btn = Gtk.Button(label="▶️ 開始讓別台控制")
            self.server_btn.connect("clicked", self.on_server_toggle)
            box.pack_start(self.server_btn, False, False, 0)
            self.server_status = Gtk.Label(xalign=0, wrap=True)
            box.pack_start(self.server_status, False, False, 0)

            note = Gtk.Label(xalign=0, wrap=True)
            note.set_markup(
                "<small>控制端輸入相同的配對密碼才能連進來。密碼不會在網路上明文傳送，"
                "但走 Wi-Fi 時按鍵內容沒有加密，請只在信任的網路使用。\n"
                "Wi-Fi 和藍牙會同時開放；用藍牙前，兩台要先在系統的藍牙設定裡配對。\n"
                f"Wi-Fi 使用 TCP {TCP_PORT} 與 UDP {UDP_PORT}（防火牆需放行，setup.sh 會處理 ufw）。</small>")
            box.pack_start(note, False, False, 0)
            return box

        # ── 小工具 ──
        @staticmethod
        def _heading(text):
            lbl = Gtk.Label(xalign=0)
            lbl.set_markup(f"<b>{GLib.markup_escape_text(text)}</b>")
            return lbl

        @staticmethod
        def _table(store, cols):
            view = Gtk.TreeView(model=store)
            for i, title in enumerate(cols):
                view.append_column(Gtk.TreeViewColumn(title, Gtk.CellRendererText(), text=i))
            return view

        @staticmethod
        def _scroll(child, h):
            sw = Gtk.ScrolledWindow()
            sw.set_min_content_height(h)
            sw.set_shadow_type(Gtk.ShadowType.IN)
            sw.add(child)
            return sw

        def log(self, msg):
            line = time.strftime("%H:%M:%S ") + msg + "\n"
            print(line, end="", flush=True)
            ui(self._append_log, line)

        def _append_log(self, line):
            self.logbuf.insert(self.logbuf.get_end_iter(), line)
            self.logview.scroll_to_mark(self.logbuf.get_insert(), 0, False, 0, 0)

        def error(self, title, msg):
            def show():
                d = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.ERROR,
                                      buttons=Gtk.ButtonsType.OK, text=title)
                d.format_secondary_text(msg)
                d.run()
                d.destroy()
            ui(show)

        def refresh(self):
            c = self.controller
            self.conn_store.clear()
            for i, t in enumerate(list(c.targets), 1):
                self.conn_store.append([f"Ctrl+Alt+{i}" if i <= 9 else "—", t.name,
                                        link_name(t.host), t.host])
            active = c.active
            if active is None:
                self.status_label.set_markup("目前操控：<b>🏠 本機</b>")
            else:
                name = GLib.markup_escape_text(active.name)
                n = c.targets.index(active) + 1 if active in c.targets else 0
                hotkey = f"Ctrl+Alt+{n}" if 1 <= n <= 9 else "Ctrl+Alt+0"
                self.status_label.set_markup(
                    f"目前操控：<span foreground='#d9480f'><b>🎮 {name}</b></span>"
                    f"　（按 <tt>{hotkey}</tt> 回本機）")
            if self.server and self.server.running:
                peers = list(self.server.clients.values())
                self.server_status.set_markup(
                    "<span foreground='#2b8a3e'><b>🟢 等待控制中</b></span>"
                    + (f"\n正在控制這台：{GLib.markup_escape_text('、'.join(peers))}" if peers else ""))
                self.server_btn.set_label("⏹️ 停止")
                self.spw_entry.set_sensitive(False)
            else:
                self.server_status.set_markup("⚪ 尚未開始")
                self.server_btn.set_label("▶️ 開始讓別台控制")
                self.spw_entry.set_sensitive(True)

        def _selected_target(self):
            model, it = self.conn_view.get_selection().get_selected()
            if it is None:
                return None, None
            idx = model.get_path(it).get_indices()[0]
            targets = self.controller.targets
            return (idx + 1, targets[idx]) if idx < len(targets) else (None, None)

        # ── 事件 ──
        def on_scan(self, _btn):
            self.scan_btn.set_sensitive(False)
            self.scan_btn.set_label("搜尋中…")

            def work():
                res = [("Wi-Fi", name, ip) for name, ip in discover()]
                res += [("藍牙", name, addr) for name, addr in bt_paired_computers()]
                def done():
                    self.found_store.clear()
                    for row in res:
                        self.found_store.append(list(row))
                    self.scan_btn.set_sensitive(True)
                    self.scan_btn.set_label("🔍 搜尋")
                    self.log(f"🔍 找到 {len(res)} 台電腦" if res else
                             "🔍 沒找到，確認對方已按「開始」，或直接輸入 IP")
                ui(done)
            bg(work)

        def on_found_selected(self, sel):
            model, it = sel.get_selected()
            if it is not None:
                self.ip_entry.set_text(model[it][2])
                self.cpw_entry.grab_focus()

        def on_connect(self, _w):
            host = normalize_address(self.ip_entry.get_text())
            pw = self.cpw_entry.get_text()
            if not host or not pw:
                self.error("資料不完整", "請輸入對方的位址和配對密碼")
                return
            self.connect_btn.set_sensitive(False)

            def work():
                try:
                    self.controller.connect(host, pw)
                    ui(self.cpw_entry.set_text, "")
                except PermissionError as ex:
                    self.error("配對失敗", str(ex))
                except RuntimeError as ex:
                    self.error("無法連線", str(ex))
                except OSError as ex:
                    hint = "\n請確認兩台已經配對、藍牙都開著，而且對方已按「開始」。" if is_bt(host) else ""
                    self.error("無法連線", f"用{link_name(host)}連不到 {host}\n{ex}{hint}")
                finally:
                    ui(self.connect_btn.set_sensitive, True)
            bg(work)

        def on_switch(self, _w):
            idx, _t = self._selected_target()
            if idx is None:
                self.error("請先選一台", "在「已連線的電腦」清單中點選一台")
                return
            self.controller.request_switch(idx)

        def on_local(self, _w):
            self.controller.request_switch(0)

        def on_link(self, _w):
            _idx, t = self._selected_target()
            if t is None:
                self.error("請先選一台", "在「已連線的電腦」清單中點選一台")
                return

            def work():
                try:
                    self.controller.switch_link(t)
                except RuntimeError as ex:
                    self.error("無法切換連線方式", str(ex))
            bg(work)

        def on_disconnect(self, _w):
            _idx, t = self._selected_target()
            if t:
                bg(self.controller.disconnect, t)

        def on_server_toggle(self, _w):
            if self.server and self.server.running:
                self.server.stop()
                self.server = None
            else:
                pw = self.spw_entry.get_text()
                if not pw:
                    self.error("請設定配對密碼", "控制端需要輸入同一組密碼才能連進來")
                    return
                srv = KvmServer(pw, log=self.log, on_status=lambda: ui(self.refresh))
                try:
                    srv.start()
                except RuntimeError as ex:
                    self.error("無法啟動被控端", str(ex))
                    return
                self.server = srv
            self.refresh()

        def on_quit(self, *_):
            self.controller.shutdown()
            if self.server:
                self.server.stop()
            Gtk.main_quit()

    app = App()
    app.show_all()
    GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGINT, lambda: (app.on_quit(), False)[1])
    Gtk.main()


# ─────────────────────────── 背景模式 ───────────────────────────

PASSWORD_FILE = os.path.expanduser("~/.config/lan_kvm/password")


def log_line(msg):
    print(time.strftime("%H:%M:%S ") + msg, flush=True)


POWER_SUPPLY_DIR = "/sys/class/power_supply"
POWER_CHECK_INTERVAL = 2.0


def on_ac_power(base=POWER_SUPPLY_DIR):
    """現在是不是插電。讀核心提供的狀態，和 TLP 用的是同一個來源，不需要 root，也不依賴 TLP。"""
    online = {"Mains": [], "USB": []}
    try:
        names = os.listdir(base)
    except OSError:
        names = []
    for name in names:
        try:
            with open(os.path.join(base, name, "type")) as f:
                kind = f.read().strip()
            if kind in online:
                with open(os.path.join(base, name, "online")) as f:
                    online[kind].append(f.read().strip() != "0")
        except OSError:
            continue                  # 讀取時裝置剛好消失
    # 有 Mains 就只看它：它代表整台電腦有沒有外接電源，USB-C 充電也算在內。
    # 沒有 Mains 的機型才看各個 USB 埠；兩種都沒有（桌機）就當作一直插著電。
    states = online["Mains"] or online["USB"]
    return any(states) if states else True


def run_headless_server(password, ac_only=False):
    """ac_only：用電池時整個停掉（網路埠、藍牙、虛擬鍵鼠都關），插電再開。
    在程式裡判斷而不是用 udev 或 TLP 的掛勾啟停服務，就不需要 sudo 改系統設定。"""
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    srv = KvmServer(password, log=log_line)
    paused = False
    while not stop.is_set():
        allowed = not ac_only or on_ac_power()
        if allowed != (not paused):
            # 等一下再確認一次，插頭接觸不良或換插座時才不會一直開開關關
            if stop.wait(POWER_CHECK_INTERVAL) or on_ac_power() != allowed:
                continue
            paused = not allowed
            if paused:
                log_line("🔋 改用電池，LAN KVM 暫停（插電後自動恢復）")
                srv.stop()            # 控制端會發現斷線，自動切回它的本機
                desktop_notify("LAN KVM 已暫停", "目前使用電池，插電後會自動恢復", log_line)
            else:
                log_line("🔌 已插電，LAN KVM 恢復")
                desktop_notify("LAN KVM 已恢復", "已插電，可以再次操控這台電腦", log_line)
        if not paused and not srv.running:
            try:
                srv.start()
                log_line("背景被控端執行中（Ctrl+C 結束）")
            except RuntimeError as ex:
                # 開機時網路或 uinput 可能還沒好，等一下再試
                log_line(f"啟動失敗，5 秒後重試：{ex}")
                stop.wait(5)
                continue
        stop.wait(POWER_CHECK_INTERVAL)
    srv.stop()


def run_headless_client(hosts, password):
    """背景控制端：自動連線到指定的電腦，斷線會自動重連。
    快捷鍵順序固定：Ctrl+Alt+1 = 第一個 IP，Ctrl+Alt+2 = 第二個 IP…"""
    hosts = list(dict.fromkeys(normalize_address(h) for h in hosts))
    ctl = Controller(log=log_line)
    ctl.fixed_hosts = hosts
    try:
        ctl.ensure_input()
    except RuntimeError as ex:
        log_line(str(ex))
        sys.exit(1)
    for i, h in enumerate(hosts, 1):
        log_line(f"Ctrl+Alt+{i} → {h}")
    log_line("同一組再按一次或 Ctrl+Alt+0 → 本機，Scroll Lock → 輪流，Ctrl+Alt+B → 切換 Wi-Fi／藍牙")

    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    failed = set()
    while not stop.is_set():
        connected = {t.key for t in ctl.targets}
        for h in hosts:
            if h in connected or stop.is_set():
                failed.discard(h)
                continue
            try:
                ctl.connect(ctl.chosen.get(h, h), password, key=h)
                failed.discard(h)
            except PermissionError as ex:
                if h not in failed:
                    log_line(f"⛔ {h}：{ex}（請確認兩邊密碼相同）")
                failed.add(h)
            except (OSError, RuntimeError) as ex:
                if h not in failed:
                    log_line(f"⏳ {h} 目前連不上（{ex}），會自動重試")
                failed.add(h)
        stop.wait(5)
    ctl.shutdown()


def load_password(args, prompt):
    if args.password:
        return args.password
    if os.environ.get("LANKVM_PASSWORD"):
        return os.environ["LANKVM_PASSWORD"]
    path = args.password_file or (PASSWORD_FILE if os.path.exists(PASSWORD_FILE) else None)
    if path:
        with open(os.path.expanduser(path), encoding="utf-8") as f:
            pw = f.read().strip()
        if pw:
            return pw
    if sys.stdin.isatty():
        import getpass
        return getpass.getpass(prompt)
    print(f"沒有配對密碼：請用 --password，或寫在 {PASSWORD_FILE}")
    sys.exit(1)


# ─────────────────────────── 進入點 ───────────────────────────

def main():
    ap = argparse.ArgumentParser(
        description="LAN KVM 區網鍵鼠切換器（不加參數 = 開圖形介面）",
        epilog="背景範例：  lan_kvm.py --server     或     lan_kvm.py --connect 192.168.1.23")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--server", action="store_true", help="背景被控端（不開視窗）")
    mode.add_argument("--connect", nargs="+", metavar="位址",
                      help="背景控制端：自動連線到這些電腦（IP 或藍牙位址，不開視窗，斷線會自動重連）")
    ap.add_argument("--ac-only", action="store_true",
                    help="搭配 --server：只有插電時才開放，用電池時暫停")
    ap.add_argument("--password", help="配對密碼")
    ap.add_argument("--password-file", help=f"從檔案讀配對密碼（預設 {PASSWORD_FILE}）")
    args = ap.parse_args()
    if args.ac_only and not args.server:
        ap.error("--ac-only 只能搭配 --server 使用")
    if args.server:
        run_headless_server(load_password(args, "設定配對密碼："), args.ac_only)
    elif args.connect:
        run_headless_client(args.connect, load_password(args, "配對密碼："))
    else:
        run_gui()


if __name__ == "__main__":
    main()
