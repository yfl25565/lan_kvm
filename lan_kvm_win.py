#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LAN KVM 的 Windows 控制端 —— 用 Windows 電腦的鍵盤滑鼠，透過區網操控跑 lan_kvm.py 被控端的 Linux 電腦。

  python lan_kvm_win.py                     搜尋區網裡的被控端，選好後連線
  python lan_kvm_win.py --connect IP1 IP2   直接連到這些電腦（斷線會自動重連）
  python lan_kvm_win.py --scan              只列出搜尋到的被控端

  Ctrl+Alt+1..9  切到第 N 台；已經在第 N 台時，再按一次切回本機
  Ctrl+Alt+0     直接回到本機
  Scroll Lock    依序輪流切換（本機 → 第1台 → 第2台 → … → 本機）
  Ctrl+Alt+`     開／關正在操控那台的即時畫面（對方要有開放；需要 FFmpeg，見 lan_screen.py）

除了即時畫面，只用 Python 標準函式庫（ctypes 呼叫 Win32），不需要安裝其他套件，也不需要系統管理員權限。
這個檔案只負責控制端；Windows 被控端是 lan_kvm_win_server.py（協定與 lan_kvm.py 開頭的說明相同）。

為什麼另寫一個檔案而不是併進 lan_kvm.py：lan_kvm.py 在最上面就需要 evdev 與 Linux 的
/dev/input，Windows 上完全不能載入；硬拆成跨平台會動到已經實測穩定的 Linux 程式碼。
"""

import argparse
import ctypes
import hashlib
import hmac
import json
import os
import queue
import signal
import socket
import struct
import sys
import threading
import time

import lan_screen

# ─────────────────────────── 協定（要和 lan_kvm.py 一致） ───────────────────────────

APP_ID = "lankvm"
TCP_PORT = 24800
UDP_PORT = 24801
DISCOVER_MAGIC = b"LANKVM_DISCOVER_V1"
EVT = struct.Struct("!HHi")          # 每個事件：type, code, value（Linux evdev 的編號）
HEARTBEAT_TYPE = 0xFFFF
HEARTBEAT_INTERVAL = 2.0
WIFI_AWAKE_INTERVAL = 0.05           # 操控中密集送心跳，讓被控端筆電的無線網卡不要省電打盹
LINK_TIMEOUT = 5.0
HOSTNAME = socket.gethostname()

# Linux evdev 的事件編號（被控端用 uinput 直接打進系統，所以要送 Linux 的編號）
EV_SYN, EV_KEY, EV_REL = 0x00, 0x01, 0x02
SYN_REPORT = 0
REL_X, REL_Y, REL_HWHEEL, REL_WHEEL = 0x00, 0x01, 0x06, 0x08
REL_WHEEL_HI_RES, REL_HWHEEL_HI_RES = 0x0B, 0x0C
BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA = 0x110, 0x111, 0x112, 0x113, 0x114
KEY_LEFTCTRL, KEY_RIGHTCTRL, KEY_LEFTALT, KEY_RIGHTALT = 29, 97, 56, 100
KEY_SCROLLLOCK = 70
KEY_GRAVE = 41                       # ` 鍵，在數字 1 的左邊
CTRL_KEYS = {KEY_LEFTCTRL, KEY_RIGHTCTRL}
ALT_KEYS = {KEY_LEFTALT, KEY_RIGHTALT}
# 數字鍵 1..9、0 與數字鍵盤 → 第幾台
NUMBER_KEYS = {2 + i: i + 1 for i in range(9)}
NUMBER_KEYS[11] = 0
NUMBER_KEYS.update({79: 1, 80: 2, 81: 3, 75: 4, 76: 5, 77: 6, 71: 7, 72: 8, 73: 9, 82: 0})


def make_mac(password, nonce_hex):
    return hmac.new(password.encode(), bytes.fromhex(nonce_hex), hashlib.sha256).hexdigest()


def send_json(sock, obj):
    sock.sendall((json.dumps(obj, ensure_ascii=False) + "\n").encode())


def read_json(f):
    line = f.readline(4096)
    if not line:
        raise ConnectionError("連線被對方關閉")
    return json.loads(line)


class _Console:
    """把紀錄交給另一條執行緒印出。

    鍵鼠掛勾的回呼也會寫紀錄；Windows 主控台在使用者用滑鼠選取文字時會暫停輸出，
    print 會卡住，掛勾回呼超過約 1 秒沒回來就會被 Windows 默默移除。所以回呼裡只能放進佇列。
    """

    def __init__(self):
        self.q = queue.SimpleQueue()
        self.thread = None

    def _loop(self):
        while True:
            kind, text = self.q.get()
            if kind == "stop":
                return
            if kind == "title":
                if sys.platform == "win32":
                    try:
                        ctypes.windll.kernel32.SetConsoleTitleW(text)
                    except OSError:
                        pass
                continue
            print(text, flush=True)

    def put(self, kind, text):
        if self.thread is None:
            self.thread = threading.Thread(target=self._loop, daemon=True)
            self.thread.start()
        self.q.put((kind, text))

    def flush(self):
        if self.thread:
            self.q.put(("stop", ""))
            self.thread.join(2)
            self.thread = None


CONSOLE = _Console()


def log_line(msg):
    CONSOLE.put("log", time.strftime("%H:%M:%S ") + msg)


# ─────────────────────────── 按鍵對照：Windows 掃描碼 → Linux 按鍵編號 ───────────────────────────
# 用掃描碼而不是虛擬鍵碼（VK）：掃描碼代表「實體上是哪一顆鍵」，不受 Windows 輸入法和鍵盤配置影響，
# 被控端再用它自己的鍵盤配置解讀，和直接把鍵盤插在 Linux 上一樣。
# 一般鍵的 PC 掃描碼（set 1）1..0x58 剛好等於 Linux 的按鍵編號；E0 開頭的延伸鍵要查表。

EXTENDED_SCAN = {
    0x1C: 96,   # 數字鍵盤 Enter
    0x1D: 97,   # 右 Ctrl
    0x35: 98,   # 數字鍵盤 /
    0x37: 99,   # Print Screen
    0x38: 100,  # 右 Alt（AltGr）
    0x46: 119,  # Ctrl+Break
    0x47: 102, 0x48: 103, 0x49: 104, 0x4B: 105, 0x4D: 106,   # Home ↑ PgUp ← →
    0x4F: 107, 0x50: 108, 0x51: 109, 0x52: 110, 0x53: 111,   # End ↓ PgDn Insert Delete
    0x5B: 125, 0x5C: 126, 0x5D: 127,                         # 左右 Windows 鍵、選單鍵
    0x5E: 116, 0x5F: 142, 0x63: 143,                         # 電源、睡眠、喚醒
    0x20: 113, 0x2E: 114, 0x30: 115,                         # 靜音、音量 -、音量 +
    0x22: 164, 0x24: 166, 0x10: 165, 0x19: 163,              # 播放/暫停、停止、上一首、下一首
    0x6A: 158, 0x69: 159, 0x32: 172, 0x65: 217, 0x66: 156,  # 瀏覽器：上一頁、下一頁、首頁、搜尋、書籤
    0x67: 173, 0x68: 128, 0x6C: 155, 0x21: 140, 0x6B: 157, 0x6D: 226,  # 重新整理、停止、郵件、計算機、電腦、媒體
}
PLAIN_SCAN_EXTRA = {
    0x70: 93, 0x73: 89, 0x79: 92, 0x7B: 94, 0x7D: 124, 0x7E: 121,  # 日文鍵盤
    0xF1: 123, 0xF2: 122,                                           # 韓文鍵盤
    0x76: 194,                                                      # F24
}
PLAIN_SCAN_EXTRA.update({0x64 + i: 183 + i for i in range(11)})     # F13..F23

# 掃描碼和其他鍵重疊、只能靠虛擬鍵碼分辨的鍵
VK_OVERRIDE = {
    0x13: 119,  # Pause（掃描碼是 0x45，和 Num Lock 一樣）
    0x90: 69,   # Num Lock
    0x2C: 99,   # Print Screen（按著 Alt 時掃描碼會變成 0x54）
    0x03: 119,  # Ctrl+Break
}

# 低階鍵盤掛勾的 flags
LLKHF_EXTENDED, LLKHF_INJECTED, LLKHF_UP = 0x01, 0x10, 0x80


def linux_keycode(vk, scan, flags):
    """回傳 Linux 按鍵編號；0 = 不轉送（例如 Windows 自己補出來的假按鍵）。"""
    if vk in VK_OVERRIDE:
        return VK_OVERRIDE[vk]
    if scan & 0x200:
        return 0      # 某些配置按 AltGr 時 Windows 會先補一個假的左 Ctrl（掃描碼 0x21D）
    scan &= 0xFF
    if flags & LLKHF_EXTENDED:
        if scan in (0x2A, 0x36):
            return 0  # Num Lock 開著時按方向鍵，Windows 會補出假的 Shift
        return EXTENDED_SCAN.get(scan, 0)
    if 1 <= scan <= 0x58:
        return scan
    return PLAIN_SCAN_EXTRA.get(scan, 0)


# ─────────────────────────── 與 Windows 系統打交道的部分 ───────────────────────────

class Win32:
    """游標與滑鼠速度設定。獨立成一個類別，測試時可以換成假的。"""

    SPI_GETMOUSE, SPI_SETMOUSE = 0x0003, 0x0004
    SPI_GETMOUSESPEED, SPI_SETMOUSESPEED = 0x0070, 0x0071

    def __init__(self):
        from ctypes import wintypes
        self.wt = wintypes
        self.user32 = ctypes.WinDLL("user32", use_last_error=True)
        u = self.user32
        u.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
        u.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
        u.GetSystemMetrics.argtypes = [ctypes.c_int]
        u.SystemParametersInfoW.argtypes = [wintypes.UINT, wintypes.UINT, ctypes.c_void_p, wintypes.UINT]
        u.SystemParametersInfoW.restype = wintypes.BOOL
        u.GetAsyncKeyState.argtypes = [ctypes.c_int]
        u.GetAsyncKeyState.restype = ctypes.c_short

    def cursor_pos(self):
        pt = self.wt.POINT()
        self.user32.GetCursorPos(ctypes.byref(pt))
        return pt.x, pt.y

    def set_cursor(self, x, y):
        self.user32.SetCursorPos(int(x), int(y))

    def screen_center(self):
        return self.user32.GetSystemMetrics(0) // 2, self.user32.GetSystemMetrics(1) // 2

    def get_mouse_params(self):
        accel = (ctypes.c_int * 3)()
        speed = ctypes.c_int()
        self.user32.SystemParametersInfoW(self.SPI_GETMOUSE, 0, accel, 0)
        self.user32.SystemParametersInfoW(self.SPI_GETMOUSESPEED, 0, ctypes.byref(speed), 0)
        return (tuple(accel), speed.value)

    def set_mouse_params(self, params):
        accel, speed = params
        arr = (ctypes.c_int * 3)(*accel)
        # 最後一個參數 0 = 不寫進登錄檔：就算程式當掉沒還原，登出再登入也會回到原本的設定
        self.user32.SystemParametersInfoW(self.SPI_SETMOUSE, 0, arr, 0)
        self.user32.SystemParametersInfoW(self.SPI_SETMOUSESPEED, 0, ctypes.c_void_p(speed), 0)

    def key_down(self, vk):
        """這個鍵（虛擬鍵碼）現在實際上有沒有按著。"""
        return self.user32.GetAsyncKeyState(vk) < 0

    def set_title(self, text):
        CONSOLE.put("title", text)

    def hide_cursor(self, x, y):
        """操控遠端時把本機游標藏起來。游標被固定在 (x, y)，在那裡放一個幾乎透明、沒有游標圖案的小視窗。"""
        # 第一次建立要等另一條執行緒準備好，而這裡是從鍵鼠掛勾的回呼呼叫的（不能卡住），
        # 所以 run_client 啟動時會先呼叫 prepare_cursor_hider()，這裡通常不必等
        self.prepare_cursor_hider()
        self._hider.show(x, y)

    def show_cursor(self):
        if getattr(self, "_hider", None):
            self._hider.hide()

    def prepare_cursor_hider(self):
        if not getattr(self, "_hider", None):
            self._hider = CursorHider()


class CursorHider:
    """讓本機游標在操控遠端時消失。

    為什麼不用 SetSystemCursor 把系統游標全換成空白：那會改到整個系統，程式當掉或被結束時游標就一直不見，
    只能登出才會回來。這裡改成在游標底下放一個自己的小視窗，游標在它上面時不畫任何圖案；
    游標在遠端模式下被固定不動，所以會一直停在這個視窗上。程式不管怎麼結束，視窗都會跟著消失，游標自然恢復。
    視窗用 WS_EX_NOACTIVATE，不會搶走焦點；幾乎全透明，萬一露出來也看不到。
    """

    SIZE = 32
    WM_SETCURSOR, WM_MOUSEACTIVATE = 0x0020, 0x0021
    WM_APP_SHOW, WM_APP_HIDE = 0x8001, 0x8002

    def __init__(self, log=log_line):
        self.log = log
        self.hwnd = None
        self.ready = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()
        self.ready.wait(3)

    def _run(self):
        from ctypes import wintypes as wt
        u = ctypes.WinDLL("user32", use_last_error=True)
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        LRESULT = ctypes.c_ssize_t
        WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)

        class WNDCLASSW(ctypes.Structure):
            _fields_ = [("style", wt.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                        ("cbWndExtra", ctypes.c_int), ("hInstance", wt.HINSTANCE), ("hIcon", wt.HANDLE),
                        ("hCursor", wt.HANDLE), ("hbrBackground", wt.HANDLE), ("lpszMenuName", wt.LPCWSTR),
                        ("lpszClassName", wt.LPCWSTR)]

        # 64 位元 Windows 上一定要宣告參數型別，否則控制代碼會被截斷
        u.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
        u.DefWindowProcW.restype = LRESULT
        u.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
        u.RegisterClassW.restype = wt.ATOM
        u.CreateWindowExW.argtypes = [wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, ctypes.c_int, ctypes.c_int,
                                      ctypes.c_int, ctypes.c_int, wt.HWND, wt.HANDLE, wt.HINSTANCE, ctypes.c_void_p]
        u.CreateWindowExW.restype = wt.HWND
        u.SetLayeredWindowAttributes.argtypes = [wt.HWND, wt.DWORD, ctypes.c_ubyte, wt.DWORD]
        u.SetWindowPos.argtypes = [wt.HWND, wt.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.UINT]
        u.ShowWindow.argtypes = [wt.HWND, ctypes.c_int]
        u.SetCursor.argtypes = [wt.HANDLE]
        u.GetMessageW.argtypes = [ctypes.POINTER(wt.MSG), wt.HWND, wt.UINT, wt.UINT]
        u.DispatchMessageW.argtypes = [ctypes.POINTER(wt.MSG)]
        u.DispatchMessageW.restype = LRESULT
        k.GetModuleHandleW.argtypes = [wt.LPCWSTR]
        k.GetModuleHandleW.restype = wt.HMODULE
        half = self.SIZE // 2

        def proc(hwnd, msg, wparam, lparam):
            if msg == self.WM_SETCURSOR:
                u.SetCursor(None)         # 游標在這個視窗上時不畫任何圖案
                return 1
            if msg == self.WM_MOUSEACTIVATE:
                return 3                  # MA_NOACTIVATE：被點到也不要變成前景
            if msg == self.WM_APP_SHOW:
                x, y = ctypes.c_short(wparam & 0xFFFF).value, ctypes.c_short(lparam & 0xFFFF).value
                # HWND_TOPMOST；SWP_NOACTIVATE | SWP_SHOWWINDOW
                u.SetWindowPos(hwnd, wt.HWND(-1), x - half, y - half, self.SIZE, self.SIZE, 0x0010 | 0x0040)
                return 0
            if msg == self.WM_APP_HIDE:
                u.ShowWindow(hwnd, 0)
                return 0
            return u.DefWindowProcW(hwnd, msg, wparam, lparam)

        self._proc = WNDPROC(proc)        # 要留著參照，不然會被回收而當掉
        cls = WNDCLASSW()
        cls.lpfnWndProc = self._proc
        cls.hInstance = k.GetModuleHandleW(None)
        cls.hCursor = None
        cls.lpszClassName = "LanKvmHideCursor"
        u.RegisterClassW(ctypes.byref(cls))
        # WS_EX_TOPMOST | WS_EX_TOOLWINDOW（不出現在工作列）| WS_EX_LAYERED | WS_EX_NOACTIVATE；WS_POPUP
        self.hwnd = u.CreateWindowExW(0x08 | 0x80 | 0x80000 | 0x08000000, cls.lpszClassName, "LAN KVM",
                                      0x80000000, 0, 0, self.SIZE, self.SIZE, None, None, cls.hInstance, None)
        if not self.hwnd:
            self.log(f"⚠️ 無法建立隱藏游標用的視窗（Windows 錯誤碼 {ctypes.get_last_error()}），本機游標會照常顯示")
            self.ready.set()
            return
        u.SetLayeredWindowAttributes(self.hwnd, 0, 1, 0x02)   # LWA_ALPHA：1/255，看不到但仍接得到滑鼠
        self.ready.set()
        msg = wt.MSG()
        while u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            u.DispatchMessageW(ctypes.byref(msg))

    def _send(self, msg, wparam=0, lparam=0):
        # 用 SendMessageTimeout 等它真的做完（之後才把游標移過去，游標才會落在這個視窗上），
        # 但最多等 0.2 秒：這是從鍵鼠掛勾的回呼呼叫的，不能卡住
        if not self.hwnd:
            return
        u = ctypes.windll.user32
        u.SendMessageTimeoutW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t,
                                          ctypes.c_uint, ctypes.c_uint, ctypes.c_void_p]
        u.SendMessageTimeoutW(self.hwnd, msg, wparam, lparam, 0x0002, 200, None)   # SMTO_ABORTIFHUNG

    def show(self, x, y):
        self._send(self.WM_APP_SHOW, x & 0xFFFF, y & 0xFFFF)

    def hide(self):
        self._send(self.WM_APP_HIDE)


def enable_dpi_awareness():
    """讓座標都是實際像素。沒設定時，放大 125%/150% 的螢幕上滑鼠位移會被換算，遠端游標速度會不對。"""
    try:
        if ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):  # Per-monitor v2
            return
    except (AttributeError, OSError):
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
        return
    except (AttributeError, OSError):
        pass
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except (AttributeError, OSError):
        pass


# ─────────────────────────── 連線 ───────────────────────────

def local_ips():
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))   # 不會真的送出封包，只是讓系統選出對外的網卡
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(HOSTNAME, None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    return sorted(ip for ip in ips if not ip.startswith("127.") and not ip.startswith("169.254."))


def discover(timeout=1.5):
    """在區網廣播，找出有開被控端的電腦。回傳 [(名稱, IP), ...]"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.settimeout(0.2)
    dests = {"255.255.255.255"}
    for ip in local_ips():
        parts = ip.split(".")
        if len(parts) == 4:
            dests.add(".".join(parts[:3] + ["255"]))   # 有多張網卡時，255.255.255.255 只會從其中一張送出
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
            # Windows 收到對方的 ICMP「埠無法連線」時 recvfrom 會丟 ConnectionResetError，略過繼續等
            continue
        try:
            info = json.loads(data)
        except ValueError:
            continue
        if info.get("app") == APP_ID:
            found[addr[0]] = info.get("name") or addr[0]
    s.close()
    return sorted(((name, ip) for ip, name in found.items()), key=lambda x: x[0].lower())


class Target:
    """一台已經配對成功的被控電腦。"""

    def __init__(self, host, password):
        self.host = host
        self.password = password      # 開即時畫面時要另外連一條線，會再用到
        sock = socket.create_connection((host, TCP_PORT), timeout=5)
        try:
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
            # 網路斷掉時 TCP 預設會重試很久才放棄。Linux 版用 TCP_USER_TIMEOUT；
            # Windows 對應的是 TCP_MAXRT（單位秒，編號 5），搭配心跳讓斷線幾秒內就被發現
            for opt, val in ((getattr(socket, "TCP_USER_TIMEOUT", None), int(LINK_TIMEOUT * 1000)),
                             (getattr(socket, "TCP_MAXRT", 5) if sys.platform == "win32" else None,
                              int(LINK_TIMEOUT))):
                if opt is not None:
                    try:
                        sock.setsockopt(socket.IPPROTO_TCP, opt, val)
                    except OSError:
                        pass
        except BaseException:
            sock.close()
            raise
        self.name = hello.get("name") or host
        self.sock = sock
        self.send_lock = threading.Lock()
        self.closed = False

    def send(self, payload):
        with self.send_lock:
            self.sock.sendall(payload)

    def close(self):
        self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


# ─────────────────────────── 控制端邏輯 ───────────────────────────

# Windows 滑鼠訊息
WM_MOUSEMOVE = 0x0200
WM_LBUTTONDOWN, WM_LBUTTONUP = 0x0201, 0x0202
WM_RBUTTONDOWN, WM_RBUTTONUP = 0x0204, 0x0205
WM_MBUTTONDOWN, WM_MBUTTONUP = 0x0207, 0x0208
WM_MOUSEWHEEL = 0x020A
WM_XBUTTONDOWN, WM_XBUTTONUP = 0x020B, 0x020C
WM_MOUSEHWHEEL = 0x020E
LLMHF_INJECTED = 0x01
WHEEL_DELTA = 120
# 滑鼠鍵 → 用來查實際狀態的虛擬鍵碼。GetAsyncKeyState 看的是實體按鍵，左右鍵對調時會相反，所以左右一起看
MOUSE_VKS = {BTN_LEFT: (0x01, 0x02), BTN_RIGHT: (0x01, 0x02), BTN_MIDDLE: (0x04,),
             BTN_SIDE: (0x05,), BTN_EXTRA: (0x06,)}
BUTTON_MSGS = {
    WM_LBUTTONDOWN: (BTN_LEFT, 1), WM_LBUTTONUP: (BTN_LEFT, 0),
    WM_RBUTTONDOWN: (BTN_RIGHT, 1), WM_RBUTTONUP: (BTN_RIGHT, 0),
    WM_MBUTTONDOWN: (BTN_MIDDLE, 1), WM_MBUTTONUP: (BTN_MIDDLE, 0),
}


class WinController:
    """把 Windows 的鍵盤滑鼠事件轉成 Linux evdev 事件送給被控端。

    on_key／on_mouse 由低階掛勾（hook）的執行緒呼叫，回傳 True 表示「擋下，不給 Windows」。
    掛勾回呼超過約 1 秒沒回來，Windows 會默默把掛勾移除，鍵鼠就再也攔不到；
    所以回呼裡絕不做網路傳送，只把資料丟進佇列，由 _sender_loop 送出。
    targets／active 的修改都要拿 self.lock，拿著 lock 時不做連線這類會等待的事。
    """

    def __init__(self, platform, log=log_line):
        self.win = platform
        self.log = log
        self.targets = []
        self.fixed_hosts = []         # 快捷鍵編號固定照這個順序，不受離線影響
        self.active = None            # None = 本機
        self.last_active = None       # 最近操控過的電腦：在本機時按畫面快捷鍵，就開這一台
        self.viewer = None            # 開著的即時畫面；一次只開一個
        self.viewer_busy = threading.Lock()
        self.pending = None           # 等按鍵都放開後才切換：數字、"next"，或 ("toggle", N)
        self.pressed = set()          # 目前按著的鍵與滑鼠鍵（Linux 編號）
        self.vk_of = {}               # Linux 編號 -> Windows 虛擬鍵碼，用來確認按鍵是不是真的還按著
        self.swallowed = set()        # 被當成快捷鍵吃掉的鍵，放開時也要吃掉
        self.wheel_acc = {REL_WHEEL: 0, REL_HWHEEL: 0}
        self.center = None
        self.saved_cursor = None
        self.saved_mouse = None
        self.outq = queue.SimpleQueue()
        self.lock = threading.RLock()
        self.running = False

    # ── 對外介面 ──
    def start(self):
        self.running = True
        threading.Thread(target=self._sender_loop, daemon=True).start()
        threading.Thread(target=self._heartbeat_loop, daemon=True).start()

    def connect(self, host, password):
        host = host.strip()
        if any(t.host == host for t in self.targets):
            raise RuntimeError(f"已經連線到 {host}")
        target = Target(host, password)
        with self.lock:
            if any(t.host == host for t in self.targets):
                target.close()
                raise RuntimeError(f"已經連線到 {target.name}")
            self.targets.append(target)
            n = self._number(target)
        threading.Thread(target=self._watch_target, args=(target,), daemon=True).start()
        hk = f"Ctrl+Alt+{n}" if n <= 9 else "Scroll Lock 輪流"
        self.log(f"🔗 已連線 {target.name}（{host}），按 {hk} 切過去")
        return target

    def shutdown(self):
        viewer = self.viewer
        if viewer:
            viewer.close()
        with self.lock:
            self._activate(None)
            self.running = False
            for t in self.targets:
                t.close()
            self.targets.clear()

    def _number(self, target):
        if target.host in self.fixed_hosts:
            return self.fixed_hosts.index(target.host) + 1
        return self.targets.index(target) + 1

    # ── 掛勾回呼 ──
    def on_key(self, vk, scan, flags):
        if flags & LLKHF_INJECTED:
            return False              # 程式模擬的按鍵（例如遠端桌面、輸入法）留在本機
        code = linux_keycode(vk, scan, flags)
        down = not (flags & LLKHF_UP)
        with self.lock:
            remote = self.active is not None
            if not code:
                return remote         # 不認得的鍵：遠端模式下也擋住，免得打到本機
            if down:
                repeat = code in self.pressed
                self.pressed.add(code)
                self.vk_of[code] = vk
            else:
                repeat = False
                self.pressed.discard(code)
            if down and not repeat and self._check_hotkey(code):
                self.swallowed.add(code)
                self._apply_pending(code)
                return True
            if code in self.swallowed:
                if not down:
                    self.swallowed.discard(code)
                    self._apply_pending(code)   # 例如 Scroll Lock：放開它就是最後一顆鍵，要在這裡切換
                return True
            if remote and not repeat:  # 不送自動重複，交給對方系統處理
                self._queue([(EV_KEY, code, 1 if down else 0)])
            self._apply_pending(code)
            return remote

    def on_mouse(self, msg, x, y, data, flags):
        if flags & LLMHF_INJECTED:
            return False
        with self.lock:
            target = self.active
            events = []
            current = None
            if msg == WM_MOUSEMOVE:
                if target is not None and self.center:
                    # 遠端模式下游標被固定在螢幕中央；掛勾收到的是「本來要移到哪裡」，差值就是這次的位移
                    dx, dy = x - self.center[0], y - self.center[1]
                    if dx:
                        events.append((EV_REL, REL_X, dx))
                    if dy:
                        events.append((EV_REL, REL_Y, dy))
            elif msg in BUTTON_MSGS or msg in (WM_XBUTTONDOWN, WM_XBUTTONUP):
                if msg in BUTTON_MSGS:
                    btn, v = BUTTON_MSGS[msg]
                else:
                    btn = BTN_SIDE if (data >> 16) & 0xFFFF == 1 else BTN_EXTRA   # XBUTTON1 = 上一頁
                    v = 1 if msg == WM_XBUTTONDOWN else 0
                (self.pressed.add if v else self.pressed.discard)(btn)
                events.append((EV_KEY, btn, v))
                current = btn
            elif msg in (WM_MOUSEWHEEL, WM_MOUSEHWHEEL):
                delta = ctypes.c_short((data >> 16) & 0xFFFF).value
                # Windows 與 Linux 的方向相同：正值 = 往上／往右。精細值和整格各送一份，和實體滑鼠一樣，
                # 被控端的虛擬滑鼠支援精細捲動就用精細值（觸控板兩指捲動才會順），否則用整格
                rel, hires = (REL_WHEEL, REL_WHEEL_HI_RES) if msg == WM_MOUSEWHEEL else (REL_HWHEEL, REL_HWHEEL_HI_RES)
                if target is not None:
                    acc = self.wheel_acc[rel] + delta
                    notches = int(acc / WHEEL_DELTA)
                    self.wheel_acc[rel] = acc - notches * WHEEL_DELTA
                    events.append((EV_REL, hires, delta))
                    if notches:
                        events.append((EV_REL, rel, notches))
            if target is not None and events:
                self._queue(events)
            self._apply_pending(current)
            return target is not None

    # ── 快捷鍵與切換 ──
    def _check_hotkey(self, code):
        if code == KEY_SCROLLLOCK:
            self.pending = "next"
            return True
        if code == KEY_GRAVE and self.pressed & CTRL_KEYS and self.pressed & ALT_KEYS:
            # 連線和開視窗要好幾秒，在掛勾回呼裡做會害掛勾被 Windows 移除
            threading.Thread(target=self.toggle_screen, daemon=True).start()
            return True
        if code in NUMBER_KEYS and self.pressed & CTRL_KEYS and self.pressed & ALT_KEYS:
            self.pending = ("toggle", NUMBER_KEYS[code])
            return True
        return False

    def toggle_screen(self):
        """開或關即時畫面。看的是正在操控的那台；在本機時看最近操控過的，只連了一台就看那台。"""
        if not self.viewer_busy.acquire(blocking=False):
            return                    # 上一次還在連線，避免連按時開出好幾個視窗
        try:
            with self.lock:
                target = self.active
                if target is None and self.last_active in self.targets:
                    target = self.last_active
                if target is None and len(self.targets) == 1:
                    target = self.targets[0]
                viewer = self.viewer
            if viewer and not viewer.closed.is_set():
                viewer.close()
                if target is None or viewer.host == target.host:
                    return            # 開著別台的畫面時，按一次就換成現在這台
            if target is None:
                self.log("⚠️ 不知道要看哪一台的畫面，請先用 Ctrl+Alt+數字 切過去一次")
                return
            self.log(f"📺 正在開啟 {target.name} 的畫面…")
            try:
                self.viewer = lan_screen.ScreenViewer(target.host, target.password, self.log).open()
            except (OSError, RuntimeError, ValueError) as ex:
                self.log(f"⚠️ 無法開啟 {target.name} 的畫面：{ex}")
                return
            if not self.running:
                self.viewer.close()   # 開到一半程式結束了
        finally:
            self.viewer_busy.release()

    def _prune_stale(self, current):
        """丟掉其實已經放開、只是放開事件沒收到的鍵。

        按 Win+L 鎖定或 Ctrl+Alt+Del 時，畫面換到安全桌面，掛勾收不到放開的事件；
        不清掉的話 pressed 永遠不會空，之後就再也切換不了。
        只在本機模式下查：遠端模式時按鍵被擋下，Windows 自己記的按鍵狀態不會更新。
        剛按下的這顆鍵 Windows 也還沒記上，所以略過。"""
        if self.active is not None:
            return
        for code in list(self.pressed):
            if code == current:
                continue
            if code in MOUSE_VKS:
                vks = MOUSE_VKS[code]
            else:
                vks = (self.vk_of.get(code),)
            if not any(vk and self.win.key_down(vk) for vk in vks):
                self.pressed.discard(code)
                self.log(f"🩹 按鍵 {code} 的放開事件沒收到，已當作放開")

    def _apply_pending(self, current=None):
        if self.pending is None:
            return
        if self.pressed:
            self._prune_stale(current)
        if self.pressed:
            return                    # 等所有按鍵放開再切，避免某一邊卡住 Ctrl/Alt
        p, self.pending = self.pending, None
        if isinstance(p, tuple):
            p = p[1]
            if self.active and self._number(self.active) == p:
                p = 0                 # 已經在第 N 台時再按一次 → 切回本機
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
            was_local = self.active is None
            self.active = target
            if target is not None:
                self.last_active = target
            self.wheel_acc = {REL_WHEEL: 0, REL_HWHEEL: 0}
            try:
                if was_local:
                    self._enter_remote()
                elif target is None:
                    self._leave_remote()
            except OSError as ex:
                self.log(f"⚠️ 調整游標時發生錯誤：{ex}")
        name = target.name if target else "本機"
        self.log(f"➡️ 現在操控：{name}")
        self.win.set_title(f"LAN KVM － 操控中：{name}")

    def _enter_remote(self):
        self.saved_cursor = self.win.cursor_pos()
        # 關掉 Windows 的滑鼠加速、速度設成 1:1，送過去的才是滑鼠原始位移；
        # 不然 Windows 加速一次、被控端 Linux 再加速一次，遠端游標會很難控制
        self.saved_mouse = self.win.get_mouse_params()
        accel, _speed = self.saved_mouse
        self.win.set_mouse_params(((accel[0], accel[1], 0), 10))
        self.center = self.win.screen_center()
        # 游標固定在中央會擋到視線，所以藏起來。要先放好隱藏用的視窗再把游標移過去，游標才會落在它上面
        hide = getattr(self.win, "hide_cursor", None)   # 測試用的假 Win32 可能沒有這個
        if hide:
            hide(*self.center)
        self.win.set_cursor(*self.center)

    def _leave_remote(self):
        if self.saved_mouse:
            self.win.set_mouse_params(self.saved_mouse)
            self.saved_mouse = None
        self.center = None
        show = getattr(self.win, "show_cursor", None)
        if show:
            show()                        # 先收掉隱藏視窗再移回原位，移過去時游標就會重新畫出來
        if self.saved_cursor:
            self.win.set_cursor(*self.saved_cursor)
            self.saved_cursor = None

    # ── 傳送 ──
    def _queue(self, events):
        payload = b"".join(EVT.pack(t, c, v) for t, c, v in events) + EVT.pack(EV_SYN, SYN_REPORT, 0)
        self.outq.put((self.active, payload))

    def _sender_loop(self):
        while self.running:
            try:
                target, payload = self.outq.get(timeout=0.5)
            except queue.Empty:
                continue
            if target is None or target.closed:
                continue
            self._send(target, payload)

    def _send(self, target, payload):
        try:
            target.send(payload)
        except OSError as ex:
            self._lost(target, f"傳送失敗（{ex}）")

    def _lost(self, target, reason):
        with self.lock:
            if target not in self.targets:
                return
            was_active = self.active is target
            if was_active:
                self._activate(None)
            self.targets.remove(target)
            target.close()
        self.log(f"🔌 {target.name}：{reason}" + ("，已切回本機" if was_active else ""))

    def _watch_target(self, target):
        """偵測對方關掉程式或斷線。心跳回應直接丟掉。"""
        import select
        while not target.closed and self.running:
            try:
                r, _, _ = select.select([target.sock], [], [], 1.0)
                if r and not target.sock.recv(64):
                    break
            except (OSError, ValueError):
                break
        if not target.closed:
            self._lost(target, "對方已中斷連線")

    def _heartbeat_loop(self):
        beat = EVT.pack(HEARTBEAT_TYPE, 0, 0)
        last_all = time.monotonic()
        while self.running:
            active = self.active
            awake = active is not None
            time.sleep(WIFI_AWAKE_INTERVAL if awake else 0.2)
            if time.monotonic() - last_all >= HEARTBEAT_INTERVAL:
                last_all = time.monotonic()
                for t in list(self.targets):
                    self._send(t, beat)
            elif awake and self.active is active:
                self._send(active, beat)


# ─────────────────────────── 低階鍵鼠掛勾 ───────────────────────────

class Hooks:
    """在自己的執行緒裝 WH_KEYBOARD_LL／WH_MOUSE_LL，並跑訊息迴圈（掛勾只在有訊息迴圈的執行緒被呼叫）。"""

    WH_KEYBOARD_LL, WH_MOUSE_LL = 13, 14
    WM_QUIT = 0x0012

    def __init__(self, ctl, log=log_line):
        self.ctl = ctl
        self.log = log
        self.thread_id = None
        self.ready = threading.Event()
        self.error = None

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()
        self.ready.wait(5)
        if self.error:
            raise RuntimeError(self.error)

    def stop(self):
        if self.thread_id:
            ctypes.windll.user32.PostThreadMessageW(self.thread_id, self.WM_QUIT, 0, 0)

    def _run(self):
        from ctypes import wintypes
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        LRESULT = ctypes.c_ssize_t
        HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)

        class KBDLLHOOKSTRUCT(ctypes.Structure):
            _fields_ = [("vkCode", wintypes.DWORD), ("scanCode", wintypes.DWORD),
                        ("flags", wintypes.DWORD), ("time", wintypes.DWORD),
                        ("dwExtraInfo", ctypes.c_size_t)]

        class MSLLHOOKSTRUCT(ctypes.Structure):
            _fields_ = [("pt", wintypes.POINT), ("mouseData", wintypes.DWORD),
                        ("flags", wintypes.DWORD), ("time", wintypes.DWORD),
                        ("dwExtraInfo", ctypes.c_size_t)]

        # 64 位元 Windows 上一定要宣告參數型別，否則指標會被截斷成 32 位元
        user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD]
        user32.SetWindowsHookExW.restype = wintypes.HHOOK
        user32.CallNextHookEx.argtypes = [wintypes.HHOOK, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
        user32.CallNextHookEx.restype = LRESULT
        user32.UnhookWindowsHookEx.argtypes = [wintypes.HHOOK]
        user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
        kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetModuleHandleW.restype = wintypes.HMODULE

        ctl = self.ctl
        failures = [0]

        def guard(fn):
            # 回呼裡的例外不能往外丟（ctypes 會吞掉並回傳 0），印出來後讓按鍵照常給 Windows
            try:
                return fn()
            except Exception as ex:   # noqa: BLE001
                failures[0] += 1
                if failures[0] <= 5:
                    self.log(f"⚠️ 處理鍵鼠事件時發生錯誤：{ex!r}")
                return False

        def kb_proc(n, wparam, lparam):
            if n == 0:
                k = KBDLLHOOKSTRUCT.from_address(lparam)
                if guard(lambda: ctl.on_key(k.vkCode, k.scanCode, k.flags)):
                    return 1
            return user32.CallNextHookEx(None, n, wparam, lparam)

        def ms_proc(n, wparam, lparam):
            if n == 0:
                m = MSLLHOOKSTRUCT.from_address(lparam)
                if guard(lambda: ctl.on_mouse(wparam, m.pt.x, m.pt.y, m.mouseData, m.flags)):
                    return 1
            return user32.CallNextHookEx(None, n, wparam, lparam)

        self._procs = (HOOKPROC(kb_proc), HOOKPROC(ms_proc))   # 要留著參照，不然會被回收而當掉
        hmod = kernel32.GetModuleHandleW(None)
        hooks = [user32.SetWindowsHookExW(self.WH_KEYBOARD_LL, self._procs[0], hmod, 0),
                 user32.SetWindowsHookExW(self.WH_MOUSE_LL, self._procs[1], hmod, 0)]
        if not all(hooks):
            self.error = f"無法攔截鍵盤滑鼠（Windows 錯誤碼 {ctypes.get_last_error()}）"
            for h in hooks:
                if h:
                    user32.UnhookWindowsHookEx(h)
            self.ready.set()
            return
        self.thread_id = kernel32.GetCurrentThreadId()
        self.ready.set()
        self.log("⌨️ 已開始攔截本機鍵盤滑鼠")
        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        for h in hooks:
            user32.UnhookWindowsHookEx(h)
        self.log("⌨️ 已停止攔截鍵盤滑鼠")


# ─────────────────────────── 執行 ───────────────────────────

def password_file():
    base = os.environ.get("APPDATA") or os.path.expanduser("~")
    return os.path.join(base, "lan_kvm", "password")


def load_password(args):
    if args.password:
        return args.password
    if os.environ.get("LANKVM_PASSWORD"):
        return os.environ["LANKVM_PASSWORD"]
    path = args.password_file or (password_file() if os.path.exists(password_file()) else None)
    if path:
        with open(os.path.expanduser(path), encoding="utf-8") as f:
            pw = f.read().strip()
        if pw:
            return pw
    import getpass
    return getpass.getpass("配對密碼（和被控端相同）：")


def choose_hosts():
    """沒有指定 IP 時：搜尋區網，讓使用者挑。"""
    print("🔍 搜尋區網裡的被控端…")
    found = discover()
    if not found:
        print("找不到被控端。請確認對方已執行 lan_kvm.py --server（或在視窗按「開始」），"
              "且兩台在同一個網路；也可以直接用 --connect IP 連線。")
        sys.exit(1)
    for i, (name, ip) in enumerate(found, 1):
        print(f"  {i}. {name}（{ip}）")
    ans = input("要連哪幾台？輸入編號，用空白分隔（直接按 Enter = 全部）：").split()
    if not ans:
        return [ip for _, ip in found]
    try:
        return [found[int(a) - 1][1] for a in ans]
    except (ValueError, IndexError):
        print("編號不正確")
        sys.exit(1)


def run_client(hosts, password):
    hosts = list(dict.fromkeys(h.strip() for h in hosts))
    enable_dpi_awareness()
    win = Win32()
    win.prepare_cursor_hider()        # 先建好，第一次切到遠端時才不必在鍵鼠掛勾裡等
    ctl = WinController(win)
    ctl.fixed_hosts = hosts
    hooks = Hooks(ctl)
    ctl.start()
    try:
        hooks.start()
    except RuntimeError as ex:
        log_line(str(ex))
        CONSOLE.flush()
        sys.exit(1)
    for i, h in enumerate(hosts, 1):
        log_line(f"Ctrl+Alt+{i} → {h}")
    log_line("同一組再按一次或 Ctrl+Alt+0 → 本機，Scroll Lock → 輪流，Ctrl+Alt+` → 開關畫面；在本機時按 Ctrl+C 結束")
    win.set_title("LAN KVM － 操控中：本機")

    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, lambda *_: stop.set())   # 直接關掉主控台視窗
    failed = set()
    next_try = 0.0
    try:
        while not stop.is_set():
            if time.monotonic() >= next_try:
                next_try = time.monotonic() + 5
                connected = {t.host for t in ctl.targets}
                for h in hosts:
                    if h in connected or stop.is_set():
                        failed.discard(h)
                        continue
                    try:
                        ctl.connect(h, password)
                        failed.discard(h)
                    except PermissionError as ex:
                        if h not in failed:
                            log_line(f"⛔ {h}：{ex}（請確認兩邊密碼相同）")
                        failed.add(h)
                    except (OSError, RuntimeError, ValueError) as ex:
                        if h not in failed:
                            log_line(f"⏳ {h} 目前連不上（{ex}），會自動重試")
                        failed.add(h)
            # 用短暫的 sleep 而不是 stop.wait(5)：Windows 上 Ctrl+C 要等 sleep 結束才會處理
            time.sleep(0.2)
    finally:
        # 一定要還原滑鼠設定與游標，再拆掉掛勾
        ctl.shutdown()
        hooks.stop()
        log_line("👋 已結束")
        CONSOLE.flush()


def main():
    ap = argparse.ArgumentParser(
        description="LAN KVM 的 Windows 控制端（被控端是 Linux 上的 lan_kvm.py）",
        epilog="範例：  python lan_kvm_win.py --connect 192.168.1.23 192.168.1.24")
    ap.add_argument("--connect", nargs="+", metavar="IP", help="要操控的電腦（斷線會自動重連）")
    ap.add_argument("--scan", action="store_true", help="只搜尋區網裡的被控端並列出")
    ap.add_argument("--password", help="配對密碼")
    ap.add_argument("--password-file", help=f"從檔案讀配對密碼（預設 {password_file()}）")
    args = ap.parse_args()
    # 輸出被導到檔案時，Windows 會用 cp950 之類的編碼，印不出表情符號就會整個程式出錯
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    if args.scan:
        found = discover()
        for name, ip in found:
            print(f"{name}\t{ip}")
        if not found:
            print("找不到被控端")
        return
    if sys.platform != "win32":
        print("這個程式是給 Windows 用的；Linux 請執行 lan_kvm.py")
        sys.exit(1)
    hosts = args.connect or choose_hosts()
    run_client(hosts, load_password(args))


if __name__ == "__main__":
    main()
