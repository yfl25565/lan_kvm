#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LAN KVM 的 Windows 被控端 —— 讓別台電腦（lan_kvm.py 或 lan_kvm_win.py 控制端）操控這台 Windows。

  pythonw lan_kvm_win_server.py       背景執行；第一次會跳出視窗問配對密碼
  python  lan_kvm_win_server.py --set-password   重新設定配對密碼（之後要重新啟動被控端）
  加上 --allow-screen                 開放控制端看這台的即時畫面（預設關閉，見 lan_screen.py）

登入後自動啟動與防火牆：用系統管理員身分執行 install_win_server.ps1。

只用 Python 標準函式庫，協定與 lan_kvm.py 開頭的說明相同，所以控制端不需要更新。
需要同一個資料夾裡的 lan_kvm_win.py（共用協定常數與按鍵對照表）。

限制：以一般權限執行，所以 Windows 不讓它操控登入／鎖定畫面、UAC 確認視窗，
以及用系統管理員身分執行的程式視窗。
"""

import argparse
import ctypes
import hmac
import json
import os
import secrets
import signal
import socket
import sys
import threading
import time

import lan_kvm_win as common
from lan_kvm_win import (
    APP_ID, BTN_EXTRA, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, BTN_SIDE, DISCOVER_MAGIC, EV_KEY, EV_REL, EV_SYN,
    EVT, HEARTBEAT_TYPE, HOSTNAME, REL_HWHEEL, REL_HWHEEL_HI_RES, REL_WHEEL, REL_WHEEL_HI_RES, REL_X, REL_Y,
    TCP_PORT, UDP_PORT, WHEEL_DELTA, local_ips, log_line, make_mac, password_file, read_json, send_json)

PROTOCOL_VERSION = 1
SERVER_TIMEOUT = 8.0
REPEAT_LINK_TIMEOUT = 2.5            # 超過這麼久沒收到任何資料（心跳是 2 秒一次）就停止自動重複
MAX_FRAME = 64

# ─────────────────────────── Linux 按鍵編號 → Windows ───────────────────────────

KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE = 0x01, 0x02, 0x08

# 用掃描碼送，前景程式看到的就和實體鍵盤一樣（遊戲也認得）。表直接從控制端的對照表反過來，兩邊才會一致。
SCAN_OF = {i: (i, False) for i in range(1, 0x59)}
SCAN_OF.update({code: (scan, False) for scan, code in common.PLAIN_SCAN_EXTRA.items()})
SCAN_OF.update({code: (scan, True) for scan, code in common.EXTENDED_SCAN.items()})
# 掃描碼和別的鍵重疊的，改用虛擬鍵碼：Linux 編號 -> (虛擬鍵碼, 掃描碼, 延伸鍵)
VK_OF = {69: (0x90, 0x45, True), 119: (0x13, 0x45, False), 99: (0x2C, 0x37, True)}

# 按住時不自動重複的鍵：Ctrl、Shift、Alt、Windows 鍵、各種 Lock、Pause、Print Screen
NO_REPEAT = {29, 97, 42, 54, 56, 100, 125, 126, 58, 69, 70, 119, 99}

BTN_FORWARD, BTN_BACK = 0x115, 0x116
XBUTTON1, XBUTTON2 = 1, 2            # 上一頁、下一頁
MOUSEEVENTF_MOVE, MOUSEEVENTF_WHEEL, MOUSEEVENTF_HWHEEL = 0x0001, 0x0800, 0x1000
# 滑鼠鍵 -> (按下旗標, 放開旗標, mouseData)
BUTTONS = {
    BTN_LEFT: (0x0002, 0x0004, 0), BTN_RIGHT: (0x0008, 0x0010, 0), BTN_MIDDLE: (0x0020, 0x0040, 0),
    BTN_SIDE: (0x0080, 0x0100, XBUTTON1), BTN_BACK: (0x0080, 0x0100, XBUTTON1),
    BTN_EXTRA: (0x0080, 0x0100, XBUTTON2), BTN_FORWARD: (0x0080, 0x0100, XBUTTON2),
}


def is_supported_key(code):
    return code in BUTTONS or code in VK_OF or code in SCAN_OF


def frame_to_actions(events):
    """把一個 SYN 之間的事件轉成要注入的動作：("key", code, v)、("move", dx, dy)、("wheel"/"hwheel", delta)。

    控制端的滾輪會同時送「精細值」和「整格」兩份，兩份都用會捲兩倍；有精細值就只用精細值，
    Linux 控制端的觸控板只送整格，這時才用整格換算。"""
    actions = []
    dx = dy = 0
    wheel = {}
    for t, c, v in events:
        if t == EV_KEY:
            actions.append(("key", c, v))
        elif c == REL_X:
            dx += v
        elif c == REL_Y:
            dy += v
        else:
            wheel[c] = wheel.get(c, 0) + v
    if dx or dy:
        actions.insert(0, ("move", dx, dy))   # 先移動再按，點擊才會落在正確的位置
    for kind, hires, whole in (("wheel", REL_WHEEL_HI_RES, REL_WHEEL), ("hwheel", REL_HWHEEL_HI_RES, REL_HWHEEL)):
        delta = wheel[hires] if hires in wheel else wheel.get(whole, 0) * WHEEL_DELTA
        if delta:
            actions.append((kind, delta))
    return actions


class SendInputBackend:
    """用 Win32 的 SendInput 注入鍵盤滑鼠。獨立成一個類別，測試時可以換成假的。"""

    def __init__(self):
        from ctypes import wintypes

        class MOUSEINPUT(ctypes.Structure):
            _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG), ("mouseData", wintypes.DWORD),
                        ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t)]

        class KEYBDINPUT(ctypes.Structure):
            _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD), ("dwFlags", wintypes.DWORD),
                        ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t)]

        class _U(ctypes.Union):
            _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]

        class INPUT(ctypes.Structure):
            _fields_ = [("type", wintypes.DWORD), ("u", _U)]

        self.INPUT, self.MOUSEINPUT, self.KEYBDINPUT = INPUT, MOUSEINPUT, KEYBDINPUT
        self.user32 = ctypes.WinDLL("user32", use_last_error=True)
        self.user32.SendInput.argtypes = [wintypes.UINT, ctypes.c_void_p, ctypes.c_int]
        self.user32.SendInput.restype = wintypes.UINT
        self.user32.SystemParametersInfoW.argtypes = [wintypes.UINT, wintypes.UINT, ctypes.c_void_p, wintypes.UINT]

    def _mouse(self, flags, dx=0, dy=0, data=0):
        i = self.INPUT(type=0)
        i.u.mi = self.MOUSEINPUT(dx, dy, data & 0xFFFFFFFF, flags, 0, 0)
        return i

    def _to_input(self, action):
        kind = action[0]
        if kind == "move":
            # 相對位移會套用這台自己的指標速度與加速設定，手感和滑鼠直接插在這台一樣
            return self._mouse(MOUSEEVENTF_MOVE, action[1], action[2])
        if kind == "wheel":
            return self._mouse(MOUSEEVENTF_WHEEL, data=action[1])
        if kind == "hwheel":
            return self._mouse(MOUSEEVENTF_HWHEEL, data=action[1])
        _, code, v = action
        if code in BUTTONS:
            down, up, data = BUTTONS[code]
            return self._mouse(down if v else up, data=data)
        if code in VK_OF:
            vk, scan, ext = VK_OF[code]
            flags = 0
        else:
            vk, (scan, ext) = 0, SCAN_OF[code]
            flags = KEYEVENTF_SCANCODE
        flags |= (KEYEVENTF_EXTENDEDKEY if ext else 0) | (0 if v else KEYEVENTF_KEYUP)
        i = self.INPUT(type=1)
        i.u.ki = self.KEYBDINPUT(vk, scan, flags, 0, 0)
        return i

    def send(self, actions):
        """回傳是否全部送成功。鎖定畫面或 UAC 視窗出現時 Windows 會拒絕。"""
        arr = (self.INPUT * len(actions))(*[self._to_input(a) for a in actions])
        return self.user32.SendInput(len(actions), arr, ctypes.sizeof(self.INPUT)) == len(actions)

    def repeat_timing(self):
        """這台控制台裡設定的鍵盤重複延遲與速度，換算成秒。"""
        delay, speed = ctypes.c_int(1), ctypes.c_int(31)
        self.user32.SystemParametersInfoW(0x0016, 0, ctypes.byref(delay), 0)   # SPI_GETKEYBOARDDELAY：0..3
        self.user32.SystemParametersInfoW(0x000A, 0, ctypes.byref(speed), 0)   # SPI_GETKEYBOARDSPEED：0..31
        return 0.25 * (delay.value + 1), 1.0 / (2.5 + speed.value * 27.5 / 31)

    def mouse_present(self):
        return bool(self.user32.GetSystemMetrics(19))


class Injector:
    """把動作送進系統，並補上兩件 Linux 核心會自動做、Windows 不會做的事：

    1. 自動重複：控制端不送重複事件（交給被控端系統處理），但 SendInput 注入的鍵按住時
       Windows 不會自己重複，所以要在這裡做，不然按住 Backspace 只會刪一個字。
    2. 送不出去的「放開」要記下來補送：按著 Ctrl/Alt 時跳出 UAC 或鎖定畫面，放開事件會被拒絕，
       回到桌面後那顆鍵就會一直卡著。
    """

    def __init__(self, backend, log=log_line):
        self.backend = backend
        self.log = log
        self.cond = threading.Condition(threading.RLock())
        self.repeat_code = None
        self.repeat_at = 0.0
        self.repeat_interval = 0.03
        self.last_data = 0.0
        self.unreleased = set()
        self.blocked = False
        self.running = True
        threading.Thread(target=self._repeat_loop, daemon=True).start()

    def alive(self):
        """收到控制端任何資料時呼叫。"""
        self.last_data = time.monotonic()

    def inject(self, actions):
        if not actions:
            return
        with self.cond:
            for a in actions:
                if a[0] != "key" or a[1] in BUTTONS:
                    continue
                _, code, v = a
                if v and code not in NO_REPEAT:
                    delay, self.repeat_interval = self.backend.repeat_timing()
                    self.repeat_code, self.repeat_at = code, time.monotonic() + delay
                    self.cond.notify()
                elif code == self.repeat_code:
                    self.repeat_code = None
            self._send(actions)

    def _send(self, actions):
        pressed_now = {a[1] for a in actions if a[0] == "key" and a[2]}
        self.unreleased -= pressed_now
        fix = [("key", c, 0) for c in sorted(self.unreleased)]
        if self.backend.send(fix + actions):
            self.unreleased.clear()
            if self.blocked:
                self.blocked = False
                self.log("🔓 又可以操控了")
            return
        self.unreleased |= {a[1] for a in actions if a[0] == "key" and not a[2]}
        if not self.blocked:              # 只在狀態改變時寫紀錄，不然滑鼠一動就寫滿
            self.blocked = True
            self.log("🔒 Windows 拒絕輸入（可能是鎖定畫面或 UAC 確認視窗），要在這台電腦前操作")

    def _repeat_loop(self):
        with self.cond:
            while self.running:
                if self.repeat_code is None:
                    self.cond.wait()
                    continue
                now = time.monotonic()
                if now < self.repeat_at:
                    self.cond.wait(self.repeat_at - now)
                    continue
                if now - self.last_data > REPEAT_LINK_TIMEOUT:
                    self.repeat_code = None   # 網路可能斷了；不能讓 Backspace 之類的鍵一直重複到逾時
                    continue
                self._send([("key", self.repeat_code, 1)])
                self.repeat_at = now + self.repeat_interval

    def close(self):
        with self.cond:
            self.running = False
            self.repeat_code = None
            self.cond.notify()


# ─────────────────────────── 被控端 ───────────────────────────

class WinServer:
    """接收控制端送來的鍵盤滑鼠事件，注入這台 Windows。流程和 lan_kvm.py 的 KvmServer 相同。"""

    def __init__(self, password, backend, log=log_line, bind="", tcp_port=TCP_PORT, udp_port=UDP_PORT,
                 screen=None):
        if not password:
            raise ValueError("請設定配對密碼")
        self.screen = screen              # lan_screen.ScreenServer；None = 不開放畫面
        self.password = password
        self.backend = backend
        self.log = log
        self.bind, self.tcp_port, self.udp_port = bind, tcp_port, udp_port
        self.running = False
        self.clients = {}
        self.clients_lock = threading.Lock()
        self.injector = None
        self.tcp = self.udp = None

    def start(self):
        try:
            self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for s in (self.tcp, self.udp):
                # Windows 的 SO_REUSEADDR 會讓兩個程式同時佔用同一個埠；要用獨佔，重複啟動時才會被發現
                if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            self.tcp.bind((self.bind, self.tcp_port))
            self.tcp.listen(5)
            self.tcp.settimeout(0.5)
            self.udp.bind((self.bind, self.udp_port))
            self.udp.settimeout(0.5)
        except OSError as ex:
            self._close_sockets()
            raise RuntimeError(f"無法開啟網路埠 {self.tcp_port}/{self.udp_port}：{ex}，"
                               "可能已經有另一個 LAN KVM 在跑") from ex
        self.injector = Injector(self.backend, self.log)
        self.running = True
        threading.Thread(target=self._accept_loop, daemon=True).start()
        threading.Thread(target=self._discover_loop, daemon=True).start()
        self.log(f"🟢 Windows 被控端已啟動：{HOSTNAME}（{', '.join(local_ips()) or '目前沒有網路'}），等待連線…")

    def _close_sockets(self):
        for s in (self.tcp, self.udp):
            if s:
                try:
                    s.close()
                except OSError:
                    pass

    def stop(self):
        was_running, self.running = self.running, False
        self._close_sockets()
        with self.clients_lock:
            handlers = list(self.clients.items())
        for conn, _ in handlers:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for _, thread in handlers:
            thread.join(2)                # 等它們把按著的鍵放開
        if self.injector:
            self.injector.close()
        if was_running:
            self.log("⚪ 被控端已停止")

    def _accept_loop(self):
        while self.running:
            try:
                conn, addr = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError as ex:
                if not self.running:
                    return
                self.log(f"⚠️ 接受連線時發生錯誤：{ex}")
                time.sleep(0.5)
                continue
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def _discover_loop(self):
        reply = json.dumps({"app": APP_ID, "v": PROTOCOL_VERSION, "name": HOSTNAME,
                            "port": self.tcp_port}, ensure_ascii=False).encode()
        while self.running:
            try:
                data, addr = self.udp.recvfrom(1024)
                if data.strip() == DISCOVER_MAGIC:
                    self.udp.sendto(reply, addr)
            except socket.timeout:
                continue
            except OSError:
                # 對方已關閉埠時，Windows 會在下一次 recvfrom 丟 ConnectionResetError；不能因此停止回應搜尋
                if self.running:
                    time.sleep(0.05)

    def _handle(self, conn, addr):
        ip = addr[0]
        peer = ip
        held = set()
        registered = False
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(10)
            f = conn.makefile("rb")
            nonce = secrets.token_hex(16)
            hello = {"type": "hello", "app": APP_ID, "v": PROTOCOL_VERSION, "name": HOSTNAME, "nonce": nonce}
            if self.screen:
                hello.update(self.screen.hello_fields())
            send_json(conn, hello)
            msg = read_json(f)
            if not isinstance(msg, dict):
                raise ValueError("配對訊息格式不正確")
            if msg.get("type") == "screen":
                # 看畫面的連線：密碼由 TLS 握手驗證，所以沒有 mac。不登記成操控中的控制端
                if self.screen:
                    self.screen.handle(conn, msg, nonce, ip)
                else:
                    send_json(conn, {"type": "result", "ok": False, "error": "這台沒有開放畫面"})
                    self.log(f"⛔ {ip} 想看畫面，但這台沒有開放")
                return
            mac = str(msg.get("mac", "")).encode()
            if msg.get("type") != "auth" or not hmac.compare_digest(mac, make_mac(self.password, nonce).encode()):
                time.sleep(1)             # 減慢猜密碼的速度
                send_json(conn, {"type": "result", "ok": False, "error": "配對密碼錯誤"})
                self.log(f"⛔ {ip} 嘗試連線，但密碼錯誤")
                return
            peer = f"{msg.get('name') or '?'}（{ip}）"
            with self.clients_lock:
                self.clients[conn] = threading.current_thread()
            registered = True
            send_json(conn, {"type": "result", "ok": True})
            self.log(f"✅ {peer} 已連線，現在可以操控這台電腦")
            conn.settimeout(SERVER_TIMEOUT)
            self._pump(conn, f, held)
        except socket.timeout:
            self.log(f"⌛ {peer} 太久沒有回應，已中斷")
        except (OSError, ValueError) as ex:
            if self.running:
                self.log(f"⚠️ {peer} 連線錯誤：{ex}")
        finally:
            if held:                      # 斷線時把還按著的鍵放開，避免卡鍵
                self.injector.inject([("key", c, 0) for c in sorted(held)])
            with self.clients_lock:
                self.clients.pop(conn, None)
            try:
                conn.close()
            except OSError:
                pass
            if registered:
                self.log(f"👋 {peer} 已離線")

    def _pump(self, conn, f, held):
        frame = []
        while self.running:
            data = f.read(EVT.size)
            if not data or len(data) < EVT.size:
                return
            self.injector.alive()
            t, c, v = EVT.unpack(data)
            if t == HEARTBEAT_TYPE:
                conn.sendall(data)        # 回應心跳，控制端才知道這邊還在
                continue
            if t == EV_KEY and v in (0, 1) and is_supported_key(c):
                frame.append((t, c, v))
                (held.add if v else held.discard)(c)
            elif t == EV_REL and c in (REL_X, REL_Y, REL_WHEEL, REL_HWHEEL, REL_WHEEL_HI_RES, REL_HWHEEL_HI_RES):
                frame.append((t, c, max(-32768, min(32767, v))))
            if (t == EV_SYN or len(frame) >= MAX_FRAME) and frame:
                self.injector.inject(frame_to_actions(frame))
                frame.clear()


# ─────────────────────────── 執行 ───────────────────────────

def log_file():
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "lan_kvm", "server.log")


def redirect_output(path):
    """pythonw 沒有主控台，紀錄改寫到檔案。超過 1 MB 就換新檔，只留上一份。"""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        if os.path.getsize(path) > 1_000_000:
            os.replace(path, path + ".old")
    except OSError:
        pass                              # 還沒有檔案，或另一個被控端正開著它
    sys.stdout = sys.stderr = open(path, "a", encoding="utf-8", buffering=1)
    print(time.strftime("──── %Y-%m-%d %H:%M:%S 啟動 ────"))


def ask_password():
    """跳出視窗問配對密碼並存檔，回傳密碼；取消則回傳 None。"""
    import tkinter as tk
    from tkinter import messagebox
    result = []
    root = tk.Tk()
    root.title("LAN KVM 被控端")
    root.resizable(False, False)
    root.attributes("-topmost", True)
    box = tk.Frame(root, padx=20, pady=16)
    box.pack()
    tk.Label(box, justify="left", text="設定這台電腦的配對密碼。\n"
             "請輸入和其他被控電腦相同的密碼，控制端才連得進來。").pack(anchor="w")
    entry = tk.Entry(box, show="●", width=36)
    entry.pack(fill="x", pady=10)
    shown = tk.BooleanVar(value=False)
    tk.Checkbutton(box, text="顯示密碼", variable=shown,
                   command=lambda: entry.config(show="" if shown.get() else "●")).pack(anchor="w")

    def save(_event=None):
        pw = entry.get().strip()
        if not pw:
            messagebox.showwarning("LAN KVM", "請輸入配對密碼", parent=root)
            return
        path = password_file()
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(pw)
        except OSError as ex:
            messagebox.showerror("LAN KVM", f"無法儲存密碼：{ex}", parent=root)
            return
        result.append(pw)
        root.destroy()

    row = tk.Frame(box)
    row.pack(anchor="e", pady=(10, 0))
    tk.Button(row, text="取消", width=8, command=root.destroy).pack(side="right")
    tk.Button(row, text="儲存", width=8, command=save).pack(side="right", padx=6)
    entry.bind("<Return>", save)
    root.after(100, entry.focus_force)
    root.mainloop()
    return result[0] if result else None


def read_password():
    try:
        with open(password_file(), encoding="utf-8-sig") as f:   # 記事本存的檔案可能帶 BOM
            return f.read().strip()
    except FileNotFoundError:
        return ""


def make_screen(password):
    """建立即時畫面來源。準備不好時回傳 None：看不到畫面不應該連鍵鼠都不能用。"""
    # 工作排程器啟動的程式不一定拿得到新的 PATH，所以也找放在程式旁邊的 ffmpeg\bin
    local = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ffmpeg", "bin")
    if os.path.isdir(local):
        os.environ["PATH"] = local + os.pathsep + os.environ.get("PATH", "")
    try:
        import lan_screen
        screen = lan_screen.ScreenServer(password, log_line)
    except ImportError as ex:
        log_line(f"⚠️ 不能開放畫面：{ex}")
        return None
    reason = screen.problem()
    log_line(f"⚠️ 不能開放畫面：{reason}" if reason else "📺 已開放控制端看這台的畫面")
    if reason:
        return None
    screen.prepare()
    return screen


def main():
    ap = argparse.ArgumentParser(description="LAN KVM 的 Windows 被控端")
    ap.add_argument("--allow-screen", action="store_true", help="開放控制端看這台的即時畫面（需要 FFmpeg）")
    ap.add_argument("--set-password", action="store_true", help="跳出視窗重新設定配對密碼，然後結束")
    args = ap.parse_args()
    if sys.platform != "win32":
        print("這個程式是給 Windows 用的；Linux 請執行 lan_kvm.py --server")
        sys.exit(1)
    if sys.stdout is None:                # pythonw
        redirect_output(log_file())
    else:
        sys.stdout.reconfigure(errors="replace")
    if args.set_password:
        print("已儲存配對密碼" if ask_password() else "已取消，密碼沒有變更")
        return
    password = read_password() or ask_password()
    if not password:
        log_line("沒有設定配對密碼，被控端沒有啟動")
        common.CONSOLE.flush()
        return                            # 正常結束，工作排程器才不會一直重試、反覆跳出視窗

    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGBREAK, lambda *_: stop.set())
    backend = SendInputBackend()
    if not backend.mouse_present():
        log_line("ℹ️ 這台沒有接滑鼠，Windows 可能不會顯示游標（仍然可以操控）")
    srv = WinServer(password, backend, screen=make_screen(password) if args.allow_screen else None)
    last_error = None
    try:
        while not stop.is_set():
            if not srv.running:
                try:
                    srv.start()
                except RuntimeError as ex:
                    if str(ex) != last_error:
                        log_line(f"啟動失敗，每 5 秒重試：{ex}")
                        last_error = str(ex)
                    time.sleep(5)
                    continue
            time.sleep(0.5)
    finally:
        srv.stop()
        common.CONSOLE.flush()


if __name__ == "__main__":
    main()
