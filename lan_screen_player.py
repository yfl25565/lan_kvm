#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LAN KVM 即時畫面的低延遲視窗（Windows）。由 lan_screen.py 開啟，從標準輸入讀 FLV（H.264），不單獨執行。

為什麼不用 ffplay：ffplay 是播放器，會照時間軸排隊播放。這裡只要「收到就解碼、解完就畫」，
畫得比收得慢時直接跳到最新一張。需要 PyAV（pip install av），它內含 FFmpeg 的解碼器。

設環境變數 LANKVM_TRACE=檔案 時，會記下每一張的時間（time.perf_counter，單位秒）給延遲測試用：
收到、解碼完成、開始畫、畫完、位元組數。
"""

import ctypes
import os
import sys
import threading
import time

import av
import av.error
from av.codec.context import Flags
from av.video.reformatter import VideoReformatter

from lan_screen import BAD_DATA, CURSOR, CURSOR_MAGIC


class FlvReader:
    """把一段一段的位元組切成 FLV 影片封包。feed() 回傳 ...]，項目是
    ("config", avcC)、("frame", 是否關鍵影格, 資料) 或 ("cursor", x, y, 形狀, 是否顯示)。"""

    def __init__(self):
        self.buf = bytearray()

    def feed(self, data):
        self.buf += data
        out = []
        buf = self.buf
        pos = 0
        while True:
            if len(buf) - pos < 11:
                break
            if buf[pos:pos + 3] == b"FLV":      # 檔頭 9 位元組加 4 位元組的 0。重新擷取時會在中間再出現
                if len(buf) - pos < 13:
                    break
                pos += 13
                continue
            kind = buf[pos] & 0x1F
            if kind not in (8, 9, 18):
                raise ValueError("影片資料格式不正確")
            size = int.from_bytes(buf[pos + 1:pos + 4], "big")
            end = pos + 11 + size + 4           # 標頭 11、內容、最後 4 位元組是前一個標籤的長度
            if len(buf) < end:
                break
            if kind == 9 and size >= 5:
                body = bytes(buf[pos + 11:pos + 11 + size])
                if body[0] & 0x0F != 7:
                    raise ValueError("不是 H.264")
                if body[1] == 0:
                    out.append(("config", body[5:]))
                elif body[1] == 1 and size > 5:
                    out.append(("frame", body[0] >> 4 == 1, body[5:]))
            elif kind == 18 and size == CURSOR.size and buf[pos + 11:pos + 16] == CURSOR_MAGIC:
                out.append(("cursor", *CURSOR.unpack(bytes(buf[pos + 11:pos + 11 + size]))[1:]))
            pos = end
        del buf[:pos]
        return out


class Decoder:
    def __init__(self):
        self.ctx = None

    def config(self, extradata):
        ctx = av.CodecContext.create("h264", "r")
        ctx.extradata = extradata
        # 多執行緒只能用 SLICE（同一張切開解）；FRAME 會多壓好幾張才吐出第一張
        ctx.thread_type = "SLICE"
        ctx.thread_count = 4
        ctx.flags |= Flags.low_delay
        self.ctx = ctx

    def decode(self, data):
        if self.ctx is None:
            return None
        frames = self.ctx.decode(av.Packet(data))
        return frames[-1] if frames else None


class Trace:
    def __init__(self, path):
        self.file = open(path, "w", encoding="utf-8", buffering=1) if path else None

    def add(self, *values):
        if self.file:
            self.file.write(",".join(f"{v:.6f}" if isinstance(v, float) else str(v) for v in values) + "\n")


def fit(width, height, box_w, box_h):
    """等比例縮放置中，回傳 (x, y, 寬, 高)。"""
    if (box_w, box_h) == (width, height):
        return 0, 0, width, height
    scale = min(box_w / width, box_h / height)
    w, h = max(2, int(width * scale)) & ~1, max(2, int(height * scale)) & ~1
    return (box_w - w) // 2, (box_h - h) // 2, w, h


class Player:
    """讀取執行緒收資料並解碼，畫面執行緒只畫最新的一張。"""

    def __init__(self, read, window, trace):
        self.read, self.window, self.trace = read, window, trace
        self.cond = threading.Condition()
        self.latest = None            # (影格, 收到時間, 解碼完成時間, 位元組數)
        self.dirty = False
        self.cursor = None            # (x, y, 形狀, 是否顯示)；None = 游標已經畫在影片裡
        self.cursor_dirty = False
        self.ended = False
        self.error = None

    def receive(self):
        reader, decoder = FlvReader(), Decoder()
        try:
            while True:
                data = self.read()
                if not data:
                    break
                arrived = time.perf_counter()
                for item in reader.feed(data):
                    if item[0] == "config":
                        decoder.config(item[1])
                        continue
                    if item[0] == "cursor":
                        with self.cond:
                            self.cursor = item[1:]
                            self.cursor_dirty = True
                            self.cond.notify()
                        continue
                    frame = decoder.decode(item[2])
                    if frame is None:
                        continue
                    with self.cond:
                        self.latest = (frame, arrived, time.perf_counter(), len(item[2]))
                        self.dirty = True
                        self.cond.notify()
        except Exception as ex:   # noqa: BLE001 —— 任何解碼錯誤都要結束並回報，不能留一個不動的視窗
            self.error = ex
        with self.cond:
            self.ended = True
            self.cond.notify()

    def repaint(self):
        """視窗大小改變或被蓋住後露出來時呼叫。"""
        with self.cond:
            self.dirty = True
            self.cond.notify()

    def paint_loop(self):
        reformatter = VideoReformatter()
        while True:
            with self.cond:
                while not self.dirty and not self.cursor_dirty and not self.ended:
                    self.cond.wait()
                if self.ended:
                    break
                redraw, self.dirty, self.cursor_dirty = self.dirty, False, False
                latest, cursor = self.latest, self.cursor
            if latest is None:
                if redraw:
                    self.window.paint(None, 0, 0, None)
                continue
            if not redraw:                # 只有游標動：不必重新轉換整張影像
                self.window.move_cursor(cursor)
                continue
            frame, arrived, decoded, size = latest
            begin = time.perf_counter()
            self.window.first_frame(frame.width, frame.height)
            box_w, box_h = self.window.size()
            if box_w < 2 or box_h < 2:
                continue                  # 視窗縮到最小
            x, y, w, h = fit(frame.width, frame.height, box_w, box_h)
            same = (w, h) == (frame.width, frame.height)
            picture = reformatter.reformat(frame, w, h, "bgra", interpolation="POINT" if same else "BILINEAR")
            self.window.paint(picture, x, y, cursor)
            self.trace.add(arrived, decoded, begin, time.perf_counter(), size)
        self.window.close()

    def start(self):
        threading.Thread(target=self.receive, daemon=True).start()
        threading.Thread(target=self._paint_guard, daemon=True).start()

    def _paint_guard(self):
        try:
            self.paint_loop()
        except Exception as ex:   # noqa: BLE001
            self.error = self.error or ex
            self.window.close()


class Win32Window:
    """最單純的 GDI 視窗。GDI 的繪圖只在畫面執行緒做，訊息迴圈只負責通知要重畫。"""

    WM_DESTROY, WM_SIZE, WM_PAINT, WM_CLOSE, WM_ERASEBKGND = 0x02, 0x05, 0x0F, 0x10, 0x14
    WM_FIT = 0x8001                           # 自訂訊息：把視窗調成影像大小

    def __init__(self, title):
        from ctypes import wintypes as wt
        self.wt = wt
        self.on_repaint = lambda: None
        self.sized = False
        self.on_note = lambda text: None  # 記下視窗調整的結果，給延遲測試用
        self.clear = True
        self.clean = self.work = None     # 兩張記憶體畫布：乾淨的影像、加上游標的成品
        self.canvas = (0, 0)
        self.picture = (0, 0, 0, 0)
        self.cursor_box = None
        self.cursors = {}
        u = self.u = ctypes.WinDLL("user32", use_last_error=True)
        g = self.g = ctypes.WinDLL("gdi32", use_last_error=True)
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        LRESULT = ctypes.c_ssize_t
        WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)

        class WNDCLASSW(ctypes.Structure):
            _fields_ = [("style", wt.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                        ("cbWndExtra", ctypes.c_int), ("hInstance", wt.HINSTANCE), ("hIcon", wt.HANDLE),
                        ("hCursor", wt.HANDLE), ("hbrBackground", wt.HANDLE), ("lpszMenuName", wt.LPCWSTR),
                        ("lpszClassName", wt.LPCWSTR)]

        class BITMAPINFOHEADER(ctypes.Structure):
            _fields_ = [("biSize", wt.DWORD), ("biWidth", wt.LONG), ("biHeight", wt.LONG), ("biPlanes", wt.WORD),
                        ("biBitCount", wt.WORD), ("biCompression", wt.DWORD), ("biSizeImage", wt.DWORD),
                        ("biXPelsPerMeter", wt.LONG), ("biYPelsPerMeter", wt.LONG), ("biClrUsed", wt.DWORD),
                        ("biClrImportant", wt.DWORD)]

        self.BITMAPINFOHEADER = BITMAPINFOHEADER
        # 64 位元 Windows 上一定要宣告參數型別，否則控制代碼和指標會被截斷
        u.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
        u.DefWindowProcW.restype = LRESULT
        u.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
        u.RegisterClassW.restype = wt.ATOM
        u.CreateWindowExW.argtypes = [wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, ctypes.c_int, ctypes.c_int,
                                      ctypes.c_int, ctypes.c_int, wt.HWND, wt.HANDLE, wt.HINSTANCE, ctypes.c_void_p]
        u.CreateWindowExW.restype = wt.HWND
        u.LoadCursorW.argtypes = [wt.HINSTANCE, ctypes.c_void_p]
        u.LoadCursorW.restype = wt.HANDLE
        u.ShowWindow.argtypes = [wt.HWND, ctypes.c_int]
        u.GetClientRect.argtypes = [wt.HWND, ctypes.POINTER(wt.RECT)]
        u.GetWindowRect.argtypes = [wt.HWND, ctypes.POINTER(wt.RECT)]
        u.MonitorFromWindow.argtypes = [wt.HWND, wt.DWORD]
        u.MonitorFromWindow.restype = wt.HANDLE
        u.GetMonitorInfoW.argtypes = [wt.HANDLE, ctypes.c_void_p]
        u.SetWindowPos.argtypes = [wt.HWND, wt.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.UINT]
        u.ValidateRect.argtypes = [wt.HWND, ctypes.c_void_p]
        u.GetDC.argtypes = [wt.HWND]
        u.GetDC.restype = wt.HDC
        u.ReleaseDC.argtypes = [wt.HWND, wt.HDC]
        u.DestroyWindow.argtypes = [wt.HWND]
        u.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
        u.GetMessageW.argtypes = [ctypes.POINTER(wt.MSG), wt.HWND, wt.UINT, wt.UINT]
        u.DispatchMessageW.argtypes = [ctypes.POINTER(wt.MSG)]
        u.DispatchMessageW.restype = LRESULT
        u.TranslateMessage.argtypes = [ctypes.POINTER(wt.MSG)]
        k.GetModuleHandleW.argtypes = [wt.LPCWSTR]
        k.GetModuleHandleW.restype = wt.HMODULE
        u.DrawIconEx.argtypes = [wt.HDC, ctypes.c_int, ctypes.c_int, wt.HANDLE, ctypes.c_int, ctypes.c_int, wt.UINT,
                                 wt.HANDLE, wt.UINT]
        u.GetIconInfo.argtypes = [wt.HANDLE, ctypes.c_void_p]
        g.CreateCompatibleDC.argtypes = [wt.HDC]
        g.CreateCompatibleDC.restype = wt.HDC
        g.CreateCompatibleBitmap.argtypes = [wt.HDC, ctypes.c_int, ctypes.c_int]
        g.CreateCompatibleBitmap.restype = wt.HANDLE
        g.SelectObject.argtypes = [wt.HDC, wt.HANDLE]
        g.SelectObject.restype = wt.HANDLE
        g.DeleteObject.argtypes = [wt.HANDLE]
        g.DeleteDC.argtypes = [wt.HDC]
        g.BitBlt.argtypes = [wt.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.HDC, ctypes.c_int,
                             ctypes.c_int, wt.DWORD]
        g.PatBlt.argtypes = [wt.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.DWORD]
        g.SetDIBitsToDevice.argtypes = [wt.HDC, ctypes.c_int, ctypes.c_int, wt.DWORD, wt.DWORD, ctypes.c_int,
                                        ctypes.c_int, wt.UINT, wt.UINT, ctypes.c_void_p, ctypes.c_void_p, wt.UINT]
        g.SetDIBitsToDevice.restype = ctypes.c_int

        self._proc = WNDPROC(self._wndproc)   # 要留著參照，不然會被回收而當掉
        cls = WNDCLASSW()
        cls.lpfnWndProc = self._proc
        cls.hInstance = k.GetModuleHandleW(None)
        cls.hCursor = u.LoadCursorW(None, ctypes.c_void_p(32512))   # IDC_ARROW
        cls.lpszClassName = "LanKvmScreen"
        if not u.RegisterClassW(ctypes.byref(cls)):
            raise ctypes.WinError(ctypes.get_last_error())
        self.style = 0x00CF0000               # WS_OVERLAPPEDWINDOW
        use_default = -0x80000000             # CW_USEDEFAULT
        self.hwnd = u.CreateWindowExW(0, cls.lpszClassName, title, self.style, use_default, use_default,
                                      1280, 760, None, None, cls.hInstance, None)
        if not self.hwnd:
            raise ctypes.WinError(ctypes.get_last_error())

    def _wndproc(self, hwnd, msg, wparam, lparam):
        if msg == self.WM_DESTROY:
            self.u.PostQuitMessage(0)
            return 0
        if msg == self.WM_ERASEBKGND:
            return 1                          # 不要先塗底色，會閃
        if msg == self.WM_PAINT:
            self.u.ValidateRect(hwnd, None)
            self.clear = True
            self.on_repaint()
            return 0
        if msg == self.WM_FIT:
            self._fit_window(wparam, lparam)
            return 0
        if msg == self.WM_SIZE:
            self.clear = True
            self.on_repaint()
            return 0
        return self.u.DefWindowProcW(hwnd, msg, wparam, lparam)

    def show(self):
        self.u.ShowWindow(self.hwnd, 1)
        self.bring_to_front()

    def bring_to_front(self):
        """開啟時跳到其他視窗前面。

        這個視窗是背景程式（pythonw）開的，而按下快捷鍵時前景是別的程式，Windows 的「前景鎖定」
        不讓背景程式搶前景，所以只會在工作列閃。兩個做法一起用：
        1. 暫時設成「永遠在最上層」再取消：不需要前景權限，視窗一定會蓋到其他視窗上面，之後就是普通視窗。
        2. 把自己的輸入暫時接到目前前景視窗的執行緒，再 SetForegroundWindow：成功的話連鍵盤焦點都會過來。
        """
        u, wt, hwnd = self.u, self.wt, self.hwnd
        u.GetForegroundWindow.restype = wt.HWND
        u.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.c_void_p]
        u.GetWindowThreadProcessId.restype = wt.DWORD
        u.AttachThreadInput.argtypes = [wt.DWORD, wt.DWORD, wt.BOOL]
        u.SetForegroundWindow.argtypes = [wt.HWND]
        u.BringWindowToTop.argtypes = [wt.HWND]
        flags = 0x0001 | 0x0002 | 0x0040        # SWP_NOSIZE | SWP_NOMOVE | SWP_SHOWWINDOW
        u.SetWindowPos(hwnd, wt.HWND(-1), 0, 0, 0, 0, flags)    # HWND_TOPMOST
        u.SetWindowPos(hwnd, wt.HWND(-2), 0, 0, 0, 0, flags)    # HWND_NOTOPMOST：回到普通視窗，但留在最前面
        mine = ctypes.windll.kernel32.GetCurrentThreadId()
        front = u.GetForegroundWindow()
        theirs = u.GetWindowThreadProcessId(front, None) if front else 0
        attached = bool(theirs and theirs != mine and u.AttachThreadInput(mine, theirs, True))
        try:
            u.BringWindowToTop(hwnd)
            ok = u.SetForegroundWindow(hwnd)
        finally:
            if attached:
                u.AttachThreadInput(mine, theirs, False)
        self.on_note(f"跳到最前面：{'成功' if ok else '只蓋在最上層，沒有拿到鍵盤焦點'}")

    def first_frame(self, width, height):
        """第一張到的時候把視窗調成和畫面一樣大：不用縮放，比較快也比較清楚。"""
        if not self.sized:
            self.sized = True
            # 交給視窗自己的執行緒做，從別的執行緒改大小要等對方回應
            self.u.PostMessageW(self.hwnd, self.WM_FIT, width, height)

    def _fit_window(self, width, height):
        """螢幕放不下就維持原本大小。用視窗所在螢幕的範圍和縮放比例，接多個螢幕時才會對。"""
        class MONITORINFO(ctypes.Structure):
            _fields_ = [("cbSize", self.wt.DWORD), ("rcMonitor", self.wt.RECT), ("rcWork", self.wt.RECT),
                        ("dwFlags", self.wt.DWORD)]
        info = MONITORINFO(ctypes.sizeof(MONITORINFO))
        self.u.GetMonitorInfoW(self.u.MonitorFromWindow(self.hwnd, 2), ctypes.byref(info))   # 2 = 最近的螢幕
        area = info.rcWork
        outer, inner = self.wt.RECT(), self.wt.RECT()
        self.u.GetWindowRect(self.hwnd, ctypes.byref(outer))
        self.u.GetClientRect(self.hwnd, ctypes.byref(inner))
        # 邊框和標題列有多寬直接量，不用自己依縮放比例推算
        w = width + (outer.right - outer.left) - inner.right
        h = height + (outer.bottom - outer.top) - inner.bottom
        area_w, area_h = area.right - area.left, area.bottom - area.top
        ok = None
        if w <= area_w and h <= area_h:
            ok = self.u.SetWindowPos(self.hwnd, None, area.left + (area_w - w) // 2, area.top + (area_h - h) // 2,
                                     w, h, 0x0004 | 0x0010)   # 不改前後順序、不搶焦點
        self.on_note(f"影像 {width}x{height}，外框 {w}x{h}，工作區 {area_w}x{area_h}，結果 {ok}")

    def size(self):
        rect = self.wt.RECT()
        self.u.GetClientRect(self.hwnd, ctypes.byref(rect))
        return rect.right, rect.bottom

    def _prepare(self, dc):
        """視窗大小改變時重建畫布。回傳 False 代表視窗縮到最小，不用畫。"""
        w, h = self.size()
        if w < 1 or h < 1:
            return False
        if (w, h) != self.canvas or self.clear:
            self.clear = False
            for old in (self.clean, self.work):
                if old:
                    self.g.DeleteDC(old[0])   # 先刪 DC，點陣圖才不算使用中
                    self.g.DeleteObject(old[1])
            made = []
            for _ in range(2):
                mem = self.g.CreateCompatibleDC(dc)
                bitmap = self.g.CreateCompatibleBitmap(dc, w, h)
                self.g.SelectObject(mem, bitmap)
                self.g.PatBlt(mem, 0, 0, w, h, 0x42)   # BLACKNESS
                made.append((mem, bitmap))
            self.clean, self.work = made
            self.canvas = (w, h)
            self.cursor_box = None
        return True

    def _cursor_handle(self, shape):
        """回傳 (游標, 熱點 x, 熱點 y)。用這台自己的游標圖案；認不得的形狀畫成箭頭。"""
        if shape not in self.cursors:
            class ICONINFO(ctypes.Structure):
                _fields_ = [("fIcon", self.wt.BOOL), ("x", self.wt.DWORD), ("y", self.wt.DWORD),
                            ("mask", self.wt.HANDLE), ("color", self.wt.HANDLE)]
            handle = self.u.LoadCursorW(None, ctypes.c_void_p(shape or 32512))
            info = ICONINFO()
            if self.u.GetIconInfo(handle, ctypes.byref(info)):
                for bitmap in (info.mask, info.color):
                    if bitmap:
                        self.g.DeleteObject(bitmap)
            self.cursors[shape] = (handle, info.x, info.y)
        return self.cursors[shape]

    def _draw_cursor(self, cursor):
        """把游標畫到成品上，記下蓋住的範圍。"""
        self.cursor_box = None
        x0, y0, w, h = self.picture
        if not cursor or not cursor[3] or not w:
            return
        handle, hot_x, hot_y = self._cursor_handle(cursor[2])
        x = x0 + round(cursor[0] * (w - 1) / 65535) - hot_x
        y = y0 + round(cursor[1] * (h - 1) / 65535) - hot_y
        side = max(self.u.GetSystemMetrics(13), 32) * 2   # 放大過的游標可能比標準尺寸大，多留一些
        self.cursor_box = (x, y, side, side)
        self.u.DrawIconEx(self.work[0], x, y, handle, 0, 0, 0, None, 3)

    def _copy(self, target, source, box):
        x, y, w, h = box
        if x < 0:
            x, w = 0, w + x
        if y < 0:
            y, h = 0, h + y
        w, h = min(w, self.canvas[0] - x), min(h, self.canvas[1] - y)
        if w > 0 and h > 0:
            self.g.BitBlt(target, x, y, w, h, source, x, y, 0x00CC0020)   # SRCCOPY

    def paint(self, picture, x, y, cursor):
        dc = self.u.GetDC(self.hwnd)
        if not dc:
            return
        try:
            if not self._prepare(dc):
                return
            everything = (0, 0, *self.canvas)
            if picture is not None:
                w, h = picture.width, picture.height
                self.picture = (x, y, w, h)
                plane = picture.planes[0]
                # 每列可能有對齊用的空白，所以點陣圖寬度用 line_size 算；高度是負的代表由上往下
                head = self.BITMAPINFOHEADER(40, plane.line_size // 4, -h, 1, 32, 0, 0, 0, 0, 0, 0)
                self.g.SetDIBitsToDevice(self.clean[0], x, y, w, h, 0, 0, 0, h, ctypes.c_void_p(plane.buffer_ptr),
                                         ctypes.byref(head), 0)
            # 在記憶體裡疊好游標才一次貼上，直接畫在視窗上游標會閃
            self._copy(self.work[0], self.clean[0], everything)
            self._draw_cursor(cursor)
            self._copy(dc, self.work[0], everything)
            self.g.GdiFlush()                 # GDI 會把指令攢成一批，這裡要馬上送出
        finally:
            self.u.ReleaseDC(self.hwnd, dc)

    def move_cursor(self, cursor):
        if not self.clean or self.clear or self.size() != self.canvas:
            return                            # 視窗正在改變大小，馬上會整張重畫
        dc = self.u.GetDC(self.hwnd)
        if not dc:
            return
        try:
            old = self.cursor_box
            if old:
                self._copy(self.work[0], self.clean[0], old)
            self._draw_cursor(cursor)
            for box in (old, self.cursor_box):
                if box:
                    self._copy(dc, self.work[0], box)
            self.g.GdiFlush()
        finally:
            self.u.ReleaseDC(self.hwnd, dc)

    def close(self):
        self.u.PostMessageW(self.hwnd, self.WM_CLOSE, 0, 0)

    def run(self):
        msg = self.wt.MSG()
        while self.u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            self.u.TranslateMessage(ctypes.byref(msg))
            self.u.DispatchMessageW(ctypes.byref(msg))


def main():
    if sys.platform != "win32":
        print("這個視窗只能在 Windows 使用", file=sys.stderr)
        sys.exit(2)
    import msvcrt
    from lan_kvm_win import enable_dpi_awareness
    fd = sys.stdin.fileno() if sys.stdin else 0
    msvcrt.setmode(fd, os.O_BINARY)           # 預設的文字模式會把影片裡的換行位元組改掉
    sys.setswitchinterval(0.0005)             # 預設 5 ms 才讓出執行權，會直接變成延遲
    enable_dpi_awareness()
    window = Win32Window(sys.argv[1] if len(sys.argv) > 1 else "LAN KVM 畫面")
    player = Player(lambda: os.read(fd, 256 * 1024), window, Trace(os.environ.get("LANKVM_TRACE")))
    window.on_repaint = player.repaint
    window.on_note = lambda text: player.trace.add("視窗", text)
    window.show()
    player.start()
    window.run()
    if player.error:
        print(f"{type(player.error).__name__}: {player.error}", file=sys.stderr, flush=True)
        bad = isinstance(player.error, (ValueError, av.error.InvalidDataError))
        os._exit(BAD_DATA if bad else 1)
    os._exit(0)                               # 讀取執行緒可能還停在 os.read，不等它


if __name__ == "__main__":
    main()
