#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LAN KVM 的螢幕擷取（Windows 被控端）。由 lan_screen.py 開啟，把原始影像寫到標準輸出給 ffmpeg，不單獨執行。

為什麼不用 ffmpeg 的 ddagrab：只有游標移動時，它也會送出一張（內容沒變的）影像，每張都要轉色和編碼，
舊電腦光是動滑鼠就要用掉約三成 CPU。這裡直接呼叫 Desktop Duplication，只有畫面內容真的變了才送。

開始時在標準錯誤輸出一行「SIZE 寬 高」，之後標準輸出連續寫 BGRX 影像（每張 寬×高×4 位元組）。
擷取中斷（鎖定畫面、UAC、改解析度）時以代碼 3 結束，由 lan_screen.py 重新開啟。
只用標準函式庫，用 ctypes 照介面的函式順序呼叫 COM。

設環境變數 LANKVM_CAPTURE_TRACE=檔案 時，記下每張的時間（time.perf_counter，單位秒）：
Windows 顯示的時間、拿到的時間、抓回記憶體的時間、寫完的時間。
"""

import ctypes
import os
import sys
import time
import uuid

WAIT_TIMEOUT, ACCESS_LOST = 0x887A0027, 0x887A0026
EXIT_LOST = 3


class CaptureLost(Exception):
    """擷取中斷，重新開始就好。"""


class ComError(OSError):
    def __init__(self, index, code):
        super().__init__(f"函式 {index} 回傳 {code:#010x}")
        self.code = code


class GUID(ctypes.Structure):
    _fields_ = [("a", ctypes.c_uint32), ("b", ctypes.c_uint16), ("c", ctypes.c_uint16), ("d", ctypes.c_ubyte * 8)]

    def __init__(self, text):
        super().__init__()
        ctypes.memmove(ctypes.byref(self), uuid.UUID(text).bytes_le, 16)


class FRAME_INFO(ctypes.Structure):           # DXGI_OUTDUPL_FRAME_INFO
    _fields_ = [("LastPresentTime", ctypes.c_int64), ("LastMouseUpdateTime", ctypes.c_int64),
                ("AccumulatedFrames", ctypes.c_uint32), ("RectsCoalesced", ctypes.c_int32),
                ("ProtectedContentMaskedOut", ctypes.c_int32), ("PointerX", ctypes.c_int32),
                ("PointerY", ctypes.c_int32), ("PointerVisible", ctypes.c_int32),
                ("TotalMetadataBufferSize", ctypes.c_uint32), ("PointerShapeBufferSize", ctypes.c_uint32)]


class TEXTURE2D_DESC(ctypes.Structure):       # D3D11_TEXTURE2D_DESC
    _fields_ = [(n, ctypes.c_uint32) for n in ("Width", "Height", "MipLevels", "ArraySize", "Format", "SampleCount",
                                               "SampleQuality", "Usage", "BindFlags", "CPUAccessFlags", "MiscFlags")]


class MAPPED(ctypes.Structure):               # D3D11_MAPPED_SUBRESOURCE
    _fields_ = [("pData", ctypes.c_void_p), ("RowPitch", ctypes.c_uint32), ("DepthPitch", ctypes.c_uint32)]


def call(obj, index, *args, types=(), ok=(0,)):
    """呼叫 COM 物件的第 index 個函式（依 Windows SDK 標頭檔裡的順序，IUnknown 是 0～2）。"""
    table = ctypes.cast(obj, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))[0]
    code = ctypes.WINFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p, *types)(table[index])(obj, *args)
    if code not in ok:
        if code == ACCESS_LOST:
            raise CaptureLost("ACCESS_LOST")
        raise ComError(index, code)
    return code


def call_void(obj, index, *args, types=()):
    table = ctypes.cast(obj, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))[0]
    ctypes.WINFUNCTYPE(None, ctypes.c_void_p, *types)(table[index])(obj, *args)


def query(obj, iid):
    out = ctypes.c_void_p()
    call(obj, 0, ctypes.byref(GUID(iid)), ctypes.byref(out), types=(ctypes.c_void_p, ctypes.c_void_p))
    return out


def release(obj):
    if obj:
        call_void(obj, 2)


class Capture:
    def __init__(self, monitor=0):
        pointer, uint = ctypes.c_void_p, ctypes.c_uint32
        self.device, self.context = pointer(), pointer()
        create = ctypes.WinDLL("d3d11").D3D11CreateDevice
        create.argtypes = [pointer, uint, pointer, uint, pointer, uint, uint, pointer, pointer, pointer]
        create.restype = uint
        code = create(None, 1, None, 0x20, None, 0, 7, ctypes.byref(self.device), None, ctypes.byref(self.context))
        if code:
            raise OSError(f"D3D11CreateDevice 回傳 {code:#010x}")
        dxgi = query(self.device, "54ec77fa-1377-44e6-8c32-88fd5f44c84c")        # IDXGIDevice
        adapter, output = pointer(), pointer()
        call(dxgi, 7, ctypes.byref(adapter), types=(pointer,))                    # GetAdapter
        call(adapter, 7, monitor, ctypes.byref(output), types=(uint, pointer))    # EnumOutputs
        output1 = query(output, "00cddea8-939b-4b83-a340-a685226666cc")          # IDXGIOutput1
        self.dup = pointer()
        try:
            call(output1, 22, self.device, ctypes.byref(self.dup), types=(pointer, pointer))   # DuplicateOutput
        except ComError as ex:
            # 存取被拒（鎖定畫面、UAC）、工作階段中斷、暫時不可用：等一下再試。其他（例如不支援）就是真的不能用
            if ex.code in (0x80070005, 0x887A0028, 0x887A0022):
                raise CaptureLost(f"DuplicateOutput：{ex}") from ex
            raise
        for obj in (output1, output, adapter, dxgi):
            release(obj)
        self.staging = None
        self.width = self.height = 0
        self.info = FRAME_INFO()
        self.mapped = MAPPED()

    def grab(self, timeout_ms, accept_any=False):
        """等到畫面內容改變，抓進 staging。回傳 True；逾時或只有游標動時回傳 False。"""
        resource = ctypes.c_void_p()
        code = call(self.dup, 8, timeout_ms, ctypes.byref(self.info), ctypes.byref(resource),
                    types=(ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p), ok=(0, WAIT_TIMEOUT))   # AcquireNextFrame
        if code == WAIT_TIMEOUT:
            return False
        self.acquired = time.perf_counter()
        try:
            if not self.info.LastPresentTime and not accept_any:
                return False                  # 只有游標動
            texture = query(resource, "6f15aaf2-d208-4e89-9ab4-489535d34f9c")    # ID3D11Texture2D
            try:
                desc = TEXTURE2D_DESC()
                call_void(texture, 10, ctypes.byref(desc), types=(ctypes.c_void_p,))   # GetDesc
                if self.staging is None:
                    if desc.Format != 87:     # DXGI_FORMAT_B8G8R8A8_UNORM；HDR 螢幕不是這個格式
                        raise OSError(f"不支援的螢幕格式 {desc.Format}")
                    self.width, self.height = desc.Width, desc.Height
                    want = TEXTURE2D_DESC(desc.Width, desc.Height, 1, 1, desc.Format, 1, 0, 3, 0, 0x20000, 0)
                    staging = ctypes.c_void_p()
                    call(self.device, 5, ctypes.byref(want), None, ctypes.byref(staging),
                         types=(ctypes.c_void_p,) * 3)   # CreateTexture2D：STAGING、CPU 可讀
                    self.staging = staging
                elif (desc.Width, desc.Height) != (self.width, self.height):
                    raise CaptureLost("解析度改變")
                call_void(self.context, 47, self.staging, texture, types=(ctypes.c_void_p,) * 2)   # CopyResource
            finally:
                release(texture)
        finally:
            release(resource)
            call(self.dup, 14)                # ReleaseFrame
        return True

    def write(self, fd):
        """把 staging 的影像寫到 fd。直接從映射的記憶體寫出去，不另外複製一份。"""
        call(self.context, 14, self.staging, 0, 1, 0, ctypes.byref(self.mapped),
             types=(ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p))   # Map
        self.ready = time.perf_counter()
        try:
            pitch, row = self.mapped.RowPitch, self.width * 4
            data = memoryview((ctypes.c_ubyte * (pitch * self.height)).from_address(self.mapped.pData)).cast("B")
            if pitch == row:
                parts = [data]
            else:                             # 每列後面有對齊用的空白，要去掉
                parts = [data[y * pitch:y * pitch + row] for y in range(self.height)]
                parts = [memoryview(b"".join(parts))]
            for part in parts:
                while part:
                    part = part[os.write(fd, part):]
        finally:
            call_void(self.context, 15, self.staging, 0, types=(ctypes.c_void_p, ctypes.c_uint32))   # Unmap


def main():
    if sys.platform != "win32":
        print("只能在 Windows 使用", file=sys.stderr)
        sys.exit(2)
    import msvcrt
    from lan_kvm_win import enable_dpi_awareness
    enable_dpi_awareness()                    # 沒設定時，放大的螢幕會拿到錯的座標
    fd = sys.stdout.fileno()
    msvcrt.setmode(fd, os.O_BINARY)
    monitor = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    path = os.environ.get("LANKVM_CAPTURE_TRACE")
    trace = open(path, "w", encoding="ascii", buffering=1) if path else None
    try:
        cap = Capture(monitor)
        begin = time.perf_counter()
        # 第一張一定要有：畫面靜止時不會有新內容，等 0.2 秒還沒有就用拿得到的
        while not cap.grab(50, accept_any=time.perf_counter() - begin > 0.2):
            if time.perf_counter() - begin > 5:
                raise CaptureLost("5 秒內拿不到第一張")
        print(f"SIZE {cap.width} {cap.height}", file=sys.stderr, flush=True)
        while True:
            shown, acquired = cap.info.LastPresentTime, cap.acquired
            cap.write(fd)
            if trace:
                # LastPresentTime 和 perf_counter 都來自 QueryPerformanceCounter
                shown /= time.get_clock_info("perf_counter").resolution ** -1
                trace.write(f"{shown:.6f},{acquired:.6f},{cap.ready:.6f},{time.perf_counter():.6f}\n")
            while not cap.grab(500):
                pass
    except CaptureLost as ex:
        print(f"擷取中斷：{ex}", file=sys.stderr, flush=True)
        os._exit(EXIT_LOST)
    except OSError as ex:                     # 管線斷了（ffmpeg 結束）也會到這裡
        print(f"擷取錯誤：{ex}", file=sys.stderr, flush=True)
        os._exit(1)


if __name__ == "__main__":
    main()
