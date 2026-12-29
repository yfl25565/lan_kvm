#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LAN KVM 的即時畫面 —— 把被控端的螢幕用 H.264 串流到控制端的視窗。

  python lan_screen.py --view IP      開視窗看那台電腦的畫面（平常由 lan_kvm_win.py 的快捷鍵開啟）
  python lan_screen.py --check        檢查這台電腦能不能擷取與編碼，不會連線

需要 FFmpeg：被控端用 ffmpeg 擷取和編碼，控制端用 ffplay 顯示。其餘只用 Python 標準函式庫。
加密用 TLS 預先共用金鑰（TLS-PSK），兩端都要 Python 3.13 以上。目前只能擷取 Windows 的畫面。

協定：沿用 TCP 24800，不需要新的連接埠，防火牆不用再改。
  1. 被控端 → hello。有開放畫面時多帶 "screen": 1；舊版控制端會忽略它。
     控制端看到沒有這個欄位就停下來，所以遇到舊版被控端不會送出它看不懂的訊息。
  2. 控制端 → {"type": "screen", "name": …}（取代一般操控用的 auth）；被控端 → result。
  3. 雙方在同一條連線上做 TLS 握手，金鑰由配對密碼和 hello 的 nonce 算出。
     密碼不同就握不成，所以這一步同時驗證兩邊，前面不必另外送密碼的 HMAC。
  4. 被控端連續送 MPEG-TS（H.264）。控制端不再送資料，關掉連線就是停止。
畫面和鍵鼠各用一條連線：影片塞住時不會拖慢鍵盤滑鼠。
"""

import argparse
import collections
import hashlib
import json
import os
import re
import select
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time

APP_ID = "lankvm"
TCP_PORT = 24800
HOSTNAME = socket.gethostname()
# 只用有前向保密（ECDHE）的組合：就算日後密碼外洩，之前錄下的連線也解不開
TLS_CIPHER = "ECDHE-PSK-CHACHA20-POLY1305"
PSK_IDENTITY = "lankvm-screen"
# 送出緩衝刻意設小。Wi-Fi 變慢時資料會塞在緩衝裡，緩衝越大畫面落後越多；
# 設小時會回頭擋住 ffmpeg，讓它少擷取幾張，而不是越積越久
SOCKET_BUFFER = 64 * 1024
STALL_TIMEOUT = 10.0                 # 影片這麼久都送不出去，就當作對方斷線
NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0   # 不要跳出 ffmpeg 的主控台視窗


# ─────────────────────────── 共用 ───────────────────────────

def available():
    """這台的 Python 能不能做 TLS-PSK（3.13 以上才有）。"""
    return bool(getattr(ssl, "HAS_PSK", False))


def find_tool(name):
    """找 ffmpeg／ffplay。找不到回傳 None。"""
    path = shutil.which(name)
    if path:
        return path
    # winget 剛裝好時，已經開著的程式和背景工作還拿不到新的 PATH，所以直接看它放捷徑的資料夾
    base = os.environ.get("LOCALAPPDATA")
    if base:
        path = os.path.join(base, "Microsoft", "WinGet", "Links", name + ".exe")
        if os.path.exists(path):
            return path
    return None


def _psk(password, nonce_hex):
    # 用 scrypt 而不是直接拿密碼當金鑰：有人側錄握手後想離線猜密碼時，每猜一次都要花不少時間和記憶體
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(nonce_hex), n=2 ** 14, r=8, p=1, dklen=32)


def _tls(sock, password, nonce_hex, server_side):
    key = _psk(password, nonce_hex)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server_side else ssl.PROTOCOL_TLS_CLIENT)
    if not server_side:
        ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # 沒有用憑證，身分由共用金鑰驗證
    # Python 的 PSK 回呼在 TLS 1.3 有限制，所以固定用 1.2
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(TLS_CIPHER)
    if server_side:
        ctx.set_psk_server_callback(lambda identity: key if identity == PSK_IDENTITY else b"")
    else:
        ctx.set_psk_client_callback(lambda hint: (PSK_IDENTITY, key))
    return ctx.wrap_socket(sock, server_side=server_side)


def _send_json(sock, obj):
    sock.sendall((json.dumps(obj, ensure_ascii=False) + "\n").encode())


def _read_json(f):
    line = f.readline(4096)
    if not line:
        raise ConnectionError("連線被對方關閉")
    return json.loads(line)


def _stop_process(proc):
    if proc.poll() is None:
        proc.kill()
    proc.wait()
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        try:
            if pipe:
                pipe.close()
        except OSError:
            pass


def _keep_errors(proc):
    """持續讀掉 stderr 並留下最後幾行。不讀的話管線滿了 ffmpeg 會整個卡住。"""
    lines = collections.deque(maxlen=4)

    def work():
        try:
            for raw in proc.stderr:
                text = raw.decode("utf-8", "replace").strip()
                if text:
                    lines.append(text)
        except (OSError, ValueError):
            pass
    threading.Thread(target=work, daemon=True).start()
    return lines


# ─────────────────────────── 被控端：擷取與編碼 ───────────────────────────

# 依序試用：顯示卡編碼快又不吃 CPU；都不能用時退回 CPU 編碼
DIRECT = "顯示卡直通"
ENCODERS = [
    ("h264_nvenc", ["-preset", "p1", "-tune", "ull", "-rc", "cbr", "-zerolatency", "1", "-delay", "0"]),
    ("h264_qsv", ["-preset", "veryfast", "-async_depth", "1", "-look_ahead", "0"]),   # Intel 內建顯示（第 6 代 i3 也有）
    ("h264_amf", ["-usage", "ultralowlatency", "-rc", "cbr"]),
    ("libx264", ["-preset", "ultrafast", "-tune", "zerolatency"]),
]


def capture_sources(encoder, fps, height, monitor):
    """回傳 [(名稱, 每秒張數, 輸入參數, 濾鏡), ...]，依序試用，越前面越不吃 CPU。測試時會換掉這個函式。"""
    if sys.platform != "win32":
        return []

    def dda(rate):
        # Desktop Duplication：快、含游標，擷取到的畫面留在顯示卡上
        return ["-f", "lavfi", "-i", f"ddagrab=output_idx={monitor}:framerate={rate}:draw_mouse=1"]

    scale = f"scale=-2:'min({height},ih)',format=nv12"
    slow = min(fps, 30)
    sources = []
    # 擷取、縮放、編碼全在顯示卡上做，畫面不經過 CPU，舊電腦才能輕鬆跑 60 張
    if encoder == "h264_qsv":
        sources.append((DIRECT, fps, dda(fps),
                        "hwmap=derive_device=qsv,format=qsv,"
                        f"vpp_qsv=w='trunc(iw*min(1,{height}/ih)/2)*2':h='trunc(min({height},ih)/2)*2'"
                        ":format=nv12:async_depth=1"))
    elif encoder in ("h264_nvenc", "h264_amf"):
        # 這兩種直接吃擷取到的畫面。沒有可靠的顯示卡縮放，所以送原始解析度
        sources.append((DIRECT, fps, dda(fps), "null"))
    # 螢幕接在另一張顯示卡之類的情況，要先把畫面抓回記憶體。CPU 編碼時限制 30 張以免太重
    rate = slow if encoder == "libx264" else fps
    sources.append(("ddagrab", rate, dda(rate), f"hwdownload,format=bgra,{scale}"))
    # 最後備援：最慢，而且會擷取所有螢幕，但遠端桌面或特殊顯示卡上也能用
    sources.append(("gdigrab", slow, ["-f", "gdigrab", "-framerate", str(slow), "-draw_mouse", "1", "-i", "desktop"],
                    scale))
    return sources


class RateControl:
    """依 Wi-Fi 的實際速度調整影片流量（Mbps）。

    流量超過網路能送的量時，資料會塞滿沿路的緩衝，畫面固定落後約 2 秒而且不會自己追回來，
    所以送不動就要立刻降。ffmpeg 執行中不能改流量，改了要重新啟動編碼，畫面會頓一下，
    因此往上加很保守：順暢 30 秒才試一次，試了又塞住，下次就等兩倍久。"""

    WINDOW = 1.5
    MINIMUM = 1.0

    def __init__(self, maximum):
        self.maximum = self.mbps = maximum
        self.raise_after = 30.0
        self.raised = False
        self.restart()

    def restart(self):
        self.begin = self.smooth_since = time.monotonic()
        self.blocked = 0.0
        self.sent = 0

    def add(self, size, seconds):
        """記下送出 size 位元組花了多久。流量需要改變、要重新編碼時回傳 True。"""
        self.sent += size
        self.blocked += seconds
        now = time.monotonic()
        window = now - self.begin
        if window < self.WINDOW:
            return False
        busy, actual = self.blocked / window, self.sent * 8 / 1e6 / window
        self.begin, self.blocked, self.sent = now, 0.0, 0
        if busy > 0.6 and self.mbps > self.MINIMUM:
            # 降到實際速度的六成，剩下的四成拿來消化已經塞住的資料
            self.mbps = max(self.MINIMUM, min(self.mbps * 0.7, actual * 0.6))
            if self.raised:
                self.raise_after = min(self.raise_after * 2, 600)
            self.raised = False
            return True
        if busy > 0.2:
            self.smooth_since = now
        elif self.mbps < self.maximum and now - self.smooth_since > self.raise_after:
            self.mbps = min(self.maximum, self.mbps * 1.5)
            self.raised = True
            return True
        return False


class ScreenServer:
    """被控端的畫面來源。被控端程式要做三件事：

      1. 使用者明確開啟時才建立 ScreenServer（預設關閉）。
      2. 送 hello 時併入 hello_fields()。
      3. 讀到第一則訊息的 type 是 "screen" 時呼叫 handle(conn, msg, nonce, ip)，回來後關閉 conn。
    """

    def __init__(self, password, log=print, fps=60, height=1080, mbps=20, monitor=0):
        if not password:
            raise ValueError("請設定配對密碼")
        self.password = password
        self.log = log
        self.fps, self.height, self.mbps, self.monitor = fps, height, mbps, monitor
        self.busy = threading.Lock()
        self.encoder = None
        self.no_direct = False        # 這台不能用「顯示卡直通」（例如 HD 530 的 vpp_qsv 會失敗），之後直接跳過

    def problem(self):
        """不能提供畫面的原因；可以時回傳 None。"""
        if not available():
            return "需要 Python 3.13 以上"
        if not find_tool("ffmpeg"):
            return "找不到 ffmpeg"
        if not self.sources(""):
            return "目前只能擷取 Windows 的畫面"
        return None

    def sources(self, encoder):
        sources = capture_sources(encoder, self.fps, self.height, self.monitor)
        return [s for s in sources if s[0] != DIRECT] if self.no_direct else sources

    def hello_fields(self):
        return {} if self.problem() else {"screen": 1}

    def handle(self, conn, msg, nonce, ip):
        peer = f"{msg.get('name') or '?'}（{ip}）"
        reason = self.problem()
        if reason:
            _send_json(conn, {"type": "result", "ok": False, "error": reason})
            self.log(f"⚠️ {peer} 想看畫面，但這台不能提供：{reason}")
            return
        if not self.busy.acquire(blocking=False):
            _send_json(conn, {"type": "result", "ok": False, "error": "已經有人在看這台的畫面"})
            self.log(f"⚠️ {peer} 想看畫面，但已經有人在看")
            return
        try:
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_BUFFER)
            conn.settimeout(STALL_TIMEOUT)
            _send_json(conn, {"type": "result", "ok": True})
            try:
                tls = _tls(conn, self.password, nonce, server_side=True)
            except (ssl.SSLError, ConnectionError) as ex:
                time.sleep(1)         # 減慢猜密碼的速度
                self.log(f"⛔ {peer} 想看畫面，但密碼錯誤或加密握手失敗（{type(ex).__name__}）")
                return
            with tls:
                self.log(f"📺 {peer} 開始看這台的畫面")
                try:
                    self._stream(tls)
                except OSError as ex:
                    self.log(f"⚠️ 畫面傳送中斷：{ex}")
                self.log(f"📺 {peer} 停止看畫面")
        finally:
            self.busy.release()

    def pick_encoder(self):
        """實際編幾張看看哪個能用。列在 ffmpeg 裡不代表這台的顯示卡支援。"""
        if self.encoder:
            return self.encoder
        for name, opts in ENCODERS:
            cmd = [find_tool("ffmpeg"), "-hide_banner", "-loglevel", "error", "-nostdin",
                   "-f", "lavfi", "-i", "testsrc2=size=1280x720:rate=30", "-frames:v", "10",
                   "-vf", "format=nv12", "-c:v", name, *opts, "-b:v", "4M", "-f", "null", "-"]
            try:
                ok = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=15, creationflags=NO_WINDOW).returncode == 0
            except (OSError, subprocess.TimeoutExpired):
                ok = False
            if ok:
                self.log(f"🎞️ 畫面使用 {name} 編碼")
                self.encoder = (name, opts)
                return self.encoder
        raise OSError("沒有可用的 H.264 編碼器")

    def _command(self, source, offset, mbps):
        _name, fps, input_args, filters = source
        enc, opts = self.pick_encoder()
        rate = int(mbps * 1000)
        return [
            find_tool("ffmpeg"), "-hide_banner", "-loglevel", "error", "-nostdin", *input_args,
            "-vf", filters,
            "-c:v", enc, *opts, "-bf", "0",
            # TCP 不會掉資料，每次重新擷取也會從關鍵影格開始，所以關鍵影格可以隔很久；
            # 太密的話每次都是一大包，Wi-Fi 上會規律地頓一下
            "-g", str(fps * 10),
            "-b:v", f"{rate}k", "-maxrate", f"{rate}k", "-bufsize", f"{rate // 8}k",
            # 重新擷取時讓時間接著走，否則觀看端會以為畫面倒退而停住
            "-output_ts_offset", f"{offset:.3f}",
            "-muxdelay", "0", "-muxpreload", "0", "-flush_packets", "1", "-f", "mpegts", "pipe:1",
        ]

    def _stream(self, tls):
        sources = self.sources(self.pick_encoder()[0])
        rate = RateControl(self.mbps)
        started = time.monotonic()
        index = failures = 0
        worked = False                # 目前這個方法這次觀看中成功過
        current = []
        gone = threading.Event()

        def watch():
            # 觀看端握手後不會再送資料，所以「可以讀」就代表它關掉了。只用 select 看，
            # 不呼叫 recv：同一條 TLS 連線不能在兩個執行緒同時讀和寫
            while not gone.is_set():
                try:
                    if select.select([tls], [], [], 0.3)[0]:
                        gone.set()
                except (OSError, ValueError):
                    gone.set()
            for proc in list(current):
                if proc.poll() is None:
                    proc.kill()

        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()
        try:
            while not gone.is_set():
                source = sources[index]
                proc = subprocess.Popen(self._command(source, time.monotonic() - started, rate.mbps),
                                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        bufsize=0, creationflags=NO_WINDOW)
                current[:] = [proc]
                errors = _keep_errors(proc)
                sent = 0
                adjust = False
                rate.restart()
                try:
                    while not gone.is_set():
                        data = proc.stdout.read(64 * 1024)
                        if not data:
                            break
                        before = time.monotonic()
                        tls.sendall(data)
                        adjust = rate.add(len(data), time.monotonic() - before)
                        if not sent:
                            self.log(f"🎥 開始擷取畫面（{source[0]}，每秒 {source[1]} 張）")
                            failures = 0
                            worked = True
                            if index and sources[0][0] == DIRECT:
                                self.no_direct = True
                        sent += len(data)
                        if adjust:
                            self.log(f"📶 依網路速度把畫面流量改成 {rate.mbps:.1f} Mbps")
                            break
                finally:
                    _stop_process(proc)
                if gone.is_set():
                    break
                if adjust:
                    continue
                # 鎖定畫面、UAC 視窗、改解析度時擷取會中斷，這是正常的，過一下再接上
                failures += 1
                if failures <= 3:
                    self.log(f"↻ 畫面擷取中斷（{source[0]}），重新開始：{' / '.join(errors) or '沒有錯誤訊息'}")
                # 完全沒畫面才換方法。用過沒問題的先不換：鎖定畫面時每種方法都會失敗，
                # 換了的話解鎖後可能停在最吃 CPU 的那種
                if not sent and (not worked or failures > 20):
                    index = (index + 1) % len(sources)
                    worked = False
                gone.wait(min(0.3 * failures, 3))
        finally:
            gone.set()
            watcher.join(2)


# ─────────────────────────── 控制端：觀看視窗 ───────────────────────────

def _player_command(title):
    return [
        find_tool("ffplay"), "-hide_banner", "-loglevel", "error", "-nostats", "-autoexit", "-an", "-sn",
        "-window_title", title, "-x", "1280", "-y", "720",
        "-fflags", "nobuffer", "-flags", "low_delay", "-probesize", "50000", "-analyzeduration", "0",
        "-framedrop", "-sync", "ext", "-f", "mpegts", "-i", "pipe:0",
    ]


class ScreenViewer:
    """開一個視窗看一台電腦的畫面。open() 會等待連線，不要在鍵鼠掛勾的執行緒呼叫。"""

    def __init__(self, host, password, log=print, on_close=lambda: None):
        self.host, self.password, self.log, self.on_close = host, password, log, on_close
        self.name = host
        self.sock = self.proc = None
        self.closed = threading.Event()

    def open(self):
        if not available():
            raise RuntimeError("看畫面需要 Python 3.13 以上")
        if not find_tool("ffplay"):
            raise RuntimeError("找不到 ffplay，請先安裝 FFmpeg")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SOCKET_BUFFER)   # 要在連線前設定才有效
            sock.settimeout(5)
            sock.connect((self.host, TCP_PORT))
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            f = sock.makefile("rb")
            hello = _read_json(f)
            if hello.get("app") != APP_ID or "nonce" not in hello:
                raise ConnectionError("對方不是 LAN KVM 被控端")
            self.name = hello.get("name") or self.host
            if not hello.get("screen"):
                raise RuntimeError(f"{self.name} 沒有開放畫面")
            _send_json(sock, {"type": "screen", "name": HOSTNAME})
            result = _read_json(f)
            if not result.get("ok"):
                raise RuntimeError(result.get("error") or "對方拒絕")
            try:
                sock = _tls(sock, self.password, hello["nonce"], server_side=False)
            except (ssl.SSLError, ConnectionError) as ex:
                raise PermissionError("加密握手失敗，請確認兩邊密碼相同") from ex
            sock.settimeout(None)     # 對方鎖定畫面時可能很久沒有資料，不能當成斷線
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            self.sock = sock
            self.proc = subprocess.Popen(_player_command(f"LAN KVM 畫面 － {self.name}"),
                                         stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                         stderr=subprocess.PIPE, bufsize=0, creationflags=NO_WINDOW)
        except BaseException:
            sock.close()
            raise
        self.log(f"📺 開啟 {self.name} 的畫面（{sock.version()} 加密）")
        errors = _keep_errors(self.proc)
        threading.Thread(target=self._receive, args=(errors,), daemon=True).start()
        threading.Thread(target=self._watch_window, daemon=True).start()
        return self

    def _receive(self, errors):
        reason = "對方已停止傳送"
        try:
            while True:
                data = self.sock.recv(64 * 1024)
                if not data:
                    break
                view = memoryview(data)
                while view:           # 沒有緩衝的管線一次可能只寫進一部分
                    view = view[self.proc.stdin.write(view):]
        except (OSError, ValueError) as ex:
            reason = "視窗已關閉" if self.proc.poll() is not None else f"連線中斷（{ex}）"
            if self.proc.poll() and errors:
                reason += "：" + " / ".join(errors)
        self._finish(reason)

    def _watch_window(self):
        # 對方畫面沒有資料時 _receive 會停在 recv，使用者按 X 關視窗要靠這裡發現
        self.proc.wait()
        self._finish("視窗已關閉")

    def _finish(self, reason):
        if self.closed.is_set():
            return
        self.closed.set()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)   # 只 close 的話，另一個執行緒的 recv 不會醒來
        except OSError:
            pass
        if self.proc.poll() is None:
            self.proc.kill()
        self.log(f"📺 {self.name} 的畫面已關閉：{reason}")
        self.on_close()

    def close(self):
        if self.proc:
            self._finish("使用者關閉")


# ─────────────────────────── 執行 ───────────────────────────

def check():
    print(f"Python {sys.version.split()[0]}，TLS-PSK：{'可用' if available() else '不可用（需要 3.13 以上）'}")
    for tool in ("ffmpeg", "ffplay"):
        print(f"{tool}：{find_tool(tool) or '找不到'}")
    if not find_tool("ffmpeg"):
        return
    server = ScreenServer("check")
    for source in server.sources(server.pick_encoder()[0]):
        cmd = server._command(source, 0, server.mbps)
        cmd[cmd.index("-loglevel") + 1] = "info"
        at = cmd.index("-c:v")
        cmd[at:at] = ["-t", "5"]
        cmd.insert(1, "-benchmark")
        try:
            res = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
                                 creationflags=NO_WINDOW)
        except subprocess.TimeoutExpired:
            print(f"{source[0]}：不可用（30 秒內沒有完成）")
            continue
        text = res.stderr.decode("utf-8", "replace")
        if res.returncode or not res.stdout:
            print(f"{source[0]}：不可用：" + " / ".join(text.strip().splitlines()[-3:]))
            continue
        frames = re.findall(r"frame=\s*(\d+)", text)
        bench = re.search(r"bench: utime=([\d.]+)s stime=([\d.]+)s rtime=([\d.]+)s", text)
        line = f"{source[0]}：可用，5 秒編了 {frames[-1] if frames else '?'} 張（目標 {source[1] * 5}）"
        if bench:
            user, system, real = map(float, bench.groups())
            line += f"，約占全部 CPU 的 {(user + system) / max(real, 0.1) / (os.cpu_count() or 1):.0%}"
        print(line)


def main():
    ap = argparse.ArgumentParser(description="LAN KVM 的即時畫面")
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--view", metavar="IP", help="開視窗看這台電腦的畫面")
    group.add_argument("--check", action="store_true", help="檢查這台能不能擷取與編碼")
    ap.add_argument("--password", help="配對密碼（預設和 lan_kvm_win.py 讀同一個檔案）")
    ap.add_argument("--password-file", help="從檔案讀配對密碼")
    args = ap.parse_args()
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")   # cp950 印不出表情符號時不要讓程式中斷
    if args.check:
        check()
        return
    from lan_kvm_win import load_password
    try:
        viewer = ScreenViewer(args.view, load_password(args)).open()
    except (OSError, RuntimeError, ValueError) as ex:
        print(f"⚠️ 無法開啟畫面：{ex}")
        sys.exit(1)
    try:
        while not viewer.closed.wait(0.2):
            pass
    except KeyboardInterrupt:
        viewer.close()


if __name__ == "__main__":
    main()
