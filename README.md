# LAN KVM

用一組鍵盤滑鼠，按快捷鍵輪流操控多台 Linux 電腦。可以走 Wi-Fi（區網）或藍牙，並隨時手動切換。

支援 X11 與 Wayland（直接讀寫 `/dev/input` 與 `/dev/uinput`）。

## 安裝

每一台電腦（控制端和被控端）都執行一次，然後登出再登入：

```bash
bash setup.sh
```

`setup.sh` 適用於 Ubuntu／Debian。它會安裝套件、把目前使用者加入 `input` 群組，並在 ufw 啟用時放行 TCP 24800 與 UDP 24801。

## 使用

```bash
python3 lan_kvm.py
```

1. **被控端**：打開「讓別台控制我」，設定配對密碼，按「開始」。
2. **控制端**：打開「控制別台電腦」，按「搜尋」，選一台並輸入相同密碼，按「連線」。

要用藍牙，兩台必須先在系統的藍牙設定裡配對一次。

| 快捷鍵 | 功能 |
| --- | --- |
| `Ctrl+Alt+1`…`9` | 切到第 N 台；已經在第 N 台時，再按一次切回本機 |
| `Ctrl+Alt+0` | 直接回到本機 |
| `Scroll Lock` | 依序輪流切換 |
| `Ctrl+Alt+B` | 目前（或上次）操控的那台，在 Wi-Fi 與藍牙之間切換 |

切換連線方式時，兩台都會跳桌面通知（使用 `notify-send`）。

## 背景執行

把配對密碼寫進 `~/.config/lan_kvm/password`（建議 `chmod 600`），然後：

```bash
python3 lan_kvm.py --server
```

```bash
python3 lan_kvm.py --connect 192.168.1.23 AA:BB:CC:DD:EE:FF
```

筆電可以加上 `--ac-only`，只有插電時才開放控制；用電池時會關掉連線和虛擬鍵鼠，插電後自動恢復：

```bash
python3 lan_kvm.py --server --ac-only
```

`--connect` 可填 IP 或藍牙位址，斷線會自動重連。重連時沿用目前選的連線方式，不會自動換成另一種。

### 登入後自動啟動

`install_service.sh` 會把上面的背景模式裝成 systemd 使用者服務（不需要 sudo），並詢問配對密碼、存成只有自己能讀的檔案：

```bash
bash install_service.sh server
```

```bash
bash install_service.sh server --ac-only
```

```bash
bash install_service.sh client 192.168.1.23
```

`status` 看狀態與紀錄，`remove` 取消自動啟動。服務會直接執行這個資料夾裡的程式，所以 `git pull` 之後要重新啟動才會用到新版：

```bash
systemctl --user restart lan-kvm.service
```

同一台電腦不要同時開背景服務和視窗版，兩個會搶鍵盤滑鼠或網路埠。

## 安全性

- 走 Wi-Fi 時，密碼不會明文傳送，但**按鍵內容沒有加密**，請只在信任的網路使用。
- 藍牙連線要求配對，並使用藍牙本身的加密。
- `input` 群組的成員可以讀取這台電腦的所有鍵盤輸入。

## 狀態

兩台實體電腦已成功從 Wi-Fi 切到藍牙。藍牙下的操作流暢度與斷線切回還沒有完整驗證。
