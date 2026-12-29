# LAN KVM

用一組鍵盤滑鼠，按快捷鍵輪流操控多台 Linux 電腦。Windows 也可以當控制端或被控端（見下方）。透過區網（Wi-Fi 或有線網路）連線。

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

| 快捷鍵 | 功能 |
| --- | --- |
| `Ctrl+Alt+1`…`9` | 切到第 N 台；已經在第 N 台時，再按一次切回本機 |
| `Ctrl+Alt+0` | 直接回到本機 |
| `Scroll Lock` | 依序輪流切換 |

## 背景執行

把配對密碼寫進 `~/.config/lan_kvm/password`（建議 `chmod 600`），然後：

```bash
python3 lan_kvm.py --server
```

```bash
python3 lan_kvm.py --connect 192.168.1.23 192.168.1.24
```

筆電可以加上 `--ac-only`，只有插電時才開放控制；用電池時會關掉連線和虛擬鍵鼠，插電後自動恢復。暫停和恢復時會跳桌面通知（使用 `notify-send`）：

```bash
python3 lan_kvm.py --server --ac-only
```

`--connect` 可填多個 IP，斷線會自動重連。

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

## 用 Windows 當控制端

Windows 可以當**控制端**，用它的鍵盤滑鼠操控跑被控端的 Linux 電腦。程式是 `lan_kvm_win.py`，只用 Python 標準函式庫，不需要裝其他套件，也不需要系統管理員權限。

1. 安裝 Python 3.8 以上：從 python.org 下載，或在 PowerShell 執行 `winget install Python.Python.3.12`。
2. 取得程式：`git clone https://github.com/yfl25565/lan_kvm.git`，或在 GitHub 上下載 ZIP 解壓縮。
3. 被控的 Linux 電腦照上面的方式開好被控端（`python3 lan_kvm.py --server`，或視窗按「開始」）。
4. 在 Windows 的 PowerShell 或命令提示字元：

```bat
cd lan_kvm
py lan_kvm_win.py
```

不加參數時會搜尋區網，列出找到的被控端讓你選，再問配對密碼。也可以直接指定 IP（快捷鍵順序照 IP 順序）：

```bat
py lan_kvm_win.py --connect 192.168.1.23 192.168.1.24
```

快捷鍵和 Linux 版相同：`Ctrl+Alt+1`…`9`、`Ctrl+Alt+0`、`Scroll Lock`。主控台視窗的標題會顯示目前在操控哪一台。在本機時按 `Ctrl+C` 或關掉視窗結束。

密碼可以寫在 `%APPDATA%\lan_kvm\password`，就不用每次輸入。`--scan` 只列出找到的被控端。

注意：

- 操控遠端時，本機游標會停在螢幕中央，並暫時關掉 Windows 的「增強指標的準確性」、把指標速度設成中間值，讓送出去的是滑鼠原始位移（不然兩邊各加速一次會很難控制）。切回本機或結束程式時會還原；就算程式當掉沒還原，登出再登入也會恢復，因為沒有寫進設定檔。
- `Ctrl+Alt+Del` 和 `Win+L` 是 Windows 保留的組合鍵，攔不下來，按了會在 Windows 本機生效。
- 前景是用系統管理員身分執行的視窗（例如工作管理員）時，Windows 不讓一般程式攔截鍵盤滑鼠。需要的話，改用「以系統管理員身分執行」開 PowerShell 再執行。
- 搜尋不到時，多半是 Windows 防火牆或網路設定成「公用」擋住了廣播回應，直接用 `--connect IP` 即可。

## 用 Windows 當被控端

程式是 `lan_kvm_win_server.py`，要和 `lan_kvm_win.py` 放在同一個資料夾。安裝 Python 後，用**系統管理員身分**開 PowerShell 執行（路徑換成自己的 `pythonw.exe`）：

```powershell
powershell -ExecutionPolicy Bypass -File install_win_server.ps1 -PythonW "C:\Python313\pythonw.exe"
```

它會設定登入後自動啟動，並在防火牆對同一個區網開放 TCP 24800 與 UDP 24801。第一次啟動會跳出視窗問配對密碼。加上 `-AllowScreen` 會開放即時畫面，加上 `-Remove` 可以取消。

- 重新設定密碼：`python lan_kvm_win_server.py --set-password`，然後重新啟動排程工作「LAN KVM Server」。
- 紀錄在 `%LOCALAPPDATA%\lan_kvm\server.log`。
- Windows 不讓它操控登入／鎖定畫面、UAC 確認視窗，以及用系統管理員身分執行的視窗。

## 即時畫面

在 Windows 控制端看 Windows 被控端的畫面。在控制端按 ``Ctrl+Alt+` ``（數字 1 左邊的鍵）開關視窗；看的是正在操控的那台，在本機時看最近操控過的那台。

- 兩台都要有 Python 3.13 以上。
- **被控端**：裝 FFmpeg（`winget install Gyan.FFmpeg.Essentials`），並用 `--allow-screen` 執行 `lan_kvm_win_server.py`（安裝腳本加 `-AllowScreen`）。預設不開放畫面。
- **控制端**：裝 PyAV（`py -m pip install av`）就會用低延遲視窗。沒裝時用 ffplay，延遲較高，這時控制端也要裝 FFmpeg。
- 畫面內容會加密，同時只能有一個人看。只擷取第一個螢幕，沒有聲音。
- 會自動選用顯示卡編碼，並在網路變慢時降低流量。鎖定畫面、UAC 視窗或改解析度時畫面會停住，之後自動接回。

除錯用的環境變數（設在控制端，重新啟動後生效）：

| 變數 | 作用 |
| --- | --- |
| `LANKVM_VIEWER=ffplay` | 不用低延遲視窗，改用 ffplay |
| `LANKVM_CURSOR=video` | 游標畫在影片裡，不分開送 |

在被控端執行 `py lan_screen.py --check`，可以看 ffmpeg 的哪種擷取方式能用，以及大約占多少 CPU。

實測延遲（i3-6100、60 Hz 的被控端，144 Hz 的控制端，有線網路）：游標中位數 15 ms，畫面內容中位數 55 ms。

## 安全性

- 密碼不會明文傳送，但**按鍵內容沒有加密**（即時畫面有加密），請只在信任的網路使用。
- `input` 群組的成員可以讀取這台電腦的所有鍵盤輸入。

## 狀態

兩台實體電腦透過 Wi-Fi 操控已實測正常。
