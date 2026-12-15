#!/usr/bin/env bash
# LAN KVM 一次性設定：安裝套件、給目前使用者讀寫鍵盤滑鼠裝置的權限、開防火牆。
# 每一台要用的電腦（控制端、被控端）都執行一次：  bash setup.sh
set -euo pipefail

USER_NAME="${SUDO_USER:-$USER}"
echo "==> 安裝 python3-evdev、GTK3、藍牙、桌面通知"
sudo apt-get install -y python3-evdev python3-gi gir1.2-gtk-3.0 bluez libnotify-bin

echo "==> 把 $USER_NAME 加入 input 群組（才能讀鍵盤滑鼠）"
sudo usermod -aG input "$USER_NAME"

echo "==> 允許 input 群組使用 /dev/uinput（被控端要建立虛擬鍵盤滑鼠）"
echo 'KERNEL=="uinput", GROUP="input", MODE="0660", OPTIONS+="static_node=uinput"' \
  | sudo tee /etc/udev/rules.d/99-lan-kvm-uinput.rules >/dev/null
echo uinput | sudo tee /etc/modules-load.d/lan-kvm-uinput.conf >/dev/null
sudo modprobe uinput
sudo udevadm control --reload-rules
sudo udevadm trigger --name-match=uinput || true

# 直接看設定檔，不比對 ufw status 的文字（中文系統會顯示翻譯過的訊息）
if command -v ufw >/dev/null && grep -qi '^ENABLED=yes' /etc/ufw/ufw.conf; then
  echo "==> 防火牆 ufw 放行 TCP 24800 / UDP 24801"
  sudo ufw allow 24800/tcp
  sudo ufw allow 24801/udp
fi

echo
echo "✅ 完成！請「登出再登入」（或重開機）讓 input 群組生效，然後執行："
echo "   python3 lan_kvm.py"
