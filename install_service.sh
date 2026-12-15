#!/usr/bin/env bash
# 讓 LAN KVM 登入後自動在背景執行（systemd 使用者服務，不需要 sudo）
#
#   被控端（例如筆電）：   bash install_service.sh server
#   被控端，插電才開放：   bash install_service.sh server --ac-only
#   控制端（例如桌機）：   bash install_service.sh client 192.168.1.23 [其他位址…]
#   移除自動啟動：         bash install_service.sh remove
#   看狀態 / 紀錄：        bash install_service.sh status
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
APP="$DIR/lan_kvm.py"
CONF="$HOME/.config/lan_kvm"
UNIT_DIR="$HOME/.config/systemd/user"
UNIT="$UNIT_DIR/lan-kvm.service"
MODE="${1:-}"

case "$MODE" in
  server)
    ARGS="--server"; DESC="被控端"
    case "${2:-}" in
      "") ;;
      --ac-only) ARGS="--server --ac-only"; DESC="被控端（插電才開放）" ;;
      *) echo "不認得的選項：$2"; exit 1 ;;
    esac ;;
  client)
    shift
    [ $# -ge 1 ] || { echo "請給要控制的電腦位址（IP 或藍牙位址），例如：bash install_service.sh client 192.168.1.23"; exit 1; }
    ARGS="--connect $*"; DESC="控制端 → $*" ;;
  remove)
    systemctl --user disable --now lan-kvm.service 2>/dev/null || true
    rm -f "$UNIT"; systemctl --user daemon-reload
    echo "已移除自動啟動（密碼檔 $CONF/password 保留，不要的話可自行刪除）"; exit 0 ;;
  status)
    systemctl --user status lan-kvm.service --no-pager || true
    echo; journalctl --user -u lan-kvm.service -n 30 --no-pager; exit 0 ;;
  *)
    sed -n '2,8p' "$0"; exit 1 ;;
esac

mkdir -p "$CONF" "$UNIT_DIR"
chmod 700 "$CONF"
if [ -s "$CONF/password" ]; then
  read -r -p "已經有存好的配對密碼，要改嗎？[y/N] " ans
  [[ "$ans" =~ ^[Yy] ]] && rm -f "$CONF/password"
fi
if [ ! -s "$CONF/password" ]; then
  read -r -s -p "配對密碼（兩台要一樣）： " PW; echo
  [ -n "$PW" ] || { echo "密碼不能是空的"; exit 1; }
  ( umask 077; printf '%s' "$PW" > "$CONF/password" )
fi

cat > "$UNIT" <<EOF
[Unit]
Description=LAN KVM $DESC
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 $APP $ARGS
Environment=PYTHONUNBUFFERED=1
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable lan-kvm.service >/dev/null
systemctl --user restart lan-kvm.service
sleep 1
systemctl --user --no-pager --lines=5 status lan-kvm.service || true
echo
echo "✅ 已設定為登入後自動在背景執行（$DESC）"
echo "   看紀錄：bash install_service.sh status"
echo "   停止並取消自動啟動：bash install_service.sh remove"
