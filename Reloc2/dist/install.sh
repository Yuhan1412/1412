#!/bin/sh
# Reloc2 (reloc-revived) iStoreOS / OpenWrt 安装脚本
# 用法：在软路由上解压后进入目录，执行 sh install.sh
set -e
cd "$(dirname "$0")"

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64)        BIN="reloc-revived-amd64" ;;
  aarch64|arm64) BIN="reloc-revived-arm64" ;;
  *)
    echo "不支持的架构: $ARCH（只打包了 x86_64 和 aarch64）"
    exit 1
    ;;
esac

echo "架构 $ARCH，使用 $BIN"
install -m 0755 "$BIN" /usr/bin/reloc-revived
mkdir -p /etc/reloc-revived

cat > /etc/init.d/reloc-revived <<'EOF'
#!/bin/sh /etc/rc.common
START=99
USE_PROCD=1

start_service() {
	mkdir -p /etc/reloc-revived
	procd_open_instance
	procd_set_param command /usr/bin/reloc-revived \
		-addr 0.0.0.0:8463 \
		-ui 0.0.0.0:8464 \
		-state /etc/reloc-revived/state.json
	procd_set_param respawn
	procd_set_param stdout 1
	procd_set_param stderr 1
	procd_close_instance
}
EOF
chmod +x /etc/init.d/reloc-revived

/etc/init.d/reloc-revived enable
/etc/init.d/reloc-revived restart
sleep 2

if wget -qO- http://127.0.0.1:8464/healthz 2>/dev/null | grep -q ok; then
  echo "安装成功，服务已启动并设为开机自启。"
  echo "选点页: http://192.168.5.10:8464/ （把 IP 换成软路由实际 LAN IP）"
  echo "日志: logread | grep -i reloc"
else
  echo "服务没起来，看日志: logread | grep -i reloc"
  exit 1
fi
