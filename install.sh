#!/bin/sh
# confops をこのホストに入れる (再実行で更新。設定は残す)。
#   sudo ./install.sh                 # target/release/confops があれば使い、なければ cargo でビルドする
#   sudo ./install.sh path/to/confops # ビルド済みのバイナリを使う
set -eu
cd "$(dirname "$0")"

[ "$(id -u)" = 0 ] || { echo "root で実行する (sudo ./install.sh)" >&2; exit 1; }

bin=${1:-}
if [ -z "$bin" ]; then
  if [ -x target/release/confops ]; then
    bin=target/release/confops
  elif command -v cargo >/dev/null 2>&1; then
    echo "cargo build --release ..."
    # root の cargo がなければ、リポジトリの持ち主でビルドする
    owner=$(stat -c %U .)
    if [ "$owner" != root ] && command -v sudo >/dev/null 2>&1; then
      sudo -u "$owner" -H sh -c 'cargo build --release --locked'
    else
      cargo build --release --locked
    fi
    bin=target/release/confops
  else
    echo "バイナリがない。cargo build --release してから実行するか、ビルド済みのバイナリを引数に渡す" >&2
    exit 1
  fi
fi


install -d -m 0755 /opt/confops /etc/confops /etc/confops/rules.d
install -d -m 0700 /var/lib/confops
install -m 0755 "$bin" /opt/confops/confops
ln -sf /opt/confops/confops /usr/local/bin/confops
install -m 0644 README.md /opt/confops/README.md
install -m 0644 config/confops.example.yaml /opt/confops/config.example.yaml

[ -e /etc/confops/config.yaml ] || install -m 0640 config/confops.example.yaml /etc/confops/config.yaml
[ -e /etc/confops/accepted.tsv ] || install -m 0640 config/accepted.example.tsv /etc/confops/accepted.tsv
if [ ! -e /etc/confops/secrets.env ]; then
  umask 077
  printf '# Slack Incoming Webhook\nSLACK_WEBHOOK_URL=\n# リリースノートの読み取り (notify.releases) に使う Claude API の鍵\nANTHROPIC_API_KEY=\n' > /etc/confops/secrets.env
fi
chmod 0600 /etc/confops/secrets.env

install -m 0644 systemd/confops.service systemd/confops.timer /etc/systemd/system/
systemctl daemon-reload

/usr/local/bin/confops --version
/usr/local/bin/confops rules >/dev/null && echo "設定と規則: OK (/etc/confops/config.yaml)"
cat <<'MSG'

次の手順:
  sudoedit /etc/confops/config.yaml    # software と notify を確認
  sudoedit /etc/confops/secrets.env    # SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
  sudo /usr/local/bin/confops check            # このホストを評価して表示 (状態 DB は使わない)
  sudo /usr/local/bin/confops test-notify      # Slack に届くか
  sudo /usr/local/bin/confops run --dry-run    # 通知は送らず内容を表示
  sudo systemctl enable --now confops.timer   # 毎日 05:15
MSG
