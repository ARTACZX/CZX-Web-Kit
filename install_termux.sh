#!/data/data/com.termux/files/usr/bin/bash
# CZX Web Kit installer for Android Termux
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"

if [ ! -f "$DIR/secrecon.py" ]; then
  echo "[!] Run this installer from the extracted CZX Web Kit directory."
  exit 1
fi

printf '\n== CZX Web Kit | Termux Setup ==\n'
pkg update -y
pkg install -y python openssl ca-certificates
python -m pip install --upgrade pip
python -m pip install -r "$DIR/requirements.txt"

mkdir -p "$PREFIX/bin"
cat > "$PREFIX/bin/czx" <<EOF
#!/data/data/com.termux/files/usr/bin/sh
exec python "$DIR/secrecon.py" "\$@"
EOF
chmod +x "$PREFIX/bin/czx"

printf '\n[+] Installation complete.\n'
printf '    Check: czx --version\n'
printf '    Help:  czx --help\n'
printf '    Scan:  czx example.com --yes --format both\n'
printf '\nOnly assess systems you own or are explicitly authorized to test.\n'
