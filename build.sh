#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="6.1.0"
PKG_NAME="tuxcut_${VERSION}_all.deb"
STAGE_DIR="${ROOT_DIR}/build/deb-stage"

echo "[*] Cleaning previous build artifacts..."
rm -rf "${ROOT_DIR}"/*.deb "${ROOT_DIR}"/*.rpm "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}/opt/tuxcut" "${STAGE_DIR}/lib/systemd/system"

echo "[*] Copying packaging skeleton..."
cp -a "${ROOT_DIR}/pkg/DEBIAN" "${STAGE_DIR}/"
cp -a "${ROOT_DIR}/pkg/usr" "${STAGE_DIR}/"

echo "[*] Installing application modules into /opt/tuxcut..."
mkdir -p "${STAGE_DIR}/opt/tuxcut/server" "${STAGE_DIR}/opt/tuxcut/client"
cp -a "${ROOT_DIR}/server/"*.py "${STAGE_DIR}/opt/tuxcut/server/"
cp -a "${ROOT_DIR}/client/"*.py "${STAGE_DIR}/opt/tuxcut/client/"
if [ -d "${ROOT_DIR}/client/images" ]; then
    cp -a "${ROOT_DIR}/client/images" "${STAGE_DIR}/opt/tuxcut/client/"
fi

# Create /opt/tuxcut/tuxcut and /opt/tuxcut/tuxcutd wrappers
cat <<'EOF' > "${STAGE_DIR}/opt/tuxcut/tuxcut"
#!/bin/bash
exec /usr/bin/python3 /opt/tuxcut/client/tuxcut.py "$@"
EOF

cat <<'EOF' > "${STAGE_DIR}/opt/tuxcut/tuxcutd"
#!/bin/bash
exec /usr/bin/python3 /opt/tuxcut/server/tuxcutd.py "$@"
EOF

# Install systemd unit in /lib/systemd/system
cp "${ROOT_DIR}/server/tuxcutd.service" "${STAGE_DIR}/lib/systemd/system/tuxcutd.service"

# Set Debian-compliant permissions
find "${STAGE_DIR}" -type d -exec chmod 0755 {} +
find "${STAGE_DIR}" -type f -exec chmod 0644 {} +
chmod 0755 "${STAGE_DIR}/DEBIAN/postinst" "${STAGE_DIR}/DEBIAN/prerm" "${STAGE_DIR}/DEBIAN/postrm"
chmod 0755 "${STAGE_DIR}/usr/bin/tuxcut" "${STAGE_DIR}/usr/bin/tuxcut-cli" "${STAGE_DIR}/usr/bin/tuxcutd"
chmod 0755 "${STAGE_DIR}/opt/tuxcut/tuxcut" "${STAGE_DIR}/opt/tuxcut/tuxcutd"
chmod 0755 "${STAGE_DIR}/opt/tuxcut/server/tuxcutd.py" "${STAGE_DIR}/opt/tuxcut/client/tuxcut.py"
chmod 0755 "${STAGE_DIR}/opt/tuxcut/client/images/icons2py.sh" 2>/dev/null || true

echo "[*] Building Debian package ${PKG_NAME}..."
dpkg-deb --build --root-owner-group "${STAGE_DIR}" "${ROOT_DIR}/${PKG_NAME}"

echo "[+] Built ${ROOT_DIR}/${PKG_NAME}"
echo "    Install on any Debian/Ubuntu/Kali PC with:"
echo "      sudo apt install ./${PKG_NAME}"
