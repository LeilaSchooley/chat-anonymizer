#!/usr/bin/env bash
# Build a Linux AppImage. Python is not required on the machine that runs it.
set -euo pipefail
cd "$(dirname "$0")"

export PATH="${HOME}/.local/bin:${PATH}"
ROOT="$(pwd)"
DIST="${ROOT}/dist"
APPDIR="${DIST}/ChatAnonymizer.AppDir"
VERSION="$(python3 -c "import tomllib; print(tomllib.load(open('pyproject.toml','rb'))['project']['version'])")"

uv --cache-dir .uv-cache sync --locked --inexact
uv --cache-dir .uv-cache pip install pyinstaller 'en_core_web_sm @ https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl'
uv run --inexact python -c "import PyInstaller, en_core_web_sm; assert en_core_web_sm.__version__ == '3.8.0'"

uv run --inexact python -m PyInstaller --noconfirm --onedir --windowed \
  --name ChatAnonymizer \
  --distpath "${DIST}" \
  --collect-data spacy \
  --collect-data presidio_analyzer \
  --collect-data presidio_anonymizer \
  --collect-all en_core_web_sm \
  --collect-data tldextract \
  --collect-all tkinterdnd2 \
  --copy-metadata en_core_web_sm \
  --collect-all python_calamine \
  --add-data 'tests/fixtures/workbook.xlsx:selftest' \
  gui_launcher.py

# Presidio opens default YAML as <subpackage>/../conf/. PyInstaller stores the
# Python modules in the archive, so those directories are absent and ".." cannot
# be traversed even though conf/ itself was collected.
mkdir -p \
  "${DIST}/ChatAnonymizer/_internal/presidio_analyzer/recognizer_registry" \
  "${DIST}/ChatAnonymizer/_internal/presidio_analyzer/nlp_engine"

rm -rf "${APPDIR}"
mkdir -p "${APPDIR}/usr/bin" "${APPDIR}/usr/share/icons/hicolor/256x256/apps"
cp -a "${DIST}/ChatAnonymizer/." "${APPDIR}/usr/bin/"
cp "${ROOT}/assets/chat-anonymizer.png" "${APPDIR}/chat-anonymizer.png"
cp "${ROOT}/assets/chat-anonymizer.png" "${APPDIR}/usr/share/icons/hicolor/256x256/apps/chat-anonymizer.png"
cat > "${APPDIR}/chat-anonymizer.desktop" << EOF
[Desktop Entry]
Type=Application
Name=Chat Anonymizer
Exec=ChatAnonymizer
Icon=chat-anonymizer
Comment=Redact personal information from chats and files
Categories=Utility;
StartupWMClass=Tk
EOF
cat > "${APPDIR}/AppRun" << 'EOF'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "${HERE}/usr/bin/ChatAnonymizer" "$@"
EOF
chmod +x "${APPDIR}/AppRun"

if [[ ! -x "${ROOT}/.tools/appimagetool" ]]; then
  mkdir -p "${ROOT}/.tools"
  curl -fsSL -o "${ROOT}/.tools/appimagetool.AppImage" \
    https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage
  chmod +x "${ROOT}/.tools/appimagetool.AppImage"
  (cd "${ROOT}/.tools" && ./appimagetool.AppImage --appimage-extract >/dev/null)
  ln -sfn squashfs-root/AppRun "${ROOT}/.tools/appimagetool"
fi

ARCH=x86_64 "${ROOT}/.tools/appimagetool" --no-appstream "${APPDIR}" \
  "${DIST}/ChatAnonymizer-${VERSION}-linux-x86_64.AppImage"
chmod +x "${DIST}/ChatAnonymizer-${VERSION}-linux-x86_64.AppImage"

LOG="${ROOT}/build/self-test.log"
mkdir -p "${ROOT}/build"
"${DIST}/ChatAnonymizer-${VERSION}-linux-x86_64.AppImage" --self-test "${LOG}"
echo "Built ${DIST}/ChatAnonymizer-${VERSION}-linux-x86_64.AppImage"
