#!/usr/bin/env bash
set -euo pipefail

# 用法示例：
# export GITEA_URL="https://git.yourdomain.com"
# export GITEA_REPO="yourname/hy2shim"
# export GITEA_TOKEN="你的Token（需勾选 write:repository 和 write:package 权限）"
# ./scripts/release-gitea.sh 1.0.1

export GITEA_URL="https://gitea.home.jiangxicheng.online"
export GITEA_REPO="local/hy2shim"
export GITEA_TOKEN="8155a59cca655974ca34e697e335666ec91e0dbb"

VERSION_RAW="${1:-}"
if [[ -z "$VERSION_RAW" ]]; then
  echo "Usage: $0 <version> (e.g. 1.0.1)"
  exit 1
fi
VERSION="${VERSION_RAW#v}"
TAG="v${VERSION}"

: "${GITEA_URL:?请先设置 GITEA_URL}"
: "${GITEA_REPO:?请先设置 GITEA_REPO（格式 owner/repo）}"
: "${GITEA_TOKEN:?请先设置 GITEA_TOKEN}"
GITEA_URL="${GITEA_URL%/}"
GITEA_OWNER="${GITEA_OWNER:-${GITEA_REPO%%/*}}"

# 可选：指定 Debian 发行版代号与组件（常见如 bookworm/noble 或通用 all/main）
DEB_DISTRO="${DEB_DISTRO:-all}"
DEB_COMPONENT="${DEB_COMPONENT:-main}"

for cmd in go nfpm git curl python3; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "缺少依赖命令: $cmd"; exit 1; }
done

echo "==> [1/5] 构建 v${VERSION} 二进制与 deb/rpm 包..."
make clean
make tidy
VERSION="$VERSION" make package

echo "==> [2/5] 提交 Tag ${TAG} 到 Gitea..."
if git rev-parse "$TAG" >/dev/null 2>&1; then
  echo "Tag ${TAG} 已存在，直接推送..."
else
  git tag -a "$TAG" -m "Release ${TAG}"
fi
git push origin HEAD
git push origin "$TAG"

echo "==> [3/5] 发布到 Gitea Releases (${TAG})..."
CREATE_PAYLOAD=$(python3 -c 'import json,sys; print(json.dumps({
  "tag_name": sys.argv[1],
  "name": "hy2shim " + sys.argv[1],
  "body": "Automated release containing static binaries, .deb, and .rpm packages.",
  "draft": False,
  "prerelease": False
}))' "$TAG")

RESP=$(curl -sS -w "\n%{http_code}" -X POST \
  -H "Authorization: token ${GITEA_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "$CREATE_PAYLOAD" \
  "${GITEA_URL}/api/v1/repos/${GITEA_REPO}/releases")

HTTP_CODE=$(echo "$RESP" | tail -n1)
BODY=$(echo "$RESP" | sed '$d')

if [[ "$HTTP_CODE" == "201" ]]; then
  REL_ID=$(echo "$BODY" | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")
elif [[ "$HTTP_CODE" == "409" ]]; then
  REL_ID=$(curl -sS -H "Authorization: token ${GITEA_TOKEN}" \
    "${GITEA_URL}/api/v1/repos/${GITEA_REPO}/releases/tags/${TAG}" \
    | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")
else
  echo "创建 Release 失败 (HTTP $HTTP_CODE): $BODY"
  exit 1
fi

for file in dist/*.deb dist/*.rpm dist/hy2shim-amd64 dist/hy2shim-arm64 dist/SHA256SUMS; do
  [[ -f "$file" ]] || continue
  fname=$(basename "$file")
  echo "    [Release] uploading ${fname}..."
  curl -sS --fail -X POST \
    -H "Authorization: token ${GITEA_TOKEN}" \
    -F "attachment=@${file}" \
    "${GITEA_URL}/api/v1/repos/${GITEA_REPO}/releases/${REL_ID}/assets?name=${fname}" >/dev/null
done

echo "==> [4/5] 推送 .deb 到 Gitea Debian 软件源 (dist=${DEB_DISTRO}, comp=${DEB_COMPONENT})..."
for file in dist/*.deb; do
  [[ -f "$file" ]] || continue
  fname=$(basename "$file")
  echo "    [APT Repo] uploading ${fname}..."
  curl -sS --fail -X PUT \
    -H "Authorization: token ${GITEA_TOKEN}" \
    --upload-file "${file}" \
    "${GITEA_URL}/api/packages/${GITEA_OWNER}/debian/pool/${DEB_DISTRO}/${DEB_COMPONENT}/upload" >/dev/null
done

echo "==> [5/5] 推送 .rpm 到 Gitea RPM 软件源..."
for file in dist/*.rpm; do
  [[ -f "$file" ]] || continue
  fname=$(basename "$file")
  echo "    [RPM Repo] uploading ${fname}..."
  curl -sS --fail -X PUT \
    -H "Authorization: token ${GITEA_TOKEN}" \
    --upload-file "${file}" \
    "${GITEA_URL}/api/packages/${GITEA_OWNER}/rpm/upload" >/dev/null
done

echo "✅ 发布完成！"
echo "   Release:   ${GITEA_URL}/${GITEA_REPO}/releases/tag/${TAG}"
echo "   APT 源地址: ${GITEA_URL}/api/packages/${GITEA_OWNER}/debian"
echo "   RPM 源地址: ${GITEA_URL}/api/packages/${GITEA_OWNER}/rpm"