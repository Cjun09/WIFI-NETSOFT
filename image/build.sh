#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
build_dir="${ARMBIAN_BUILD_DIR:-${HOME}/armbian-build-pisowifi}"
build_ref="${ARMBIAN_BUILD_REF:-main}"
board="${PISOWIFI_BOARD:-orangepione}"

if [[ ! -d "${build_dir}/.git" ]]; then
    if [[ -e "${build_dir}" ]]; then
        echo "Build directory exists but is not an Armbian build checkout: ${build_dir}" >&2
        exit 1
    fi
    git clone --depth 1 --branch "${build_ref}" https://github.com/armbian/build.git "${build_dir}"
fi

if [[ ! -x "${build_dir}/compile.sh" || ! -d "${build_dir}/config/boards" ]]; then
    echo "ARMBIAN_BUILD_DIR must point to an Armbian build framework checkout." >&2
    exit 1
fi

customizer="${build_dir}/userpatches/customize-image.sh"
if [[ -f "${customizer}" ]] && ! grep -q "PISOWIFI_IMAGE_BUILD" "${customizer}"; then
    echo "Refusing to overwrite an unrelated Armbian userpatches/customize-image.sh." >&2
    exit 1
fi

overlay="${build_dir}/userpatches/overlay/pisowifi"
overlay_marker="${build_dir}/userpatches/.pisowifi-image-overlay"
if [[ -e "${overlay}" && ! -f "${overlay_marker}" ]]; then
    echo "Refusing to overwrite an unrelated ${overlay} directory." >&2
    exit 1
fi

install -d "${build_dir}/userpatches" "${overlay}/opt/pisowifi-image/source"
install -m 0755 "${repo_root}/image/customize-image.sh" "${customizer}"
touch "${overlay_marker}"
cp -a "${repo_root}/image/overlay/." "${overlay}/"

install -m 0644 \
    "${repo_root}/app.py" \
    "${repo_root}/bandwidth_helper.py" \
    "${repo_root}/coin_reader.py" \
    "${repo_root}/redirect_server.py" \
    "${repo_root}/requirements.txt" \
    "${repo_root}/install.sh" \
    "${overlay}/opt/pisowifi-image/source/"
cp -a "${repo_root}/templates" "${repo_root}/static" \
    "${overlay}/opt/pisowifi-image/source/"

cd "${build_dir}"
./compile.sh build \
    BOARD="${board}" \
    BRANCH=current \
    RELEASE=bookworm \
    BUILD_MINIMAL=yes \
    BUILD_DESKTOP=no \
    KERNEL_CONFIGURE=no

echo
echo "Image build finished. Find the Orange Pi image in:"
echo "  ${build_dir}/output/images"
