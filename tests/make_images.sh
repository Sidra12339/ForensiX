#!/bin/bash
# Build test evidence images. Linux, run as root (needed to mount NTFS).
# Needs: dosfstools mtools ntfs-3g python3-pil libjpeg-turbo-progs
# Usage: bash make_images.sh OUTPUT_FOLDER
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1" && cd "$1"
rm -rf src mnt *.img truth.sha256
mkdir src mnt
python3 -I "$HERE/make_sources.py" src
(cd src && sha256sum * > ../truth.sha256)

# FAT32: copy five files, delete four
truncate -s 64M fat32.img
mkfs.fat -F 32 -n EVIDENCE fat32.img > /dev/null
export MTOOLS_SKIP_CHECK=1
for f in keep.txt note.txt report.pdf photo.jpg "Quarterly Plan 2026.png"; do mcopy -i fat32.img "src/$f" "::$f"; done
mdel -i fat32.img ::note.txt ::report.pdf ::photo.jpg "::Quarterly Plan 2026.png"

# NTFS: same files plus a large one and a sub-folder, then delete
truncate -s 64M ntfs.img
mkfs.ntfs -F -Q -L EVIDENCE ntfs.img > /dev/null
ntfs-3g ntfs.img mnt
mkdir mnt/secret
cp src/keep.txt src/note.txt src/report.pdf src/photo.jpg "src/Quarterly Plan 2026.png" mnt/
cp src/big.bin mnt/secret/
sync
rm mnt/note.txt mnt/report.pdf mnt/photo.jpg "mnt/Quarterly Plan 2026.png" mnt/secret/big.bin
umount mnt

python3 -I "$HERE/make_layouts.py" "$PWD"
