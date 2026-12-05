#!/bin/bash
# Cases where recovery is expected to fail. Linux, root.  Usage: bash limit_tests.sh FOLDER
set -e
mkdir -p "$1/mnt" && cd "$1"
python3 -c "import random;r=random.Random(5)
for n,s in [('a',8192),('b',8192),('c',8192),('frag',24576),('victim',20000),('new',20000)]:
    open(n+'.bin','wb').write(bytes(r.randrange(256) for _ in range(s)))"
export MTOOLS_SKIP_CHECK=1
# FAT32: only two small holes are free, so the new file must be fragmented
truncate -s 40M frag.img; mkfs.fat -F 32 -s 1 frag.img >/dev/null
for f in a b c; do mcopy -i frag.img $f.bin ::$f.bin; done
FREE=$(mdir -i frag.img :: | grep 'bytes free' | tr -dc '0-9')
truncate -s $FREE filler.bin; mcopy -i frag.img filler.bin ::filler.bin
mdel -i frag.img ::a.bin ::c.bin
head -c 16384 frag.bin > split.bin
mcopy -i frag.img split.bin ::split.bin
mshowfat -i frag.img ::split.bin
mdel -i frag.img ::split.bin
# NTFS: delete a file, then fill the whole volume so its clusters are reused
truncate -s 8M over.img; mkfs.ntfs -F -Q -s 512 over.img >/dev/null 2>&1
ntfs-3g over.img mnt
cp victim.bin mnt/; sync; rm mnt/victim.bin; sync
dd if=/dev/urandom of=mnt/new.bin bs=64k 2>/dev/null || true
umount mnt
