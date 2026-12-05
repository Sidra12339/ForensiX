"""Partitioned image and fragmented-file images for carving."""
import os
import random
import struct
import sys

work = sys.argv[1]
rng = random.Random(11)


def read(name):
    with open(os.path.join(work, name), "rb") as f:
        return f.read()


def write(name, data):
    with open(os.path.join(work, name), "wb") as f:
        f.write(data)


# MBR disk: partition 1 = FAT32, partition 2 = NTFS
fat, ntfs = read("fat32.img"), read("ntfs.img")
mbr = bytearray(2048 * 512)
start1, n1 = 2048, len(fat) // 512
start2, n2 = start1 + n1, len(ntfs) // 512
for i, (kind, start, count) in enumerate([(0x0C, start1, n1), (0x07, start2, n2)]):
    mbr[446 + 16 * i + 4] = kind
    struct.pack_into("<II", mbr, 446 + 16 * i + 8, start, count)
mbr[510:512] = b"\x55\xaa"
write("disk_mbr.img", bytes(mbr) + fat + ntfs)


def noise(blocks):
    return bytes(rng.randrange(256) for _ in range(blocks * 512))


# each file split in two parts with a gap of 6 blocks of random data
for name, source in [("gap_png.img", "src/Quarterly Plan 2026.png"), ("gap_jpg.img", "src/photo.jpg")]:
    data = read(source)
    data_blocks = data + bytes(-len(data) % 512)
    cut = (len(data_blocks) // 1024) * 512
    write(name, noise(4) + data_blocks[:cut] + noise(6) + data_blocks[cut:] + noise(4))
