# XFS superblock fixture (SEAM-04 §3.2 step 2, WP-M0-12 task 3)

`pool-3f1c2d4e.sector0.hex` holds the first 512 bytes of a real XFS image, written as hex with 32 bytes per line. The
codec under test did not produce it (F24): `mkfs.xfs` wrote it, and two independent tools read its UUID back. These
bytes are not nv-stx's on-disk format; they are the Linux XFS superblock that CP-014 discovery reads.

Made on 1 November 2026, x86_64 workstation, `mkfs.xfs version 6.18.0`, as an unprivileged user on an image file:

```sh
truncate -s 300M pool.img
mkfs.xfs -q -m uuid=3f1c2d4e-5a6b-4c7d-8e9f-a0b1c2d3e4f5 pool.img
blkid -p -o value -s UUID pool.img   # 3f1c2d4e-5a6b-4c7d-8e9f-a0b1c2d3e4f5 (TYPE xfs)
xfs_admin -u pool.img                # UUID = 3f1c2d4e-5a6b-4c7d-8e9f-a0b1c2d3e4f5
head -c 512 pool.img | xxd -p -c 32 > pool-3f1c2d4e.sector0.hex
```

Integrity values checked by the test before use. A mismatch is a harness failure, not a product result.

| Value | |
|---|---|
| length | 512 bytes |
| SHA-256 | `9911e553b6e12c9dc6399e14c0a532466954a5475a76e05ce840510968c46002` (recorded; `sha256sum`) |
| CRC32C | `0xf174bd57` (computed with a separate bitwise Python implementation, which was checked against the standard `123456789` vector `0xE3069283`) |

What the fixture shows:

- bytes 0..4 are `58 46 53 42` (`XFSB`);
- bytes 32..48 are the UUID that `blkid` and `xfs_admin` report.

The test does not mount anything. A loop mount of such an image is the §6.4 loop-image row, run by the operator.
