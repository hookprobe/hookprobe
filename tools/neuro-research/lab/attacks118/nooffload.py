# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
import array, fcntl, os, socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in os.listdir("/sys/class/net"):
    if i.startswith("eth"):
        for c in (0x1f, 0x24, 0x2c, 0x17, 0x19):   # TSO, GSO, GRO, TX checksum, scatter-gather off
            a = array.array("B", struct.pack("II", c, 0))
            try: fcntl.ioctl(s, 0x8946, struct.pack("16sP", i.encode(), a.buffer_info()[0]) + bytes(16))
            except OSError: pass
