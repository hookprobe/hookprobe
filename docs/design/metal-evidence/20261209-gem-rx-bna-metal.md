# GEM RX "buffer not available" on metal — CM5, 2026-12-09

MVP gap plan 2026-12-09, phase 1 item B4. The question was whether this GEM resets its RX queue pointer to the ring
base when NCR.RE is bounced. `gem::rx_bna_recover` bounces RE after the bring-up drain. If the hardware restarted
at descriptor 0 while the software index was elsewhere, the poll would wait on the wrong slot.

**Image:** `b4b-409094b7d`, main at #2228 plus the bench feature `gem-bna-test` (in shipping_guard FORBIDDEN). It
was installed over the air as a trial and never committed.

**Method:** the fortress sends one trigger frame of exactly 1,248 bytes on the wire to the WAN address, then floods
inert UDP to the discard port at about 2,000 frames/s for 12 s. On the trigger, `poll_rx` does three things:
1. It holds the ring until the ring has been full for 1 s.
2. It polls normally for 3 s, with no recovery.
3. Once the software index is away from slot 0 and caught up, it bounces RE and holds the ring for 200 ms.

## Result

```
[B4-BNA] trigger seen at slot 133: holding RX until the ring is full (3-15 s)
[B4-BNA] held: rsr=0x7 used=512/512 at slot 134 | then 3 s with no recovery: 6484 frames, rsr=0x7
[B4-BNA] RE bounced with the index at slot 474: after 200 ms 400 slots filled, slot 474 filled=true slot 0 filled=true => the hardware KEPT ITS POINTER (no re-sync needed)
```

- **BNA was injected:** all 512 descriptors were used, and RSR read 0x7 (BNA, REC, OVR).
- **No recovery needed:** with no RE bounce, 6,484 frames arrived in the next 3 s. Once the software frees
  descriptors, the GEM resumes on its own.
- **An RE bounce keeps the pointer:** 400 slots filled in 200 ms, and slot 474 was one of them. Had the hardware
  restarted at slot 0, 400 frames would have filled slots 0–399 and never reached slot 474. It continued from slot
  474 and wrapped through 0.

An earlier run with a slow flood (about 100 frames/s) never filled the ring (301/512, no BNA). Its RE bounce at slot
490 showed the same thing: slot 490 filled first, slot 0 untouched.

**Decision:** no re-sync code. `rx_bna_recover` stays as it is: the bounce does no harm, and the index stays valid
after it. B4 is closed.

Logs: `~/heqk-metal-logs/20261209-osi/b4-bna.txt` on the bench host.
