# HBoot passes GET_THROTTLED and GET_CLOCK_MEASURED — CM5, 2026-12-17

**Why.** The kernel's `get_throttled()` and `get_clock_measured()` have always returned nothing on the CM5. The walk
row of 2026-12-16 printed "measured 0 MHz, throttle bits 0xffffffff". Root cause: after SEC-2 the kernel reaches
the VideoCore mailbox only through HBoot's EL2 proxy (`hvc #2`). That proxy allows only a whitelist of tags, and
these two were not on it. The proxy returned "refused", and the kernel mapped that to `None`.

**Change.** `hboot/src/mailbox.rs` `ALLOWED` gains `0x0003_0046` (GET_THROTTLED) and `0x0003_0047`
(GET_CLOCK_MEASURED). Both are read-only status queries and neither touches OTP. The whitelist still refuses
everything else, including GET_CUSTOMER_OTP and GET_BOARD_SERIAL. HBoot grows from 320,027 to 320,043 B, and the pin
moves to `2ee3dc94…`. As with every HBoot change, installed devices take it only over USB (rpiboot), never by OTA.

**Metal.** Image `mbox-4c4c5ec8f+tags` is the shipping line plus the bench-only `mboxdiag` feature, with this HBoot,
written to both slots by rpiboot. It printed once at boot:

```
[P-mbox-thr] ARM clock set Some(2400000000) Hz, measured Some(2400027136) Hz, throttled Some(0) (None = refused by HBoot)
```

- The firmware answers both queries. The measured ARM clock is within 0.001 % of the set rate.
- No throttle condition was set, now or since boot.
- The device took its WAN lease as usual. The bench was then restored to `twq-09726aec7` (main, the previous HBoot),
  whose trial boot was confirmed (`[HBoot-AB] PASS`).

Logs: `~/heqk-metal-logs/20261217-mbox-thr/` on the bench host.
