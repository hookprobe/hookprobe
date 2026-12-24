# appliance/ — hardware profiles

One folder per supported board or carrier. Code never asks "is this a Pi?". It asks whether a
capability is granted, so a new piece of hardware should need only a profile here.

| Profile | Status |
|---|---|
| [`cm5/`](cm5/) | Raspberry Pi Compute Module 5 (BCM2712). **Primary target, metal-proven.** |
| [`waveshare-dual-eth/`](waveshare-dual-eth/) | Waveshare CM5-DUAL-ETH-MINI carrier: the bench board (GEM `end0` + RTL8111H `eth1`) |
| QEMU `virt` (cortex-a72) | The virtual target. Used by `os/kernel/validate.sh` and `os/kernel/tools/mc-e2e.sh`. |
| [`hookprobe-sbc/`](hookprobe-sbc/) | HookProbe's own RK3588 board (design in [`hardware/hookprobe-sbc/`](../hardware/hookprobe-sbc/)). **In design, not built.** Gated behind CM5 validation, ADR 0064. |
| [`nanopi-m5/`](nanopi-m5/) | FriendlyElec NanoPi M5 (RK3576): **bench only**, arrived 2026-12-10 (microSD only, serial adapter on order); role decided in ADR 0064 A1 (operator, 2026-11-26): early Rockchip bench, bench tools + probe only until H0. |
| [`nanopi-zero2/`](nanopi-zero2/) | FriendlyElec NanoPi Zero2 (RK3528A, one GbE port, 2 GB RAM, Wi-Fi on M.2 PCIe): **candidate, document review only** (vendor pages, schematic, datasheet, device tree), laid out item by item against the CM5. No role decided and no heqk port; anything further needs an ADR 0064 decision. |
| RK3588 · N100 · cloud | Planned on heqk (ADR 0047; RK3588 starts on an intermediate board, ADR 0064 D3). |
