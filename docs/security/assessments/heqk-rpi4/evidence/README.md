# Evidence index

Raw captures and logs contain bench addresses, so they stay in the operator's local evidence archive,
not in this public repository. This index lets anyone holding the archive check each file.

| Artefact | SHA-256 | Created (UTC) | Test | Source → target | Commit | Tool | Origin |
|---|---|---|---|---|---|---|---|
| `rc0-passive-20261224T204035Z.pcap` | `5482894865dcd4bf1335b9d2aafb66c08da35b135419678381dca73c36cd6bf3` | 2026-12-24 20:40:35 | RC-01 | Pi 4 `wlan0` (passive) | `8aa47b83f` | tcpdump 4.99.5 | CM5 metal (traffic is another session's iperf3; not used as evidence of target behaviour) |
| `rc0.log` | `b6f2b2289efc6559f286bd4b789d1e0edf2011f8c27a9d9c5d7f222fdfbb31e9` | 2026-12-24 20:41 | RC-01 | Pi 4 → `<target-lan-ip>` | `8aa47b83f` | ping (iputils), tcpdump 4.99.5 | CM5 metal |
| `nat_cluster.py` | `1623cc2acd6823399c9b1537e7c3d82acd90fae344cc1e9ea27e377520f37a1e` | 2026-12-24 | SA-01 | dev host (offline model) | `8aa47b83f` | Python 3.12 | Source analysis |
| `sa01-nat-cluster.txt` | `36d8f0e6eab3fa31b976e971ad79a44417dc2ab4958cffd329abce973f868b6a` | 2026-12-24 | SA-01 | dev host (offline model) | `8aa47b83f` | Python 3.12 | Source analysis |
| `pcg_recover.c` | `de385895f704d070e7417a66bc0f0b5d2a0376397912b3dd2dc110562ea65a81` | 2026-12-24 | SA-02 | dev host (offline model) | smoltcp 0.13.1 | gcc -O2 | Source analysis |
| `sa02-pcg-recover.txt` | `eec58c937168e4f0eb9e88a70d86f60aed360a02d77b3ee3a3cd8bc72e0d2262` | 2026-12-24 | SA-02 | dev host (offline model) | smoltcp 0.13.1 | gcc -O2 | Source analysis |
| `h10_model.py` | `34ee390078d47eb729dba18b01533173a9fe4309747cfd2f1931e9003ebc29b6` | 2026-12-24 | SA-03 | dev host (synthetic model) | `8aa47b83f` | Python 3.12 | Source analysis |
| `sa03-h10-model.txt` | `ca042a61c80ca77420736dd2eb3107481c3a62728979164e75fe8245a48b87b0` | 2026-12-24 | SA-03 | dev host (synthetic model) | `8aa47b83f` | Python 3.12 | Source analysis |
| `sa04-f06-hosttest.rs` | `f5a4df8bf49e92c9b305160e98c4100b107eb1ca5bbfd75a2d7c9004180f63e8` | 2026-12-24 | SA-04 | dev host (host unit test) | `8aa47b83f` | Rust nightly | Source analysis |
| `sa04-f06-hosttest.txt` | `b24bd1fe2e27e7a6cfd53ea0e67450b5738c5b57e20f7c8840ce1b3e02c4c367` | 2026-12-24 | SA-04 | dev host (host unit test) | `8aa47b83f` | Rust nightly | Source analysis |
| `sa05-h05-smoltcp-arp.rs` | `75cbc28113ff0972c033d1c46082423f48fcb08b9a002de11ea4af0ed104d2c4` | 2026-12-24 | SA-05 | dev host (host unit test) | `8aa47b83f` | Rust nightly | Source analysis |
| `sa05-h05-smoltcp-arp.txt` | `fbe5eab8b1a95c46c40a87ffb6fea8c85beb420d5cf810e32fae2b33c57ce16d` | 2026-12-24 | SA-05 | dev host (host unit test) | `8aa47b83f` | Rust nightly | Source analysis |
| `live-20261225.tgz` | `250ffa03b14489ae723755a781716af67ac43c1e283517850d8eebebf84864e9` | 2026-12-25 | LIVE | Pi 4 → CM5 (image rel06c-5a19b63ab) | `5a19b63ab` | Debian 13 tools | Live |
| `rows.sh` | `5d831a8109dba266fc967fdcd8259d3b447ce38da1532febf07a2ee412d92d14` | 2026-12-25 | LIVE | Pi 4 → CM5 (image rel06c-5a19b63ab) | `5a19b63ab` | Debian 13 tools | Live |
| `listen.py` | `ae361c347bd93fb7a6d3b60b6ce625de56295849b2cdb699a79ffff05ca445a3` | 2026-12-25 | LIVE | Pi 4 → CM5 (image rel06c-5a19b63ab) | `5a19b63ab` | Debian 13 tools | Live |
| `listener.log` | `ee487d3e3bcd2c69fb5bb98736a4dfdab9dd4fff742ae483f5faa2d00614529e` | 2026-12-25 | LIVE | Pi 4 → CM5 (image rel06c-5a19b63ab) | `5a19b63ab` | Debian 13 tools | Live |
| `live-20261226.tgz` | `e01b70c009c5a9b133867aa729460ec267f9bf669b1f3330d60017bd43da6fed` | 2026-12-26 | LIVE-2 | Pi 4 → CM5 (bench image) | `c4d2d1db9` | Python 3, Debian 13 tools | Live |
| `rows2.py` | `83a2a711742db2a2e46049de4db361ea885e9d890bc1e6efe246afe1f4394b72` | 2026-12-26 | LIVE-2 | Pi 4 → CM5 (bench image) | `c4d2d1db9` | Python 3, Debian 13 tools | Live |
| `listen2.py` | `5971183fdfe2e1c153b8355adeee4bc5afb8a90265433d057a6e2092a38c5b5a` | 2026-12-26 | LIVE-2 | Pi 4 → CM5 (bench image) | `c4d2d1db9` | Python 3, Debian 13 tools | Live |
| `live-20261227.tgz` | `80cc46f596d5c5ccb88e7751e1157e182be597f095a6816b56c92d94b4cb6405` | 2026-12-27 | LIVE-3 | Pi 4 → CM5 (bench image) | `14a69326c` | Python 3, Debian 13 tools | Live |
| `rows3.py` | `b20a82e64d798eb3e1e87d60f93eac66e0e1c30b84ee202c686ab681d57cbb41` | 2026-12-27 | LIVE-3 | Pi 4 → CM5 (bench image) | `14a69326c` | Python 3, Debian 13 tools | Live |
| `rows2b.py` | `b27ee741aaae64f771bdd10489d00dcdcd6070b84720838991dde7c5638747f5` | 2026-12-27 | LIVE-3 | Pi 4 → CM5 (bench image) | `14a69326c` | Python 3, Debian 13 tools | Live |
| `listen3.py` | `83439624fa7b44ac2625044684267bb95c04cb96e1037ffdf8de3e9ba95da4bc` | 2026-12-27 | LIVE-3 | Pi 4 → CM5 (bench image) | `14a69326c` | Python 3, Debian 13 tools | Live |
| `win3.sh` | `c1a8c364002659d2a971bb961a8eb81222667872a19c8cbdb40b3f6b0a554809` | 2026-12-27 | LIVE-3 | Pi 4 → CM5 (bench image) | `14a69326c` | Python 3, Debian 13 tools | Live |
