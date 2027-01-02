// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// hal's LZ4 block codec, for the embedded images this script packs (its tests run with hal's own).
#[path = "../hal/src/lz4.rs"]
mod lz4;
// Pass the right linker script to the final link:
//   hboot  -> linker-hboot.ld  (0x1000000, launched by HBoot)
//   cm5    -> linker-cm5.ld    (0x200000, firmware-direct)
//   else   -> linker.ld        (QEMU virt)
fn main() {
    // Optional free-form build id (shown in the [OTA] boot line) — lets a bench build a distinguishable
    // payload from the same commit (OTA trial/commit metal check).
    println!("cargo:rerun-if-env-changed=HEQK_BUILD_ID");
    println!("cargo:rerun-if-env-changed=HEQK_GIT");
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let script = if std::env::var("CARGO_FEATURE_HBOOT").is_ok() {
        "linker-hboot.ld"
    } else if std::env::var("CARGO_FEATURE_CM5").is_ok() {
        "linker-cm5.ld"
    } else {
        "linker.ld"
    };
    println!("cargo:rustc-link-arg=-T{dir}/{script}");
    println!("cargo:rerun-if-changed=linker.ld");
    println!("cargo:rerun-if-changed=linker-cm5.ld");
    println!("cargo:rerun-if-changed=linker-hboot.ld");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_CM5");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_HBOOT");

    // M5.1 (Track C) — generate the ELF fixture the ELF-loader beachhead loads +
    // runs (kernel/src/elf.rs, [P-elf] gate). It is EMITTED here (no committed binary,
    // no external cross-toolchain) and `include_bytes!`d by the kernel. See gen_fixture.
    gen_fixture_elf(&std::env::var("OUT_DIR").unwrap());

    // ADR 0047 D2 — the on-device Mission Control UI. Under `mcserve` the static UI build
    // (os/mission-control/dist, built with PUBLIC_API_BASE='' so it calls the device it was served from) is
    // embedded into the image and served by http.rs. Other builds get an empty table.
    gen_ui_assets(&dir, &std::env::var("OUT_DIR").unwrap());

    // M5.2 (Track C) — generate the SIGNED .wasm fixture the Wasm-host beachhead
    // verifies-then-runs (kernel/src/wasmhost.rs, [P-wasm] gate). Hand-assembled wasm
    // bytes + an Ed25519 signature over them, all EMITTED here (no committed binary,
    // no wat2wasm/external toolchain). See gen_fixture_wasm.
    gen_fixture_wasm(&std::env::var("OUT_DIR").unwrap());

    // DET-2 (Track C) — the SIGNED dynamic-rule fixture the per-rule authenticity gate
    // verifies ([P8-det2]). A minimal VALID BPF rule (R0=PASS; EXIT) + an Ed25519 signature
    // over its bytecode under the pinned rule-signing root — the gate a future dynamic rule
    // source (HYDRA-synced field updates) MUST pass BEFORE verify_prevail. See gen_fixture_rule.
    gen_fixture_rule(&std::env::var("OUT_DIR").unwrap());

    // M5.3 (Track C) — the REAL wasmi runtime in an EL0 SERVER. Two build outputs, ONLY
    // under `wasmhost` (and not cm5): (1) a SIGNED trapping module fixture for the (c)
    // wasmi-trap-isolation proof; (2) the EL0 Wasm-host BINARY — a separate no_std crate
    // that links wasmi 0.32, compiled to an aarch64 ELF by a NESTED `cargo build` in a
    // clean env and embedded via include_bytes!. wasmi's ~326 KiB .text lives in THAT EL0
    // image, NOT the kernel TCB (ADR 0044 D4 #2). See build_el0_wasmhost.
    // M5.5 (Track C, U5): the EL0 wasmi host now builds for CM5 too — the on-device Wasm
    // host is a real CM5 target (ADR 0044 Track C M5). Previously !cm5-only.
    if std::env::var("CARGO_FEATURE_WASMHOST").is_ok()
    {
        gen_fixture_trap_wasm(&std::env::var("OUT_DIR").unwrap());
        gen_fixture_detect_wasm(&std::env::var("OUT_DIR").unwrap());
        build_el0_wasmhost(&dir, &std::env::var("OUT_DIR").unwrap());
        build_wasip1_fixture(&dir, &std::env::var("OUT_DIR").unwrap());
    }
    gen_policy_key(&std::env::var("OUT_DIR").unwrap());
    gen_list_key(&std::env::var("OUT_DIR").unwrap());
    gen_pop_key(&std::env::var("OUT_DIR").unwrap());
    // ADR 0060 S2: the hard-float engine image a worker core runs (QEMU gate feature `smpboot`). Detached crate,
    // nested build, target aarch64-unknown-none (NEON), mapped only in worker cores' private tables.
    // The engine image serves every SMP gate (`smp-gates`: QEMU `smpboot` and CM5 `smpmetal`); the signed gate model
    // only the QEMU engine gate.
    if std::env::var("CARGO_FEATURE_SMP_GATES").is_ok() {
        let cm5 = std::env::var("CARGO_FEATURE_CM5").is_ok();
        // bench `coarse-bench` (CM5 only): the engine image understands the cheaper-product flag
        // bench `attn15` (CM5 only): the Conductor's 15-bit attention scores, an experiment
        // bench `prof` (CM5 only): the Conductor's stage timer in the engine image
        let mut feat = String::new();
        if cm5 {
            feat.push_str("cm5");
            for (env, f) in [("CARGO_FEATURE_COARSE_BENCH", ",coarse-bench"), ("CARGO_FEATURE_ATTN15", ",attn15"), ("CARGO_FEATURE_PROF", ",prof")] {
                if std::env::var(env).is_ok() {
                    feat.push_str(f);
                }
            }
        }
        let feat = (!feat.is_empty()).then_some(feat.as_str());
        build_el0_crate(&dir, &std::env::var("OUT_DIR").unwrap(), "worker-engine", "workerengine-target", feat, "worker_engine.elf");
        engine_byte_load_gate(&std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("worker_engine.elf"));
    }
    // KR-13 (bench `hsdeprobe`): the event store's speed test for a worker core, in the place of an engine
    if std::env::var("CARGO_FEATURE_HSDEPROBE").is_ok() && std::env::var("CARGO_FEATURE_CM5").is_ok() {
        build_el0_crate(&dir, &std::env::var("OUT_DIR").unwrap(), "worker-hsde", "workerhsde-target", None, "worker_hsde.elf");
        engine_byte_load_gate(&std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("worker_hsde.elf"));
    }
    // The engine gate's signed model: QEMU `smpboot`, and the CM5 bench `smpengine` (P4, built for the A76 target).
    if std::env::var("CARGO_FEATURE_SMPBOOT").is_ok() || std::env::var("CARGO_FEATURE_SMPENGINE").is_ok() || std::env::var("CARGO_FEATURE_APMODEL").is_ok() {
        build_worker_engine_model(&dir, &std::env::var("OUT_DIR").unwrap());
    }
    // Bench `apjoin` (CM5 AP image): the ELF is built for the store package only (heqk-sign workload --kind 1); the
    // image does not include it (kernel/src/harness.rs).
    if std::env::var("CARGO_FEATURE_SMPBOOT").is_ok() || std::env::var("CARGO_FEATURE_APJOIN").is_ok() {
        // #161: the Conductor harness (os/conductor/el0-harness) as an EL0 excursion server, fed by the job issuer
        let feat = std::env::var("CARGO_FEATURE_CM5").is_ok().then_some("cm5");
        build_el0_crate(&dir, &std::env::var("OUT_DIR").unwrap(), "../conductor/el0-harness", "el0harness-target", feat, "el0_harness.elf");
        println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../hal/src/conductorabi.rs").display());
    }
    // ADR 0074 KR-2 PR-3: the QEMU store's dev-key HQW1 packages (the real el0-harness / engine ELFs above + the
    // synthetic refusal cases), signed by os/build/heqk-sign `workload` with the boot key pair. QEMU `kr2` only.
    // smpboot (QEMU, implies kr2): the packages need el0_harness.elf / worker_engine.elf, built above only there.
    if std::env::var("CARGO_FEATURE_SMPBOOT").is_ok() && std::env::var("CARGO_FEATURE_CM5").is_err() {
        gen_wl_packages(&dir, &std::env::var("OUT_DIR").unwrap());
    }
    // Storage (bench): the exerciser service el0-stor, linked at its CM5 block with `cm5` for the storage call ABI (hal::storabi)
    if std::env::var("CARGO_FEATURE_STORSVC").is_ok() {
        let feat = std::env::var("CARGO_FEATURE_CM5").is_ok().then_some("cm5");
        build_el0_crate(&dir, &std::env::var("OUT_DIR").unwrap(), "el0-stor", "el0stor-target", feat, "el0_stor.elf");
        println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../hal/src/storabi.rs").display());
    }
    // The page server of a public website, and of the gates above it
    if (std::env::var("CARGO_FEATURE_APPS").is_ok() || std::env::var("CARGO_FEATURE_VISITORS").is_ok()) && std::env::var("CARGO_FEATURE_CM5").is_err() {
        build_el0_crate(&dir, &std::env::var("OUT_DIR").unwrap(), "el0-pages", "el0pages-target", None, "el0_pages.elf");
    }
    // ... and the reader of its form
    if std::env::var("CARGO_FEATURE_VISITORS").is_ok() && std::env::var("CARGO_FEATURE_MCSERVE").is_ok() {
        build_el0_crate(&dir, &std::env::var("OUT_DIR").unwrap(), "el0-form", "el0form-target", None, "el0_form.elf");
        println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../inbox/src").display());
    }
    if std::env::var("CARGO_FEATURE_VMGATE").is_ok() && std::env::var("CARGO_FEATURE_SITEPAGES").is_ok() {
        gen_signed_pages(&dir, &std::env::var("OUT_DIR").unwrap());
    }
    // ADR 0095 (bench): the test program for the host of installed programs, and its signed packages. For a cloud machine only its emulator
    // gate has them, beside the image and not in it: its owner brings them in. They are signed with the key made for that build's website
    let (cloud, gate) = (std::env::var("CARGO_FEATURE_CLOUD").is_ok(), std::env::var("CARGO_FEATURE_SITEGATE").is_ok());
    if std::env::var("CARGO_FEATURE_APPS").is_ok() && std::env::var("CARGO_FEATURE_CM5").is_err() && (!cloud || gate) {
        let out = std::env::var("OUT_DIR").unwrap();
        let line = std::env::var("CARGO_FEATURE_ACCOUNTS").is_ok();
        build_el0_crate(&dir, &out, "el0-apptest", "el0apptest-target", line.then_some("line"), "el0_apptest.elf");
        let at = std::path::Path::new(&out);
        let keys = if cloud {
            Some((at.join("heqksign-target/release/heqk-sign"), at.join("pages/key"), at.join("pages/otherkey")))
        } else {
            gen_test_site(&dir, &out);
            test_signer(&dir, &out)
        };
        gen_app_packages(&out, keys, if line { &["keep", "keep2", "key", "line"] } else if cloud { &["keep", "keep2", "key"] } else { &["a", "b", "b2", "key", "web", "store", "keep", "keep2", "other", "none", "win", "wx", "large", "small", "site"] });
    }
    // ADR 0092 D1 (bench): el0-iam, everything that checks who somebody is, in a process of its own
    if std::env::var("CARGO_FEATURE_IAMSRV").is_ok() {
        let feat = std::env::var("CARGO_FEATURE_CM5").is_ok().then_some("cm5");
        build_el0_crate(&dir, &std::env::var("OUT_DIR").unwrap(), "el0-iam", "el0iam-target", feat, "el0_iam.elf");
        for d in ["hal/src/iamabi.rs", "iam/src", "idhost/src", "idlog/src", "idstore/src", "passkey/src"] {
            println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("..").join(d).display());
        }
    }
    // Bench HTTP lens: el0-httplens (Neuro web rules v5); needs only the EL0 substrate every build has (el0as, elf)
    if std::env::var("CARGO_FEATURE_HTTPLENS").is_ok() {
        let feat = std::env::var("CARGO_FEATURE_CM5").is_ok().then_some("cm5");
        build_el0_crate(&dir, &std::env::var("OUT_DIR").unwrap(), "el0-httplens", "el0httplens-target", feat, "el0_httplens.elf");
        println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../hal/src/httplensabi.rs").display());
        println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../hal/src/httplens").display());
        // doc 100 §4.1 "lens": the last commit that touched hal::httplens (the pin the scorer checks)
        let lens = std::process::Command::new("git")
            .args(["log", "-1", "--format=%h", "--abbrev=8", "--", "../hal/src/httplens"])
            .current_dir(&dir)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".into());
        println!("cargo:rustc-env=HTTPLENS_COMMIT={lens}");
    }
    // Backlog R0-1 / R0-3 (bench): el0-ridtap, os/rf/rid-ingest as an EL0 server
    if std::env::var("CARGO_FEATURE_RIDTAP").is_ok() {
        let feat = std::env::var("CARGO_FEATURE_CM5").is_ok().then_some("cm5");
        build_el0_crate(&dir, &std::env::var("OUT_DIR").unwrap(), "el0-ridtap", "el0ridtap-target", feat, "el0_ridtap.elf");
        println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../hal/src/ridtap.rs").display());
    }
    // ADR 0089 D4 (bench): el0-graph, the evidence graph server, lives in os/neuro (Neuro owns it, the kernel hosts it)
    if std::env::var("CARGO_FEATURE_GRAPHSRV").is_ok() || std::env::var("CARGO_FEATURE_SRVGRAPH").is_ok() {
        // `srvgraph` (A8): the graph of a server on the internet, the same program with another feature
        let feat = if std::env::var("CARGO_FEATURE_SRVGRAPH").is_ok() { Some("server") } else { std::env::var("CARGO_FEATURE_CM5").is_ok().then_some("cm5") };
        build_el0_crate(&dir, &std::env::var("OUT_DIR").unwrap(), "../neuro/el0-graph", "el0graph-target", feat, "el0_graph.elf");
        println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../../neuro/neuro-core/src").display());
    }
    if std::env::var("CARGO_FEATURE_MCTLS").is_ok() {
        build_el0_tlshost(&dir, &std::env::var("OUT_DIR").unwrap());
        // ADR 0050 D4 step 2: the EL0 LAN-services (DNS) server, same substrate
        let feat = std::env::var("CARGO_FEATURE_CM5").is_ok().then_some("cm5");
        build_el0_crate(&dir, &std::env::var("OUT_DIR").unwrap(), "el0-lansvc", "el0lansvc-target", feat, "el0_lansvc.elf");
        println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("src/dnswire.rs").display());
        println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../hal/src/lansvcabi.rs").display());
        // ADR 0059 step 4a: hsh, the native management shell, as an EL0 excursion server (same substrate)
        build_el0_crate(&dir, &std::env::var("OUT_DIR").unwrap(), "el0-hsh", "el0hsh-target", feat, "el0_hsh.elf");
        // ADR 0065 step 2: el0-wifi, the resident EL0 Wi-Fi driver server (step 2: a fake device)
        build_el0_crate(&dir, &std::env::var("OUT_DIR").unwrap(), "el0-wifi", "el0wifi-target", feat, "el0_wifi.elf");
        // ADR 0065 step 4g: el0-wpa, the separate WPA security server (same substrate, its own address space)
        build_el0_crate(&dir, &std::env::var("OUT_DIR").unwrap(), "el0-wpa", "el0wpa-target", feat, "el0_wpa.elf");
        // HookProbe Neuro N0: el0-neuro lives outside os/kernel (os/neuro); the same detached-crate substrate
        if std::env::var("CARGO_FEATURE_NEURO").is_ok() {
            build_el0_crate(&dir, &std::env::var("OUT_DIR").unwrap(), "../neuro/el0-neuro", "el0neuro-target", feat, "el0_neuro.elf");
            println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../hal/src/neuroabi.rs").display());
            println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../../neuro/neuro-core/src").display());
            println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../../neuro/neuro-core/tests/golden.txt").display());
        }
        println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../hal/src/wpasrvabi.rs").display());
        println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../hal/src/wifisrvabi.rs").display());
        println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../hal/src/el0ring.rs").display());
        println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../hal/src/hshabi.rs").display());
        println!("cargo:rerun-if-changed={}", std::path::Path::new(&dir).join("../hal/src/mgmtabi.rs").display());
    }
    // [P-model-real] (bench `modelreal`; `apgolden` for the window and answer): the reference window, its build-host answer and the head of the
    // reference HNX file, from the paths in HEQK_MODEL_REAL_{WINDOW,ANSWER,HNX}. Without the feature nothing is read.
    if std::env::var("CARGO_FEATURE_MODELREAL").is_ok() || std::env::var("CARGO_FEATURE_APGOLDEN").is_ok() {
        model_real_inputs(&std::env::var("OUT_DIR").unwrap());
    }
    // [P-model-two] (bench `modeltwo` only): the investigation's first-call prompt and the build host's answer.
    if std::env::var("CARGO_FEATURE_MODELTWO").is_ok() {
        let out = std::env::var("OUT_DIR").unwrap();
        for (k, dest, max) in [("HEQK_MODEL_INV_PROMPT", "model_inv_prompt.bin", 20 * 1024), ("HEQK_MODEL_INV_ANSWER", "model_inv_answer.bin", 8 * 1024)] {
            println!("cargo:rerun-if-env-changed={k}");
            let p = std::env::var(k).unwrap_or_else(|_| panic!("feature modeltwo needs {k} (a path)"));
            println!("cargo:rerun-if-changed={p}");
            let b = std::fs::read(&p).unwrap_or_else(|e| panic!("{k}={p}: {e}"));
            assert!(!b.is_empty() && b.len() <= max, "{k}={p}: {} bytes (1..={max} accepted)", b.len());
            std::fs::write(std::path::Path::new(&out).join(dest), &b).unwrap();
        }
    }
    println!("cargo:rerun-if-changed=build.rs");
}

// A minimal, real WebAssembly (MVP) module + its Ed25519 signature — the M5.2 fixture.
// The module exports ONE detection-shaped predicate `classify(port: i32) -> i32` that
// returns 1 iff `port == 4444` (the known-bad backdoor port of rule 1 "block-port-4444"
// in rules.rs), else 0 — so the proof is tied to the real detection domain, not a toy
// `add`. It is MEMORYLESS (no linear memory, no imports) so the interpreter needs only a
// few KiB of heap. We ALSO sign it here (Ed25519, deterministic from a fixed dev seed —
// no RNG) and emit the 32-byte pubkey + 64-byte signature; the kernel VERIFIES with its
// always-on `ed25519-compact` BEFORE the bytes ever reach the interpreter (fail-closed).
//
// SIGNATURE HONESTY (reported): heqk's REAL per-artifact hybrid is Ed25519 + SLH-DSA-
// SHA2-128s (boot-abi::verify, image-level) — NOT ML-DSA-65 (which is NOT on heqk; only
// named as roadmap in securechannel.rs). This beachhead verifies with the Ed25519 leg —
// the kernel's ALWAYS-ON primitive (attest_svc uses the identical `ed25519-compact`) —
// so the base TCB is untouched; fips205/SLH-DSA is deliberately kept OUT of the default
// kernel (it rides `boot-abi/otaverify`, only under p15-write) and is added as the PQ
// co-leg at catalogue-parity time (M5.3), not for a one-module sliver.
fn gen_fixture_wasm(out_dir: &str) {
    // (module
    //   (func (export "classify") (param i32) (result i32)
    //     local.get 0   i32.const 4444   i32.eq))
    // 4444 = i32.const, signed-LEB128 -> 0xDC 0x22. Verified valid + correct
    // (classify(4444)=1, classify(443)=0) under wasmi before hardcoding.
    let wasm: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // \0asm, version 1
        // type section: 1 type, (i32) -> (i32)
        0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
        // function section: 1 func, type 0
        0x03, 0x02, 0x01, 0x00,
        // export section: "classify" -> func 0
        0x07, 0x0c, 0x01, 0x08, b'c', b'l', b'a', b's', b's', b'i', b'f', b'y', 0x00, 0x00,
        // code section: body = local.get 0; i32.const 4444; i32.eq; end
        0x0a, 0x0a, 0x01, 0x08, 0x00, 0x20, 0x00, 0x41, 0xdc, 0x22, 0x46, 0x0b,
    ];

    // Deterministic Ed25519 keypair from a FIXED dev seed (no RNG; reproducible).
    // The PRIVATE half exists only here at build time; only the public key +
    // signature are emitted, and both are emitted TOGETHER so they always match
    // (a tampered module fails the signature — that is the (b) sub-proof).
    use ed25519_compact::{KeyPair, Seed};
    let seed = Seed::new([0x5au8; 32]);
    let kp = KeyPair::from_seed(seed);
    let sig = kp.sk.sign(wasm, None); // Ed25519 over the artifact bytes (ADR-0016-shaped)

    let dir = std::path::Path::new(out_dir);
    std::fs::write(dir.join("fixture_classify.wasm"), wasm).expect("write fixture wasm");
    std::fs::write(dir.join("fixture_classify.pk"), kp.pk.as_ref()).expect("write fixture pk");
    std::fs::write(dir.join("fixture_classify.sig"), sig.as_ref()).expect("write fixture sig");
}

// DET-2 — emit a minimal VALID BPF rule (R0=PASS; EXIT, 2 insns = 16 LE bytes) + an Ed25519
// signature over its bytecode under the PINNED rule-signing root (dev seed [0xd2;32], distinct
// from the wasm module root). The kernel's per-rule authenticity gate (rules::rule_sig_ok)
// verifies this signature BEFORE verify_prevail — the gate a future DYNAMIC rule source
// (HYDRA-synced field updates from storage/network) must pass; tampered/unsigned => refused.
fn gen_fixture_rule(out_dir: &str) {
    // insn(op,dst,src,off,imm) = op | dst<<8 | src<<12 | (off as u16 as u64)<<16 | (imm as u32 as u64)<<32
    let mov: u64 = 0xb7 | (1u64 << 32); // MOV64_K R0, 1  (R0 = PASS)
    let exit: u64 = 0x95; //               EXIT
    let mut prog = Vec::with_capacity(16);
    prog.extend_from_slice(&mov.to_le_bytes());
    prog.extend_from_slice(&exit.to_le_bytes());

    use ed25519_compact::{KeyPair, Seed};
    let kp = KeyPair::from_seed(Seed::new([0xd2u8; 32]));
    let sig = kp.sk.sign(&prog, None);
    let dir = std::path::Path::new(out_dir);
    std::fs::write(dir.join("fixture_rule.bin"), &prog).expect("write rule fixture");
    std::fs::write(dir.join("fixture_rule.pk"), kp.pk.as_ref()).expect("write rule pk");
    std::fs::write(dir.join("fixture_rule.sig"), sig.as_ref()).expect("write rule sig");
}

// A minimal, real ELF64/aarch64 ET_EXEC image with TWO PT_LOAD segments — the M5.1
// fixture. Segment 0 (R+X) is a tiny position-fixed EL0 CLIENT: it SYS_CALLs (24)
// through its Endpoint{W} cap at CPtr 0 with message ELF_MSG, then stores the reply
// (returned in x0) to its RW data segment, then SYS_TASK_EXITs (22). Segment 1 (R+W,
// filesz=0/memsz=8) is a zero-filled `.bss` result word the loader maps RW and the
// kernel reads back. The instruction words are hand-encoded aarch64 (asm in comments);
// the VAs + ELF_MSG MUST match the constants in main.rs (kept in sync there).
fn gen_fixture_elf(out_dir: &str) {
    const CODE_VA: u64 = 0x8A00_0000; // entry / R+X segment base  (== main.rs ELF_CODE_VA)
    const DATA_VA: u64 = 0x8A01_0000; // R+W result segment base   (== main.rs ELF_DATA_VA)
    const ELF_MSG: u16 = 0x1E1F; //     message word the client sends (== main.rs ELF_MSG)

    // --- EL0 client machine code (aarch64, little-endian) ---
    let code: [u32; 9] = [
        0xD2800000, // movz x0, #0                 ; CPtr 0 = Endpoint{W}
        0xD2800001 | ((ELF_MSG as u32) << 5), // movz x1, #ELF_MSG          ; message word
        0xD2800308, // movz x8, #24                ; SYS_CALL
        0xD4000001, // svc  #0                     ; send + block; reply -> x0
        0xD2B14021, // movz x1, #0x8A01, lsl #16   ; x1 = DATA_VA (0x8A01_0000)
        0xF9000020, // str  x0, [x1]               ; *DATA_VA = reply word
        0xD28002C8, // movz x8, #22                ; SYS_TASK_EXIT
        0xD4000001, // svc  #0
        0x14000000, // b .                         ; self-loop (never reached)
    ];
    let code_bytes: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();

    const EHDR: usize = 64;
    const PHDR: usize = 56;
    let phoff: u64 = EHDR as u64;
    let phnum: u16 = 2;
    let code_off: u64 = EHDR as u64 + (phnum as u64) * PHDR as u64; // 176
    let code_len = code_bytes.len() as u64; // 36

    let mut e = vec![0u8; code_off as usize];
    // ---- Elf64_Ehdr ----
    e[0..4].copy_from_slice(b"\x7fELF");
    e[4] = 2; // EI_CLASS = ELFCLASS64
    e[5] = 1; // EI_DATA  = ELFDATA2LSB
    e[6] = 1; // EI_VERSION = EV_CURRENT
    put16(&mut e, 16, 2); // e_type    = ET_EXEC
    put16(&mut e, 18, 183); // e_machine = EM_AARCH64
    put32(&mut e, 20, 1); // e_version = EV_CURRENT
    put64(&mut e, 24, CODE_VA); // e_entry
    put64(&mut e, 32, phoff); // e_phoff
    put64(&mut e, 40, 0); // e_shoff
    put32(&mut e, 48, 0); // e_flags
    put16(&mut e, 52, EHDR as u16); // e_ehsize
    put16(&mut e, 54, PHDR as u16); // e_phentsize
    put16(&mut e, 56, phnum); // e_phnum
    put16(&mut e, 58, 0); // e_shentsize
    put16(&mut e, 60, 0); // e_shnum
    put16(&mut e, 62, 0); // e_shstrndx
    // ---- Phdr[0]: code, R+X ----
    let p0 = EHDR;
    put32(&mut e, p0, 1); // p_type  = PT_LOAD
    put32(&mut e, p0 + 4, 4 | 1); // p_flags = PF_R | PF_X
    put64(&mut e, p0 + 8, code_off); // p_offset
    put64(&mut e, p0 + 16, CODE_VA); // p_vaddr
    put64(&mut e, p0 + 24, CODE_VA); // p_paddr
    put64(&mut e, p0 + 32, code_len); // p_filesz
    put64(&mut e, p0 + 40, code_len); // p_memsz
    put64(&mut e, p0 + 48, 0x1000); // p_align
    // ---- Phdr[1]: data/bss result word, R+W (filesz 0 -> zero-filled) ----
    let p1 = EHDR + PHDR;
    put32(&mut e, p1, 1); // p_type  = PT_LOAD
    put32(&mut e, p1 + 4, 4 | 2); // p_flags = PF_R | PF_W
    put64(&mut e, p1 + 8, 0); // p_offset (filesz 0)
    put64(&mut e, p1 + 16, DATA_VA); // p_vaddr
    put64(&mut e, p1 + 24, DATA_VA); // p_paddr
    put64(&mut e, p1 + 32, 0); // p_filesz
    put64(&mut e, p1 + 40, 8); // p_memsz (one result word)
    put64(&mut e, p1 + 48, 0x1000); // p_align
    // ---- code bytes at code_off ----
    e.extend_from_slice(&code_bytes);

    let path = std::path::Path::new(out_dir).join("fixture_client.elf");
    std::fs::write(path, &e).expect("write fixture ELF");
}

// M5.3 (c) — a SIGNED, memoryless module whose exported `classify(port)` body is a single
// `unreachable` — so calling it TRAPS inside wasmi. Same (i32)->(i32) type + "classify"
// export as the good fixture, so the EL0 host loads + instantiates it identically; the trap
// only fires on call. The EL0 wasmi host catches wasmi's trap (call returns Err) and sends
// the fail-closed sentinel over IPC — proving a module trap is CONTAINED at EL0 by wasmi
// itself, kernel untouched. Signed with the SAME dev seed as the good fixture (the kernel
// verifies it — it IS signed — then hands it to a SECOND EL0 host).
fn gen_fixture_trap_wasm(out_dir: &str) {
    // (module (func (export "classify") (param i32) (result i32) unreachable))
    // code body = [locals=0x00, unreachable=0x00, end=0x0b] -> body_size 3.
    let wasm: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // \0asm, version 1
        0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f, // type: (i32)->(i32)
        0x03, 0x02, 0x01, 0x00, // function: 1 func, type 0
        0x07, 0x0c, 0x01, 0x08, b'c', b'l', b'a', b's', b's', b'i', b'f', b'y', 0x00, 0x00, // export
        0x0a, 0x05, 0x01, 0x03, 0x00, 0x00, 0x0b, // code: body = unreachable; end
    ];
    use ed25519_compact::{KeyPair, Seed};
    let kp = KeyPair::from_seed(Seed::new([0x5au8; 32]));
    let sig = kp.sk.sign(wasm, None);
    let dir = std::path::Path::new(out_dir);
    std::fs::write(dir.join("fixture_trap.wasm"), wasm).expect("write trap wasm");
    std::fs::write(dir.join("fixture_trap.pk"), kp.pk.as_ref()).expect("write trap pk");
    std::fs::write(dir.join("fixture_trap.sig"), sig.as_ref()).expect("write trap sig");
}

// M5.3 — compile the EL0 Wasm-host crate (../el0-wasmhost) to an aarch64 ELF and copy it to
// OUT_DIR/el0_wasmhost.elf for the kernel to include_bytes!. It is a DETACHED workspace
// built by a NESTED `cargo build` — run in a CLEAN env (the parent build-script env would
// otherwise leak CARGO_ENCODED_RUSTFLAGS / CARGO_FEATURE_* / OUT_DIR into the child and
// corrupt it) with its OWN target dir (no lock contention with the parent kernel build).
// Fail-CLOSED: any failure PANICS the kernel build — a `wasmhost` kernel that can't produce
// its EL0 host must not link a stale/absent image.
fn build_el0_wasmhost(kernel_manifest_dir: &str, out_dir: &str) {
    // M5.5 — a CM5 kernel gets the SYNCHRONOUS-EXCURSION host (syncabi: link-cm5.ld GB5 window).
    let feat = std::env::var("CARGO_FEATURE_CM5").is_ok().then_some("syncabi");
    build_el0_crate(kernel_manifest_dir, out_dir, "el0-wasmhost", "el0host-target", feat, "el0_wasmhost.elf");
}

// ADR 0050 D2 / ADR 0051 — the EL0 TLS server (el0-tlshost) for Mission Control HTTPS, built the same way.
fn build_el0_tlshost(kernel_manifest_dir: &str, out_dir: &str) {
    let on = |f: &str| std::env::var(f).is_ok();
    let mut feat = Vec::new();
    feat.extend(if on("CARGO_FEATURE_CM5") { Some("cm5") } else { on("CARGO_FEATURE_CLOUD").then_some("vmcert") });
    feat.extend(on("CARGO_FEATURE_APPS").then_some("apps")); // over HTTPS this server reads the request, not the kernel
    feat.extend(on("CARGO_FEATURE_VISITORS").then_some("visitors"));
    feat.extend(on("CARGO_FEATURE_ACCOUNTS").then_some("accounts"));
    let feat = feat.join(",");
    build_el0_crate(kernel_manifest_dir, out_dir, "el0-tlshost", "el0tls-target", (!feat.is_empty()).then_some(feat.as_str()), "el0_tlshost.elf");
    // its provider + shared ABI are sources of the image too
    let dir = std::path::Path::new(kernel_manifest_dir);
    println!("cargo:rerun-if-changed={}", dir.join("../tlsprov/src/lib.rs").display());
    println!("cargo:rerun-if-changed={}", dir.join("../hal/src/tlsabi.rs").display());
    // ADR 0050 D4 step 1: the EL0 server compiles the kernel's own request parser (#[path])
    println!("cargo:rerun-if-changed={}", dir.join("src/httpreq.rs").display());
}

// ADR 0060 S2b — the [P-smp-engine] gate's model: a build-HOST tool (tools/build/worker-engine-model) builds the
// Conductor's tiny seeded model as a signed HNX bundle, answers the gate's prompt on this host with scalar kernels,
// and writes model.prefix / model.bundle / model.pk / prompt.bin / golden.bin / status_cancelled.bin to OUT_DIR.
// The kernel embeds them; the gate requires the worker core's answer to equal this host's byte for byte.
// Fail-closed like the EL0 builds: no model, no smpboot kernel.
fn build_worker_engine_model(kernel_manifest_dir: &str, out_dir: &str) {
    use std::path::Path;
    use std::process::Command;
    let tool = Path::new(kernel_manifest_dir).join("../../../tools/build/worker-engine-model");
    let tool = tool.canonicalize().expect("tools/build/worker-engine-model missing");
    let conductor = Path::new(kernel_manifest_dir).join("../../conductor").canonicalize().expect("os/conductor missing");
    println!("cargo:rerun-if-changed={}", tool.join("src").display());
    println!("cargo:rerun-if-changed={}", tool.join("Cargo.toml").display());
    println!("cargo:rerun-if-changed={}", tool.join("Cargo.lock").display());
    for c in ["conductor-core", "conductor-p0", "engine-entry", "neuro-contract", "neuro-gguf", "neuro-hnx", "neuro-kernels", "neuro-lm", "tok-build"] {
        println!("cargo:rerun-if-changed={}", conductor.join(c).join("src").display());
    }
    let target = Path::new(out_dir).join("wem-target");
    let mut cmd = Command::new("cargo");
    cmd.arg("build").arg("--release").arg("--manifest-path").arg(tool.join("Cargo.toml")).arg("--target-dir").arg(&target).current_dir(&tool);
    if std::env::var("CARGO_FEATURE_ATTN15").is_ok() {
        cmd.arg("--features").arg("attn15");
    }
    for (k, _) in std::env::vars() {
        if k == "RUSTFLAGS"
            || k == "CARGO_ENCODED_RUSTFLAGS"
            || k == "RUSTC"
            || k == "RUSTC_WRAPPER"
            || k == "RUSTC_WORKSPACE_WRAPPER"
            || k == "CARGO"
            || k == "CARGO_TARGET_DIR"
            || k == "CARGO_BUILD_TARGET"
            || k == "OUT_DIR"
            || k == "TARGET"
            || k == "HOST"
            || k == "NUM_JOBS"
            || k == "CARGO_MANIFEST_DIR"
            || k == "CARGO_MANIFEST_LINKS"
            || k == "CARGO_PRIMARY_PACKAGE"
            || k.starts_with("CARGO_FEATURE_")
            || k.starts_with("CARGO_CFG_")
            || k.starts_with("CARGO_PKG_")
        {
            cmd.env_remove(k);
        }
    }
    let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
    assert!(ok, "worker-engine-model build FAILED: the smpboot kernel cannot embed its gate model");
    let mut run = Command::new(target.join("release/worker-engine-model"));
    run.arg(out_dir);
    if std::env::var("CARGO_FEATURE_CM5").is_ok() {
        run.env("WEM_TARGET", "cm5");
    } else {
        run.env_remove("WEM_TARGET");
    }
    let ok = run.status().map(|s| s.success()).unwrap_or(false);
    assert!(ok, "worker-engine-model run FAILED");
}

fn build_el0_crate(kernel_manifest_dir: &str, out_dir: &str, name: &str, tdir: &str, feature: Option<&str>, dest_name: &str) {
    use std::path::Path;
    use std::process::Command;

    let crate_dir = Path::new(kernel_manifest_dir).join("..").join(name);
    let crate_dir = crate_dir.canonicalize().unwrap_or_else(|_| panic!("{name} dir missing"));
    let manifest = crate_dir.join("Cargo.toml");
    let nested_target = Path::new(out_dir).join(tdir);

    // Rebuild if any of the EL0 host's sources change.
    println!("cargo:rerun-if-changed={}", manifest.display());
    println!("cargo:rerun-if-changed={}", crate_dir.join("src/main.rs").display());
    println!("cargo:rerun-if-changed={}", crate_dir.join("link.ld").display());
    println!("cargo:rerun-if-changed={}", crate_dir.join("build.rs").display());
    println!("cargo:rerun-if-changed={}", crate_dir.join(".cargo/config.toml").display());
    // ...and the whole src/ tree, the lockfile, link-cm5.ld, and every local `path = "..."` dependency (e.g.
    // el0-tlshost -> tlsprov). Without these a crypto change in tlsprov, or a lockfile bump, silently shipped
    // the STALE TLS server binary (found while moving ML-KEM to 0.3.4: the lock still said 0.2.3).
    println!("cargo:rerun-if-changed={}", crate_dir.join("src").display());
    println!("cargo:rerun-if-changed={}", crate_dir.join("Cargo.lock").display());
    println!("cargo:rerun-if-changed={}", crate_dir.join("link-cm5.ld").display());
    if let Ok(m) = std::fs::read_to_string(&manifest) {
        for line in m.lines() {
            if let Some(i) = line.find("path = \"") {
                let rest = &line[i + 8..];
                if let Some(j) = rest.find('"') {
                    let dep = crate_dir.join(&rest[..j]);
                    println!("cargo:rerun-if-changed={}", dep.join("src").display());
                    println!("cargo:rerun-if-changed={}", dep.join("Cargo.toml").display());
                }
            }
        }
    }

    let mut cmd = Command::new("cargo");
    cmd.arg("build")
        .arg("--release")
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--target-dir")
        .arg(&nested_target)
        .current_dir(&crate_dir);
    if let Some(f) = feature {
        cmd.arg("--features").arg(f);
    }

    // CLEAN env: drop every parent-build-script var that would confuse the child cargo/rustc,
    // keeping PATH/HOME/rustup so the nightly toolchain + registry resolve normally.
    for (k, _) in std::env::vars() {
        let leak = k == "RUSTFLAGS"
            || k == "CARGO_ENCODED_RUSTFLAGS"
            || k == "RUSTC"
            || k == "RUSTC_WRAPPER"
            || k == "RUSTC_WORKSPACE_WRAPPER"
            || k == "RUSTDOC"
            || k == "CARGO"
            || k == "CARGO_TARGET_DIR"
            || k == "CARGO_BUILD_TARGET"
            || k == "OUT_DIR"
            || k == "TARGET"
            || k == "HOST"
            || k == "NUM_JOBS"
            || k == "CARGO_MANIFEST_DIR"
            || k == "CARGO_MANIFEST_LINKS"
            || k == "CARGO_PRIMARY_PACKAGE"
            || k.starts_with("CARGO_FEATURE_")
            || k.starts_with("CARGO_CFG_")
            || k.starts_with("CARGO_PKG_");
        if leak {
            cmd.env_remove(k);
        }
    }

    let status = cmd.status().unwrap_or_else(|_| panic!("failed to invoke nested cargo for {name}"));
    if !status.success() {
        panic!("{name} nested build FAILED (status {status}) — the kernel cannot ship without its EL0 image");
    }

    // the binary is named after the crate directory (a crate outside os/kernel is passed as a relative path)
    let bin = Path::new(name).file_name().unwrap_or_else(|| panic!("{name}: no crate directory name"));
    // The target triple is the crate's own (`.cargo/config.toml` `[build] target`): softfloat for EL0 servers,
    // hard-float for the worker engine (ADR 0060 S2). Default: softfloat.
    let triple = std::fs::read_to_string(crate_dir.join(".cargo/config.toml"))
        .ok()
        .and_then(|c| {
            c.lines().find_map(|l| {
                let l = l.trim();
                let v = l.strip_prefix("target")?.trim_start().strip_prefix('=')?.trim();
                Some(v.trim_matches('"').to_string())
            })
        })
        .unwrap_or_else(|| "aarch64-unknown-none-softfloat".to_string());
    let produced = nested_target.join(&triple).join("release").join(bin);
    let dest = Path::new(out_dir).join(dest_name);
    std::fs::copy(&produced, &dest).unwrap_or_else(|e| {
        panic!("{name} ELF not found at {}: {e}", produced.display())
    });
    // Image budget (hboot load window): strip symbols / debug sections from the embedded EL0 ELF — the M5.1 loader
    // reads only the program headers + PT_LOAD bytes. ~216 KB across tlshost / lansvc / hsh (2026-11-10).
    // llvm-objcopy comes from PATH or, failing that, from the pinned toolchain's llvm-tools component (the same
    // fallback tools/ci/ap-size-gate.sh uses). CI runners have no `llvm-objcopy` on PATH, so before this fallback
    // the AP image there silently embedded the UNSTRIPPED ELFs and measured ~228 KB over the HBoot window (#1006).
    let stripped = Path::new(out_dir).join(format!("{dest_name}.stripped"));
    let strip_with = |tool: &Path| {
        std::process::Command::new(tool)
            .arg("--strip-all")
            .arg(&dest)
            .arg(&stripped)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    let ok = strip_with(Path::new("llvm-objcopy")) || toolchain_objcopy().is_some_and(|t| strip_with(&t));
    if ok {
        std::fs::rename(&stripped, &dest).expect("replace the EL0 ELF with its stripped copy");
    } else if std::env::var("CARGO_FEATURE_HBOOT").is_ok() {
        // A factory (hboot) image with unstripped EL0 ELFs is ~216 KB larger and can exceed the HBoot load window:
        // refuse rather than build an image that may not boot.
        panic!("{name}: llvm-objcopy not found on PATH nor in the toolchain (rustup component add llvm-tools) — \
                refusing to embed an unstripped EL0 ELF in an hboot image");
    } else {
        println!("cargo:warning={name}: llvm-objcopy unavailable — embedding the unstripped EL0 ELF");
    }
    pack_elf(kernel_manifest_dir, out_dir, dest_name);
}

/// Every EL0 ELF is also stored as one LZ4 block (`<dest>.lz4`) with its unpacked length (`<dest>.len.rs`, `const
/// LEN`), for the images that embed it packed (kernel/src/packed.rs unpacks it once, at the first load). hal's own
/// codec, included here by path; the build fails unless the block unpacks to the same bytes.
fn pack_elf(kernel_manifest_dir: &str, out_dir: &str, dest_name: &str) {
    let dir = std::path::Path::new(out_dir);
    let elf = std::fs::read(dir.join(dest_name)).unwrap_or_else(|e| panic!("{dest_name}: {e}"));
    let mut packed = vec![0u8; elf.len() + elf.len() / 255 + 64];
    let mut table = vec![0u32; 1 << 16];
    let n = lz4::compress(&elf, &mut packed, &mut table).unwrap_or_else(|| panic!("lz4: {dest_name} did not pack"));
    packed.truncate(n);
    let mut back = vec![0u8; elf.len()];
    assert!(lz4::decompress(&packed, &mut back) == Some(elf.len()) && back == elf, "lz4: {dest_name} does not round-trip");
    std::fs::write(dir.join(format!("{dest_name}.lz4")), &packed).unwrap_or_else(|e| panic!("write {dest_name}.lz4: {e}"));
    std::fs::write(dir.join(format!("{dest_name}.len.rs")), format!("pub const LEN: usize = {};\n", elf.len())).unwrap_or_else(|e| panic!("write {dest_name}.len.rs: {e}"));
    println!("cargo:rerun-if-changed={}", std::path::Path::new(kernel_manifest_dir).join("../hal/src/lz4.rs").display());
}

/// `llvm-objcopy` shipped with the active Rust toolchain's llvm-tools component
/// (`<sysroot>/lib/rustlib/<host>/bin/llvm-objcopy`), if present.
fn toolchain_objcopy() -> Option<std::path::PathBuf> {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let out = std::process::Command::new(rustc).args(["--print", "sysroot"]).output().ok()?;
    let sysroot = String::from_utf8(out.stdout).ok()?;
    let host = std::env::var("HOST").ok()?;
    let p = std::path::Path::new(sysroot.trim()).join("lib/rustlib").join(host).join("bin/llvm-objcopy");
    p.is_file().then_some(p)
}

// A2 (M5.5) — build the REAL wasm32-wasip1 detection module (wasip1-fixture) via a NESTED
// cargo build in a CLEAN env, Ed25519-SIGN its bytes (kernel = trust root, same as the
// M5.2/M5.3 fixtures) and emit fixture_wasip1.{wasm,pk,sig} for the EL0 wasip1 host to run.
// A genuine wasip1 command binary (stdin/stdout, imports fd_read/fd_write/environ_*/proc_exit)
// — the production module shape, run THROUGH wasmi in an isolated EL0 task.
fn build_wasip1_fixture(kernel_manifest_dir: &str, out_dir: &str) {
    use std::path::Path;
    use std::process::Command;

    let crate_dir = Path::new(kernel_manifest_dir).join("../wasip1-fixture");
    let crate_dir = crate_dir.canonicalize().expect("wasip1-fixture dir missing");
    let manifest = crate_dir.join("Cargo.toml");
    let nested_target = Path::new(out_dir).join("wasip1-target");

    println!("cargo:rerun-if-changed={}", manifest.display());
    println!("cargo:rerun-if-changed={}", crate_dir.join("src/main.rs").display());
    println!("cargo:rerun-if-changed={}", crate_dir.join("src/flowbatch.rs").display());

    let mut cmd = Command::new("cargo");
    cmd.arg("build")
        .arg("--release")
        .arg("--target")
        .arg("wasm32-wasip1")
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--target-dir")
        .arg(&nested_target)
        .current_dir(&crate_dir);
    // CLEAN env: drop parent build-script vars that would confuse the child cargo/rustc.
    for (k, _) in std::env::vars() {
        let leak = k == "RUSTFLAGS"
            || k == "CARGO_ENCODED_RUSTFLAGS"
            || k == "RUSTC"
            || k == "RUSTC_WRAPPER"
            || k == "RUSTC_WORKSPACE_WRAPPER"
            || k == "RUSTDOC"
            || k == "CARGO"
            || k == "CARGO_TARGET_DIR"
            || k == "CARGO_BUILD_TARGET"
            || k == "OUT_DIR"
            || k == "TARGET"
            || k == "HOST"
            || k == "NUM_JOBS"
            || k == "CARGO_MANIFEST_DIR"
            || k == "CARGO_MANIFEST_LINKS"
            || k == "CARGO_PRIMARY_PACKAGE"
            || k.starts_with("CARGO_FEATURE_")
            || k.starts_with("CARGO_CFG_")
            || k.starts_with("CARGO_PKG_");
        if leak {
            cmd.env_remove(k);
        }
    }
    let status = cmd.status().expect("failed to invoke nested cargo for wasip1-fixture");
    if !status.success() {
        panic!("wasip1-fixture nested build FAILED (status {status}) — wasmhost kernel cannot ship without its signed wasip1 fixture");
    }
    let produced = nested_target.join("wasm32-wasip1/release/wasip1-fixture.wasm");
    let wasm = std::fs::read(&produced)
        .unwrap_or_else(|e| panic!("wasip1-fixture wasm not found at {}: {e}", produced.display()));

    // Sign the module bytes with the PINNED module-signing root seed (the SAME [0x5a;32] the
    // classify/detect fixtures use) — verify_module pins the presented key to TRUSTED_MODULE_PK
    // (== FIXTURE_PK), so a per-fixture key would be rejected as a confused-deputy.
    use ed25519_compact::{KeyPair, Seed};
    let kp = KeyPair::from_seed(Seed::new([0x5au8; 32]));
    let sig = kp.sk.sign(&wasm, None);
    let dir = Path::new(out_dir);
    std::fs::write(dir.join("fixture_wasip1.wasm"), &wasm).expect("write wasip1 wasm");
    std::fs::write(dir.join("fixture_wasip1.pk"), kp.pk.as_ref()).expect("write wasip1 pk");
    std::fs::write(dir.join("fixture_wasip1.sig"), sig.as_ref()).expect("write wasip1 sig");

    // A2+ — the SECOND catalogue module (DNS-RPZ), signed with the SAME pinned root key.
    let produced2 = nested_target.join("wasm32-wasip1/release/wasip1-dnsrpz.wasm");
    let wasm2 = std::fs::read(&produced2)
        .unwrap_or_else(|e| panic!("wasip1-dnsrpz wasm not found at {}: {e}", produced2.display()));
    let sig2 = kp.sk.sign(&wasm2, None);
    std::fs::write(dir.join("fixture_wasip1_dnsrpz.wasm"), &wasm2).expect("write dnsrpz wasm");
    std::fs::write(dir.join("fixture_wasip1_dnsrpz.pk"), kp.pk.as_ref()).expect("write dnsrpz pk");
    std::fs::write(dir.join("fixture_wasip1_dnsrpz.sig"), sig2.as_ref()).expect("write dnsrpz sig");

    // ADR 0067 D6 / X2a step 2 — the flow-event BATCH module, signed with the SAME pinned root key.
    let produced3 = nested_target.join("wasm32-wasip1/release/wasip1-flowbatch.wasm");
    let wasm3 = std::fs::read(&produced3)
        .unwrap_or_else(|e| panic!("wasip1-flowbatch wasm not found at {}: {e}", produced3.display()));
    let sig3 = kp.sk.sign(&wasm3, None);
    std::fs::write(dir.join("fixture_wasip1_flowbatch.wasm"), &wasm3).expect("write flowbatch wasm");
    std::fs::write(dir.join("fixture_wasip1_flowbatch.pk"), kp.pk.as_ref()).expect("write flowbatch pk");
    std::fs::write(dir.join("fixture_wasip1_flowbatch.sig"), sig3.as_ref()).expect("write flowbatch sig");
}

// M5.4 (Track C) — the DETECTION-shaped `.wasm` fixture the [P-wasm-parity] gate runs at
// PARITY with the in-kernel `rules::run_l4` (ADR 0044 D4 #4, at small scale). Unlike the
// M5.2/M5.3 MEMORYLESS `classify(port)` module, this one:
//   * has LINEAR MEMORY (1 page) it owns + exports,
//   * imports a BESPOKE MINIMAL host ABI — `hp_input(ptr,cap)->len` (read the input L4
//     header into linear memory) and `hp_emit(verdict)` (emit the verdict),
//   * does REAL detection: reads the big-endian dst-port from mem[2..4] (mirroring
//     THREAT_RULE's R1+2/R1+3) and LOOPS the blocked-port corpus {4444, 23, 31337} held in
//     linear memory (== rules.rs RULES, all FindingClass::Signature) — DROP(2) on a match,
//     else PASS(1) — and defensively TRAPs (`unreachable`) on a <4-byte header.
//
// The bytes below are the EXACT output of `wat::parse_str` on the WAT in the comment,
// with custom (name) sections stripped — GENERATED + VERIFIED through the SAME wasmi 0.32
// the EL0 host links (all 8 parity verdicts == rules.rs, `emitted`==return, malformed
// header traps-contained) before hardcoding, so no `wat`/wasm-tools build-dep is pulled
// into the kernel graph (the M5.2/M5.3 hand-assembled-fixture convention). WAT:
//   (module
//     (import "hp" "hp_input" (func $hp_input (param i32 i32) (result i32)))
//     (import "hp" "hp_emit"  (func $hp_emit  (param i32)))
//     (memory (export "memory") 1)
//     (data (i32.const 256) "\03\00\00\00\5c\11\00\00\17\00\00\00\69\7a\00\00") ;; 3; 4444; 23; 31337
//     (func (export "detect") (result i32)
//       (local $len i32) (local $dport i32) (local $i i32) (local $count i32) (local $verdict i32)
//       (local.set $len (call $hp_input (i32.const 0) (i32.const 64)))
//       (if (i32.lt_u (local.get $len) (i32.const 4)) (then unreachable))
//       (local.set $dport (i32.or (i32.shl (i32.load8_u (i32.const 2)) (i32.const 8))
//                                 (i32.load8_u (i32.const 3))))
//       (local.set $verdict (i32.const 1))
//       (local.set $count (i32.load (i32.const 256)))
//       (local.set $i (i32.const 0))
//       (block $done (loop $lp
//         (br_if $done (i32.ge_u (local.get $i) (local.get $count)))
//         (if (i32.eq (local.get $dport)
//               (i32.load (i32.add (i32.const 260) (i32.mul (local.get $i) (i32.const 4)))))
//           (then (local.set $verdict (i32.const 2)) (br $done)))
//         (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $lp)))
//       (call $hp_emit (local.get $verdict))
//       (local.get $verdict)))
//
// Signed with the SAME dev seed as the other fixtures (kernel verifies the Ed25519 leg of
// heqk's hybrid — NOT ML-DSA-65 — before any byte reaches the EL0 wasmi host, fail-closed).
fn gen_fixture_detect_wasm(out_dir: &str) {
    let wasm: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x0f, 0x03, 0x60,
        0x02, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x01, 0x7f, 0x00, 0x60, 0x00, 0x01,
        0x7f, 0x02, 0x1c, 0x02, 0x02, 0x68, 0x70, 0x08, 0x68, 0x70, 0x5f, 0x69,
        0x6e, 0x70, 0x75, 0x74, 0x00, 0x00, 0x02, 0x68, 0x70, 0x07, 0x68, 0x70,
        0x5f, 0x65, 0x6d, 0x69, 0x74, 0x00, 0x01, 0x03, 0x02, 0x01, 0x02, 0x05,
        0x03, 0x01, 0x00, 0x01, 0x07, 0x13, 0x02, 0x06, 0x6d, 0x65, 0x6d, 0x6f,
        0x72, 0x79, 0x02, 0x00, 0x06, 0x64, 0x65, 0x74, 0x65, 0x63, 0x74, 0x00,
        0x02, 0x0a, 0x6c, 0x01, 0x6a, 0x01, 0x05, 0x7f, 0x41, 0x00, 0x41, 0xc0,
        0x00, 0x10, 0x00, 0x21, 0x00, 0x20, 0x00, 0x41, 0x04, 0x49, 0x04, 0x40,
        0x00, 0x0b, 0x41, 0x02, 0x2d, 0x00, 0x00, 0x41, 0x08, 0x74, 0x41, 0x03,
        0x2d, 0x00, 0x00, 0x72, 0x21, 0x01, 0x41, 0x01, 0x21, 0x04, 0x41, 0x80,
        0x02, 0x28, 0x02, 0x00, 0x21, 0x03, 0x41, 0x00, 0x21, 0x02, 0x02, 0x40,
        0x03, 0x40, 0x20, 0x02, 0x20, 0x03, 0x4f, 0x0d, 0x01, 0x20, 0x01, 0x41,
        0x84, 0x02, 0x20, 0x02, 0x41, 0x04, 0x6c, 0x6a, 0x28, 0x02, 0x00, 0x46,
        0x04, 0x40, 0x41, 0x02, 0x21, 0x04, 0x0c, 0x02, 0x0b, 0x20, 0x02, 0x41,
        0x01, 0x6a, 0x21, 0x02, 0x0c, 0x00, 0x0b, 0x0b, 0x20, 0x04, 0x10, 0x01,
        0x20, 0x04, 0x0b, 0x0b, 0x17, 0x01, 0x00, 0x41, 0x80, 0x02, 0x0b, 0x10,
        0x03, 0x00, 0x00, 0x00, 0x5c, 0x11, 0x00, 0x00, 0x17, 0x00, 0x00, 0x00,
        0x69, 0x7a, 0x00, 0x00,
    ];
    use ed25519_compact::{KeyPair, Seed};
    let kp = KeyPair::from_seed(Seed::new([0x5au8; 32]));
    let sig = kp.sk.sign(wasm, None);
    let dir = std::path::Path::new(out_dir);
    std::fs::write(dir.join("fixture_detect.wasm"), wasm).expect("write detect wasm");
    std::fs::write(dir.join("fixture_detect.pk"), kp.pk.as_ref()).expect("write detect pk");
    std::fs::write(dir.join("fixture_detect.sig"), sig.as_ref()).expect("write detect sig");
}

fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Emit `$OUT_DIR/ui_assets.rs` = `pub static UI_ASSETS: &[Asset] = &[...]` (`include_bytes!` of
/// every file under the UI dist dir). `HEQK_UI_DIST` overrides the default `<repo>/os/mission-control/dist`.
fn gen_ui_assets(manifest_dir: &str, out_dir: &str) {
    use std::fmt::Write as _;
    println!("cargo:rerun-if-env-changed=HEQK_UI_DIST");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_MCSERVE");
    let out = std::path::Path::new(out_dir).join("ui_assets.rs");
    let mut src = String::from("pub static UI_ASSETS: &[Asset] = &[\n");
    if std::env::var("CARGO_FEATURE_MCSERVE").is_ok() {
        let dist = std::env::var("HEQK_UI_DIST")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| std::path::Path::new(manifest_dir).join("../../mission-control/dist"));
        let dist = dist.canonicalize().unwrap_or_else(|_| {
            panic!("mcserve embeds the Mission Control UI but {} does not exist — build it first: \
                    (cd ui && npm ci && PUBLIC_API_BASE='' npm run build)", dist.display())
        });
        println!("cargo:rerun-if-changed={}", dist.display());
        let mut files = Vec::new();
        let mut stack = vec![dist.clone()];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() { stack.push(p) } else { files.push(p) }
            }
        }
        files.sort();
        for f in files {
            // A bundle built without PUBLIC_API_BASE='' calls the dev API on the BROWSER's localhost: the page
            // renders, but every view silently stays on sample data (mc-e2e 2026-11-08). Never embed one.
            if f.extension().and_then(|e| e.to_str()) == Some("js") {
                let body = std::fs::read(&f).unwrap();
                if body.windows(14).any(|w| w == b"127.0.0.1:8420") {
                    panic!("{} was built for the dev API (127.0.0.1:8420). Rebuild the UI for the device: \
                            (cd os/mission-control && PUBLIC_API_BASE='' npm run build)", f.display());
                }
            }
            let rel = f.strip_prefix(&dist).unwrap().to_string_lossy().replace('\\', "/");
            let ctype = match f.extension().and_then(|e| e.to_str()).unwrap_or("") {
                "html" => "text/html; charset=utf-8",
                "js" | "mjs" => "text/javascript",
                "css" => "text/css",
                "svg" => "image/svg+xml",
                "json" | "webmanifest" => "application/json",
                "png" => "image/png",
                "ico" => "image/x-icon",
                "woff2" => "font/woff2",
                "txt" => "text/plain; charset=utf-8",
                _ => "application/octet-stream",
            };
            // Text assets are embedded gzip-compressed (`gzip -9 -n`: deterministic, no name/mtime) when that
            // is smaller — the UI is ~850 KB raw, the signed image has a 5 MiB hard ceiling.
            let mut body_path = f.display().to_string();
            let mut gz = false;
            if matches!(f.extension().and_then(|e| e.to_str()), Some("html" | "js" | "mjs" | "css" | "svg" | "json" | "webmanifest" | "txt")) {
                let gzd = std::path::Path::new(out_dir).join("ui_gz");
                let _ = std::fs::create_dir_all(&gzd);
                let dst = gzd.join(format!("{:04}.gz", src.len()));
                let raw = std::fs::read(&f).unwrap();
                let out = std::process::Command::new("gzip").args(["-9", "-n", "-c"]).arg(&f).output()
                    .unwrap_or_else(|e| panic!("gzip (needed to embed the UI compressed): {e}"));
                assert!(out.status.success(), "gzip failed on {}", f.display());
                if out.stdout.len() < raw.len() {
                    std::fs::write(&dst, &out.stdout).unwrap();
                    body_path = dst.display().to_string();
                    gz = true;
                }
            }
            let _ = writeln!(src, "    Asset {{ path: {:?}, ctype: {:?}, body: include_bytes!({:?}), gz: {} }},", rel, ctype, body_path, gz);
        }
    }
    src.push_str("];\n");
    std::fs::write(out, src).unwrap();
}

// ADR 0049 D1 — the OPERATOR's POLICY.TXT signing key, baked into the (boot-signed) image by the factory:
// HEQK_POLICY_PUBKEY = 64 hex chars (Ed25519 public key); HEQK_POLICY_GEN_FLOOR = minimum generation.
// Unset = a standalone image (unsigned POLICY.TXT accepted). A malformed key FAILS the build (never a
// silently unsigned image when the operator asked for signing).
// G19: HEQK_POP_PUB = path to the super-PoP's 1216-byte public blob (`superpop keygen`, the same format as
// testdata/provisioned_mssp_pub.bin). Unset = no PoP pinned = no tunnel (standalone by default). A wrong size
// FAILS the build.
fn gen_pop_key(out_dir: &str) {
    println!("cargo:rerun-if-env-changed=HEQK_POP_PUB");
    let dst = std::path::Path::new(out_dir).join("pop_pub.bin");
    let src = match std::env::var("HEQK_POP_PUB") {
        Ok(p) if !p.trim().is_empty() => {
            println!("cargo:rerun-if-changed={}", p.trim());
            let b = std::fs::read(p.trim()).expect("HEQK_POP_PUB: unreadable");
            assert!(b.len() == 1216, "HEQK_POP_PUB must be the 1216-byte PoP public blob");
            std::fs::write(&dst, &b).expect("write pop_pub.bin");
            "pub static POP_PUB: Option<&[u8; 1216]> = Some(include_bytes!(concat!(env!(\"OUT_DIR\"), \"/pop_pub.bin\")));\n".to_string()
        }
        _ => "pub static POP_PUB: Option<&[u8; 1216]> = None;\n".to_string(),
    };
    std::fs::write(std::path::Path::new(out_dir).join("pop_key.rs"), src).expect("write pop_key.rs");
}

/// BENCH ONLY (`listkey`): HEQK_LIST_PUBKEY = 64 hex chars, the key that signs renewed Shield lists and nothing else.
/// Unset = none. It must not be the operator's key: that one signs more than lists.
fn gen_list_key(out_dir: &str) {
    println!("cargo:rerun-if-env-changed=HEQK_LIST_PUBKEY");
    let env = |n: &str| std::env::var(n).ok().map(|v| v.trim().to_ascii_lowercase()).filter(|v| !v.is_empty());
    let key = match env("HEQK_LIST_PUBKEY") {
        Some(h) => {
            assert!(std::env::var("CARGO_FEATURE_LISTKEY").is_ok(), "HEQK_LIST_PUBKEY is set, but this build has no feature listkey");
            assert!(h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit()), "HEQK_LIST_PUBKEY must be 64 hex chars");
            assert!(env("HEQK_POLICY_PUBKEY").as_ref() != Some(&h), "HEQK_LIST_PUBKEY must not be the operator's policy key");
            let b: Vec<String> = (0..32).map(|i| format!("0x{}", &h[i * 2..i * 2 + 2])).collect();
            format!("Some([{}])", b.join(", "))
        }
        None => "None".to_string(),
    };
    std::fs::write(std::path::Path::new(out_dir).join("list_key.rs"), format!("pub const LIST_PUBKEY: Option<[u8; 32]> = {key};\n")).expect("write list_key.rs");
}

fn gen_policy_key(out_dir: &str) {
    println!("cargo:rerun-if-env-changed=HEQK_POLICY_PUBKEY");
    println!("cargo:rerun-if-env-changed=HEQK_POLICY_GEN_FLOOR");
    let key = match std::env::var("HEQK_POLICY_PUBKEY") {
        Ok(h) if !h.trim().is_empty() => {
            let h = h.trim();
            assert!(h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit()), "HEQK_POLICY_PUBKEY must be 64 hex chars");
            let b: Vec<String> = (0..32).map(|i| format!("0x{}", &h[i * 2..i * 2 + 2])).collect();
            format!("Some([{}])", b.join(", "))
        }
        _ => "None".to_string(),
    };
    let floor: u64 = std::env::var("HEQK_POLICY_GEN_FLOOR").ok().map(|v| v.trim().parse().expect("HEQK_POLICY_GEN_FLOOR: u64")).unwrap_or(0);
    let src = format!("pub const POLICY_PUBKEY: Option<[u8; 32]> = {key};\npub const POLICY_GEN_FLOOR: u64 = {floor};\n");
    std::fs::write(std::path::Path::new(out_dir).join("policy_key.rs"), src).expect("write policy_key.rs");
}

// ADR 0074 KR-2 PR-3 — the QEMU DataVolume store's workload packages ([P-wl-load] / [P-wl-refuse] / [P-wl-update] /
// [P-wl-degrade]). Every output file always exists (the kernel `include_bytes!`s them); they are filled, and
// `wl/signed` says "1", only when the build host has the boot key pair whose public halves are the kernel's trust root
// (boot-abi/src/verify.rs): HEQK_KEYDIR only (fail-closed, no $HOME fallback). Without it the gates say SKIP and validate.sh does
// not add their rows (CI has no signing key). The keys never enter the image: only signed packages do.
const WL_HARNESS_BASE: u64 = 0xBE80_0000; // hal::conductorabi::BASE_QEMU (the kernel refuses a drifted window)
const WL_HARNESS_MAX: u64 = 0x4_0000; // hal::conductorabi::IMAGE_MAX
const WL_ENGINE_VA: u64 = 0xB000_0000; // arch_aarch64::smp::ENGINE_VA
const WL_ENGINE_MAX: u64 = 0x20_0000; // arch_aarch64::smp::ENGINE_MAX
const WL_NAMES: [&str; 19] = ["h1", "e1real", "e1", "e2", "ew3", "e9", "eun", "eent", "eout", "ekey", "etgt", "eabi", "emem", "hwx", "hout", "hmem", "hwin", "hname", "hbud"];

/// The in-tree signer, built, with the boot key pair and a throwaway pair for wrong-key cases. None: no key, or not the
/// kernel's trust root; the rows that need signed packages SKIP.
fn test_signer(kdir: &str, out_dir: &str) -> Option<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)> {
    use std::path::{Path, PathBuf};
    use std::process::Command;
    println!("cargo:rerun-if-env-changed=HEQK_KEYDIR");
    // Fail-closed keydir (as os/build/make-cm5-heqk-image.sh): only an EXPLICIT HEQK_KEYDIR, never a silent
    // fall-through to a key in $HOME. Unset = the [P-wl-*] gates SKIP (as in CI).
    let keydir: PathBuf = match std::env::var("HEQK_KEYDIR") {
        Ok(k) if !k.is_empty() => PathBuf::from(k),
        _ => {
            println!("cargo:warning=KR-2: HEQK_KEYDIR unset: the [P-wl-*] QEMU gates will SKIP (set it to the dev keydir to run them)");
            return None;
        }
    };
    for f in ["ed25519.pk", "slhdsa.pk", "ed25519.sk", "slhdsa.sk"] {
        println!("cargo:rerun-if-changed={}", keydir.join(f).display());
    }
    if !keydir.join("ed25519.sk").exists() || !keydir.join("slhdsa.sk").exists() {
        println!("cargo:warning=KR-2: no boot key pair at {} (HEQK_KEYDIR): the [P-wl-*] QEMU gates will SKIP", keydir.display());
        return None;
    }
    // the key pair must be the kernel's trust root (the public halves compiled into boot-abi's verifier)
    let verify_rs = Path::new(kdir).join("../boot-abi/src/verify.rs");
    println!("cargo:rerun-if-changed={}", verify_rs.display());
    let src = std::fs::read_to_string(&verify_rs).expect("read boot-abi/src/verify.rs");
    let root = |name: &str| -> Vec<u8> {
        let Some(at) = src.find(&format!("pub const {name}: [u8; 32] = [")) else { return Vec::new() };
        let body = &src[at..];
        let body = &body[body.find('[').unwrap_or(0) + 1..];
        let body = &body[body.find('[').unwrap_or(0) + 1..body.find("];").unwrap_or(0)];
        body.split(',').filter_map(|t| u8::from_str_radix(t.trim().trim_start_matches("0x"), 16).ok()).collect()
    };
    let same = |f: &str, name: &str| std::fs::read(keydir.join(f)).is_ok_and(|k| k.len() == 32 && k == root(name));
    if !same("ed25519.pk", "TRUSTED_ED25519_PUBKEY") || !same("slhdsa.pk", "TRUSTED_SLHDSA_PUBKEY") {
        println!("cargo:warning=KR-2: the key pair at {} is not the kernel's boot trust root: the [P-wl-*] QEMU gates will SKIP", keydir.display());
        return None;
    }
    // the in-tree signer (host tool), nested build in a clean environment
    let tool = Path::new(kdir).join("../../build/heqk-sign").canonicalize().expect("os/build/heqk-sign missing");
    println!("cargo:rerun-if-changed={}", tool.join("src").display());
    println!("cargo:rerun-if-changed={}", tool.join("Cargo.toml").display());
    println!("cargo:rerun-if-changed={}", tool.join("Cargo.lock").display());
    println!("cargo:rerun-if-changed={}", Path::new(kdir).join("../hal/src/workload.rs").display());
    let target = Path::new(out_dir).join("heqksign-target");
    let mut cmd = Command::new("cargo");
    cmd.arg("build").arg("--release").arg("--manifest-path").arg(tool.join("Cargo.toml")).arg("--target-dir").arg(&target).current_dir(&tool);
    for (k, _) in std::env::vars() {
        if k == "RUSTFLAGS"
            || k == "CARGO_ENCODED_RUSTFLAGS"
            || k == "RUSTC"
            || k == "RUSTC_WRAPPER"
            || k == "RUSTC_WORKSPACE_WRAPPER"
            || k == "CARGO"
            || k == "CARGO_TARGET_DIR"
            || k == "CARGO_BUILD_TARGET"
            || k == "OUT_DIR"
            || k == "TARGET"
            || k == "HOST"
            || k == "NUM_JOBS"
            || k == "CARGO_MANIFEST_DIR"
            || k == "CARGO_MANIFEST_LINKS"
            || k == "CARGO_PRIMARY_PACKAGE"
            || k.starts_with("CARGO_FEATURE_")
            || k.starts_with("CARGO_CFG_")
            || k.starts_with("CARGO_PKG_")
        {
            cmd.env_remove(k);
        }
    }
    assert!(cmd.status().map(|s| s.success()).unwrap_or(false), "heqk-sign build FAILED: the kr2 QEMU kernel cannot sign its store packages");
    let signer = target.join("release/heqk-sign");
    // a throwaway key pair for the wrong-key case (never the trust root)
    let wrong = Path::new(out_dir).join("wl-wrongkey");
    if !wrong.join("ed25519.sk").exists() {
        let ok = Command::new(&signer).arg("keygen").arg(&wrong).stdout(std::process::Stdio::null()).status().map(|s| s.success()).unwrap_or(false);
        assert!(ok, "heqk-sign keygen (wrong-key case) FAILED");
    }
    Some((signer, keydir, wrong))
}

fn gen_wl_packages(kdir: &str, out_dir: &str) {
    use std::path::{Path, PathBuf};
    use std::process::Command;
    let wl = Path::new(out_dir).join("wl");
    std::fs::create_dir_all(&wl).expect("create OUT_DIR/wl");
    for n in WL_NAMES {
        std::fs::write(wl.join(format!("{n}.hqw")), b"").expect("write an empty package");
    }
    std::fs::write(wl.join("signed"), b"0").expect("write wl/signed");
    let Some((signer, keydir, wrong)) = test_signer(kdir, out_dir) else { return };
    // synthetic ELFs: (vaddr, p_flags, filesz, memsz) per PT_LOAD, entry
    let (rx, r, rw, rwx) = (5u32, 4u32, 6u32, 7u32);
    let ev = WL_ENGINE_VA;
    let hb = WL_HARNESS_BASE;
    let elfs: [(&str, u64, Vec<(u64, u32, u64, u64)>); 10] = [
        ("eng_ok", ev, vec![(ev, rx, 64, 64)]),
        ("eng_w", ev, vec![(ev, rx, 64, 64), (ev + 0x1000, rw, 64, 64)]),
        ("eng_9", ev, (0..9u64).map(|k| (ev + k * 0x1000, if k == 0 { rx } else { r }, 64, 64)).collect()),
        ("eng_un", ev + 0x10, vec![(ev + 0x10, rx, 64, 64)]),
        ("eng_ent", ev + 0x1000, vec![(ev, rx, 64, 64), (ev + 0x1000, r, 64, 64)]),
        ("eng_out", ev + WL_ENGINE_MAX, vec![(ev + WL_ENGINE_MAX, rx, 64, 64)]),
        ("eng_big", ev, vec![(ev, rx, 64, 0x2000)]),
        ("h_ok", hb, vec![(hb, rx, 64, 64)]),
        ("h_wx", hb, vec![(hb, rwx, 64, 64)]),
        ("h_big", hb, vec![(hb, rx, 64, 0x2000)]),
    ];
    for (n, entry, segs) in elfs.iter() {
        std::fs::write(wl.join(format!("{n}.elf")), wl_elf(*entry, segs)).expect("write a synthetic ELF");
    }
    std::fs::write(wl.join("h_out.elf"), wl_elf(hb + WL_HARNESS_MAX, &[(hb + WL_HARNESS_MAX, rx, 64, 64)])).expect("write h_out.elf");
    let real_h = Path::new(out_dir).join("el0_harness.elf");
    let real_e = Path::new(out_dir).join("worker_engine.elf");
    let e = |svn: u64| format!("--kind 2 --name engine --version {svn} --svn {svn} --target qemu-virt --abi 1 --window-lo {ev:#x} --window-hi {:#x} --mem-max {WL_ENGINE_MAX:#x}", ev + WL_ENGINE_MAX);
    let emem = format!("--kind 2 --name engine --version 1 --svn 1 --target qemu-virt --abi 1 --window-lo {ev:#x} --window-hi {:#x} --mem-max 0x1000", ev + WL_ENGINE_MAX);
    let h = |name: &str, hi: u64, mem: u64| format!("--kind 1 --name {name} --version 1 --svn 1 --target qemu-virt --abi 1 --window-lo {hb:#x} --window-hi {hi:#x} --mem-max {mem:#x} --budget-us 2000000");
    let hok = h("el0-harness", hb + WL_HARNESS_MAX, WL_HARNESS_MAX);
    let jobs: [(&str, PathBuf, String, &Path); 19] = [
        ("h1", real_h.clone(), hok.clone(), &keydir),
        ("e1real", real_e.clone(), e(1), &keydir),
        ("e1", wl.join("eng_ok.elf"), e(1), &keydir),
        ("e2", wl.join("eng_ok.elf"), e(2), &keydir),
        ("ew3", wl.join("eng_w.elf"), e(3), &keydir),
        ("e9", wl.join("eng_9.elf"), e(1), &keydir),
        ("eun", wl.join("eng_un.elf"), e(1), &keydir),
        ("eent", wl.join("eng_ent.elf"), e(1), &keydir),
        ("eout", wl.join("eng_out.elf"), e(1), &keydir),
        ("ekey", wl.join("eng_ok.elf"), e(1), &wrong),
        ("etgt", wl.join("eng_ok.elf"), e(1).replace("qemu-virt", "cm5-a76"), &keydir),
        ("eabi", wl.join("eng_ok.elf"), e(1).replace("--abi 1", "--abi 2"), &keydir),
        ("emem", wl.join("eng_big.elf"), emem, &keydir),
        ("hwx", wl.join("h_wx.elf"), hok.clone(), &keydir),
        ("hout", wl.join("h_out.elf"), hok.clone(), &keydir),
        ("hmem", wl.join("h_big.elf"), h("el0-harness", hb + WL_HARNESS_MAX, 0x1000), &keydir),
        ("hwin", wl.join("h_ok.elf"), h("el0-harness", hb + 2 * WL_HARNESS_MAX, WL_HARNESS_MAX), &keydir),
        ("hname", wl.join("h_ok.elf"), h("el0-other", hb + WL_HARNESS_MAX, WL_HARNESS_MAX), &keydir),
        ("hbud", wl.join("h_ok.elf"), hok.replace("--budget-us 2000000", "--budget-us 1"), &keydir),
    ];
    for (n, elf, flags, kd) in jobs.iter() {
        let out = wl.join(format!("{n}.hqw"));
        let ok = Command::new(&signer)
            .arg("workload")
            .arg(kd)
            .arg(elf)
            .arg(&out)
            .args(flags.split(' '))
            .stdout(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "heqk-sign workload {n} FAILED");
    }
    std::fs::write(wl.join("signed"), b"1").expect("write wl/signed");
}

/// A host tool of the tree, built and run in an environment without this build's settings.
fn host_tool(manifest: &std::path::Path, target: &std::path::Path) -> std::process::Command {
    let mut cmd = std::process::Command::new("cargo");
    cmd.args(["run", "--release", "--quiet", "--locked", "--manifest-path"]).arg(manifest).arg("--target-dir").arg(target).current_dir(manifest.parent().unwrap());
    for (k, _) in std::env::vars() {
        let ours = ["RUSTFLAGS", "RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "OUT_DIR", "TARGET", "HOST", "NUM_JOBS"].contains(&k.as_str());
        if ours || k.starts_with("CARGO") && k != "CARGO_HOME" {
            cmd.env_remove(k);
        }
    }
    cmd
}

/// ADR 0095 (bench `apps`): a small website, packed with the tool that packs the real one, for [P-app-site].
fn gen_test_site(kdir: &str, out_dir: &str) {
    let dir = std::path::Path::new(out_dir).join("app");
    let www = dir.join("www");
    std::fs::create_dir_all(&www).expect("create OUT_DIR/app/www");
    std::fs::write(www.join("index.html"), "<!doctype html><title>heqk</title>").expect("write the test site");
    std::fs::write(www.join("404.html"), "<!doctype html>not here").expect("write the test site");
    let mut x = 1u32;
    let picture: Vec<u8> = (0..20_000).map(|_| { x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345); (x >> 16) as u8 }).collect();
    std::fs::write(www.join("picture.png"), picture).expect("write the test site");
    let tool = std::path::Path::new(kdir).join("../../../tools/build/sitepack").canonicalize().expect("tools/build/sitepack missing");
    println!("cargo:rerun-if-changed={}", tool.join("src").display());
    println!("cargo:rerun-if-changed={}", tool.join("Cargo.lock").display());
    println!("cargo:rerun-if-changed={}", std::path::Path::new(kdir).join("../site/src").display());
    let mut cmd = host_tool(&tool.join("Cargo.toml"), &std::path::Path::new(out_dir).join("sitepack-target"));
    let ok = cmd.args(["--", "pack"]).arg(&www).arg(dir.join("site.pkg")).args(["--generation", "1"]).stdout(std::process::Stdio::null()).status().is_ok_and(|s| s.success());
    assert!(ok, "sitepack FAILED");
}

/// ADR 0097 A1 (QEMU gate `scsigate`): two small websites signed with a key made for this build, and one signed with another, for
/// [P-pages-signed]. No key of anybody is asked for, so the gate runs wherever it is built.
fn gen_signed_pages(kdir: &str, out_dir: &str) {
    use std::process::Stdio;
    gen_test_site(kdir, out_dir);
    let (out, dir) = (std::path::Path::new(out_dir), std::path::Path::new(out_dir).join("pages"));
    std::fs::create_dir_all(&dir).expect("create OUT_DIR/pages");
    let tool = |path: &str, target: &str| {
        let tool = std::path::Path::new(kdir).join(path).canonicalize().expect("a host tool is missing");
        println!("cargo:rerun-if-changed={}", tool.join("src").display());
        println!("cargo:rerun-if-changed={}", tool.join("Cargo.lock").display());
        let mut cmd = host_tool(&tool.join("Cargo.toml"), &out.join(target));
        cmd.arg("--").stdout(Stdio::null());
        cmd
    };
    let signer = || tool("../../build/heqk-sign", "heqksign-target");
    for key in ["key", "otherkey"].map(|k| dir.join(k)).iter().filter(|k| !k.join("trusted_keys.rs").exists()) {
        let _ = std::fs::remove_dir_all(key); // from a build that was stopped halfway: keygen writes over nothing
        assert!(signer().arg("keygen").arg(key).status().is_ok_and(|s| s.success()), "heqk-sign keygen FAILED");
    }
    // and one with a page of 1 MiB, for a visitor who takes it slowly. Only where the owner brings it: nothing holds it in memory
    let (www, large) = (out.join("app/www"), dir.join("www"));
    std::fs::create_dir_all(&large).expect("create OUT_DIR/pages/www");
    for page in ["index.html", "404.html", "picture.png"] {
        std::fs::copy(www.join(page), large.join(page)).expect("copy a page");
    }
    std::fs::write(large.join("large.png"), std::fs::read(www.join("picture.png")).expect("read a page").repeat(53)).expect("write a page");
    // and one that takes a form (ADR 0097 A2): the three pages that a form leads to
    let form = out.join("pages/form");
    for page in ["contact/sent", "contact/again", "contact/later"] {
        std::fs::create_dir_all(form.join(page)).expect("create OUT_DIR/pages/form");
        std::fs::write(form.join(page).join("index.html"), format!("<!doctype html><title>{page}</title>")).expect("write a page");
    }
    for page in ["index.html", "404.html", "picture.png"] {
        std::fs::copy(www.join(page), form.join(page)).expect("copy a page");
    }
    // and beside each of them, in the same package, another website with a name of its own
    let guide = out.join("pages/guide");
    std::fs::create_dir_all(guide.join("start")).expect("create OUT_DIR/pages/guide");
    for (page, text) in [("index.html", "<!doctype html><title>the guide</title>"), ("404.html", "<!doctype html>no such chapter"), ("start/index.html", "<!doctype html>start here")] {
        std::fs::write(guide.join(page), text).expect("write a page");
    }
    let ten: Vec<(String, String)> = (4..14).map(|n| (format!("g{n}"), n.to_string())).collect(); // the website ten times more, for what a change leaves behind
    let named = [("one", "1", "key", &www), ("two", "2", "key", &www), ("other", "3", "otherkey", &www), ("large", "3", "key", &large), ("form14", "14", "key", &form), ("form15", "15", "key", &form)];
    for (name, generation, key, from) in named.into_iter().chain(ten.iter().map(|(name, n)| (name.as_str(), n.as_str(), "key", &www))) {
        let package = dir.join(format!("{name}.pkg"));
        let packed = tool("../../../tools/build/sitepack", "sitepack-target").arg("pack").arg(from).arg(&package).args(["--generation", generation, "--names", "site.example.org,www.example", "--other-names", "docs.example", "--other"]).arg(&guide).status();
        assert!(packed.is_ok_and(|s| s.success()), "sitepack FAILED");
        assert!(signer().arg("pages").arg(dir.join(key)).arg(&package).arg(dir.join(name)).status().is_ok_and(|s| s.success()), "heqk-sign pages FAILED");
    }
    let half = |name: &str| std::fs::read(dir.join("key").join(name)).expect("read a public key");
    std::fs::write(dir.join("key.rs"), format!("pub const TEST_KEY: Pair = Pair {{ ed: {:?}, slh: {:?} }};\n", half("ed25519.pk"), half("slhdsa.pk"))).expect("write key.rs");
}

/// ADR 0095 (bench `apps`): the test program in the packages of [P-app-host]. `keys`: the signer, the right key and a wrong one. `only`: not all of them.
fn gen_app_packages(out_dir: &str, keys: Option<(std::path::PathBuf, std::path::PathBuf, std::path::PathBuf)>, only: &[&str]) {
    const BASE: u64 = 0xB200_0000; // hal::appabi::BASE_QEMU (the kernel refuses a drifted window)
    const WINDOW: u64 = 0x50_0000; // hal::appabi::WINDOW
    let dir = std::path::Path::new(out_dir).join("app");
    std::fs::create_dir_all(&dir).expect("create OUT_DIR/app");
    let real = std::path::Path::new(out_dir).join("el0_apptest.elf");
    let site = std::path::Path::new(out_dir).join("el0_pages.elf");
    let wx = dir.join("wx.elf");
    std::fs::write(&wx, wl_elf(BASE, &[(BASE, 7, 64, 64)])).expect("write wx.elf");
    // name, program, rights, end of the window, the right key
    let jobs = [
        ("a", &real, "io=5,front=8", WINDOW, true),
        ("b", &real, "io=1", WINDOW, true),
        ("key", &real, "io=1", WINDOW, false),
        ("web", &real, "io=1,web=8", WINDOW, true),
        ("store", &real, "io=1,store=64", WINDOW, true),
        ("keep", &real, "io=2,web=8,store=64,timer=10", WINDOW, true),
        ("keep2", &real, "io=2,web=8,store=64,timer=10", WINDOW, true), // the next version of `keep`
        ("other", &real, "io=2,web=8,store=64", WINDOW, true),
        ("none", &real, "", WINDOW, true),
        ("win", &real, "io=1", 2 * WINDOW, true),
        ("wx", &wx, "io=1", WINDOW, true),
        ("large", &real, "io=1,memory=2048", WINDOW, true),
        ("small", &real, "io=1,memory=65", WINDOW, true),
        ("site", &site, "io=5,front=64", WINDOW, true),
        ("b2", &real, "io=1", WINDOW, true), // the next version of `b`
        ("line", &real, "io=4,line=1", WINDOW, true), // a build without the feature `accounts` refuses it
    ];
    for (name, elf, rights, window, trusted) in jobs.into_iter().filter(|j| only.is_empty() || only.contains(&j.0)) {
        let out = dir.join(format!("{name}.hqw"));
        let Some((signer, keydir, wrong)) = &keys else {
            std::fs::write(&out, b"").expect("write an empty package");
            continue;
        };
        let mut cmd = std::process::Command::new(signer);
        cmd.arg("workload").arg(if trusted { keydir } else { wrong }).arg(elf).arg(&out).stdout(std::process::Stdio::null());
        let (program, version) = name.strip_suffix('2').map_or((name, 1), |n| (n, 2));
        cmd.args(format!("--kind 1 --name app-{program} --version {version} --svn {version} --target qemu-virt --abi 1 --window-lo {BASE:#x} --window-hi {:#x} --mem-max 0x100000 --budget-us 200000", BASE + window).split(' '));
        if !rights.is_empty() {
            cmd.args(["--rights", rights]);
        }
        assert!(cmd.status().is_ok_and(|s| s.success()), "heqk-sign workload app-{name} FAILED");
    }
}

/// A minimal static ELF64/aarch64 (ET_EXEC) with the given PT_LOADs; executable segments hold `ret` words.
fn wl_elf(entry: u64, segs: &[(u64, u32, u64, u64)]) -> Vec<u8> {
    const EHDR: usize = 64;
    const PHDR: usize = 56;
    let mut e = vec![0u8; EHDR + PHDR * segs.len()];
    e[0..4].copy_from_slice(b"\x7fELF");
    e[4] = 2;
    e[5] = 1;
    e[6] = 1;
    put16(&mut e, 16, 2);
    put16(&mut e, 18, 183);
    put32(&mut e, 20, 1);
    put64(&mut e, 24, entry);
    put64(&mut e, 32, EHDR as u64);
    put16(&mut e, 52, EHDR as u16);
    put16(&mut e, 54, PHDR as u16);
    put16(&mut e, 56, segs.len() as u16);
    for (k, &(va, flags, filesz, memsz)) in segs.iter().enumerate() {
        let off = e.len() as u64;
        let fill: [u8; 4] = if flags & 1 != 0 { 0xD65F_03C0u32.to_le_bytes() } else { [0; 4] };
        e.extend((0..filesz as usize).map(|i| fill[i % 4]));
        let p = EHDR + k * PHDR;
        put32(&mut e, p, 1);
        put32(&mut e, p + 4, flags);
        put64(&mut e, p + 8, off);
        put64(&mut e, p + 16, va);
        put64(&mut e, p + 24, va);
        put64(&mut e, p + 32, filesz);
        put64(&mut e, p + 40, memsz);
        put64(&mut e, p + 48, 0x1000);
    }
    e
}

/// `[P-model-real]` inputs (bench `modelreal`): copies the golden window (the context `hnx-lm entry --context` takes)
/// and the golden answer whole, and the first 64 KiB of the reference HNX file (its signed prefix is shorter: the
/// kernel compares the published prefix with it). Fails the build when a path is missing, empty or too large: the
/// gate never runs on a truncated input.
fn model_real_inputs(out_dir: &str) {
    use std::io::Read;
    let path = |k: &str| {
        println!("cargo:rerun-if-env-changed={k}");
        let p = std::env::var(k).unwrap_or_else(|_| panic!("feature modelreal needs {k} (a path)"));
        println!("cargo:rerun-if-changed={p}");
        p
    };
    let out = std::path::Path::new(out_dir);
    for (k, dest, max) in [("HEQK_MODEL_REAL_WINDOW", "model_real_window.bin", 16 * 1024), ("HEQK_MODEL_REAL_ANSWER", "model_real_answer.bin", 60 * 1024)] {
        let p = path(k);
        let b = std::fs::read(&p).unwrap_or_else(|e| panic!("{k}={p}: {e}"));
        assert!(!b.is_empty() && b.len() <= max, "{k}={p}: {} bytes (1..={max} accepted)", b.len());
        std::fs::write(out.join(dest), &b).unwrap();
    }
    let p = path("HEQK_MODEL_REAL_HNX");
    let mut head = Vec::new();
    std::fs::File::open(&p).unwrap_or_else(|e| panic!("HEQK_MODEL_REAL_HNX={p}: {e}")).take(64 * 1024).read_to_end(&mut head).unwrap();
    assert!(head.len() >= 4096, "HEQK_MODEL_REAL_HNX={p}: shorter than an HNX prefix");
    std::fs::write(out.join("model_real_head.bin"), &head).unwrap();
}

/// KR-4 gate: the worker engine must be built WITHOUT strict-align (worker-engine/.cargo/config.toml). Under
/// strict-align every 16-byte NEON load becomes 16 byte loads, and the kernels run 3-4x slower: the build would still
/// pass every functional gate, only slowly. So count the byte-load instructions (LDRB / LDRSB, every addressing form)
/// in the engine's .text and refuse the build above the bound. 2026-12-03: 1,230 without strict-align, 4,809 with it.
fn engine_byte_load_gate(elf: &std::path::Path) {
    const MAX_BYTE_LOADS: usize = 2000;
    let b = std::fs::read(elf).unwrap_or_else(|e| panic!("KR-4 gate: cannot read {}: {e}", elf.display()));
    let u16le = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]) as usize;
    let u32le = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let u64le = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) as usize;
    assert!(b.len() > 0x40 && &b[..4] == b"\x7fELF" && b[4] == 2, "KR-4 gate: {} is not an ELF64", elf.display());
    let (shoff, shentsize, shnum, shstrndx) = (u64le(0x28), u16le(0x3A), u16le(0x3C), u16le(0x3E));
    let sh = |i: usize| shoff + i * shentsize;
    let stro = u64le(sh(shstrndx) + 0x18);
    let text = (0..shnum).find(|&i| {
        let n = stro + u32le(sh(i)) as usize;
        b.get(n..n + 6) == Some(b".text\0")
    });
    let Some(t) = text else { panic!("KR-4 gate: no .text in {}", elf.display()) };
    let (off, size) = (u64le(sh(t) + 0x18), u64le(sh(t) + 0x20));
    let n = b[off..off + size]
        .chunks_exact(4)
        .map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
        .filter(|&w| {
            // size = 00, V = 0: LDRB/LDRSB unsigned offset; LDURB/LDRB post/pre-index (and the LDRSB forms); register
            (w & 0xFFC0_0000) == 0x3940_0000 || (w & 0xFF80_0000) == 0x3980_0000
                || ((w & 0xFFA0_0000) == 0x3880_0000 || (w & 0xFFE0_0000) == 0x3840_0000) && (w >> 10) & 3 != 2
                || (w & 0xFFA0_0C00) == 0x38A0_0800 || (w & 0xFFE0_0C00) == 0x3860_0800
        })
        .count();
    println!("cargo:warning=KR-4 gate: worker engine .text has {n} byte loads (bound {MAX_BYTE_LOADS})");
    assert!(
        n <= MAX_BYTE_LOADS,
        "KR-4 gate: the worker engine has {n} byte loads in .text (bound {MAX_BYTE_LOADS}): it was built with strict-align, \
         so every NEON vector load is split into byte loads (3-4x slower). worker-engine/.cargo/config.toml must keep \
         target-feature=-strict-align"
    );
}
