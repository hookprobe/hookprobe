// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A language model through the device's one load path, on the build host.
//!
//! `pack`: wrap a GGUF file as a signed HNX container with the manifest admission reads. By default the payload is
//!         a bundle (kind `LM_BUNDLE`): the model with its tokenizer tables and RoPE table, made here once, so the
//!         device derives nothing. `--bare` stores the GGUF file alone (kind `GGUF_LM`).
//! `run`:  what a heqk server does with that file: open and verify the header and signature, reserve exactly the
//!         payload, read each segment straight into its place and verify it there, check the manifest against the
//!         file, bind the integer engine, answer one question. No other runtime is involved.
//!
//! Usage:
//!   hnx-lm pack --gguf MODEL.gguf --out MODEL.hnx --key SEED.hex --eval REPORT [--ctx 2048] [--licence LicenseRef-HookProbe-HRL-1.0] [--svn 1] [--target generic] [--packed | --bare]
//!         `--licence` is the SPDX name the weights carry. HookProbe's fine-tuned weights are
//!         `LicenseRef-HookProbe-HRL-1.0` (ADR 0086); the base model's Apache-2.0 notice
//!         travels with the product's notices. The commands below accept `LicenseRef-HookProbe-HRL-1.0` and
//!         `Apache-2.0` files unless `--allow-licence NAME` names one. A bundle packed before 2026-12-14
//!         carries the licence of that time: it is packed again, or read with `--allow-licence` naming it.
//!         The signature is Ed25519 over `test/hnx` ‖ the header's digest, the form a device's gate policy
//!         verifies. Bundles packed before 2026-12-01 were signed over the bare digest, which no device accepts;
//!         the commands below open those only with `--legacy-sig`.
//!         `--target generic|cm5-a76|aarch64-neon|qemu-virt` is the platform the signed header names. A device admits only
//!         its own target, so a file for the CM5 is packed with `--target cm5-a76`. The commands below take the same
//!         option (default `generic`), so this host can check the very file a device will load.
//!         `--packed` stores the matrices in the packed layout (the form a device runs fastest, with no packing at load).
//!         `--base NAME --base-licence SPDX [--base-licence-text FILE] [--data-notice FILE]`: what the weights were fine-tuned from
//!         (the data notice is the data review's text: modification, attributions, disclosures). `pack`
//!         writes `MODEL.hnx.NOTICE` beside the file (`tok_build::notice`). A release file needs all of them when the
//!         base licence asks for its text to accompany copies (Apache-2.0 does); a bench file's notice says it is not
//!         for distribution.
//!   hnx-lm relabel --hnx OLD.hnx --out NEW.hnx --key SEED.hex [--licence LicenseRef-HookProbe-HRL-1.0] [--prefix-out NEW.prefix]
//!         a bench file packed before 2026-12-14, under HookProbe's licence: the same payload, a new header,
//!         signature and name in a job (`tok_build::relabel`). `--prefix-out` also writes the new prefix alone,
//!         which is all a device's store needs replaced. The notice beside the file is carried over.
//!   hnx-lm run  --hnx MODEL.hnx --pub PUBKEY.hex --ask "question" [--max-new 64] [--scalar] [--packed] [--batch 16]
//!   hnx-lm triage --hnx MODEL.hnx --pub PUBKEY.hex --context WINDOW.txt [--then WINDOW2.txt]... [--max-new 320] [--drafts] [--no-reuse]
//!
//!   hnx-lm job --hnx MODEL.hnx --pub PUBKEY.hex [--l0 benign|suspicious|malicious] [--fact "TEXT"]... [--jobs 2]
//!   hnx-lm job --hnx MODEL.hnx --pub PUBKEY.hex --context WINDOW.txt [--context WINDOW2.txt]...
//!         `--local` (any `job` form): the node is the device's own worker core (P0) under the default owner
//!         policy, remote execution off; no network lease is asked for.
//!   hnx-lm job --hnx MODEL.hnx --pub PUBKEY.hex --context WINDOW.txt --investigate [--result "TEXT" --finding supports|clears|none]...
//!         The investigation turn through the device harness, the capability protocol and the worker: the
//!         model's tool calls are read and authorised by the harness, this host answers each read tool with
//!         the next `--result` typed by the next `--finding`, and the investigation's sequence is printed.
//!         one job per file; the file is the window context Neuro's builder (or `conductor_core::window`) wrote.
//!
//!   (pack: `--product kqf` with `--packed` signs the model for the cheaper matrix product)
//!   hnx-lm entry --hnx MODEL.hnx --pub PUBKEY.hex --context WINDOW.txt [--scalar] [--coarse] [--investigate [--result LINE]]
//!         the engine job as a worker core runs it: model region, one arena, a window; compared with the node's bytes.
//!         With --reserve-only: print what the signed header alone says to set aside, check it covers the
//!         loaded model's need, and stop.
//!   hnx-lm entry --hnx MODEL.hnx --pub PUBKEY.hex --context W1.txt --context W2.txt ...
//!         several windows, one job each: every job from an empty cache, then the same jobs with the cache kept
//!         between calls (`engine_infer_kept`'s safe form); the bytes must be the same.
//!
//! `job` is the whole Conductor path around the engine, on this host: the device harness builds the request from
//! the job's evidence, the (mock) kernel signs a capability, the worker (`conductor-worker`) checks it, makes its
//! replay mark durable and runs the engine through `conductor-p0`, signs the result, and the device's verifier
//! judges the answer. The model named by the capability is taken to be the one in the file.
//!
//! `triage` is one explainer job as the device runs it: the window's context (as `neuro_contract::cards` writes it),
//! guard A, Neuro's contract prompt, an answer decoded under the contract one pass at a time, read back and checked.
//!
//! A bundle in the GGUF layout runs as a P0 session (`neuro_gguf::p0`): one forward pass per call, in memory
//! sized by `p0::sizes`, as a worker core would drive it. The time of every pass is reported.
//!
//! `SEED.hex` is a 32-byte Ed25519 seed in hex (a build-host test key here; release signing is an operator step).
//! With a bundle, `run` uses no build-host helper: the tokenizer and the RoPE table come from the verified payload.
//! With a bare GGUF payload they are built here from the file, which a device cannot do.
use neuro_gguf::hnx::{admit, manifest_for, manifest_for_bundle};
use neuro_gguf::qwen3 as bind;
use neuro_hnx::{build_prefix, kind, scheme, target, Header, Loader, Platform, HEADER_LEN, LEAF_LEN, MAX_SIG};
use neuro_kernels::Simd;
use neuro_lm::qwen3::{Kv, Layer, Mat, Model, Work, MAX_BATCH};
use neuro_lm::tok::Tokenizer;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::time::Instant;

fn die(m: &str) -> ! {
    eprintln!("hnx-lm: {m}");
    std::process::exit(2)
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn need(args: &[String], name: &str) -> String {
    arg(args, name).unwrap_or_else(|| die(&format!("{name} is required; see the usage at the top of hnx-lm.rs")))
}

fn hex32(path: &str) -> [u8; 32] {
    let t = std::fs::read_to_string(path).unwrap_or_else(|e| die(&format!("read {path}: {e}")));
    let t = t.trim();
    if t.len() != 64 {
        die(&format!("{path}: 64 hex characters expected"));
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&t[2 * i..2 * i + 2], 16).unwrap_or_else(|_| die(&format!("{path}: not hex")));
    }
    out
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

const SEG_LOG2: u8 = 21; // 2 MiB: one AArch64 block mapping per segment

/// `--target`: the platform a header names (pack) or this host stands in for (every other command).
/// `--role explainer|investigation`: the model's role as a feature bit (`neuro_hnx::feature`); `None` without it.
fn role_arg(args: &[String]) -> Option<u32> {
    match arg(args, "--role").as_deref() {
        None => None,
        Some("explainer") => Some(neuro_hnx::feature::TURN_EXPLAIN),
        Some("investigation") => Some(neuro_hnx::feature::TURN_INVESTIGATE),
        Some(_) => die("--role takes explainer or investigation"),
    }
}

/// Set when a loaded model's signed header carries `feature::PRODUCT_KQF`: every session and entry job of
/// this process then runs under the cheaper product, as a device's executive runs that model.
static HEADER_KQF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The matrix product to run under: the cheaper one if the model's header asks for it, or with `--coarse`
/// (a bench's choice, for a model signed for the exact product).
fn coarse_arg(args: &[String]) -> bool {
    HEADER_KQF.load(std::sync::atomic::Ordering::Relaxed) || args.iter().any(|a| a == "--coarse")
}

fn target_arg(args: &[String]) -> u8 {
    match arg(args, "--target").as_deref() {
        None | Some("generic") => target::GENERIC_INT,
        Some("cm5-a76") => target::CM5_A76,
        Some("aarch64-neon") => target::AARCH64_NEON,
        Some("qemu-virt") => target::QEMU_VIRT,
        _ => die("--target generic|cm5-a76|aarch64-neon|qemu-virt"),
    }
}

fn pack(args: &[String]) {
    let file = std::fs::read(need(args, "--gguf")).unwrap_or_else(|e| die(&format!("read the model: {e}")));
    let ctx: usize = arg(args, "--ctx").map_or(2048, |v| v.parse().unwrap_or_else(|_| die("--ctx")));
    // Signing: the test channel's key (`--key`), a release key directory (`--release`), or nobody yet
    // (`--release-detached`: the file is written with an empty signature for an offline key ceremony).
    let release_dir = arg(args, "--release");
    let detached = args.iter().any(|a| a == "--release-detached");
    let release = release_dir.is_some() || detached;
    let seed = if release { [0u8; 32] } else { hex32(&need(args, "--key")) };
    let eval = std::fs::read(need(args, "--eval")).unwrap_or_else(|e| die(&format!("read the evaluation report: {e}")));
    let spdx = arg(args, "--licence").unwrap_or_else(|| "LicenseRef-HookProbe-HRL-1.0".into());
    let mut licence = [0u8; 32];
    if spdx.is_empty() || spdx.len() > 32 {
        die("--licence: 1 to 32 bytes");
    }
    licence[..spdx.len()].copy_from_slice(spdx.as_bytes());
    let source = sha(&file);
    // The payload: the file alone, or the bundle with the tables a device cannot derive.
    let bare = args.iter().any(|a| a == "--bare");
    let payload = if bare {
        file.clone()
    } else {
        let g = neuro_gguf::Gguf::open(&file).unwrap_or_else(|e| die(&format!("GGUF: {e:?}")));
        let hp = bind::hparams(&g, ctx).unwrap_or_else(|e| die(&format!("this file is not a model the engine binds: {e:?}")));
        let tok = tok_build::blob(&tok_build::from_gguf(&g).unwrap_or_else(|e| die(&e)), &tok_build::unicode_ranges(), &tok_build::nfc_tables()).unwrap_or_else(|e| die(&format!("tokenizer: {e:?}")));
        let rope: Vec<u8> = neuro_build::rope_neox_table(ctx, hp.dims.head_dim, f32::from_bits(hp.rope_base) as f64).iter().flat_map(|(c, s)| [c.to_le_bytes(), s.to_le_bytes()].concat()).collect();
        // `--packed`: the matrices are stored in the packed layout and the file keeps only metadata and norms.
        let (fourth, packed, model_file) = if args.iter().any(|a| a == "--packed") { tok_build::packed_section(&g, &hp).unwrap_or_else(|e| die(&e)) } else { (neuro_gguf::bundle::PACKED, vec![], file.clone()) };
        let b = tok_build::bundle_as([&model_file[..], &tok[..], &rope[..], &packed[..]], fourth).unwrap_or_else(|| die("bundle layout"));
        println!("bundle: model file {} bytes, tokenizer tables {} bytes, RoPE table {} bytes, packed matrices {} bytes", model_file.len(), tok.len(), rope.len(), packed.len());
        b
    };
    let mut model_id = [0u8; 16];
    model_id.copy_from_slice(&source[..16]);
    let mut h = Header {
        target: target_arg(args),
        scheme: scheme::ED25519,
        engine_abi: 1,
        segment_log2: SEG_LOG2,
        n_segments: 0,
        model_id,
        model_svn: arg(args, "--svn").map_or(1, |v| v.parse().unwrap_or_else(|_| die("--svn"))),
        manifest: if bare { manifest_for(&payload, ctx) } else { manifest_for_bundle(&payload, ctx) }.unwrap_or_else(|e| die(&format!("this file is not a model the engine binds: {e:?}"))),
        licence,
        source_sha256: source,
        eval_sha256: sha(&eval),
        merkle_root: [0; 32],
        payload_kind: if bare { kind::GGUF_LM } else { kind::LM_BUNDLE },
    };
    // `--product kqf`: the model's answers were gated and its golden files written under the cheaper matrix
    // product; the signed header says so, and a device runs it under that product or refuses it.
    match arg(args, "--product").as_deref() {
        None | Some("exact") => {}
        Some("kqf") => {
            if bare || !args.iter().any(|a| a == "--packed") {
                die("--product kqf needs --packed: the cheaper product exists for the packed layout only");
            }
            h.manifest.required_features |= neuro_hnx::feature::PRODUCT_KQF;
        }
        Some(_) => die("--product takes exact or kqf"),
    }
    // `--role`: the turn this model was gated for goes into the signed header; a device loads it for no other.
    if let Some(turn) = role_arg(args) {
        h.manifest.required_features |= turn;
    }
    // `--line`: the model line this file is a version of (`tok_build::release`); its id replaces the source
    // hash's, so that a device's rollback floor for the line covers every fine-tune of it.
    if let Some(line) = arg(args, "--line") {
        if !tok_build::release::LINES.contains(&line.as_str()) {
            die("--line takes explainer or investigation");
        }
        h.model_id = tok_build::release::line_id(&line);
    }
    if release {
        // A release file says which line it is a version of and which turn it was gated for.
        if arg(args, "--line").is_none() || role_arg(args).is_none() {
            die("a release file needs --line and --role");
        }
        h.scheme = scheme::HYBRID_ED25519_SLHDSA128S;
    }
    let hybrid = neuro_hnx::policy::ED25519_SIG + neuro_hnx::policy::SLHDSA128S_SIG;
    let mut prefix = vec![0u8; HEADER_LEN + payload.len().div_ceil(1 << SEG_LOG2) * LEAF_LEN + 2 + hybrid];
    let mut digest = [0u8; 32];
    let n = build_prefix(&mut h, &payload, &mut prefix, |d| {
        digest = *d;
        let mut out = [0u8; MAX_SIG];
        if let Some(dir) = &release_dir {
            return Some(tok_build::release::sign(std::path::Path::new(dir), d).unwrap_or_else(|e| die(&format!("release signature: {e}"))));
        }
        if detached {
            // Both legs empty: this file opens nowhere until `hnx-lm attach-sig` puts them in.
            return Some((out, hybrid));
        }
        // The test channel's message: `test/hnx` ‖ digest, as the device's gate policy verifies it.
        out[..64].copy_from_slice(&conductor_core::crypto::sign(&seed, neuro_hnx::policy::TEST_TAG, d)?);
        Some((out, 64))
    })
    .unwrap_or_else(|| die("could not build the container"));
    let out_path = need(args, "--out");
    let mut out = std::fs::File::create(&out_path).unwrap_or_else(|e| die(&format!("create {out_path}: {e}")));
    out.write_all(&prefix[..n]).and_then(|()| out.write_all(&payload)).unwrap_or_else(|e| die(&format!("write {out_path}: {e}")));
    drop(out);
    // The notice beside the file (`tok_build::notice`). A release file is not left on disk without a complete one.
    let base_text = arg(args, "--base-licence-text").map(|p| std::fs::read_to_string(&p).unwrap_or_else(|e| die(&format!("--base-licence-text {p}: {e}"))));
    let (base, base_licence, line) = (arg(args, "--base"), arg(args, "--base-licence"), arg(args, "--line"));
    let data_notice = arg(args, "--data-notice").map(|p| std::fs::read_to_string(&p).unwrap_or_else(|e| die(&format!("--data-notice {p}: {e}"))));
    let whole = if detached { None } else { Some(sha(&std::fs::read(&out_path).unwrap_or_else(|e| die(&format!("read back {out_path}: {e}"))))) };
    let notice = tok_build::notice::text(
        &tok_build::notice::Notice {
            file: std::path::Path::new(&out_path).file_name().and_then(|f| f.to_str()).unwrap_or_else(|| die("--out: a file name")),
            file_sha256: whole,
            name_in_a_job: digest,
            line: line.as_deref(),
            version: h.model_svn,
            weights_licence: &spdx,
            source_sha256: source,
            base: base.as_deref(),
            base_licence: base_licence.as_deref(),
            base_licence_text: base_text.as_deref(),
            data_notice: data_notice.as_deref(),
        },
        release,
    )
    .unwrap_or_else(|e| {
        let _ = std::fs::remove_file(&out_path);
        die(&format!("notice: {e} ({out_path} was not kept)"))
    });
    let notice_path = format!("{out_path}.NOTICE");
    std::fs::write(&notice_path, notice).unwrap_or_else(|e| die(&format!("write {notice_path}: {e}")));
    println!("notice: {notice_path}");
    let m = h.manifest;
    println!("packed {out_path}: target {}, {} segments of 2 MiB, prefix {n} bytes, payload {} bytes", h.target, h.n_segments, m.payload_bytes);
    println!("manifest: context {}, KV state {} bytes, arena {} bytes, {} tensor bytes per token at most", m.max_context, m.state_bytes_per_session, m.arena_bytes, m.bytes_per_token);
    println!("model id {}, version {}; name in a job: {}", hexs(&h.model_id), h.model_svn, hexs(&digest));
    if detached {
        // What the ceremony signs, with both keys: Ed25519 over these bytes; SLH-DSA-SHA2-128s over the same
        // bytes with the context `HEQK-MODEL-v1`.
        let req = format!("{out_path}.sigreq");
        std::fs::write(&req, tok_build::release::message(&digest)).unwrap_or_else(|e| die(&format!("write {req}: {e}")));
        println!("not signed: {req} holds the {} bytes to sign; then `hnx-lm attach-sig --hnx {out_path} --ed25519 SIG --slhdsa SIG`", tok_build::release::message(&digest).len());
    } else if release {
        println!("release signature: Ed25519 + SLH-DSA-SHA2-128s, {hybrid} bytes");
    } else {
        let kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(seed));
        println!("public key: {}", kp.pk.iter().map(|b| format!("{b:02x}")).collect::<String>());
    }
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `hnx-lm relabel`: see the top of this file.
fn relabel(args: &[String]) {
    let (path, out_path) = (need(args, "--hnx"), need(args, "--out"));
    if path == out_path {
        die("--out must be another file: the old one is kept");
    }
    let seed = hex32(&need(args, "--key"));
    let licence = arg(args, "--licence").unwrap_or_else(|| "LicenseRef-HookProbe-HRL-1.0".into());
    let file = std::fs::read(&path).unwrap_or_else(|e| die(&format!("read {path}: {e}")));
    let r = tok_build::relabel::relabel(&file, &seed, &licence).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    let payload = file.get(r.payload_at..).unwrap_or_else(|| die("no payload"));
    let mut out = std::fs::File::create(&out_path).unwrap_or_else(|e| die(&format!("create {out_path}: {e}")));
    out.write_all(&r.prefix).and_then(|()| out.write_all(payload)).unwrap_or_else(|e| die(&format!("write {out_path}: {e}")));
    drop(out);
    if let Some(p) = arg(args, "--prefix-out") {
        std::fs::write(&p, &r.prefix).unwrap_or_else(|e| die(&format!("write {p}: {e}")));
        println!("prefix: {p}, {} bytes, sha256 {}", r.prefix.len(), hexs(&sha(&r.prefix)));
    }
    let mut h = Sha256::new();
    h.update(&r.prefix);
    h.update(payload);
    let whole: [u8; 32] = h.finalize().into();
    // The notice beside the old file, with what changed: the file's name and hash, its name in a job, the label.
    let name = |p: &str| std::path::Path::new(p).file_name().and_then(|f| f.to_str()).map(str::to_owned).unwrap_or_else(|| die("a file name"));
    match std::fs::read_to_string(format!("{path}.NOTICE")) {
        Ok(n) => {
            let n = n
                .lines()
                .map(|l| match l.split_once(": ") {
                    Some(("File", _)) => format!("File: {}", name(&out_path)),
                    Some(("File SHA-256", _)) => format!("File SHA-256: {}", hexs(&whole)),
                    Some((k, _)) if k.starts_with("Name in a job") => format!("{k}: {}", hexs(&r.is)),
                    Some(("Licence of these weights", _)) => format!("Licence of these weights: {licence}"),
                    _ => l.to_owned(),
                })
                .collect::<Vec<_>>()
                .join("\n");
            let notice_path = format!("{out_path}.NOTICE");
            std::fs::write(&notice_path, n + "\n").unwrap_or_else(|e| die(&format!("write {notice_path}: {e}")));
            println!("notice: {notice_path}");
        }
        Err(_) => println!("no notice beside {path}: none written"),
    }
    println!("{out_path}: {} bytes, sha256 {}", r.prefix.len() + payload.len(), hexs(&whole));
    println!("licence: {} -> {licence}; payload unchanged ({} bytes from byte {})", r.licence_was, payload.len(), r.payload_at);
    println!("name in a job: {} -> {}", hexs(&r.was), hexs(&r.is));
}

/// `hnx-lm model-keygen DIR`: a new hybrid model-signing key pair (a bench or a ceremony's; never a boot key).
fn model_keygen(args: &[String]) {
    let dir = args.get(1).cloned().unwrap_or_else(|| die("model-keygen DIR"));
    tok_build::release::keygen(std::path::Path::new(&dir)).unwrap_or_else(|e| die(&e));
    println!("model-signing keys in {dir}: ed25519.sk/.pk, slhdsa.sk/.pk. The device needs the two .pk files; keep the .sk files off it.");
}

/// `hnx-lm sign-req --release DIR --req FILE.sigreq --ed25519 OUT --slhdsa OUT`: sign a detached request with
/// the keys in DIR, as a key ceremony's own tool would (for a bench key and for rehearsing the ceremony).
fn sign_req(args: &[String]) {
    let req = std::fs::read(need(args, "--req")).unwrap_or_else(|e| die(&format!("--req: {e}")));
    let tag = neuro_hnx::policy::RELEASE_TAG;
    let digest: [u8; 32] = req.strip_prefix(tag).and_then(|d| d.try_into().ok()).unwrap_or_else(|| die("--req is not a model release signing request"));
    let (sig, len) = tok_build::release::sign(std::path::Path::new(&need(args, "--release")), &digest).unwrap_or_else(|e| die(&e));
    let (ed, pq) = sig[..len].split_at(neuro_hnx::policy::ED25519_SIG);
    for (opt, bytes) in [("--ed25519", ed), ("--slhdsa", pq)] {
        let out = need(args, opt);
        std::fs::write(&out, bytes).unwrap_or_else(|e| die(&format!("write {out}: {e}")));
    }
    println!("signed: {} and {} bytes", ed.len(), pq.len());
}

/// `hnx-lm attach-sig --hnx FILE --ed25519 SIG --slhdsa SIG [--release-keys DIR]`: put the two legs of a
/// release signature into a file packed with `--release-detached`, and check them if the public keys are given.
fn attach_sig(args: &[String]) {
    use std::io::{Seek, SeekFrom};
    let path = need(args, "--hnx");
    let read = |opt: &str| std::fs::read(need(args, opt)).unwrap_or_else(|e| die(&format!("{opt}: {e}")));
    let (sig, len) = tok_build::release::join(&read("--ed25519"), &read("--slhdsa")).unwrap_or_else(|e| die(&e));
    let mut f = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap_or_else(|e| die(&format!("open {path}: {e}")));
    let mut head = vec![0u8; HEADER_LEN];
    f.read_exact(&mut head).unwrap_or_else(|e| die(&format!("read the header: {e}")));
    let h = Header::decode(&head).unwrap_or_else(|e| die(&format!("header refused: {e:?}")));
    if h.scheme != scheme::HYBRID_ED25519_SLHDSA128S {
        die("this file was not packed for a release signature");
    }
    let at = (HEADER_LEN + usize::try_from(h.n_segments).unwrap_or(usize::MAX).saturating_mul(LEAF_LEN)) as u64;
    let mut l = [0u8; 2];
    f.seek(SeekFrom::Start(at)).and_then(|_| f.read_exact(&mut l)).unwrap_or_else(|e| die(&format!("read the signature length: {e}")));
    if usize::from(u16::from_le_bytes(l)) != len {
        die("the file's signature field is not a hybrid signature's size");
    }
    if let Some(dir) = arg(args, "--release-keys") {
        let verify = tok_build::release::verifier(std::path::Path::new(&dir)).unwrap_or_else(|e| die(&e));
        let message = tok_build::release::message(&h.signed_digest());
        let (ed25519, slhdsa) = sig[..len].split_at(neuro_hnx::policy::ED25519_SIG);
        if !verify(&neuro_hnx::policy::Signed { message: &message, ed25519, slhdsa: Some(slhdsa) }) {
            die("the two legs do not verify under these keys for this file: nothing written");
        }
        println!("both legs verify under {dir}");
    }
    f.seek(SeekFrom::Start(at + 2)).and_then(|_| f.write_all(&sig[..len])).unwrap_or_else(|e| die(&format!("write {path}: {e}")));
    println!("{path}: release signature attached ({len} bytes); name in a job: {}", hexs(&h.signed_digest()));
    // The file is final now: its notice can say its hash.
    drop(f);
    let notice_path = format!("{path}.NOTICE");
    match std::fs::read_to_string(&notice_path) {
        Ok(n) => {
            tok_build::notice::check(&n, &h.signed_digest()).unwrap_or_else(|e| die(&format!("{notice_path}: {e}")));
            let whole = sha(&std::fs::read(&path).unwrap_or_else(|e| die(&format!("read back {path}: {e}"))));
            std::fs::write(&notice_path, tok_build::notice::finalise(&n, &whole)).unwrap_or_else(|e| die(&format!("write {notice_path}: {e}")));
            println!("notice: {notice_path} now carries the file's hash");
        }
        Err(_) => println!("WARNING: no {notice_path}; a release file ships with its notice (written by `hnx-lm pack`)"),
    }
}

struct Host {
    target: u8,
    /// `--legacy-sig`: the file was signed over the bare digest (build-host bundles packed before 2026-12-01).
    legacy_sig: bool,
    pk: ed25519_compact::PublicKey,
    licences: Vec<String>,
    /// The turns this host loads the model for (`--role`).
    turns: u32,
}

impl Platform for Host {
    fn target(&self) -> u8 {
        self.target
    }
    fn features(&self) -> u32 {
        // The build host has every CPU feature; it loads for both turns unless `--role` names one, as a
        // device's executive does for each of its two model windows.
        (neuro_hnx::feature::ALL & !neuro_hnx::feature::TURNS) | self.turns
    }
    fn engine_abi(&self) -> u16 {
        1
    }
    fn verify(&self, s: u8, digest: &[u8; 32], sig: &[u8]) -> bool {
        if s != scheme::ED25519 {
            return false;
        }
        if self.legacy_sig {
            return ed25519_compact::Signature::from_slice(sig).is_ok_and(|g| self.pk.verify(digest, &g).is_ok());
        }
        // The device's own check (`worker-engine`, the kernel's gate policy): Ed25519 over `test/hnx` ‖ digest.
        sig.try_into().is_ok_and(|sig: &[u8; 64]| conductor_core::crypto::verify(&self.pk, neuro_hnx::policy::TEST_TAG, digest, sig))
    }
    fn licence_allowed(&self, spdx: &[u8]) -> bool {
        self.licences.iter().any(|l| l.as_bytes() == spdx)
    }
    fn min_svn(&self, _: &[u8; 16]) -> u32 {
        0
    }
}

fn simd(scalar: bool) -> Simd {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if !scalar {
        // `HNX_AHEAD=BYTES` (bench): the cache hint of `Simd::ahead`, as `path::AHEAD_*` sets it on a device.
        let ahead: u16 = std::env::var("HNX_AHEAD").ok().map_or(0, |v| v.parse().unwrap_or_else(|_| die("HNX_AHEAD")));
        // `HNX_NO_DOT=1` (bench): the set for cores without DotProd, on a core that has it.
        let dot = std::arch::is_aarch64_feature_detected!("dotprod") && std::env::var_os("HNX_NO_DOT").is_none();
        // SAFETY: the CPU reports AdvSIMD (compile-time target feature) and, where it is used, DotProd (runtime check
        // above), and FP/SIMD is always enabled for a user process on the host OS.
        let s = unsafe { if dot { Simd::neon_dot() } else { Simd::neon() } }.ahead(ahead);
        // `HNX_BATCH1=1` (bench): single-column passes on the several-column kernels (`path::BATCH1`).
        return if std::env::var_os("HNX_BATCH1").is_some() { s.batch_only() } else { s };
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    if !scalar && std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: the CPU has AVX2, and the host OS enables the registers (the macro checks both).
        return unsafe { Simd::avx2() };
    }
    let _ = scalar;
    Simd::SCALAR
}

/// What a heqk server does before any job: open, verify, read in place, admit.
fn admitted(args: &[String]) -> neuro_gguf::hnx::Admitted<'static> {
    loaded(args).0
}

/// The admitted model and the verified payload it lies in (what a compute core is handed as its model region).
fn loaded(args: &[String]) -> (neuro_gguf::hnx::Admitted<'static>, &'static [u8]) {
    let (ad, payload, _) = loaded_named(args);
    (ad, payload)
}

/// [`loaded`], and the model's name in a job and a capability (`Loader::model_digest`).
fn loaded_named(args: &[String]) -> (neuro_gguf::hnx::Admitted<'static>, &'static [u8], [u8; 32]) {
    let path = need(args, "--hnx");
    let host = Host { target: target_arg(args), legacy_sig: args.iter().any(|a| a == "--legacy-sig"), pk: ed25519_compact::PublicKey::from_slice(&if arg(args, "--release-keys").is_some() { [0u8; 32] } else { hex32(&need(args, "--pub")) }).unwrap_or_else(|_| die("--pub")), licences: arg(args, "--allow-licence").map_or_else(|| vec!["LicenseRef-HookProbe-HRL-1.0".into(), "Apache-2.0".into()], |l| vec![l]), turns: role_arg(args).unwrap_or(neuro_hnx::feature::TURNS) };
    let mut f = std::fs::File::open(&path).unwrap_or_else(|e| die(&format!("open {path}: {e}")));

    // 1 and 2: the header says how long the prefix is; the loader checks it, the table and the signature.
    let t0 = Instant::now();
    let mut prefix = vec![0u8; HEADER_LEN];
    f.read_exact(&mut prefix).unwrap_or_else(|e| die(&format!("read the header: {e}")));
    let h = Header::decode(&prefix).unwrap_or_else(|e| die(&format!("header refused: {e:?}")));
    let table_and_len = usize::try_from(h.n_segments).unwrap_or(usize::MAX).saturating_mul(LEAF_LEN).saturating_add(2);
    prefix.resize(HEADER_LEN + table_and_len, 0);
    f.read_exact(&mut prefix[HEADER_LEN..]).unwrap_or_else(|e| die(&format!("read the segment table: {e}")));
    let sig_len = usize::from(u16::from_le_bytes([prefix[prefix.len() - 2], prefix[prefix.len() - 1]]));
    let at = prefix.len();
    prefix.resize(at + sig_len.min(MAX_SIG), 0);
    f.read_exact(&mut prefix[at..]).unwrap_or_else(|e| die(&format!("read the signature: {e}")));
    let prefix: &'static [u8] = prefix.leak();
    // `--release-keys DIR`: open as a device in the field does (`ModelPolicy`, release channel): the hybrid
    // signature under the model-signing public keys in DIR, and only a model line the device has a floor for
    // (`--min-svn`, default 1, for both lines).
    let mut loader = match arg(args, "--release-keys") {
        None => Loader::open(prefix, &host),
        Some(dir) => {
            let min_svn = arg(args, "--min-svn").map_or(1, |v| v.parse().unwrap_or_else(|_| die("--min-svn")));
            let floors = tok_build::release::LINES.map(|l| neuro_hnx::policy::Floor { model_id: tok_build::release::line_id(l), min_svn });
            let licences: Vec<&[u8]> = host.licences.iter().map(|l| l.as_bytes()).collect();
            let policy = neuro_hnx::policy::ModelPolicy {
                channel: neuro_hnx::policy::Channel::Release,
                target: host.target,
                features: host.features(),
                engine_abi: 1,
                licences: &licences,
                floors: &floors,
                verify: tok_build::release::verifier(std::path::Path::new(&dir)).unwrap_or_else(|e| die(&e)),
            };
            Loader::open(prefix, &policy)
        }
    }
    .unwrap_or_else(|e| die(&format!("container refused: {e:?}")));
    let m = loader.header().manifest;
    println!("opened {path} in {:?}: signature and segment table verified; {} segments, payload {} bytes", t0.elapsed(), h.n_segments, m.payload_bytes);

    // 3 and 4: reserve exactly the payload; each segment is read into its place and verified there.
    let mut region = vec![0u8; usize::try_from(m.payload_bytes).unwrap_or_else(|_| die("payload too large for this host"))];
    let (mut t_read, mut t_verify) = (0.0f64, 0.0f64);
    let size = h.segment_size();
    for i in 0..h.n_segments {
        let len = h.segment_len(i).unwrap_or_else(|| die("segment length"));
        let start = i as usize * size;
        let t = Instant::now();
        f.read_exact(&mut region[start..start + len]).unwrap_or_else(|e| die(&format!("read segment {i}: {e}")));
        t_read += t.elapsed().as_secs_f64();
        let t = Instant::now();
        if let Err(e) = loader.accept_in_place(i, &region) {
            loader.abort(&mut region);
            die(&format!("segment {i} refused ({e:?}); the region was wiped"));
        }
        t_verify += t.elapsed().as_secs_f64();
    }
    let mib = m.payload_bytes as f64 / 1048576.0;
    println!("loaded {mib:.0} MiB with no staging copy: read {t_read:.2} s, verify {t_verify:.2} s ({:.0} MiB/s hashing)", mib / t_verify.max(1e-9));

    // 5: the manifest must be what the file needs; then the engine binds the verified bytes.
    let region: &'static [u8] = region.leak();
    let ad = admit(&loader, region).unwrap_or_else(|e| die(&format!("admission refused: {e:?}")));
    let payload = loader.finish_lm(region).unwrap_or_else(|e| die(&format!("payload: {e:?}")));
    let name = loader.model_digest();
    if loader.header().manifest.required_features & neuro_hnx::feature::PRODUCT_KQF != 0 {
        HEADER_KQF.store(true, std::sync::atomic::Ordering::Relaxed);
        println!("signed for the cheaper matrix product: it runs under that product here, as on a device");
    } else if HEADER_KQF.load(std::sync::atomic::Ordering::Relaxed) {
        die("two models in one run, one signed for the cheaper product and one for the exact one: run them apart");
    }
    let role = match neuro_hnx::feature::turn(loader.header().manifest.required_features) {
        Some(neuro_hnx::feature::TURN_EXPLAIN) => "explainer",
        Some(_) => "investigation",
        None => "none stated",
    };
    println!("model digest (its name in a job and a capability): {}; signed role: {role}", name.iter().map(|b| format!("{b:02x}")).collect::<String>());
    (ad, payload, name)
}

/// The engine job as a worker core will run it (`conductor_engine_entry`, ADR 0060 S2b): the verified payload as
/// a read-only region, one byte region for all of the engine's memory, the prompt in a window. Compared, byte for
/// byte, with the same prompt on the session a node keeps.
fn entry(args: &[String]) {
    use conductor_engine_entry::{self as ee, Limits};
    use conductor_p0::core_job::{op, status, Link, HEADER};
    use conductor_p0::P0Executor;
    use neuro_contract::{context_ids, guard, write_system, IdList, Lang, Out, CHAT_ASSISTANT, CHAT_SYSTEM, CHAT_USER, USER_HEAD, USER_MID};
    use neuro_gguf::p0::{self, Mem, Session};
    use std::sync::atomic::{AtomicBool, AtomicU32};
    let path = need(args, "--context");
    let window = |path: &String| {
        let context = String::from_utf8(std::fs::read(path).unwrap_or_else(|e| die(&format!("read {path}: {e}")))).unwrap_or_else(|_| die("the context is not UTF-8"));
        let context = context.trim_end_matches('\n');
        // The prompt the device sends, as `triage` builds it: guard A on the context, Neuro's system prompt
        // with the closed schema for the ids shown, the user framing.
        let mut shown = vec![0u8; context.len() * 4 + 256];
        let mut o = Out::new(&mut shown);
        guard::guard_a(context.as_bytes(), &mut o).unwrap_or_else(|e| die(&format!("guard A: {e:?}")));
        let n_shown = o.n;
        let shown = &shown[..n_shown];
        let (mut facts, mut ents) = (IdList::new(), IdList::new());
        context_ids(shown, &mut facts, &mut ents).unwrap_or_else(|e| die(&format!("context ids: {e:?}")));
        let mut pbuf = vec![0u8; 1 << 16];
        let mut p = Out::new(&mut pbuf);
        let put = |p: &mut Out, b: &[u8]| p.put(b).unwrap_or_else(|_| die("the prompt is too large"));
        put(&mut p, CHAT_SYSTEM.as_bytes());
        write_system(Lang::En, &facts, &ents, true, &mut p).unwrap_or_else(|e| die(&format!("system prompt: {e:?}")));
        for part in [CHAT_USER.as_bytes(), USER_HEAD.as_bytes(), shown, USER_MID.as_bytes(), b"Assess this window.", CHAT_ASSISTANT.as_bytes()] {
            put(&mut p, part);
        }
        let n = p.n;
        pbuf.truncate(n);
        pbuf
    };
    let prompt = window(&path);
    let paths: Vec<String> = args.iter().enumerate().filter(|(_, a)| *a == "--context").filter_map(|(i, _)| args.get(i + 1).cloned()).collect();
    let (ad, payload) = loaded(args);
    let sd = simd(args.iter().any(|a| a == "--scalar"));
    // `--coarse`: the cheaper matrix product, as a bench build of the entry runs it (`path::COARSE`).
    let coarse = coarse_arg(args);
    // `--lone-parts N`: a pass over a single column is cut into at most N parts (`path::LONE2` is N = 2).
    let lone_parts: u32 = arg(args, "--lone-parts").map_or(0, |v| v.parse().unwrap_or_else(|_| die("--lone-parts")));
    let limits = Limits { max_ctx: u32::try_from(ad.hparams.dims.max_ctx).unwrap_or_else(|_| die("context")), max_answer: 0 };

    // The worker core's form.
    let t = Instant::now();
    let need_bytes = ee::arena_need(payload, limits).unwrap_or_else(|s| die(&format!("arena_need refused: {s:#x}")));
    let reopen = t.elapsed();
    // What core 0 would have set aside from the signed header alone, before reading the payload.
    let m = neuro_gguf::hnx::manifest_for_bundle(payload, ad.hparams.dims.max_ctx).unwrap_or_else(|e| die(&format!("manifest: {e:?}")));
    let declared = ee::Declared { payload_bytes: m.payload_bytes, arena_bytes: m.arena_bytes, state_bytes_per_session: m.state_bytes_per_session, max_context: m.max_context };
    let r = ee::reserve(declared, limits).unwrap_or_else(|s| die(&format!("reserve refused: {s:#x}")));
    if r.arena < need_bytes {
        die(&format!("the header's bound ({}) is below the arena the loaded model needs ({need_bytes})", r.arena));
    }
    let mib = |n: u64| n as f64 / 1048576.0;
    let two = r.sharing_arena(r);
    println!(
        "\nreserve from the header alone: model region {:.1} MiB, arena {:.1} MiB ({} bytes over the need), total {:.1} MiB; two such models sharing one arena {:.1} MiB",
        mib(r.model),
        mib(r.arena),
        r.arena - need_bytes,
        mib(r.total()),
        mib(two.total())
    );
    if args.iter().any(|a| a == "--reserve-only") {
        return;
    }
    if let Some(inv_path) = arg(args, "--with-inv") {
        // Two resident models taking turns in ONE arena with ONE kept block (the operator's decision of
        // 2026-12-04 for a 4 GiB CM5): the explainer's job, the two calls of an investigation on the
        // investigation model, the explainer again. Each answer must be the one that model gives alone, from
        // an empty cache in an arena of its own.
        use neuro_contract::inv;
        let mut args2 = args.to_vec();
        if let Some(i) = args2.iter().position(|a| a == "--hnx") {
            if let Some(v) = args2.get_mut(i + 1) {
                *v = inv_path;
            }
        }
        let (ad2, payload2) = loaded(&args2);
        let limits2 = Limits { max_ctx: u32::try_from(ad2.hparams.dims.max_ctx).unwrap_or_else(|_| die("context")), max_answer: 0 };
        let need2 = ee::arena_need(payload2, limits2).unwrap_or_else(|s| die(&format!("arena_need refused: {s:#x}")));
        let context = String::from_utf8(std::fs::read(&path).unwrap_or_else(|e| die(&format!("read {path}: {e}")))).unwrap_or_else(|_| die("the context is not UTF-8"));
        let context = context.trim_end_matches('\n');
        let line = arg(args, "--result").unwrap_or_else(|| "RESULT lookup_reputation R1: the device maker's own cloud service, not on any feed".into());
        let inv_prompt = |context: &str| {
            let mut shown = vec![0u8; context.len() * 4 + 256];
            let mut o = Out::new(&mut shown);
            guard::guard_a(context.as_bytes(), &mut o).unwrap_or_else(|e| die(&format!("guard A: {e:?}")));
            let n_shown = o.n;
            let mut pbuf = vec![0u8; 1 << 16];
            let mut p = Out::new(&mut pbuf);
            inv::write_prompt(Lang::En, &shown[..n_shown], b"What should be checked next?", &mut p).unwrap_or_else(|e| die(&format!("prompt: {e:?}")));
            let n = p.n;
            pbuf.truncate(n);
            pbuf
        };
        let (inv1, inv2) = (inv_prompt(context), inv_prompt(&format!("{context}\n{line}")));
        // A step: its name, the model region, the limits, the op and the prompt.
        type Step<'s> = (&'s str, &'s [u8], Limits, u32, &'s [u8]);
        let steps: [Step; 5] = [
            ("explain", payload, limits, op::ENGINE_INFER, &prompt),
            ("investigate, call 1", payload2, limits2, op::ENGINE_INVESTIGATE, &inv1),
            ("investigate, call 2 (after the result)", payload2, limits2, op::ENGINE_INVESTIGATE, &inv2),
            ("explain the same window again", payload, limits, op::ENGINE_INFER, &prompt),
            ("explain once more (cache kept)", payload, limits, op::ENGINE_INFER, &prompt),
        ];
        let size = usize::try_from(need_bytes.max(need2)).unwrap_or_else(|_| die("arena"));
        let (mut arena, mut alone) = (vec![0xEEu8; size], vec![0xEEu8; size]);
        let mut kept = ee::Kept::EMPTY;
        let (progress, cancel) = (AtomicU32::new(0), AtomicBool::new(false));
        println!("\ntwo models, one arena of {:.1} MiB, one kept block ({}); both model regions {:.1} MiB", size as f64 / 1048576.0, sd.name(), (payload.len() + payload2.len()) as f64 / 1048576.0);
        println!("device estimates: one core 2.577 s per prompt pass and 0.244 s per answer token (#1921); two cores 1.585 s and 0.158 s (#1947)");
        let (mut one, mut two) = (0f64, 0f64);
        for (name, model, lim, job_op, text) in steps {
            let run = |arena: &mut [u8], kept: Option<&mut ee::Kept>| {
                let mut result = vec![0u8; HEADER + 8192];
                let job = ee::Job { model, arena, limits: lim, simd: sd, op: job_op, a: 0, b: text.len() as u64, link: Link { window: text, progress: &progress, cancel: &cancel }, result: &mut result };
                let t = Instant::now();
                let (st, value) = ee::run_bench(job, kept, None, coarse, 0);
                if st != status::OK {
                    die(&format!("{name}: status {st:#x}"));
                }
                let at = |i: usize| u32::from_le_bytes(result[i * 4..i * 4 + 4].try_into().unwrap_or([0; 4]));
                (t.elapsed().as_secs_f64(), result[HEADER..HEADER + value as usize].to_vec(), [at(0), at(1), at(3)])
            };
            let (secs, got, [tokens, passes, reused]) = run(&mut arena, Some(&mut kept));
            let (_, want, [_, alone_passes, _]) = run(&mut alone, None);
            if got != want {
                die(&format!("{name}: the answer in the shared arena differs from the model's own"));
            }
            let est = |pass: f64, tok: f64| f64::from(passes) * pass + f64::from(tokens) * tok;
            one += est(2.577, 0.244);
            two += est(1.585, 0.158);
            println!(
                "{name}: {passes} prompt passes ({alone_passes} from an empty cache), {reused} prompt tokens not fed again, {tokens} answer tokens, {} bytes, the model's own answer; here {secs:.1} s; CM5 estimate {:.0} s on one core, {:.0} s on two",
                got.len(),
                est(2.577, 0.244),
                est(1.585, 0.158)
            );
        }
        println!("the whole sequence on a CM5: about {one:.0} s on one core, about {two:.0} s on two (estimates from measured per-pass and per-token times; not a device run)");
        return;
    }
    if args.iter().any(|a| a == "--investigate") {
        // The two calls of one investigation, as a worker core serves them: the first check, then the same
        // context with a tool's result line. Each from an empty cache, then the pair with the cache kept.
        use neuro_contract::inv;
        let context = String::from_utf8(std::fs::read(&path).unwrap_or_else(|e| die(&format!("read {path}: {e}")))).unwrap_or_else(|_| die("the context is not UTF-8"));
        let line = arg(args, "--result").unwrap_or_else(|| "RESULT lookup_reputation R1: the device maker's own cloud service, not on any feed".into());
        let inv_prompt = |context: &str| {
            let mut shown = vec![0u8; context.len() * 4 + 256];
            let mut o = Out::new(&mut shown);
            guard::guard_a(context.as_bytes(), &mut o).unwrap_or_else(|e| die(&format!("guard A: {e:?}")));
            let n_shown = o.n;
            let (mut facts, mut ents) = (IdList::new(), IdList::new());
            context_ids(&shown[..n_shown], &mut facts, &mut ents).unwrap_or_else(|e| die(&format!("context ids: {e:?}")));
            let mut pbuf = vec![0u8; 1 << 16];
            let mut p = Out::new(&mut pbuf);
            inv::write_prompt(Lang::En, &shown[..n_shown], b"What should be checked next?", &mut p).unwrap_or_else(|e| die(&format!("prompt: {e:?}")));
            let n = p.n;
            pbuf.truncate(n);
            (pbuf, ents)
        };
        let context = context.trim_end_matches('\n');
        let calls = [inv_prompt(context), inv_prompt(&format!("{context}\n{line}"))];
        let (progress, cancel) = (AtomicU32::new(0), AtomicBool::new(false));
        let mut arena = vec![0xEEu8; need_bytes as usize];
        let mut kept_arena = vec![0xEEu8; need_bytes as usize];
        let mut kept = ee::Kept::EMPTY;
        let (mut result, mut kept_result) = (vec![0u8; HEADER + 8192], vec![0u8; HEADER + 8192]);
        println!("\ninvestigation turn through the worker entry ({}); result line for the second call: {line}", sd.name());
        for (i, (prompt, ents)) in calls.iter().enumerate() {
            let once = |arena: &mut [u8], result: &mut [u8], kept: Option<&mut ee::Kept>| {
                let job = ee::Job { model: payload, arena, limits, simd: sd, op: op::ENGINE_INVESTIGATE, a: 0, b: prompt.len() as u64, link: Link { window: prompt, progress: &progress, cancel: &cancel }, result };
                let t = Instant::now();
                let (st, value) = ee::run_bench(job, kept, None, coarse, 0);
                if st != status::OK {
                    die(&format!("call {}: status {st:#x}", i + 1));
                }
                (t.elapsed().as_secs_f64(), value as usize)
            };
            let (a_s, a_len) = once(&mut arena, &mut result, None);
            let (k_s, k_len) = once(&mut kept_arena, &mut kept_result, Some(&mut kept));
            let at = |r: &[u8], i: usize| u32::from_le_bytes(r[i * 4..i * 4 + 4].try_into().unwrap_or([0; 4]));
            let answer = &result[HEADER..HEADER + a_len];
            if answer != &kept_result[HEADER..HEADER + k_len] {
                die(&format!("call {}: the kept cache changed the answer", i + 1));
            }
            // `--dump DIR`: the prompt as the device writes it and the answer, for a bench row's golden files.
            if let Some(dir) = arg(args, "--dump") {
                for (name, bytes) in [(format!("inv-call{}-prompt.bin", i + 1), &prompt[..]), (format!("inv-call{}-answer.bin", i + 1), answer)] {
                    std::fs::write(std::path::Path::new(&dir).join(&name), bytes).unwrap_or_else(|e| die(&format!("write {name}: {e}")));
                }
            }
            let read = match inv::parse_answer(answer, ents) {
                Ok(inv::Answer::NoTool) => "no tool call (free text)".to_string(),
                Ok(inv::Answer::Call(c)) => format!("one valid call: {} on entity {}", c.name(), c.entity),
                Err(e) => format!("not a valid call: {e:?}"),
            };
            println!(
                "call {}: prompt {} bytes; empty cache {a_s:.1} s ({} prefill passes); kept {k_s:.1} s ({} prefill passes, {} prompt tokens not fed again); {} answer tokens, the same {a_len} bytes from both\n  the device reads it as: {read}\n  answer: {}",
                i + 1,
                prompt.len(),
                at(&result, 1),
                at(&kept_result, 1),
                at(&kept_result, 3),
                at(&result, 0),
                String::from_utf8_lossy(answer).replace('\n', "\\n")
            );
        }
        return;
    }
    let mut arena = vec![0xEEu8; need_bytes as usize];
    let mut result = vec![0u8; HEADER + 8192];
    let (progress, cancel) = (AtomicU32::new(0), AtomicBool::new(false));
    let t = Instant::now();
    // The progress word leaves 0 at the first answer token: a watcher (core 0's part on a device) times the phases.
    let (done, first_ns) = (AtomicBool::new(false), std::sync::atomic::AtomicU64::new(0));
    let helpers = match arg(args, "--cores").as_deref() {
        None | Some("1") => 0usize,
        Some("2") => 1,
        Some("3") => 2,
        Some(_) => die("--cores takes 1, 2 or 3"),
    };
    let two_cores = helpers > 0;
    let mate = neuro_kernels::pair::Mate::new();
    let lose_after: Option<u64> = arg(args, "--lose-helpers-after-ms").map(|v| v.parse().unwrap_or_else(|_| die("--lose-helpers-after-ms")));
    let mut kept = ee::Kept::EMPTY;
    let (st, value) = std::thread::scope(|sc| {
        sc.spawn(|| {
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                if progress.load(std::sync::atomic::Ordering::Relaxed) != 0 {
                    first_ns.store(u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX), std::sync::atomic::Ordering::Relaxed);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        });
        let job = ee::Job { model: payload, arena: &mut arena, limits, simd: sd, op: op::ENGINE_INFER, a: 0, b: prompt.len() as u64, link: Link { window: &prompt, progress: &progress, cancel: &cancel }, result: &mut result };
        // `--cores 2`: a second thread stands in for a second worker core (`engine_help` on a device).
        let r = if two_cores {
            for _ in 0..helpers {
                sc.spawn(|| ee::help(&mate, &done));
            }
            // The helpers are in place before the job starts, as on a device.
            while mate.helpers() < helpers {
                std::thread::yield_now();
            }
            // `--lose-helpers-after-ms N`: what core 0 does when a helper's core is gone. The helpers are
            // stopped and have left, then the slots are marked lost; the job must end as a refusal.
            if let Some(ms) = lose_after {
                let (mate, done) = (&mate, &done);
                sc.spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(ms));
                    done.store(true, std::sync::atomic::Ordering::Release);
                    while mate.helpers() > 0 {
                        std::thread::yield_now();
                    }
                    // SAFETY: the slots are live for the scope, and every helper has left `help`.
                    unsafe { ee::engine_helper_lost(mate) };
                });
            }
            let r = ee::run_bench(job, Some(&mut kept), Some(&mate), coarse, lone_parts);
            if lose_after.is_some() {
                println!("after the helpers were reported gone: status {:#x} ({}), value {}, kept cache {}, {:.1} s", r.0, if r.0 == status::REFUSED | u32::from(ee::code::HELPER) { "the helper refusal" } else { "NOT the helper refusal" }, r.1, if kept == ee::Kept::EMPTY { "empty" } else { "NOT empty" }, t.elapsed().as_secs_f64());
            }
            r
        } else {
            ee::run_bench(job, None, None, coarse, 0)
        };
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        r
    });
    let secs = t.elapsed().as_secs_f64();
    println!("\nentry: model region {} bytes (read-only), arena {:.1} MiB (one byte region, {}), reading the model's structure again {:?}", payload.len(), need_bytes as f64 / 1048576.0, sd.name(), reopen);
    if st != status::OK {
        die(&format!("entry: status {st:#x}"));
    }
    if two_cores {
        println!("{} cores: the helpers ran {} pieces (parts of matrix products and of attention)", helpers + 1, mate.helped());
    }
    let word = |i: usize| u32::from_le_bytes(result[i * 4..i * 4 + 4].try_into().unwrap_or([0; 4]));
    let answer = &result[HEADER..HEADER + value as usize];
    println!("entry: {secs:.1} s; prompt {} bytes; {} prefill passes, {} answer passes, {} answer tokens; answer {} bytes", prompt.len(), word(1), word(2), word(0), answer.len());
    let first = first_ns.load(std::sync::atomic::Ordering::Relaxed) as f64 / 1e9;
    if first > 0.0 && word(1) > 0 && word(0) > 1 {
        // Up to the first answer token is the prompt phase (it includes that token's own pass).
        println!(
            "phases: prompt {first:.1} s, {:.0} ms per prefill pass; answer {:.1} s, {:.0} ms per token after the first",
            first * 1000.0 / f64::from(word(1)),
            secs - first,
            (secs - first) * 1000.0 / f64::from(word(0) - 1)
        );
    }

    if paths.len() > 1 {
        // A worker core serving one window after another: the arena and a 32-byte block outlive the call.
        let mut kept_arena = vec![0xEEu8; need_bytes as usize];
        let mut kept = ee::Kept::EMPTY;
        let mut kept_result = vec![0u8; HEADER + 8192];
        let (mut alone_s, mut kept_s) = (0f64, 0f64);
        println!("\n{} windows, one job each: from an empty cache, then with the cache kept between calls", paths.len());
        for (i, path) in paths.iter().enumerate() {
            let prompt = window(path);
            let once = |arena: &mut [u8], result: &mut [u8], kept: Option<&mut ee::Kept>| {
                let job = ee::Job { model: payload, arena, limits, simd: sd, op: op::ENGINE_INFER, a: 0, b: prompt.len() as u64, link: Link { window: &prompt, progress: &progress, cancel: &cancel }, result };
                let t = Instant::now();
                let (st, value) = ee::run_bench(job, kept, None, coarse, 0);
                if st != status::OK {
                    die(&format!("window {}: status {st:#x}", i + 1));
                }
                (t.elapsed().as_secs_f64(), value as usize)
            };
            let (a_s, a_len) = once(&mut arena, &mut result, None);
            let (k_s, k_len) = once(&mut kept_arena, &mut kept_result, Some(&mut kept));
            let at = |r: &[u8], i: usize| u32::from_le_bytes(r[i * 4..i * 4 + 4].try_into().unwrap_or([0; 4]));
            if result[HEADER..HEADER + a_len] != kept_result[HEADER..HEADER + k_len] {
                die(&format!("window {}: the kept cache changed the answer", i + 1));
            }
            println!(
                "window {}: empty cache {a_s:.1} s ({} prefill passes); kept {k_s:.1} s ({} prefill passes, {} prompt tokens not fed again); {} answer tokens, {a_len} bytes, the same from both; {} tokens kept for the next",
                i + 1,
                at(&result, 1),
                at(&kept_result, 1),
                at(&kept_result, 3),
                at(&result, 0),
                kept.tokens()
            );
            alone_s += a_s;
            kept_s += k_s;
        }
        println!("total: {alone_s:.1} s from an empty cache, {kept_s:.1} s with the cache kept");
        return;
    }

    // The node's form: typed memory, a session that stays open.
    let z = p0::sizes(&ad.hparams, MAX_BATCH);
    let mem = Mem {
        layers: vec![Layer::EMPTY; z.layers].leak(),
        rope: vec![(0, 0); z.rope].leak(),
        kv_vals: vec![0; z.kv_vals].leak(),
        kv_shifts: vec![0; z.kv_shifts].leak(),
        work_i64: vec![0; z.work_i64].leak(),
        work_i8: vec![0; z.work_i8].leak(),
        work_pairs: vec![(0, 0); z.work_pairs].leak(),
        work_i32: vec![0; z.work_i32].leak(),
        ids: vec![0; z.ids].leak(),
        prev: vec![0; z.prev].leak(),
        list: vec![0; 8192].leak(),
        out: vec![0; conductor_p0::MAX_ANSWER_TOKENS].leak(),
    };
    let ad: &'static neuro_gguf::hnx::Admitted<'static> = Box::leak(Box::new(ad));
    let mut session = Session::open(ad, sd, MAX_BATCH, mem).unwrap_or_else(|e| die(&format!("session: {e:?}")));
    // The node's session runs under the same product, so the comparison below is like for like.
    session.set_coarse(coarse);
    let mut node = P0Executor::new(session, [0; 32], vec![0u32; 1 << 16].leak(), vec![0u8; 1 << 16].leak(), || 0);
    let mut out = vec![0u8; 8192];
    let t = Instant::now();
    let run = node.infer(&prompt, &mut out, &mut |_| true).unwrap_or_else(|c| die(&format!("node: refused {c:#x}")));
    println!("node:  {:.1} s; answer {} bytes", t.elapsed().as_secs_f64(), run.len);
    if answer != &out[..run.len] {
        die("the entry and the node gave different bytes");
    }
    println!("the same bytes from both\nanswer: {}", String::from_utf8_lossy(answer));
}

fn run(args: &[String]) {
    let question = need(args, "--ask");
    let max_new: usize = arg(args, "--max-new").map_or(64, |v| v.parse().unwrap_or_else(|_| die("--max-new")));
    let ad = admitted(args);
    if ad.bundle.is_some_and(|b| !b.packed.is_empty()) || (ad.bundle.is_some() && !args.iter().any(|a| a == "--packed")) {
        return session(args, &ad, &question, max_new);
    }
    let (g, hp) = (ad.gguf, ad.hparams);
    let d = hp.dims;
    let layers: &'static [_] = (0..d.n_layers).map(|i| bind::layer(&g, &hp, i).unwrap_or_else(|e| die(&format!("layer {i}: {e:?}")))).collect::<Vec<_>>().leak();
    // The tables: from the verified bundle, or (bare GGUF payload) built here as a device could not.
    let (rope, tok_blob): (&'static [(i32, i32)], &'static [u8]) = match ad.bundle {
        Some(b) => {
            let arena: &'static mut [(i32, i32)] = vec![(0, 0); b.rope_pairs()].leak();
            b.rope_into(arena).unwrap_or_else(|| die("RoPE table"));
            println!("tables from the bundle: tokenizer {} bytes read in place, RoPE {} pairs copied to the arena; nothing derived", b.tokenizer.len(), b.rope_pairs());
            (arena, b.tokenizer)
        }
        None => {
            println!("bare GGUF payload: tokenizer and RoPE tables built on this host (a device cannot)");
            let tb = tok_build::blob(&tok_build::from_gguf(&g).unwrap_or_else(|e| die(&e)), &tok_build::unicode_ranges(), &tok_build::nfc_tables()).unwrap_or_else(|e| die(&format!("tokenizer: {e:?}")));
            (neuro_build::rope_neox_table(d.max_ctx, d.head_dim, f32::from_bits(hp.rope_base) as f64).leak(), tb.leak())
        }
    };
    let gm = bind::model(&g, &hp, layers, rope).unwrap_or_else(|e| die(&format!("bind: {e:?}")));
    let packed = args.iter().any(|a| a == "--packed");
    let model: Model<'static> = if packed {
        let pk = |m: &Mat<'static>| m.pack_into(vec![0u8; m.packed_bytes()].leak()).expect("pack");
        let pl: Vec<_> = layers.iter().map(|l| Layer { wq: pk(&l.wq), wk: pk(&l.wk), wv: pk(&l.wv), wo: pk(&l.wo), w_gate: pk(&l.w_gate), w_up: pk(&l.w_up), w_down: pk(&l.w_down), ..*l }).collect();
        Model { embed: pk(&gm.embed), layers: pl.leak(), ..gm }
    } else {
        gm
    };
    model.check().unwrap_or_else(|e| die(&format!("model check: {e:?}")));
    let tok = Tokenizer::new(tok_blob).unwrap_or_else(|_| die("tokenizer tables"));
    let sd = simd(args.iter().any(|a| a == "--scalar"));
    println!("admitted: {} layers, vocab {}, context {}, {} layout, {}", d.n_layers, d.vocab, d.max_ctx, if packed { "packed" } else { "GGUF" }, sd.name());

    let prompt = format!("<|im_start|>user\n{question}<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n");
    let mut ids = vec![0u32; d.max_ctx];
    let (mut cps, mut buf) = (vec![0u32; 1 << 16], vec![0u8; 1 << 16]);
    let n = tok.encode_nfc(prompt.as_bytes(), &mut ids, &mut cps, &mut buf).unwrap_or_else(|_| die("the prompt does not fit the context"));
    ids.truncate(n);
    let stop = [tok.added_id(b"<|im_end|>").unwrap_or_else(|| die("<|im_end|>")), tok.added_id(b"<|endoftext|>").unwrap_or_else(|| die("<|endoftext|>"))];
    let (kvn, kvs) = d.kv_len();
    let (mut vals, mut shifts) = (vec![0i16; kvn], vec![0u8; kvs]);
    let (a, b, c, e) = Work::lens(&d, MAX_BATCH);
    let (mut wa, mut wb, mut wc, mut we) = (vec![0i64; a], vec![0i8; b], vec![(0, 0); c], vec![0i32; e]);
    let mut work = Work::new(&d, MAX_BATCH, &mut wa, &mut wb, &mut wc, &mut we).unwrap_or_else(|| die("work area"));
    let mut kv = Kv { vals: &mut vals, shifts: &mut shifts };
    let mut out = vec![0u32; max_new];
    let t = Instant::now();
    let k = model.generate(sd, &ids, &stop, &mut kv, &mut work, &mut out).unwrap_or_else(|e| die(&format!("generate: {e:?}")));
    let secs = t.elapsed().as_secs_f64();
    let answer: Vec<u32> = out[..k].iter().copied().filter(|t| !stop.contains(t)).collect();
    let mut text = vec![0u8; 1 << 16];
    let tn = tok.decode(&answer, &mut text).unwrap_or_else(|_| die("decode"));
    println!("answer: {:?}", String::from_utf8_lossy(&text[..tn]));
    println!("{n} prompt tokens + {k} generated in {secs:.1} s on the build host ({:.2} s per token overall; not a device number)", secs / (n + k) as f64);
}

/// The device's way: a session advanced one forward pass at a time, in memory assigned up front.
fn session(args: &[String], ad: &neuro_gguf::hnx::Admitted<'static>, question: &str, max_new: usize) {
    use neuro_gguf::p0::{self, Mem, Progress, Session};
    let batch: usize = arg(args, "--batch").map_or(MAX_BATCH, |v| v.parse().unwrap_or_else(|_| die("--batch")));
    let z = p0::sizes(&ad.hparams, batch);
    let mem = Mem {
        layers: vec![Layer::EMPTY; z.layers].leak(),
        rope: vec![(0, 0); z.rope].leak(),
        kv_vals: vec![0; z.kv_vals].leak(),
        kv_shifts: vec![0; z.kv_shifts].leak(),
        work_i64: vec![0; z.work_i64].leak(),
        work_i8: vec![0; z.work_i8].leak(),
        work_pairs: vec![(0, 0); z.work_pairs].leak(),
        work_i32: vec![0; z.work_i32].leak(),
        ids: vec![0; z.ids].leak(),
        prev: vec![0; z.prev].leak(),
        list: &mut [],
        out: &mut [],
    };
    let sd = simd(args.iter().any(|a| a == "--scalar"));
    let mut s = Session::open(ad, sd, batch, mem).unwrap_or_else(|e| die(&format!("session: {e:?}")));
    s.set_coarse(coarse_arg(args));
    let d = ad.hparams.dims;
    println!("session: {} layers, vocab {}, context {}, {}, {} layout; memory assigned up front {:.1} MiB (KV {:.1} MiB), nothing derived, nothing allocated after this", d.n_layers, d.vocab, d.max_ctx, sd.name(), if ad.bundle.is_some_and(|b| !b.packed.is_empty()) { "packed" } else { "GGUF" }, z.bytes() as f64 / 1048576.0, (z.kv_vals * 2 + z.kv_shifts) as f64 / 1048576.0);
    let prompt = format!("<|im_start|>user\n{question}<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n");
    let (mut cps, mut buf) = (vec![0u32; 1 << 16], vec![0u8; 1 << 16]);
    let n = s.start(prompt.as_bytes(), &mut cps, &mut buf).unwrap_or_else(|e| die(&format!("prompt: {e:?}")));
    let (mut prefill, mut steps): (Vec<f64>, Vec<f64>) = (vec![], vec![]);
    let t_all = Instant::now();
    loop {
        let t = Instant::now();
        let p = s.advance().unwrap_or_else(|e| die(&format!("advance: {e:?}")));
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        match p {
            Progress::Prefill { .. } => prefill.push(ms),
            Progress::Token { last, .. } => {
                steps.push(ms);
                if last || steps.len() >= max_new {
                    break;
                }
            }
            Progress::Tokens { .. } | Progress::Done => break,
        }
    }
    let secs = t_all.elapsed().as_secs_f64();
    let mut text = vec![0u8; 1 << 16];
    let tn = s.answer_text(&mut text).unwrap_or_else(|e| die(&format!("decode: {e:?}")));
    println!("answer: {:?}", String::from_utf8_lossy(&text[..tn]));
    // The last token pass only emits (it chose nothing new), so it is left out of the per-pass figures.
    let mut gen: Vec<f64> = steps.iter().copied().take(steps.len().saturating_sub(1)).collect();
    gen.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let pct = |v: &[f64], p: usize| v.get((v.len().saturating_sub(1)) * p / 100).copied().unwrap_or(0.0);
    println!("{n} prompt tokens in {} passes of up to {batch} ({:.0} ms per pass); {} tokens generated", prefill.len(), prefill.iter().sum::<f64>() / prefill.len().max(1) as f64, steps.len());
    println!("one pass per generated token: median {:.1} ms, p99 {:.1} ms, max {:.1} ms; whole job {secs:.2} s (build host, not a device number)", pct(&gen, 50), pct(&gen, 99), gen.last().copied().unwrap_or(0.0));
}

/// Triage jobs the way the device runs them: for each window's context, Neuro's contract prompt, an answer
/// decoded under the contract from the signed bundle one pass at a time, then read back and checked. Several
/// windows run one after another in one session, as on a device.
fn triage(args: &[String]) {
    use neuro_contract::{context_ids, guard, write_system, Allowed, IdList, Lang, Machine, Out, CHAT_ASSISTANT, CHAT_SYSTEM, CHAT_USER, USER_HEAD, USER_MID};
    use neuro_gguf::p0::{self, Mem, Progress, Session};
    use neuro_lm::decode::Options;
    let mut paths = vec![need(args, "--context")];
    paths.extend(args.iter().enumerate().filter(|(_, a)| *a == "--then").filter_map(|(i, _)| args.get(i + 1).cloned()));
    let question = arg(args, "--ask").unwrap_or_else(|| "Assess this window.".into());
    // Neuro's answer bound (320 since 2026-12-03); a job whose prompt leaves less room is refused.
    let max_new: usize = arg(args, "--max-new").map_or(conductor_p0::MAX_ANSWER_TOKENS, |v| v.parse().unwrap_or_else(|_| die("--max-new")));
    let ad = admitted(args);
    if ad.bundle.is_none() {
        die("this container is a bare GGUF payload; a device needs the bundle");
    }
    let batch: usize = arg(args, "--batch").map_or(MAX_BATCH, |v| v.parse().unwrap_or_else(|_| die("--batch")));
    let z = p0::sizes(&ad.hparams, batch);
    let opts = if args.iter().any(|a| a == "--drafts") { Options { prune_max: 8192, draft_max: 7, max_new } } else { Options { prune_max: 8192, draft_max: 0, max_new } };
    let mem = Mem {
        layers: vec![Layer::EMPTY; z.layers].leak(),
        rope: vec![(0, 0); z.rope].leak(),
        kv_vals: vec![0; z.kv_vals].leak(),
        kv_shifts: vec![0; z.kv_shifts].leak(),
        work_i64: vec![0; z.work_i64].leak(),
        work_i8: vec![0; z.work_i8].leak(),
        work_pairs: vec![(0, 0); z.work_pairs].leak(),
        work_i32: vec![0; z.work_i32].leak(),
        ids: vec![0; z.ids].leak(),
        prev: if args.iter().any(|a| a == "--no-reuse") { &mut [] } else { vec![0; z.prev].leak() },
        list: vec![0; 8192].leak(),
        out: vec![0; max_new].leak(),
    };
    let sd = simd(args.iter().any(|a| a == "--scalar"));
    let mut s = Session::open(&ad, sd, batch, mem).unwrap_or_else(|e| die(&format!("session: {e:?}")));
    if coarse_arg(args) {
        // The cheaper matrix product: other answers than the exact one.
        s.set_coarse(true);
        println!("matrix products: the cheaper form (a scale per 256 inputs, a step per 32); the answer is not the exact product's");
    }
    println!("session: context {}, {}, {} layout, memory assigned up front {:.1} MiB", ad.hparams.dims.max_ctx, sd.name(), if ad.bundle.is_some_and(|b| !b.packed.is_empty()) { "packed" } else { "GGUF" }, z.bytes() as f64 / 1048576.0);
    let (mut cps, mut buf) = (vec![0u32; 1 << 17], vec![0u8; 1 << 17]);
    for path in &paths {
        let context = String::from_utf8(std::fs::read(path).unwrap_or_else(|e| die(&format!("read {path}: {e}")))).unwrap_or_else(|_| die("the context is not UTF-8"));
        let context = context.trim_end_matches('\n');
        // The prompt: guard A on the context, the ids of what is shown, Neuro's system prompt with the closed schema.
        let mut shown = vec![0u8; context.len() * 4 + 256];
        let mut o = Out::new(&mut shown);
        guard::guard_a(context.as_bytes(), &mut o).unwrap_or_else(|e| die(&format!("guard A: {e:?}")));
        let n_shown = o.n;
        let shown = &shown[..n_shown];
        let (facts, ents): (&'static mut IdList, &'static mut IdList) = (Box::leak(Box::new(IdList::new())), Box::leak(Box::new(IdList::new())));
        context_ids(shown, facts, ents).unwrap_or_else(|e| die(&format!("context ids: {e:?}")));
        if facts.is_empty() {
            println!("\n{path}: no fact card; the device does not ask a model about this window (Refused: NoEvidence)");
            continue;
        }
        let (facts, ents): (&'static IdList, &'static IdList) = (facts, ents);
        let mut pbuf = vec![0u8; 1 << 16];
        let mut p = Out::new(&mut pbuf);
        let put = |p: &mut Out, b: &[u8]| p.put(b).unwrap_or_else(|_| die("the prompt is too large"));
        put(&mut p, CHAT_SYSTEM.as_bytes());
        write_system(Lang::En, facts, ents, true, &mut p).unwrap_or_else(|e| die(&format!("system prompt: {e:?}")));
        put(&mut p, CHAT_USER.as_bytes());
        put(&mut p, USER_HEAD.as_bytes());
        put(&mut p, shown);
        put(&mut p, USER_MID.as_bytes());
        put(&mut p, question.as_bytes());
        put(&mut p, CHAT_ASSISTANT.as_bytes());
        let pn = p.n;
        let machine = Machine::new(Allowed { facts, entities: ents, closed: true });
        let n = match s.start_closed(&pbuf[..pn], &mut cps, &mut buf, machine, opts) {
            Ok(n) => n,
            Err(e) => {
                println!("\n{path}: refused ({e:?}): the prompt and a {max_new}-token answer do not fit the admitted context");
                continue;
            }
        };
        println!("\n{path}: {} bytes, {} facts, {} aliases; prompt {n} tokens, {} already in the KV cache from the job before", context.len(), facts.len(), ents.len(), s.reused());
        let (mut prefill, mut passes): (Vec<f64>, Vec<f64>) = (vec![], vec![]);
        let t_all = Instant::now();
        loop {
            let t = Instant::now();
            let pr = s.advance().unwrap_or_else(|e| die(&format!("advance: {e:?}")));
            let ms = t.elapsed().as_secs_f64() * 1000.0;
            match pr {
                Progress::Prefill { .. } => prefill.push(ms),
                Progress::Tokens { .. } | Progress::Token { .. } => passes.push(ms),
                Progress::Done => break,
            }
        }
        let secs = t_all.elapsed().as_secs_f64();
        let st = s.closed_stats().unwrap_or_default();
        let mut text = vec![0u8; 1 << 16];
        let tn = s.answer_text(&mut text).unwrap_or_else(|e| die(&format!("decode: {e:?}")));
        let answer = &text[..tn];
        println!("answer: {}", String::from_utf8_lossy(answer));
        // Read it back as the verifier does, and run guard E against the context as the device wrote it.
        match neuro_contract::parse(answer, facts, ents) {
            Ok(_) => println!("contract: VALID (every fact id and alias is one of the shown context)"),
            Err(e) => println!("contract: REFUSED ({e:?})"),
        }
        println!("guard E: {}", if guard::echoes(context.as_bytes(), answer) { "the answer repeats carried text; the device would replace the prose" } else { "no carried text repeated" });
        passes.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let pct = |v: &[f64], q: usize| v.get(v.len().saturating_sub(1) * q / 100).copied().unwrap_or(0.0);
        let prompt_s = prefill.iter().sum::<f64>() / 1000.0;
        println!("prompt: {} passes, {prompt_s:.1} s; answer: {} tokens in {} passes ({} with a pruned head, {} of {} drafts accepted, {} of {} of them from forced text, {} draft-pass columns with a pruned head)", prefill.len(), st.tokens, st.passes, st.pruned_passes, st.accepted, st.drafted, st.forced_accepted, st.forced_drafted, st.pruned_cols);
        println!("per answer pass: median {:.1} ms, p99 {:.1} ms, max {:.1} ms; whole job {secs:.1} s (build host, not a device number)", pct(&passes, 50), pct(&passes, 99), passes.last().copied().unwrap_or(0.0));
        // With the bench feature `prof`: where the passes of this job spent their time.
        let hz = neuro_kernels::tick_hz();
        if hz != 0 {
            for (several, what) in [(false, "one column (answer tokens)"), (true, "several columns (prompt passes)")] {
                let (passes, ticks) = s.prof().row(several);
                let total: u64 = ticks.iter().sum();
                if passes == 0 || total == 0 {
                    continue;
                }
                let ms = |t: u64| t as f64 * 1000.0 / hz as f64;
                println!("stages, passes of {what}: {passes} passes, {:.1} ms a pass", ms(total) / passes as f64);
                for (name, t) in neuro_lm::prof::NAMES.iter().zip(ticks) {
                    println!("  {name:<10} {:>8.2} ms a pass  {:>5.1} %", ms(t) / passes as f64, 100.0 * t as f64 / total as f64);
                }
            }
            s.prof().reset();
        }
    }
}

/// The Conductor path around the engine: harness, capability, worker, engine, signed result, verifier.
fn job(args: &[String]) {
    use conductor_core::class::{DataClass, Tier};
    use conductor_core::crypto::{public_key, sign};
    use conductor_core::harness::{Harness, Outcome};
    use conductor_core::job::Verdict;
    use conductor_mock::disk::{Disk, Platter};
    use conductor_mock::{env_with, policy_p1, Ev, JobBuilder, Kernel, Remote, DEVICE_SEED, WORKER_SEED};
    use conductor_p0::P0Executor;
    use conductor_worker::{Layout, ResultKey, Worker};
    use neuro_gguf::p0::{self, Mem, Session};
    struct Key([u8; 32]);
    impl ResultKey for Key {
        fn public_key(&self) -> [u8; 32] {
            public_key(&self.0)
        }
        fn sign(&self, tag: &[u8], msg: &[u8]) -> Option<[u8; 64]> {
            sign(&self.0, tag, msg)
        }
    }
    type Exec = P0Executor<'static, Box<dyn FnMut() -> u64>>;
    struct Node(Worker<Disk, Key, Exec>, Tier);
    impl Remote for Node {
        fn tier(&self) -> Tier {
            self.1
        }
        fn receive(&mut self, tx: &[u8], session: &[u8; 32], now_ms: u64) -> Vec<Vec<u8>> {
            let mut v = vec![];
            self.0.handle(tx, session, now_ms, &mut |f| v.push(f.to_vec()));
            v
        }
    }

    let l0 = match arg(args, "--l0").as_deref() {
        None | Some("suspicious") => Verdict::Suspicious,
        Some("benign") => Verdict::Benign,
        Some("malicious") => Verdict::Malicious,
        _ => die("--l0 benign|suspicious|malicious"),
    };
    let mut facts: Vec<String> = args.iter().enumerate().filter(|(_, a)| *a == "--fact").filter_map(|(i, _)| args.get(i + 1).cloned()).collect();
    if facts.is_empty() {
        facts = vec!["42 connections from one device to 203.0.113.9:443 in 10 min, 5 s apart".into(), "203.0.113.9 has no reverse DNS name and was first seen today".into()];
    }
    // One job per `--context` file unless `--jobs` says otherwise; two jobs for the fact form.
    let n_ctx = args.iter().filter(|a| *a == "--context").count();
    let n_jobs: u8 = arg(args, "--jobs").map_or(if n_ctx == 0 { 2 } else { n_ctx.min(255) as u8 }, |v| v.parse().unwrap_or_else(|_| die("--jobs")));

    // The node: verify, load, admit, open one session, serve one model.
    // The job and the node name the model by its signed header digest, not by a constant.
    let (ad, _, model_name) = loaded_named(args);
    let ad: &'static neuro_gguf::hnx::Admitted<'static> = Box::leak(Box::new(ad));
    if ad.bundle.is_none() {
        die("this container is a bare GGUF payload; a node needs the bundle");
    }
    let z = p0::sizes(&ad.hparams, MAX_BATCH);
    let mem = Mem {
        layers: vec![Layer::EMPTY; z.layers].leak(),
        rope: vec![(0, 0); z.rope].leak(),
        kv_vals: vec![0; z.kv_vals].leak(),
        kv_shifts: vec![0; z.kv_shifts].leak(),
        work_i64: vec![0; z.work_i64].leak(),
        work_i8: vec![0; z.work_i8].leak(),
        work_pairs: vec![(0, 0); z.work_pairs].leak(),
        work_i32: vec![0; z.work_i32].leak(),
        ids: vec![0; z.ids].leak(),
        prev: vec![0; z.prev].leak(),
        list: vec![0; 8192].leak(),
        out: vec![0; conductor_p0::MAX_ANSWER_TOKENS].leak(),
    };
    let sd = simd(args.iter().any(|a| a == "--scalar"));
    let mut session = Session::open(ad, sd, MAX_BATCH, mem).unwrap_or_else(|e| die(&format!("session: {e:?}")));
    session.set_coarse(coarse_arg(args));
    let t0 = Instant::now();
    let clock: Box<dyn FnMut() -> u64> = Box::new(move || t0.elapsed().as_millis() as u64);
    let exec = P0Executor::new(session, model_name, vec![0u32; 1 << 17].leak(), vec![0u8; 1 << 17].leak(), clock);
    let layout = Layout { high_water_lo: 64, epoch_lo: 66 };
    // `--local`: the node is the device's own worker core (P0) and the owner's policy is the default, remote
    // execution off. Without it the node is the owner's paired LAN node (P1) with remote execution on.
    let (tier, policy) = if args.iter().any(|a| a == "--local") { (Tier::P0, conductor_core::class::OwnerPolicy::default()) } else { (Tier::P1, policy_p1()) };
    let mut node = Node(Worker::boot(Disk::new(&Platter::default()), layout, Key(WORKER_SEED), exec, public_key(&DEVICE_SEED), tier).unwrap_or_else(|| die("the worker's store is unreadable")), tier);
    println!("node: one session, {}, serving one model as {tier:?} (remote execution {}); worker key and store are this host's test doubles", sd.name(), if policy.remote_enabled { "on" } else { "off" });

    // The device: one kernel (its capability counter goes on from job to job), one harness per job.
    let mut k = Kernel::new(policy, tier);
    for j in 0..n_jobs {
        let evidence: Vec<Ev> = facts.iter().enumerate().map(|(i, t)| Ev { id: i as u16 + 1, class: DataClass::Public, required: i == 0, text: t.clone() }).collect();
        let mut b = JobBuilder { job_id: [j + 1; 16], tools: 0, l0: l0 as u8, out_total: 4096, compute_total: 600_000, per_call: 120_000, evidence, model: model_name, ..Default::default() };
        // A window's context, as `neuro_contract::cards` writes it, in place of the facts. Which data class the
        // context has is the kernel's call; this host tool sends it as the test policy allows.
        let ctxs: Vec<String> = args.iter().enumerate().filter(|(_, a)| *a == "--context").filter_map(|(i, _)| args.get(i + 1).cloned()).collect();
        if !ctxs.is_empty() {
            let path = &ctxs[usize::from(j) % ctxs.len()];
            let c = String::from_utf8(std::fs::read(path).unwrap_or_else(|e| die(&format!("read {path}: {e}")))).unwrap_or_else(|_| die("the context is not UTF-8"));
            b.evidence = vec![];
            b.intent = "Assess this window.".into();
            b.context = Some((DataClass::Public, c.trim_end_matches('\n').to_string()));
            println!("\ncontext: {path}");
        }
        let investigate = args.iter().any(|a| a == "--investigate");
        if investigate {
            // The investigation turn: Neuro's five tools granted, and this host standing in for the device's
            // tools. `--result TEXT` is what a read tool returns, `--finding` what the tool says it means
            // (R13); they are handed out in order. None left: the tool fails.
            b.tools = conductor_core::tools::bit::INV_ALL;
            b.l0 = 0;
            b.intent = "What should be checked next?".into();
            let each = |flag: &str| -> Vec<String> { args.iter().enumerate().filter(|(_, a)| *a == flag).filter_map(|(i, _)| args.get(i + 1).cloned()).collect() };
            k.inv_results = each("--result").into_iter().map(|t| (DataClass::Public as u8, t)).collect();
            k.inv_findings = each("--finding")
                .iter()
                .map(|f| match f.as_str() {
                    "supports" => conductor_core::tools::Finding::Supports as u8,
                    "clears" => conductor_core::tools::Finding::Clears as u8,
                    "none" => conductor_core::tools::Finding::None as u8,
                    _ => die("--finding supports|clears|none"),
                })
                .collect();
        }
        let mut h = Box::new(Harness::new());
        let t = Instant::now();
        let r = k.run(&mut h, &b.encode(), env_with(policy, public_key(&WORKER_SEED), tier), &mut node);
        // What the owner is shown: the object a device renders from what its host is handed at the job's end
        // (`conductor_core::view`), from nothing else.
        let owner_view = r.fin.and_then(|fin| {
            let shown = conductor_core::abi::decode_shown(&r.fin_payload);
            let steps = conductor_core::abi::decode_steps(&r.fin_payload);
            let mut out = vec![0u8; conductor_core::view::RENDER_MAX];
            let n = conductor_core::view::render(&fin, shown.as_ref(), steps, &model_name, &mut out)?;
            Some(String::from_utf8_lossy(out.get(..n)?).into_owned())
        });
        if investigate {
            println!("\ninvestigation {}: {:.1} s; {} model calls; outcome {:?}", j + 1, t.elapsed().as_secs_f64(), r.sends, r.outcome);
            println!("  tools the device ran: {}; proposals staged for the owner: {}", r.tool_calls.len(), r.proposals.len());
            println!("  last call: prompt {} bytes, {} prompt tokens not fed again, {} answer tokens", h.prompt().len(), node.0.executor().last_reused(), node.0.executor().last_stats().tokens);
            println!("  sequence:\n    {}", r.sequence_text.trim_end().replace('\n', "\n    "));
            println!("  ledger records: {}; leases started/ended: {}/{}", r.ledger.len(), r.leases_started, r.leases_ended);
            println!("  the owner is shown: {}", owner_view.as_deref().unwrap_or("(nothing: the job's end could not be rendered)"));
            continue;
        }
        let st = node.0.executor().last_stats();
        println!("\njob {}: {:.1} s; prompt {} bytes; {} prompt tokens not fed again; {} prefill passes, {} answer passes, {} answer tokens", j + 1, t.elapsed().as_secs_f64(), h.prompt().len(), node.0.executor().last_reused(), st.prefill_passes, st.passes, st.tokens);
        match r.outcome {
            Some(Outcome::Verified(v)) => println!("  verifier: {:?}; model verdict {:?}; decided by L0: {}", v.status, v.model_verdict, v.l0_decided),
            other => println!("  outcome: {other:?}"),
        }
        println!("  summary shown: {}", String::from_utf8_lossy(h.summary()));
        println!("  ledger records: {}; leases started/ended: {}/{}; worker high-water mark: {}", r.ledger.len(), r.leases_started, r.leases_ended, node.0.high_water());
        println!("  the owner is shown: {}", owner_view.as_deref().unwrap_or("(nothing: the job's end could not be rendered)"));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("pack") => pack(&args),
        Some("model-keygen") => model_keygen(&args),
        Some("attach-sig") => attach_sig(&args),
        Some("relabel") => relabel(&args),
        Some("sign-req") => sign_req(&args),
        Some("run") => run(&args),
        Some("triage") => triage(&args),
        Some("job") => job(&args),
        Some("entry") => entry(&args),
        _ => die("usage: hnx-lm pack|relabel|model-keygen|sign-req|attach-sig|run|triage|job|entry …; see the top of hnx-lm.rs"),
    }
}
