// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Build-host side of the tokenizer: model tokenizer definition → `neuro_lm::tok` blob.
//!
//! Input today is HF `tokenizer.json` (byte-level BPE, as Qwen2/Qwen3 ship it). The converter will feed the
//! same [`Source`] from GGUF metadata (`tokenizer.ggml.tokens` / `merges`), so the device tokenizer is
//! built from the exact file Neuro validated.
pub mod notice;
pub mod relabel;
pub mod release;

use neuro_lm::tok::{LETTER, MAGIC, NFC_MAYBE, NFC_NO, NUMBER, SPACE};
use std::collections::HashMap;

/// A byte-level BPE vocabulary in raw bytes.
#[derive(Debug, Clone)]
pub struct Source {
    /// Token bytes by id (regular tokens in raw bytes; added tokens as their UTF-8 text).
    pub tokens: Vec<Vec<u8>>,
    /// Merges by rank: (left id, right id).
    pub merges: Vec<(u32, u32)>,
    /// Ids of added tokens, matched on the raw text before pre-tokenization.
    pub added: Vec<u32>,
}

/// GPT-2's byte ↔ printable character mapping used by byte-level BPE vocabularies.
pub fn byte_to_char() -> [char; 256] {
    let mut map = ['\0'; 256];
    let mut n = 0u32;
    for b in 0..256u32 {
        let printable = (0x21..=0x7e).contains(&b) || (0xa1..=0xac).contains(&b) || (0xae..=0xff).contains(&b);
        map[b as usize] = if printable {
            char::from_u32(b).unwrap()
        } else {
            n += 1;
            char::from_u32(255 + n).unwrap()
        };
    }
    map
}

/// Read a HF `tokenizer.json` with a byte-level BPE model.
pub fn from_hf_json(json: &str) -> Result<Source, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let model = &v["model"];
    if model["type"] != "BPE" {
        return Err("model is not BPE".into());
    }
    let inv: HashMap<char, u8> = byte_to_char().iter().enumerate().map(|(b, &c)| (c, b as u8)).collect();
    let vocab = model["vocab"].as_object().ok_or("no vocab")?;
    let mut by_id: HashMap<u32, Vec<u8>> = HashMap::new();
    let mut id_of: HashMap<&str, u32> = HashMap::new();
    for (s, id) in vocab {
        let id = id.as_u64().ok_or("bad id")? as u32;
        let bytes = s.chars().map(|c| inv.get(&c).copied().ok_or_else(|| format!("token {s:?} has a non byte-level char"))).collect::<Result<Vec<u8>, _>>()?;
        by_id.insert(id, bytes);
        id_of.insert(s.as_str(), id);
    }
    let mut added = vec![];
    for t in v["added_tokens"].as_array().ok_or("no added_tokens")? {
        let id = t["id"].as_u64().ok_or("bad added id")? as u32;
        let content = t["content"].as_str().ok_or("bad added content")?;
        for flag in ["lstrip", "rstrip", "single_word", "normalized"] {
            if t[flag] == true {
                return Err(format!("added token {content:?} uses {flag}, not supported"));
            }
        }
        if by_id.insert(id, content.as_bytes().to_vec()).is_some() {
            return Err(format!("added token id {id} collides with the vocabulary"));
        }
        added.push(id);
    }
    let n = by_id.keys().max().map_or(0, |m| m + 1);
    let tokens = (0..n).map(|i| by_id.remove(&i).ok_or_else(|| format!("id {i} missing"))).collect::<Result<Vec<_>, _>>()?;
    let mut merges = vec![];
    for m in model["merges"].as_array().ok_or("no merges")? {
        let (a, b) = match m {
            serde_json::Value::Array(p) if p.len() == 2 => (p[0].as_str().unwrap_or(""), p[1].as_str().unwrap_or("")),
            serde_json::Value::String(s) => s.split_once(' ').ok_or("bad merge")?,
            _ => return Err("bad merge".into()),
        };
        let (ia, ib) = (id_of.get(a).ok_or_else(|| format!("merge part {a:?} not in vocab"))?, id_of.get(b).ok_or_else(|| format!("merge part {b:?} not in vocab"))?);
        merges.push((*ia, *ib));
    }
    Ok(Source { tokens, merges, added })
}

/// Unicode class ranges for the device: `\p{L}`, `\p{N}`, `\s` (as the `regex` crate defines them, which is
/// also what the reference pre-tokenizer uses), NFC quick-check No/Maybe and canonical combining class.
pub fn unicode_ranges() -> Vec<(u32, u32, u32)> {
    use unicode_normalization::char::canonical_combining_class;
    use unicode_normalization::{is_nfc_quick, IsNormalized};
    let (l, n, s) = (regex::Regex::new(r"^\p{L}$").unwrap(), regex::Regex::new(r"^\p{N}$").unwrap(), regex::Regex::new(r"^\s$").unwrap());
    let mut out: Vec<(u32, u32, u32)> = vec![];
    let mut buf = [0u8; 4];
    for cp in 0..=0x10_ffffu32 {
        let Some(c) = char::from_u32(cp) else { continue };
        let t = c.encode_utf8(&mut buf);
        let mut k = 0;
        if l.is_match(t) {
            k |= LETTER;
        }
        if n.is_match(t) {
            k |= NUMBER;
        }
        if s.is_match(t) {
            k |= SPACE;
        }
        match is_nfc_quick(std::iter::once(c)) {
            IsNormalized::No => k |= NFC_NO,
            IsNormalized::Maybe => k |= NFC_MAYBE,
            IsNormalized::Yes => {}
        }
        k |= u32::from(canonical_combining_class(c)) << 8;
        if k == 0 {
            continue;
        }
        match out.last_mut() {
            Some(last) if last.1 + 1 == cp && last.2 == k => last.1 = cp,
            _ => out.push((cp, cp, k)),
        }
    }
    out
}

/// Assemble the blob (layout in `neuro_lm::tok`).
/// NFC tables: (code point, full canonical decomposition) and (a, b, primary composite).
pub type NfcTables = (Vec<(u32, Vec<u32>)>, Vec<(u32, u32, u32)>);

pub fn blob(src: &Source, ranges: &[(u32, u32, u32)], nfc: &NfcTables) -> Result<Vec<u8>, String> {
    let (decomp, comp) = nfc;
    let n_dpool: usize = decomp.iter().map(|d| d.1.len()).sum();
    let n = src.tokens.len();
    let mut byte_ids = [u32::MAX; 256];
    for (id, t) in src.tokens.iter().enumerate() {
        if let [b] = t[..] {
            if !src.added.contains(&(id as u32)) && byte_ids[b as usize] == u32::MAX {
                byte_ids[b as usize] = id as u32;
            }
        }
    }
    if byte_ids.contains(&u32::MAX) {
        return Err("a byte has no token".into());
    }
    let mut index: HashMap<Vec<u8>, u32> = HashMap::new();
    for (id, t) in src.tokens.iter().enumerate() {
        if !src.added.contains(&(id as u32)) {
            index.entry(t.clone()).or_insert(id as u32);
        }
    }
    let mut merges = vec![];
    for (rank, &(a, b)) in src.merges.iter().enumerate() {
        let mut cat = src.tokens[a as usize].clone();
        cat.extend_from_slice(&src.tokens[b as usize]);
        let new = *index.get(&cat).ok_or_else(|| format!("merge {rank} result not in vocab"))?;
        merges.push((a, b, rank as u32, new));
    }
    merges.sort();
    // Keep the first (lowest-rank) of duplicate pairs, as HF does.
    merges.dedup_by(|x, y| (x.0, x.1) == (y.0, y.1));
    let mut out = vec![];
    let put = |v: u32, o: &mut Vec<u8>| o.extend_from_slice(&v.to_le_bytes());
    out.extend_from_slice(&MAGIC);
    for v in [n as u32, merges.len() as u32, src.added.len() as u32, ranges.len() as u32, decomp.len() as u32, n_dpool as u32, comp.len() as u32] {
        put(v, &mut out);
    }
    for v in byte_ids {
        put(v, &mut out);
    }
    for m in &merges {
        for v in [m.0, m.1, m.2, m.3] {
            put(v, &mut out);
        }
    }
    let mut off = 0u32;
    put(0, &mut out);
    for t in &src.tokens {
        off += t.len() as u32;
        put(off, &mut out);
    }
    for &a in &src.added {
        put(a, &mut out);
    }
    for r in ranges {
        for v in [r.0, r.1, r.2] {
            put(v, &mut out);
        }
    }
    let mut at = 0u32;
    for (cp, d) in decomp {
        put(*cp, &mut out);
        put(at | ((d.len() as u32) << 24), &mut out);
        at += d.len() as u32;
    }
    for (_, d) in decomp {
        for &c in d {
            put(c, &mut out);
        }
    }
    for &(a, b, c) in comp {
        for v in [a, b, c] {
            put(v, &mut out);
        }
    }
    for t in &src.tokens {
        out.extend_from_slice(t);
    }
    Ok(out)
}

/// NFC tables: full canonical decompositions (cp, code points) and primary compositions (a, b, composite),
/// both without Hangul (the device does Hangul algorithmically).
pub fn nfc_tables() -> NfcTables {
    use unicode_normalization::char::{compose, decompose_canonical};
    use unicode_normalization::{is_nfc_quick, IsNormalized};
    let hangul = |c: u32| (0xac00..0xd7a4).contains(&c) || (0x1100..0x1200).contains(&c);
    let mut decomp = vec![];
    let mut second = vec![];
    for cp in 0..=0x10_ffffu32 {
        let Some(c) = char::from_u32(cp) else { continue };
        if is_nfc_quick(std::iter::once(c)) == IsNormalized::Maybe {
            second.push(c);
        }
        if hangul(cp) {
            continue;
        }
        let mut d = vec![];
        decompose_canonical(c, |x| d.push(x as u32));
        if d != [cp] {
            decomp.push((cp, d));
        }
    }
    let mut comp = vec![];
    for cp in 0..=0x10_ffffu32 {
        let Some(a) = char::from_u32(cp) else { continue };
        for &b in &second {
            if let Some(x) = compose(a, b) {
                if !hangul(cp) && !hangul(x as u32) {
                    comp.push((cp, b as u32, x as u32));
                }
            }
        }
    }
    comp.sort();
    (decomp, comp)
}

/// Read the tokenizer from GGUF metadata as llama.cpp's converter writes it (`tokenizer.ggml.model` =
/// "gpt2", byte-level tokens, "a b" merges). Control (3) and user-defined (4) tokens are added tokens,
/// matched on the raw text; unused padding entries (5) stay in the vocabulary but are never produced.
pub fn from_gguf(g: &neuro_gguf::Gguf) -> Result<Source, String> {
    if g.get_str(b"tokenizer.ggml.model") != Some(b"gpt2") {
        return Err("tokenizer.ggml.model is not gpt2 (byte-level BPE)".into());
    }
    let toks = g.get_array(b"tokenizer.ggml.tokens").ok_or("no tokenizer.ggml.tokens")?;
    let types = g.get_array(b"tokenizer.ggml.token_type").ok_or("no tokenizer.ggml.token_type")?;
    let merges = g.get_array(b"tokenizer.ggml.merges").ok_or("no tokenizer.ggml.merges")?;
    if types.len != toks.len {
        return Err("token_type length differs from tokens".into());
    }
    let inv: HashMap<char, u8> = byte_to_char().iter().enumerate().map(|(b, &c)| (c, b as u8)).collect();
    let mut tokens = vec![];
    let mut added = vec![];
    let mut id_of: HashMap<Vec<u8>, u32> = HashMap::new();
    for (i, t) in toks.strings().enumerate() {
        let s = std::str::from_utf8(t).map_err(|e| e.to_string())?;
        let ty = types.int(i as u64).ok_or("bad token_type")?;
        let bytes = match ty {
            1 => s.chars().map(|c| inv.get(&c).copied().ok_or_else(|| format!("token {i} {s:?} is not byte-level"))).collect::<Result<Vec<u8>, _>>()?,
            3 | 4 => {
                added.push(i as u32);
                t.to_vec()
            }
            5 => t.to_vec(),
            other => return Err(format!("token {i} has unsupported type {other}")),
        };
        if ty == 1 {
            id_of.entry(t.to_vec()).or_insert(i as u32);
        }
        tokens.push(bytes);
    }
    let mut ms = vec![];
    for m in merges.strings() {
        let s = std::str::from_utf8(m).map_err(|e| e.to_string())?;
        let (a, b) = s.split_once(' ').ok_or_else(|| format!("bad merge {s:?}"))?;
        let ia = *id_of.get(a.as_bytes()).ok_or_else(|| format!("merge part {a:?} not in vocab"))?;
        let ib = *id_of.get(b.as_bytes()).ok_or_else(|| format!("merge part {b:?} not in vocab"))?;
        ms.push((ia, ib));
    }
    Ok(Source { tokens, merges: ms, added })
}

// ------------------------------------------------------------------------------------------- model bundles

/// A GGUF file with the same metadata and only the tensors `keep` accepts, laid out again. Build side.
pub fn gguf_keeping(g: &neuro_gguf::Gguf, keep: impl Fn(&neuro_gguf::Tensor) -> bool) -> Vec<u8> {
    let align = g.alignment as usize;
    let mut kept = vec![];
    g.for_each_tensor(|t| {
        if keep(&t) {
            kept.push(t);
        }
    });
    let mut out = b"GGUF".to_vec();
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&(kept.len() as u64).to_le_bytes());
    out.extend_from_slice(&g.kv_count().to_le_bytes());
    out.extend_from_slice(g.kv_bytes());
    let mut data: Vec<u8> = vec![];
    for t in &kept {
        while !data.len().is_multiple_of(align) {
            data.push(0);
        }
        out.extend_from_slice(&(t.name.len() as u64).to_le_bytes());
        out.extend_from_slice(t.name);
        out.extend_from_slice(&(t.n_dims as u32).to_le_bytes());
        for d in t.dims.iter().take(t.n_dims) {
            out.extend_from_slice(&d.to_le_bytes());
        }
        out.extend_from_slice(&t.ty.to_le_bytes());
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        data.extend_from_slice(t.data);
    }
    while !out.len().is_multiple_of(align) {
        out.push(0);
    }
    out.extend_from_slice(&data);
    out
}

/// The packed section of a model: its matrices in the packed layout, in the order and alignment of
/// `neuro_gguf::qwen3::packed_shapes`, and the GGUF file without them. Returns the section's kind, its bytes and
/// that file. A model whose matrices are all `Q8_0` gives `bundle::PACKED`; one with `Q4_K` or `Q6_K` matrices
/// (a `Q4_K_M` file) gives `bundle::PACKED_K`, which starts with the table of matrix types. Refuses a model
/// whose output head is not tied to the embedding.
pub fn packed_section(g: &neuro_gguf::Gguf, h: &neuro_gguf::qwen3::Hparams) -> Result<(u32, Vec<u8>, Vec<u8>), String> {
    use neuro_gguf::bundle::{kinds_len, write_kinds, KIND_Q4_K, KIND_Q6_K, KIND_Q8_0, PACKED, PACKED_K};
    use neuro_gguf::qwen3::{layer, PACK_ALIGN};
    use neuro_kernels::kq::Kq;
    use neuro_lm::qwen3::Mat;
    if g.tensor(b"output.weight").is_some() {
        return Err("the output head is not tied to the embedding; a packed section does not carry one".into());
    }
    let d = h.dims;
    let embed = g.tensor(b"token_embd.weight").ok_or("no embedding")?;
    if embed.matrix() != Some((d.vocab, d.d_model)) {
        return Err("the embedding has the wrong shape".into());
    }
    let embed = match embed.ty {
        neuro_gguf::tt::Q8_0 => Mat::gguf(d.vocab, d.d_model, embed.data),
        neuro_gguf::tt::Q4_K => Mat::kquant(Kq::Q4K, d.vocab, d.d_model, embed.data),
        neuro_gguf::tt::Q6_K => Mat::kquant(Kq::Q6K, d.vocab, d.d_model, embed.data),
        _ => return Err("only Q8_0, Q4_K and Q6_K matrices have a packed layout".into()),
    };
    let mut layers = vec![];
    for i in 0..d.n_layers {
        layers.push(layer(g, h, i).map_err(|e| format!("layer {i}: {e:?}"))?);
    }
    let mut mats = vec![&embed];
    for l in &layers {
        mats.extend([&l.wq, &l.wk, &l.wv, &l.wo, &l.w_gate, &l.w_up, &l.w_down]);
    }
    let kinds: Vec<u8> = mats
        .iter()
        .map(|m| match m.kq {
            None => KIND_Q8_0,
            Some(Kq::Q4K) => KIND_Q4_K,
            Some(Kq::Q6K) => KIND_Q6_K,
        })
        .collect();
    let all_q8 = kinds.iter().all(|k| *k == KIND_Q8_0);
    // The type table first (a multiple of the alignment, so the matrices keep theirs), then the matrices.
    let mut out: Vec<u8> = vec![];
    if !all_q8 {
        out.resize(kinds_len(kinds.len()).ok_or("too many matrices")?, 0);
        write_kinds(&kinds, &mut out).ok_or("the matrix types do not make a table")?;
    }
    for m in mats {
        while !out.len().is_multiple_of(PACK_ALIGN) {
            out.push(0);
        }
        let at = out.len();
        out.resize(at + m.packed_bytes(), 0);
        m.pack_into(&mut out[at..]).ok_or("a matrix does not pack")?;
    }
    // The file keeps everything that is not one of those matrices: metadata, tokenizer, norm vectors.
    let is_matrix = |name: &[u8]| name == b"token_embd.weight" || (name.starts_with(b"blk.") && [&b".attn_q.weight"[..], b".attn_k.weight", b".attn_v.weight", b".attn_output.weight", b".ffn_gate.weight", b".ffn_up.weight", b".ffn_down.weight"].iter().any(|s| name.ends_with(s)));
    Ok((if all_q8 { PACKED } else { PACKED_K }, out, gguf_keeping(g, |t| !is_matrix(t.name))))
}

/// [`packed_section`] for a model whose matrices are all `Q8_0`: the packed matrices and the file without them.
pub fn packed_parts(g: &neuro_gguf::Gguf, h: &neuro_gguf::qwen3::Hparams) -> Result<(Vec<u8>, Vec<u8>), String> {
    match packed_section(g, h)? {
        (neuro_gguf::bundle::PACKED, packed, file) => Ok((packed, file)),
        _ => Err("this model has K-quant matrices: use packed_section and bundle_as".into()),
    }
}

/// A bundle from its four sections (`neuro_gguf::bundle`): model file, tokenizer tables, RoPE pairs, packed
/// matrices (empty when the file carries them).
pub fn bundle(parts: [&[u8]; 4]) -> Option<Vec<u8>> {
    bundle_as(parts, neuro_gguf::bundle::PACKED)
}

/// [`bundle`] with the kind of the fourth section given, as [`packed_section`] returns it.
pub fn bundle_as(parts: [&[u8]; 4], fourth: u32) -> Option<Vec<u8>> {
    use neuro_gguf::bundle::{layout, write_preamble_as};
    let lens = [parts[0].len(), parts[1].len(), parts[2].len(), parts[3].len()];
    let (offs, total) = layout(lens)?;
    let mut b = vec![0u8; total];
    write_preamble_as(lens, fourth, &mut b)?;
    for (o, part) in offs.iter().zip(parts) {
        b.get_mut(*o..*o + part.len())?.copy_from_slice(part);
    }
    Some(b)
}

/// A minimal valid Qwen3 GGUF file for tests: one block, width 32, one head, every weight the same. Its
/// vocabulary is `tokens` (the tokenizer metadata a real file has is not written: build the tokenizer tables
/// from the same list with [`blob`]). It computes nothing meaningful; it exercises every code path a real
/// model does.
pub fn tiny_qwen3_gguf(tokens: &[Vec<u8>], train_ctx: u32) -> Vec<u8> {
    tiny_qwen3(tokens, train_ctx, None, None)
}

/// The same file with weights drawn from `seed` instead of all equal: still meaningless, but tokens now score
/// differently, so an answer depends on every pass of the arithmetic. For tests of exact agreement.
pub fn tiny_qwen3_gguf_seeded(tokens: &[Vec<u8>], train_ctx: u32, seed: u64) -> Vec<u8> {
    tiny_qwen3(tokens, train_ctx, Some(seed), None)
}

/// A tiny seeded model whose matrices are `Q4_K` and `Q6_K`, as a `Q4_K_M` file has them: one block, width 256
/// (a K-quant row is whole 256-value blocks), eight heads of 32. Packed with [`packed_bundle`] it is in the one
/// layout the cheaper matrix product (`neuro_kernels::kqf`) reads, so a test or a gate can compare an answer
/// under each product. As meaningless as [`tiny_qwen3_gguf_seeded`]; the RoPE table has the same 16 pairs a row.
pub fn tiny_qwen3_gguf_kq_seeded(tokens: &[Vec<u8>], train_ctx: u32, seed: u64) -> Vec<u8> {
    tiny_qwen3(tokens, train_ctx, Some(seed), Some((8, 8, 256)))
}

/// As [`tiny_qwen3_gguf_kq_seeded`], in the proportions of Qwen3-0.6B: width 256, sixteen query heads of 32 (so
/// the query projection is twice the width), eight key and value heads (two query heads read each), and a
/// feed-forward of three times the width. No tiny model had a projection wider than the model, grouped heads
/// or a feed-forward other than the width before this one.
pub fn tiny_qwen3_gguf_kq_grouped_seeded(tokens: &[Vec<u8>], train_ctx: u32, seed: u64) -> Vec<u8> {
    tiny_qwen3(tokens, train_ctx, Some(seed), Some((16, 8, 768)))
}

/// A bundle of `file` with its matrices in the packed layout ([`packed_section`]), the tokenizer tables and the
/// RoPE pairs given. `ctx` is the context the bundle is admitted at.
pub fn packed_bundle(file: &[u8], tok: &[u8], rope: &[u8], ctx: usize) -> Result<Vec<u8>, String> {
    let g = neuro_gguf::Gguf::open(file).map_err(|e| format!("GGUF: {e:?}"))?;
    let h = neuro_gguf::qwen3::hparams(&g, ctx).map_err(|e| format!("not a model the engine binds: {e:?}"))?;
    let (fourth, packed, model_file) = packed_section(&g, &h)?;
    bundle_as([&model_file, tok, rope, &packed], fourth).ok_or_else(|| "bundle layout".into())
}

/// `kq`: `None` for `Q8_0` matrices (width 32, one head), or `(query heads, key heads, feed-forward)` for
/// K-quant matrices at width 256 with heads of 32.
fn tiny_qwen3(tokens: &[Vec<u8>], train_ctx: u32, seed: Option<u64>, kq: Option<(u32, u32, usize)>) -> Vec<u8> {
    let (w, heads, kv_heads, ffn): (usize, u32, u32, usize) = match kq {
        Some((h, k, f)) => (256, h, k, f),
        None => (32, 1, 1, 32),
    };
    let (qd, kvd) = (heads as usize * 32, kv_heads as usize * 32);
    let kq = kq.is_some();
    fn s(v: &mut Vec<u8>, x: &[u8]) {
        v.extend_from_slice(&(x.len() as u64).to_le_bytes());
        v.extend_from_slice(x);
    }
    let vocab = tokens.len();
    let (mut kv, mut n_kv) = (vec![], 0u64);
    let mut put = |key: &str, ty: u32, val: &[u8]| {
        s(&mut kv, key.as_bytes());
        kv.extend_from_slice(&ty.to_le_bytes());
        kv.extend_from_slice(val);
        n_kv += 1;
    };
    let (u32t, f32t, strt, arrt) = (4u32, 6u32, 8u32, 9u32);
    let mut arch = vec![];
    s(&mut arch, b"qwen3");
    put("general.architecture", strt, &arch);
    for (k, v) in [("qwen3.block_count", 1u32), ("qwen3.context_length", train_ctx), ("qwen3.embedding_length", w as u32), ("qwen3.feed_forward_length", ffn as u32), ("qwen3.attention.head_count", heads), ("qwen3.attention.head_count_kv", kv_heads), ("qwen3.attention.key_length", 32)] {
        put(k, u32t, &v.to_le_bytes());
    }
    put("qwen3.rope.freq_base", f32t, &1e6f32.to_bits().to_le_bytes());
    put("qwen3.attention.layer_norm_rms_epsilon", f32t, &1e-6f32.to_bits().to_le_bytes());
    let mut toks = strt.to_le_bytes().to_vec();
    toks.extend_from_slice(&(vocab as u64).to_le_bytes());
    for t in tokens {
        s(&mut toks, t);
    }
    put("tokenizer.ggml.tokens", arrt, &toks);
    let mut state = seed;
    let mut q8 = |rows: usize| -> Vec<u8> {
        let mut v = vec![];
        for _ in 0..rows {
            v.extend_from_slice(&0x2000u16.to_le_bytes());
            match state.as_mut() {
                None => v.extend_from_slice(&[1u8; 32]),
                Some(x) => v.extend((0..32).map(|_| {
                    *x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    (*x >> 56) as u8
                })),
            }
        }
        v
    };
    // K-quant rows of whole 256-value blocks. The scales are fixed small powers of two (f16), so every
    // weight is finite and within about one; everything else is drawn from the seed. `Q4_K`: d, dmin, 12 bytes
    // of 6-bit scales, 128 bytes of 4-bit values. `Q6_K`: 128 + 64 bytes of 6-bit values, 16 scales, d.
    let mut k_state = seed.unwrap_or(0) ^ 0x9e37_79b9_7f4a_7c15;
    let mut draw = |n: usize, v: &mut Vec<u8>| {
        v.extend((0..n).map(|_| {
            k_state = k_state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (k_state >> 56) as u8
        }))
    };
    let mut kq_rows = |six: bool, rows: usize, cols: usize| -> Vec<u8> {
        let mut v = vec![];
        for _ in 0..rows * (cols / 256) {
            if six {
                draw(128 + 64 + 16, &mut v);
                v.extend_from_slice(&0x0c00u16.to_le_bytes()); // d = 2^-12
            } else {
                v.extend_from_slice(&0x1400u16.to_le_bytes()); // d = 2^-10
                v.extend_from_slice(&0x2000u16.to_le_bytes()); // dmin = 2^-7
                draw(12 + 128, &mut v);
            }
        }
        v
    };
    let ones: Vec<u8> = 1.0f32.to_bits().to_le_bytes().repeat(w);
    let (mut ti, mut data, mut n_t) = (vec![], vec![], 0u64);
    let mut tensor = |name: &str, ty: u32, dims: &[u64], bytes: &[u8]| {
        while !data.len().is_multiple_of(32) {
            data.push(0);
        }
        s(&mut ti, name.as_bytes());
        ti.extend_from_slice(&(dims.len() as u32).to_le_bytes());
        for d in dims {
            ti.extend_from_slice(&d.to_le_bytes());
        }
        ti.extend_from_slice(&ty.to_le_bytes());
        ti.extend_from_slice(&(data.len() as u64).to_le_bytes());
        data.extend_from_slice(bytes);
        n_t += 1;
    };
    let (f32_tensor, q8_tensor) = (0u32, 8u32);
    let (q4k_tensor, q6k_tensor) = (12u32, 14u32);
    let wd = w as u64;
    if kq {
        tensor("token_embd.weight", q6k_tensor, &[wd, vocab as u64], &kq_rows(true, vocab, w));
    } else {
        tensor("token_embd.weight", q8_tensor, &[32, vocab as u64], &q8(vocab));
    }
    tensor("output_norm.weight", f32_tensor, &[wd], &ones);
    for n in ["attn_norm", "attn_q_norm", "attn_k_norm", "ffn_norm"] {
        // The query and key norms are over one head (32); the others over the width.
        let len = if n == "attn_q_norm" || n == "attn_k_norm" { 32 } else { w };
        tensor(&format!("blk.0.{n}.weight"), f32_tensor, &[len as u64], &ones[..len * 4]);
    }
    for n in ["attn_q", "attn_k", "attn_v", "attn_output", "ffn_gate", "ffn_up", "ffn_down"] {
        match (kq, n) {
            (false, _) => tensor(&format!("blk.0.{n}.weight"), q8_tensor, &[32, 32], &q8(32)),
            // As a `Q4_K_M` file: the value and down projections are `Q6_K`, the rest `Q4_K`.
            (true, _) => {
                // As a `Q4_K_M` file: the value and down projections are `Q6_K`, the rest `Q4_K`.
                // (values a row, rows): what the matrix reads and what it writes.
                let (cols, rows) = match n {
                    "attn_q" => (w, qd),
                    "attn_k" | "attn_v" => (w, kvd),
                    "attn_output" => (qd, w),
                    "ffn_down" => (ffn, w),
                    _ => (w, ffn),
                };
                let six = matches!(n, "attn_v" | "ffn_down");
                tensor(&format!("blk.0.{n}.weight"), if six { q6k_tensor } else { q4k_tensor }, &[cols as u64, rows as u64], &kq_rows(six, rows, cols));
            }
        }
    }
    let mut f = b"GGUF".to_vec();
    f.extend_from_slice(&3u32.to_le_bytes());
    f.extend_from_slice(&n_t.to_le_bytes());
    f.extend_from_slice(&n_kv.to_le_bytes());
    f.extend_from_slice(&kv);
    f.extend_from_slice(&ti);
    while !f.len().is_multiple_of(32) {
        f.push(0);
    }
    f.extend_from_slice(&data);
    f
}

