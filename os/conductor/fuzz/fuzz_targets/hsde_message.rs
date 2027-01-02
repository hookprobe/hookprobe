// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
//! Any bytes as a question or as an answer: never a panic, and what is read has this one form.
use hsde_serve::message::{ask, more, read, refuse, response, Request, Response};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut rows = [(0, 0); 64];
    match read(data, &mut rows) {
        Some(Request::Ask { id, question }) => {
            let mut b = vec![0; data.len()];
            assert_eq!(ask(id, &question.question(), &mut b), Some(data.len()));
            assert_eq!(b, data);
        }
        Some(Request::More { id, first }) => assert_eq!(more(id, first), data),
        None => {}
    }
    match response(data) {
        Some(Response::Refused { id, why, number }) => assert_eq!(refuse(id, why, number), data),
        Some(Response::Piece(p)) => {
            let n = p.rows().count() as u64;
            assert_eq!(p.next(), (p.first + n < p.answer.rows as u64).then_some(p.first + n));
            assert!(p.next().is_none_or(|next| next > p.first));
        }
        None => {}
    }
});
