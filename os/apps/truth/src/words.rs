// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! What counts as a sentence about us, and what no text may say. Data only.

use crate::pattern::{Rule, Step::*};

/// A sentence with one of these speaks of HookProbe.
pub(crate) const OURS: &[Rule] = &[
    &[Start, One(&["hookprobe", "hook probe", "napse", "kernel reflex", "cognitive block"]), Rest],
    &[
        Start,
        One(&[
            "hydra", "aegis", "qsecbit", "senzorium", "heqk", "dnsxai", "cno", "multi-rag", "7-pod", "neural-kernel", "neural kernel",
            "cognitive defence", "cognitive defense", "autonomous soc", "service tiers", "deployment tiers", "source code on github",
        ]),
        End,
    ],
    // the agents of HookProbe 5: a guardian or an oracle in small letters is something else
    &[Start, Exact(&["Fortress", "GUARDIAN", "SCRIBE", "SENTINEL", "MEDIC", "VIGIL", "FORGE", "ORACLE"]), End],
    &[
        Start,
        One(&["our "]),
        Joined(3),
        One(&[
            "engine", "platform", "agent", "sensor", "solution", "product", "system", "edge", "ids", "soc", "approach", "technology",
            "customers", "users", "tests", "benchmark", "benchmarks", "plan", "plans", "pricing", "open-source", "open source",
            "component", "components", "repository", "repositories", "github", "mission", "code", "project", "projects", "community",
            "publisher",
        ]),
        End,
    ],
    &[
        Start,
        One(&["we "]),
        One(&[
            "built", "offer", "provide", "designed", "developed", "tested", "measured", "support", "leverage", "open-sourced", "publish",
            "published", "believe",
        ]),
        End,
    ],
    &[Start, One(&["unrivaled", "unrivalled", "unmatched", "unprecedented", "next-generation"]), One(&[" ai"]), End],
];

/// Our names, for a text about a flaw: there we may stand only in [`crate::CLOSING`].
pub(crate) const NAMES: &[Rule] =
    &[&[Start, One(&["hookprobe", "hook probe", "napse", "hydra", "aegis", "qsecbit", "senzorium", "heqk"]), End]];

pub(crate) const CVE: &[Rule] = &[&[One(&["cve-"]), Digits(4, 4), One(&["-"]), Digits(4, 7)]];

/// A reader is told that the patch can wait.
pub(crate) const NO_PATCH: &[Rule] = &[
    &[One(&["virtual", "virtually"]), One(&[" ", "-"]), One(&["patch"])],
    &[One(&["without "]), Words(4), One(&["patch", "patches", "patching"]), End],
    &[One(&["no ", "zero "]), One(&["patch ", "update "]), May(&["is "]), One(&["needed", "required"])],
    &[One(&["before "]), Words(3), One(&["patch", "patches"]), One(&[" is", " are"]), End],
    &[
        NotAfter("no "),
        Start,
        One(&["workaround", "mitigation"]),
        May(&["s"]),
        One(&[" "]),
        May(&["can ", "may ", "will "]),
        One(&["replace", "substitute"]),
        May(&["s"]),
        One(&[" "]),
        May(&["for "]),
        One(&["the ", "a ", "an ", "any "]),
        Words(2),
        One(&["update", "patch", "fix"]),
    ],
];

pub(crate) const OPEN_SOURCE: &[Rule] = &[&[
    Start,
    One(&["hookprobe"]),
    May(&["'s"]),
    May(&[" os"]),
    One(&[" is ", " as "]),
    Listed(3),
    One(&["open-source", "open source"]),
]];

/// Words that promise protection.
pub(crate) const PROTECTS: &[Rule] = &[&[
    Start,
    One(&[
        "detect", "block", "mitigat", "neutralis", "neutraliz", "prevent", "intercept", "stop", "catch", "identif", "flag", "defend", "protect",
    ]),
    Rest,
]];
