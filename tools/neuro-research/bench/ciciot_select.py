#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
"""Doc 94: pick the CICIoT2023 captures the kernel-detector test replays, from the zip's CENTRAL DIRECTORY only
(entry names, sizes, compression method). No member is opened or decompressed here.

This listing is the first look at the sealed archive (doc 94 section 3); it runs once, after doc 94 is merged and the
operator says go.

Class map (fixed in doc 94 before any listing): the 33 attack classes and the benign class, keyed by CIC's own label
strings (the CSV labels of the CICIoT2023 release). An entry name is normalised (lower case, letters and digits only,
from a name boundary: the start of a path component or just after a non-alphanumeric character) and assigned to
the class with the LONGEST normalised key found there, so that "DDoS-UDP_Flood" goes to DDoS-UDP_Flood and not to
DoS-UDP_Flood, and "DoS-UDP_Flood" never to DDoS-UDP_Flood. Entries that are directories, or match no key, are
listed as unmatched.

Selection: per attack class, the first matched file in name order; for benign, the first BENIGN_N in name order.
Usage: ciciot_select.py PCAP.zip OUT_DIR   (writes listing.tsv, selection.json; prints a summary)
"""
import json, os, re, sys, zipfile

CLASSES = [  # (label, category)
    ("DDoS-RSTFINFlood", "DDoS"), ("DDoS-PSHACK_Flood", "DDoS"), ("DDoS-SYN_Flood", "DDoS"), ("DDoS-UDP_Flood", "DDoS"),
    ("DDoS-TCP_Flood", "DDoS"), ("DDoS-ICMP_Flood", "DDoS"), ("DDoS-SynonymousIP_Flood", "DDoS"),
    ("DDoS-ACK_Fragmentation", "DDoS"), ("DDoS-UDP_Fragmentation", "DDoS"), ("DDoS-ICMP_Fragmentation", "DDoS"),
    ("DDoS-SlowLoris", "DDoS"), ("DDoS-HTTP_Flood", "DDoS"),
    ("DoS-UDP_Flood", "DoS"), ("DoS-SYN_Flood", "DoS"), ("DoS-TCP_Flood", "DoS"), ("DoS-HTTP_Flood", "DoS"),
    ("Mirai-greeth_flood", "Mirai"), ("Mirai-greip_flood", "Mirai"), ("Mirai-udpplain", "Mirai"),
    ("Recon-PingSweep", "Recon"), ("Recon-OSScan", "Recon"), ("Recon-PortScan", "Recon"), ("VulnerabilityScan", "Recon"),
    ("Recon-HostDiscovery", "Recon"),
    ("DNS_Spoofing", "Spoofing"), ("MITM-ArpSpoofing", "Spoofing"),
    ("BrowserHijacking", "Web"), ("Backdoor_Malware", "Web"), ("XSS", "Web"), ("Uploading_Attack", "Web"),
    ("SqlInjection", "Web"), ("CommandInjection", "Web"),
    ("DictionaryBruteForce", "BruteForce"),
    ("BenignTraffic", "Benign"),
]
BENIGN_N = 3


def norm(s):
    return re.sub(r"[^a-z0-9]", "", s.lower())


KEYS = sorted(((norm(c), c) for c, _ in CLASSES), key=lambda kv: -len(kv[0]))


def classify(name):
    """A key matches only where it starts at a name boundary: the start of a path component or right after a
    non-alphanumeric character inside it (so "DoS-UDP_Flood/DoS-UDP_Flood0" never reads as "...ddosudpflood")."""
    starts = []
    for comp in name.lower().split("/"):
        starts += [norm(comp[p:]) for p in range(len(comp)) if p == 0 or not comp[p - 1].isalnum()]
    for k, c in KEYS:                       # longest key first
        if any(s.startswith(k) for s in starts):
            return c
    return None


def main():
    zpath, out = sys.argv[1:3]
    os.makedirs(out, exist_ok=True)
    with zipfile.ZipFile(zpath) as z:
        infos = z.infolist()
    rows, by = [], {c: [] for c, _ in CLASSES}
    for i in infos:
        c = None if i.is_dir() else classify(i.filename)
        rows.append((i.filename, i.file_size, i.compress_size, i.compress_type, c or ("(dir)" if i.is_dir() else "-")))
        if c:
            by[c].append(i)
    with open(os.path.join(out, "listing.tsv"), "w") as f:
        f.write("name\tbytes\tcompressed\tmethod\tclass\n")
        for r in rows:
            f.write("%s\t%d\t%d\t%d\t%s\n" % r)
    sel, missing, methods = [], [], set()
    for c, cat in CLASSES:
        ents = sorted(by[c], key=lambda i: i.filename)
        if not ents:
            missing.append(c)
            continue
        for i in ents[:BENIGN_N if cat == "Benign" else 1]:
            sel.append({"class": c, "category": cat, "member": i.filename, "bytes": i.file_size,
                        "compressed": i.compress_size, "method": i.compress_type})
            methods.add(i.compress_type)
    unsupported = sorted(m for m in methods if m not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED))
    doc = {"entries": len(infos), "files": sum(1 for i in infos if not i.is_dir()),
           "matched": sum(len(v) for v in by.values()), "missing_classes": missing,
           "unsupported_methods": unsupported, "selection": sel}
    with open(os.path.join(out, "selection.json"), "w") as f:
        json.dump(doc, f, indent=1)
    print(json.dumps({k: v for k, v in doc.items() if k != "selection"}))
    print("selected %d corpora" % len(sel))
    sys.exit(3 if (missing or unsupported) else 0)


if __name__ == "__main__":
    main()
