# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
FROM kalilinux/kali-rolling@sha256:571bb05a73488fab96f19728a1d3e9e53a9e64288efcc4bd19bd0a30bdf94373
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends nmap hydra nikto sqlmap curl openssh-server >/dev/null && rm -rf /var/lib/apt/lists/*
