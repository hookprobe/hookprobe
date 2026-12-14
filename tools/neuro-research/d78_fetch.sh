#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Doc 78: fetch the six pinned GGUF files (revision-pinned URLs, SHA-256 verified; refuses on mismatch).
# Run only with the operator's approval of the download. Usage: bash d78_fetch.sh
set -uo pipefail
G=$HOME/.cache/hookprobe-neuro/models/g1; mkdir -p "$G"
while read -r repo rev fn sz sum; do
  [ -z "$repo" ] && continue
  if [ ! -s "$G/$fn" ] || [ "$(shasum -a 256 "$G/$fn" | cut -c1-64)" != "$sum" ]; then
    curl -fL --retry 5 --retry-delay 5 -C - -o "$G/$fn.part" "https://huggingface.co/$repo/resolve/$rev/$fn" || { echo "STOP: download $fn"; exit 3; }
    mv "$G/$fn.part" "$G/$fn"
  fi
  [ "$(shasum -a 256 "$G/$fn" | cut -c1-64)" = "$sum" ] || { echo "STOP: sha mismatch $fn"; rm -f "$G/$fn"; exit 3; }
  echo "ok $fn $sz"
done <<'L'
Qwen/Qwen3-0.6B-GGUF 23749fefcc72300e3a2ad315e1317431b06b590a Qwen3-0.6B-Q8_0.gguf 639446688 9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031
Qwen/Qwen3-4B-GGUF bc640142c66e1fdd12af0bd68f40445458f3869b Qwen3-4B-Q4_K_M.gguf 2497280256 7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5
Qwen/Qwen3-8B-GGUF 7c41481f57cb95916b40956ab2f0b139b296d974 Qwen3-8B-Q4_K_M.gguf 5027783488 d98cdcbd03e17ce47681435b5150e34c1417f50b5c0019dd560e4882c5745785
ibm-granite/granite-3.3-2b-instruct-GGUF 7cdf86ccd1f1bb3491c9b7017b033f2e51367397 granite-3.3-2b-instruct-Q4_K_M.gguf 1545303328 ac71e9e32c0bea919b409c5918f69ca74339854b0319c5065e4e9fb6d95c4852
ibm-granite/granite-3.3-8b-instruct-GGUF e40e9dd739c7be00fa965c16ce167088190ce114 granite-3.3-8b-instruct-Q4_K_M.gguf 4942873344 77bcee066a76dcdd10d0d123c87e32c8ec2c74e31b6ffd87ebee49c9ac215dca
ggml-org/SmolLM3-3B-GGUF 4965cb60b150737b68a0408c36aeefb65078f894 SmolLM3-Q4_K_M.gguf 1915305312 8334b850b7bd46238c16b0c550df2138f0889bf433809008cc17a8b05761863e
L
echo "FETCH DONE"
