# SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
# Sourced by make-cm5-heqk-disk.sh. `sign_staged SUBCOMMAND FILE` gives the staged FILE its .SIG, in one of three ways:
#   POLICY_KEY   the private key is on this host: sign here
#   POLICY_PUB   only the public key is: take the .SIG that was made elsewhere from $POLICY_SIGS, and check it against the key,
#                the generation and the file exactly as it is staged. One that is missing is listed, with the file to sign
#   neither      no signature (the image carries no policy key)
# `sign_staged_done` says what is still to be signed, and returns 3 then.
# Needs: TOOL (policy-sign.py), STAGE, POLICY_GEN.
TO_SIGN=""
sign_staged() {
  local sub="$1" f="$2" sig; sig="${f%.*}.SIG"
  if [ -n "$POLICY_KEY" ]; then
    python3 -I "$TOOL" "$sub" "$POLICY_KEY" "$STAGE/$f" "$POLICY_GEN" "$STAGE/$sig" >/dev/null || { echo "FATAL: signing $f failed"; exit 1; }
  elif [ -n "$POLICY_PUB" ]; then
    if [ -f "$POLICY_SIGS/$sig" ]; then
      python3 -I "$TOOL" check "$sub" "$POLICY_PUB" "$STAGE/$f" "$POLICY_GEN" "$POLICY_SIGS/$sig" || { echo "FATAL: $POLICY_SIGS/$sig does not fit $f. Delete it to get the file that has to be signed"; exit 1; }
      cp "$POLICY_SIGS/$sig" "$STAGE/$sig"
    else
      cp "$STAGE/$f" "$POLICY_SIGS/$f"
      TO_SIGN="$TO_SIGN  policy-sign.py $sub KEYFILE $f $POLICY_GEN $sig
"
    fi
  fi
}
sign_staged_done() {
  [ -z "$TO_SIGN" ] && return 0
  echo "NOT FINISHED: no disk was written. Sign these files in $POLICY_SIGS where the private key is, bring the .SIG files back here, and run this again with the same arguments:"
  printf '%s' "$TO_SIGN"
  return 3
}
