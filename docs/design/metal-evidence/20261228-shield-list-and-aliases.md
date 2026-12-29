# Shield with a full test list on the CM5, aliases included (2026-12-28)

**Result: every check passed in all four states: Shield on, client paused, profile off, on again.** Two times 8 made-up
alias answers and 4 ordinary names per state. No restart was needed to load a list, and none happened.

| | |
|---|---|
| Unit | bench CM5, factory-claimed, owner key enrolled |
| Image | bench image on main `568b0c037` with the alias fix that merged as #3182 (`dfff8fd25`, the same change) |
| Lists | the pair checked with Neuro: BLOCK sha256 `af9a655c...1980397`, 8,317 names; ALLOW sha256 `2fc62cc5...62c8f42`, 2 names |
| How loaded | signed, over the network (ADR 0056); each read back with its new generation |
| Client | a Raspberry Pi 4 on the unit's own Wi-Fi |
| Made-up answers | a name server on the unit's WAN side, so each answer crosses Shield's reply check |

## What was asked, and what came back

| | on | paused | profile off | on again |
|---|---|---|---|---|
| An ordinary site; a name on the allow list | opens | opens | opens | opens |
| An ad name | refused | opens | opens | refused |
| A malware test name | refused | refused | refused | refused |
| An alias to an ad name: one step, two steps, six steps, to a name below it | refused | opens | opens | refused |
| An alias to malware: one step, six steps | refused | refused | refused | refused |
| An allowed name in front, alias to an ad name | opens | opens | opens | opens |
| An allowed name in front, alias to malware | refused | refused | refused | refused |
| No alias; alias to an allowed name; a name Shield never touches | opens | opens | opens | opens |

`tools/shield-lists/check_box.py` and `tools/shield-lists/alias_test.py` (questions of type A, AAAA and HTTPS) gave the
verdicts, together with eight cases of our own. The unit's own counters after the window: 238 questions, 70 refused, 58 of
them for an alias.

## Two faults of the test, for whoever repeats it

The first run could not reach the made-up name server, and the script left the alias cases out. Neither fault was
Shield's:

1. **The client asked over its cable.** Its route to the name server did not lead through the unit. The questions now
   leave on the Wi-Fi interface by name.
2. **The name server listened on the wrong address.** A firewall redirect sends a packet to the *first* address of the
   interface it arrives on, not to the one it was sent to.

Then signed empty lists were loaded, so that the "before" check was a real one, and the whole window ran again. The table
is that second run. Afterwards the unit got signed empty lists once more.

## Not shown

- Real advertising in a real browser.
- Questions over IPv6, over TCP and over HTTPS: not asked in this window.
- The exception that repairs a wrongly blocked alias. It passed in QEMU only.
