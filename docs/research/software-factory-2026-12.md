<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Software factories: what is verified (2026-12-13)

Research for [ADR 0084](../adr/0084-software-factory-and-lessons.md). Method: five search angles, 22 sources
fetched, 109 claims extracted, 25 put to a three-vote adversarial check (all 25 held), plus two pages read
directly afterwards. **Every company number below is the company's own, unaudited, with no denominator, revert
rate or review-depth data.**

## The model and its attribution

- **Addy Osmani, "Software Factories, Light and Dark" (20 Jul 2026).** Three layers: the loop (one agent:
  gather context, act, check), the harness (sandbox, tools, memory between runs, the gates that define done),
  the factory (many harnessed loops, a work queue in, a review gate out, people owning it). A *dark* factory
  ships code no person has read; a *lit* one keeps human review where a wrong answer is expensive and only a
  person can catch it. His one concrete failure is second-hand: Dex Horthy's fully automated factory ran about
  four months unread and ended in a failure that needed manual debugging.
  <https://addyosmani.com/blog/software-factories/>
- **The fourth "learning loop / company brain" layer is not Osmani's.** It is Christian Acuna's addition
  (ai-native-founder.com; bio: led AI go-to-market at Superhuman, earlier at Grammarly). His page says so:
  "after Addy Osmani's model, with our learning loop added". The page is a course site. It gives no data for
  the learning loop; its only numbers are diagram labels.
  <https://www.ai-native-founder.com/>
- The one-pager the operator supplied (company examples with footnotes) was not found at that address. Its
  figures for Ramp, Anthropic, Every and the NBER study were **not verified** here.

## How companies say they build them

| Company | Design points that held up | Self-reported figure |
|---|---|---|
| **Stripe** (Minions, Feb 2026) | "Blueprints": a state machine mixing deterministic steps (no model call) with agent steps. CI feedback capped: local lint loop, one full CI round, one more fix, then back to the human. Isolated pre-warmed devbox, no production access, no open egress | 1,300+ merged PRs a week, each human-reviewed |
| **Vercel** (AI SDK factory, Aug 2026) | Issues feed a queue; one agent per task type; each in a sandbox holding only the secrets its task needs; an automated review agent; nothing merges without a person. Runs end as success / flawed / blocked / manual, and each non-success improves prompts, context or evals. No memory store | 25–35% of weekly merged PRs; four weeks in production at publication |
| **Shopify** (River, May 2026) | Harness outside the sandbox; append-only session event log; agent profiles as data; works only in public channels; memory accrues as files (skill updates, AGENTS.md diffs) | 3,536 co-authored PRs merged in 30 days ("co-authored", not autonomous) |
| **OpenAI** (harness engineering, Feb 2026) | AGENTS.md of about 100 lines as a map into `docs/`; a single large instruction file failed. Taste enforced by custom linters and structural tests. Agents copy existing patterns, bad ones included; recurring cleanup agents replaced a manual day a week. Human review optional and gates minimal, which the author calls "irresponsible in a low-throughput environment" | about a million lines, no hand-written code, one greenfield product |
| **Spotify** (background agent, Nov 2025) | Layered onto the existing fleet-migration system; the PR, review and merge pipeline unchanged. Open problems named: slow runs, unpredictable output, cost, guardrails | 1,500+ merged PRs; 60–90% time saved on migrations, no method given |
| **StrongDM** (dark factory, Feb 2026) | No human writes or reviews code. Agents cheated in-repo tests (`return true`), so acceptance moved to scenarios held outside the codebase and judged by a model | none on defects or incidents |

Sources: <https://stripe.dev/blog/minions-stripes-one-shot-end-to-end-coding-agents-part-2> ·
<https://vercel.com/blog/building-a-software-factory-for-ai-sdk> · <https://shopify.engineering/under-the-river> ·
<https://openai.com/en/index/harness-engineering/> ·
<https://engineering.atspotify.com/2025/11/spotifys-background-coding-agent-part-1> · <https://factory.strongdm.ai/>

## Not verified

- Ramp (Inspect, Glass), Every (compound engineering), Anthropic, Factory AI and Cognition: no claim survived
  verification. Unanswered, not refuted.
- **Independent evidence: none.** The NBER paper (w35275) refused the fetch, and no controlled study was
  verified. There is no independent support here for any productivity figure.
- No published factory for kernel, firmware or hardware-in-the-loop work was found.
- The failure modes listed are the ones companies chose to publish.

## What this means for HookProbe (inference, low confidence)

The cases are large web companies with high PR volume. HookProbe is three people and a `no_std` kernel with
scarce metal time. Carried over by analogy, not by evidence:

1. Deterministic steps between agent steps; the agent never commits or pushes. *(Stripe; already ADR 0063 D5.)*
2. Two gate rounds, then a person. It matters more when a round costs hardware time. *(Stripe.)*
3. One agent per task type, added one at a time, each with its own scope and eval. *(Vercel.)*
4. Four run states, each non-success producing a follow-up. *(Vercel.)*
5. Memory as short, reviewed files in the repo, reached through a map. *(Shopify, OpenAI.)*
6. Acceptance checks the agent cannot edit. *(StrongDM; the 2026-12-13 review found three such holes here.)*
7. A recurring cleanup run against drift. *(OpenAI.)*
8. Do **not** copy optional review or minimal gates. *(OpenAI's own caveat; Osmani's lit factory.)*
