/**
 * ProposalPanel — Neuro M8 (doc 57): the incident's proposed action, computed on this page by the device's
 * deterministic rule table from the device's own detections. Nothing happens until the owner approves; the
 * device then applies a time-limited ADR 0053 action that ends by itself. No model is involved.
 */
import { type Component, For, Show, createSignal, createEffect } from 'solid-js';
import LiveState from './LiveState';
import { proposals, proposalStatus, refreshProposals, activeFor, approveProposal, approvedIds } from '../store/proposalLive';
import { ttlChoices, type Proposal } from '../store/proposal.ts';
import Answer from './Answer';

const WHY: Record<string, string> = {
  'scan.confirmed.ip': 'This address probed many ports without ever completing a connection: the device\'s own confirmed-scan rule. It is a source address, not a known device, and a scan\'s source can be forged, so the hold is short and ends by itself.',
  'scan.confirmed': 'This device on your network probed many ports without completing a connection, which is typical of an infected device. Isolating it keeps DHCP and DNS working and ends by itself.',
};
const ACTION: Record<string, string> = { hold_ip: 'Hold internet traffic of', isolate_device: 'Isolate the device' };
const mins = (s: number) => (s >= 3600 && s % 3600 === 0 ? `${s / 3600} h` : `${Math.round(s / 60)} min`);

const ProposalPanel: Component<{ ip: string; incidentId: string }> = (props) => {
  const [ttl, setTtl] = createSignal<number | null>(null);
  const [msg, setMsg] = createSignal<string | null>(null);
  createEffect(() => { void props.incidentId; setMsg(null); setTtl(null); void refreshProposals(); });
  const prop = (): Proposal | undefined => proposals().get(props.ip);

  return (
    <section class="hp-terminal inv-plan" data-proposal={prop()?.prop_id ?? ''}>
      <div class="hp-terminal-bar">
        <span class="l0-label">Proposed plan</span>
      </div>
      <div class="hp-terminal-body inv-plan-body">
        <Show when={prop()} fallback={
          <LiveState
            kind="empty"
            label="No automated plan proposed yet"
            reason={proposalStatus() === 'error'
              ? 'The device\'s detections could not be read, so no plan was computed.'
              : 'The device\'s rule table proposes an action only for a confirmed attack (today: a confirmed port scan). This incident\'s evidence does not meet it, so it stays observed. The BYO-LLM planner is a separate, opt-in leg and has not run.'}
          />
        }>
          {(p) => {
            const active = () => activeFor(p());
            const chosen = () => ttl() ?? p().ttl_s;
            const expired = () => Math.floor(Date.now() / 1000) > p().expires_at;
            return (
              <div class="proposal">
                <p class="inv-plan-summary proposal-what">
                  <strong>{ACTION[p().action]} {p().target.replace(/^(ip|device):/, '').split('@')[0]}</strong> for {mins(p().ttl_s)}, then it ends by itself.
                </p>
                <p class="inv-plan-summary">{WHY[p().reason_code] ?? p().reason_code}</p>
                <ul class="inv-plan-steps">
                  <li class="inv-plan-step">Confidence: {p().confidence}</li>
                  <li class="inv-plan-step">Rule: {p().reason_code} (rules {p().rules_ver})</li>
                  <li class="inv-plan-step">Evidence: {p().evidence.length} detection{p().evidence.length === 1 ? '' : 's'}</li>
                  <li class="inv-plan-step" title={p().prop_id}>Proposal {p().prop_id.slice(0, 12)}</li>
                </ul>
                <Show when={active()} fallback={
                  <Show when={!approvedIds().has(p().prop_id)} fallback={<p class="inv-plan-summary" role="note">Approved from this page; its action has ended. A new confirmed detection gives a new proposal.</p>}>
                  <Show when={!expired()} fallback={<p class="inv-plan-summary" role="note">This proposal expired 30 min after its evidence. A new confirmed detection gives a new one.</p>}>
                    <div class="proposal-approve" role="group" aria-label="How long">
                      <For each={ttlChoices(p())}>{(t) => (
                        <label class="inv-plan-step"><input type="radio" name={`ttl-${p().prop_id}`} value={t} checked={chosen() === t} onChange={() => setTtl(t)} /> {mins(t)}</label>
                      )}</For>
                      <button class="inv-status proposal-approve-btn" onClick={async () => setMsg(await approveProposal(p(), chosen()))}>
                        Approve
                      </button>
                    </div>
                  </Show>
                  </Show>
                }>
                  {(a) => <p class="inv-plan-summary proposal-active" role="status">Active: {a().kind.replace('_', ' ')} {a().target}, ends in {Math.max(1, Math.round(a().expires_in_s / 60))} min.</p>}
                </Show>
                <Answer text={msg()} class="inv-id" />
                <p class="inv-id">Computed here from the device's detections by its fixed rule table. Nothing changes until you approve; a model never proposes or ranks an action.</p>
              </div>
            );
          }}
        </Show>
      </div>
    </section>
  );
};

export default ProposalPanel;
