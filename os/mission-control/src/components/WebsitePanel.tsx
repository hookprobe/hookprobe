/**
 * WebsitePanel — Administration → Website: what this machine shows the public, and bringing the next one (`/api/site`, ADR 0097).
 * Only on a device that answers `/api/site`.
 */
import { type Component, For, Show, createSignal } from 'solid-js';
import { askOwnerKey } from '../store/approve';
import { bringWebsite, siteSaid, siteSent, siteStep, setSiteSaid, setSiteStep, websiteView, type SiteStep } from '../store/website';
import { readPackage } from '../store/websiteFile';
import PlanStep from './PlanStep';

const STEPS: [SiteStep, string][] = [['upload', 'Upload'], ['check', 'The device checks every page'], ['done', 'Visitors see it']];
const field = { font: 'inherit', 'font-size': '16px', 'min-height': '44px', padding: '8px', background: 'var(--hp-surface)', color: 'var(--hp-text-primary)', border: '1px solid var(--hp-border)', 'border-radius': 'var(--hp-radius)' } as const;

const WebsitePanel: Component = () => {
  const [pack, setPack] = createSignal<{ bytes: Uint8Array; generation: bigint } | null>(null);
  const [wrong, setWrong] = createSignal('');
  const v = websiteView;
  const busy = () => siteStep() === 'upload' || siteStep() === 'check';

  const choose = async (f: File | undefined) => {
    setPack(null); setWrong(''); setSiteSaid(null); setSiteStep(null);
    if (!f) return;
    if (f.size > (v()?.most ?? 0)) { setWrong(`This file is larger than the ${Math.round((v()?.most ?? 0) / 1048576)} MB a website may have here.`); return; }
    const bytes = new Uint8Array(await f.arrayBuffer());
    const r = readPackage(bytes), now = v()?.shown?.generation;
    if ('why' in r) setWrong(r.why);
    else if (now !== undefined && r.generation <= BigInt(now)) setWrong(`This file has generation ${r.generation}, and generation ${now} is shown already. The next one needs a higher number.`);
    else setPack({ bytes, generation: r.generation });
  };
  const bring = async () => {
    const p = pack(); if (!p) return;
    const now = v()?.shown?.generation;
    const key = await askOwnerKey(`Show generation ${p.generation} to everybody?`, `${now === undefined ? 'No website is shown now.' : `It takes the place of generation ${now}.`} The device checks the signature and every page first. Visitors see it as soon as that is done, without a restart.`, 'Upload and show');
    if (key) await bringWebsite(p.bytes, p.generation, key);
  };

  return (
    <Show when={v()} fallback={<div class="pcard"><p class="l0-card-sub" style={{ margin: 0 }}>This device shows no public website.</p></div>}>
      <div class="pcard" aria-label="Website now">
        <p class="l0-label">What visitors see</p>
        <Show when={v()!.shown} fallback={<p class="l0-card-sub">No website yet.</p>}>{(s) => (<>
          <p class="pcard-kpi" style={{ 'font-size': '20px' }}>Generation {s().generation}</p>
          <For each={s().names}>{(n) => <span class="prow"><span>{n}</span></span>}</For>
        </>)}</Show>
        <Show when={v()!.shown && v()!.servers}>{(s) => <p class="l0-card-sub" style={{ margin: 0 }}>{s().running === 0 ? 'No visitor is answered now. The usual reason: the website has no certificate yet. The console of the machine says which one it is.' : `Room for ${s().places} visitors at a time. TLS servers running for them: ${s().running}.`}</p>}</Show>
      </div>
      <div class="pcard" aria-label="Next website">
        <p class="l0-label">Bring the next one</p>
        <Show when={v()!.available} fallback={<p class="gate-reason">This machine cannot take a website now: it has no data disk with room for one, or this version of HookProbe OS has no key to check one with.</p>}>
          <p class="l0-card-sub">Choose the signed file. The device shows it only if the signature is right, every page is as it was signed, and its number is higher than before.</p>
          <label class="l0-card-sub" style={{ display: 'flex', 'flex-direction': 'column', gap: '4px' }}>Signed website
            <input type="file" style={field} disabled={busy()} onChange={(e) => void choose(e.currentTarget.files?.[0])} /></label>
          <Show when={wrong()}><p class="plan-diff-warn" role="alert" style={{ margin: 0 }}>{wrong()}</p></Show>
          <Show when={siteStep()}>
            <ol class="plan-steps" aria-label="Website progress">
              <For each={STEPS}>{([s, label], i) => {
                const at = () => STEPS.findIndex(([x]) => x === siteStep());
                return <PlanStep cls={`plan-step${i() < at() || siteStep() === 'done' ? ' plan-step--done' : i() === at() ? ' plan-step--now' : ''}`}>{label}{s === 'upload' && siteStep() === 'upload' ? ` ${siteSent()}%` : ''}</PlanStep>;
              }}</For>
            </ol>
          </Show>
          <Show when={busy()}><p class="pcard-note">Keep this page open until the device has it all.</p></Show>
          <Show when={siteSaid()}>{(m) => <p class={m().ok ? 'go-state--up' : 'plan-diff-warn'} role="status" style={{ margin: 0 }}>{m().text}</p>}</Show>
          <div class="l0-card-foot">
            <button class="hp-btn hp-btn--primary" disabled={!pack() || busy() || siteStep() === 'done'} onClick={() => void bring()}>Upload and show</button>
          </div>
        </Show>
      </div>
    </Show>
  );
};

export default WebsitePanel;
