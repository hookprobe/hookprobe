/**
 * TimelineApp — Timeline & Export (`/observe/events`), the Layer 0 pillar "It's my data"
 * (wireframe "Timeline & Export"; ObserveApp's story mode). Everything that happened, in plain
 * words, grouped by day; every row opens its evidence. Export is real: CSV / JSON files built from
 * exactly the rows shown, or a printable report. STIX 2.1 is the format for handing incidents and
 * detections to somebody else (store/stix.ts, docs/design/stix-export.md): it holds the records that
 * the rows shown stand for, with addresses only. The raw telemetry table is Pro Observe (`/observe/live`).
 */
import { type Component, For, Show, createMemo, createSignal, onMount } from 'solid-js';
import { deviceStats, substrate } from '../store/mock';
import { startStory, storyEvents, storySource, dayKey, dayLabel, hhmm, isUnsynced, type StoryCat, type StoryEvent } from '../store/story';
import { csvFile } from '../store/csv';
import { stixBundle } from '../store/stix';
import { mitreName } from '../store/api';
import { incidents } from '../store/investigateLive';
import { detections } from '../store/detectLive';
import AppShell from './AppShell';
import PageHeader from './PageHeader';

type Format = 'CSV' | 'JSON' | 'STIX 2.1' | 'Print / PDF';
const FORMATS: Format[] = ['CSV', 'JSON', 'STIX 2.1', 'Print / PDF'];
const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;
type Period = 'today' | '7d' | 'all';

function download(name: string, mime: string, body: string): void {
  const url = URL.createObjectURL(new Blob([body], { type: mime }));
  const a = document.createElement('a');
  a.href = url; a.download = name;
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const TimelineApp: Component = () => {
  const [filter, setFilter] = createSignal<StoryCat | 'All'>('All');
  const [format, setFormat] = createSignal<Format>('CSV');
  const [period, setPeriod] = createSignal<Period>('all');
  const [done, setDone] = createSignal('');
  const [find, setFind] = createSignal('');
  let findInput: HTMLInputElement | undefined;
  onMount(() => startStory());
  const search = (text: string) => { setFind(text); setDone(''); };

  const cats = createMemo(() => {
    const present = new Set(storyEvents().map((e) => e.cat));
    return (['Security', 'Devices', 'Shield', 'Network'] as StoryCat[]).filter((c) => present.has(c));
  });

  const inPeriod = (e: StoryEvent) => {
    if (period() === 'all' || isUnsynced(e.ts)) return true;
    const since = dayKey(Date.now() / 1000) - (period() === '7d' ? 6 * 86400 : 0);
    return e.ts >= since;
  };
  const matches = (e: StoryEvent) => {
    const q = find().trim().toLowerCase();
    return e.title.toLowerCase().includes(q) || e.sub.toLowerCase().includes(q);
  };
  const shown = createMemo(() => storyEvents().filter((e) => (filter() === 'All' || e.cat === filter()) && inPeriod(e) && matches(e)));
  const days = createMemo(() => {
    const m = new Map<number, StoryEvent[]>();
    for (const e of shown()) m.set(dayKey(e.ts), [...(m.get(dayKey(e.ts)) ?? []), e]);
    return [...m.entries()];
  });

  const retention = () => {
    const d = deviceStats();
    if (!d) return substrate() ? 'Checking what this device keeps…' : 'Raw packets are kept 7 days. Older items export as summaries.';
    return `This device keeps its newest ${d.detectionsCap} detections${d.sealedCap > 0 ? `, the newest ${d.sealedCap} sealed across restarts` : ', in memory until restart'}. Send them to your own system to keep more.`;
  };

  /** What the rows shown stand for, as the device holds it: an incident, and every held detection of a line's rule and source
   *  or of an incident's source. The timeline shows one line for a rule and a source; the file holds each record. */
  const security = createMemo(() => {
    const ids = new Set(shown().map((e) => e.id));
    const chosen = incidents().filter((i) => ids.has(`inc-${i.id}`));
    const lines = detections().filter((d) => ids.has(`det-${d.id}`));
    const held = detections().filter((d) => chosen.some((i) => i.device_ip === d.src_ip) || lines.some((l) => l.rule_id === d.rule_id && l.src_ip === d.src_ip));
    return { incidents: chosen, detections: held, lines: chosen.length + lines.length };
  });
  const stix = () => format() === 'STIX 2.1';
  const ready = () => (stix() ? storySource() === 'live' && security().lines > 0 : shown().length > 0);

  const exportStix = (stamp: string) => {
    const { bundle, counts } = stixBundle({
      incidents: security().incidents, detections: security().detections, now: Date.now() / 1000, unsynced: isUnsynced,
      random: (n) => crypto.getRandomValues(new Uint8Array(n)), techniqueName: mitreName,
    });
    const out = [counts.noTime ? `${counts.noTime} from before the device's clock was set` : '', counts.noAddress ? `${counts.noAddress} without an address` : ''].filter(Boolean).join(', ');
    if (counts.incidents + counts.detections === 0) { setDone(`Nothing to write as STIX 2.1: ${out}.`); return; }
    download(`hookprobe-timeline-${stamp}-stix.json`, 'application/stix+json;version=2.1', JSON.stringify(bundle, null, 2));
    setDone(`Downloaded ${plural(counts.incidents, 'incident')} and ${plural(counts.detections, 'detection')} as STIX 2.1.${out ? ` Not in the file: ${out}.` : ''}`);
  };

  const doExport = () => {
    const rows = shown();
    const stamp = new Date().toISOString().slice(0, 10);
    if (stix()) { exportStix(stamp); return; }
    const when = (e: StoryEvent) => (isUnsynced(e.ts) ? `since-boot ${hhmm(e.ts)}` : new Date(e.ts * 1000).toISOString());
    if (format() === 'CSV') {
      download(`hookprobe-timeline-${stamp}.csv`, 'text/csv',
        csvFile(['time', 'category', 'title', 'detail', 'evidence'], rows.map((e) => [when(e), e.cat, e.title, e.sub, location.origin + e.href])));
    } else if (format() === 'JSON') {
      download(`hookprobe-timeline-${stamp}.json`, 'application/json', JSON.stringify({
        exported_at: new Date().toISOString(), source: storySource() === 'sample' ? 'sample' : 'device',
        events: rows.map((e) => ({ time: when(e), ts: e.ts, category: e.cat, title: e.title, detail: e.sub, evidence: e.href })),
      }, null, 2));
    } else {
      window.print();
    }
    setDone(format() === 'Print / PDF' ? 'Opened the print dialog. Choose "Save as PDF" to keep a file.' : `Downloaded ${rows.length} event${rows.length === 1 ? '' : 's'} as ${format()}.`);
  };

  return (
    <AppShell path="/observe/events">
      <main class="l0-main l0-main--wide" aria-label="Timeline and export">
        <PageHeader title="Timeline" status="Everything that happened on your network, in plain words. It's your data." />
        <div class="tl">
          <section style={{ display: 'flex', 'flex-direction': 'column', gap: '20px', 'min-width': 0 }}>
            <div class="l0-chips" role="group" aria-label="Show">
              <For each={['All', ...cats()] as (StoryCat | 'All')[]}>{(c) => (
                <button class={`l0-chip${filter() === c ? ' is-on' : ''}`} aria-pressed={filter() === c} onClick={() => setFilter(c)}>{c}</button>
              )}</For>
            </div>
            <div>
              <label class="l0-label" for="timeline-find">Find an event</label>
              <div class="shield-add-row">
                <input
                  id="timeline-find"
                  ref={findInput}
                  class="shield-add-input"
                  type="search"
                  value={find()}
                  onInput={(e) => search(e.currentTarget.value)}
                  autocomplete="off"
                  spellcheck={false}
                />
                <button class="hp-btn" disabled={find() === ''} onClick={() => { search(''); findInput?.focus(); }}>Clear</button>
              </div>
            </div>
            <Show when={days().length > 0} fallback={
              <p class="l0-muted">{storySource() === 'loading' ? 'Loading…' : find().trim() && storyEvents().length > 0 ? 'No event matches.' : 'Nothing to show yet. Events appear here as they happen.'}</p>
            }>
              <For each={days()}>{([key, items]) => (
                <div class="tl-day">
                  <p class="l0-label">{dayLabel(key)}</p>
                  <For each={items}>{(e) => (
                    <a class="tl-item" href={e.href}>
                      <span class="tl-item-t">{hhmm(e.ts)}</span>
                      <span class="tl-item-cat">{e.cat}</span>
                      <span style={{ display: 'flex', 'flex-direction': 'column', gap: '2px', 'min-width': 0 }}>
                        <span class="l0-ev-title">{e.title}</span>
                        <span class="l0-ev-sub">{e.sub}</span>
                      </span>
                    </a>
                  )}</For>
                </div>
              )}</For>
            </Show>
          </section>

          <aside class="tl-side" aria-label="Export">
            <div class="l0-card">
              <h2 style={{ margin: 0, 'font-size': '16px' }}>Export</h2>
              <p class="l0-label">Format</p>
              <div class="l0-chips" role="group" aria-label="Format">
                <For each={FORMATS}>{(f) => (
                  <button class={`l0-chip${format() === f ? ' is-on' : ''}`} aria-pressed={format() === f} onClick={() => { setFormat(f); setDone(''); }}>{f}</button>
                )}</For>
              </div>
              <Show when={stix()}>
                <p class="l0-card-sub" data-stix-note>{storySource() === 'sample'
                  ? 'Sample data is not written as STIX.'
                  : 'For handing incidents and detections to somebody else. It holds their addresses and no device names. Other events are not in it.'}</p>
              </Show>
              <p class="l0-label">Period</p>
              <div class="l0-chips" role="group" aria-label="Period">
                <For each={[['today', 'Today'], ['7d', 'Last 7 days'], ['all', 'Everything kept']] as [Period, string][]}>{([p, label]) => (
                  <button class={`l0-chip${period() === p ? ' is-on' : ''}`} aria-pressed={period() === p} onClick={() => { setPeriod(p); setDone(''); }}>{label}</button>
                )}</For>
              </div>
              <button class="hp-btn hp-btn--primary" onClick={doExport} disabled={!ready()}>
                Export {stix() ? plural(security().lines, 'security event') : plural(shown().length, 'event')} · {format()}
              </button>
              <p class="l0-card-sub" role="status" aria-live="polite">{done()}</p>
              <p class="l0-card-sub">{retention()}</p>
            </div>
            <div class="l0-card">
              <h2 style={{ margin: 0, 'font-size': '16px' }}>Send it somewhere</h2>
              <p class="l0-card-sub">Get alerts on your phone or in your own system through a webhook (ntfy, Gotify or JSON).</p>
              <div class="l0-card-foot"><a class="hp-btn" href="/automate/playbooks">Set up alerts</a></div>
            </div>
          </aside>
        </div>
      </main>
    </AppShell>
  );
};

export default TimelineApp;
