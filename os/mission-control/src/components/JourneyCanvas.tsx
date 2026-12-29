// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
/**
 * JourneyCanvas — the picture of one journey: boxes and labelled arrows (DESIGN.md, Diagrams).
 *
 * A whole line = somebody saw it: single, or double where it was checked too. A broken line = nobody did: dashed = concluded,
 * thin and dashed = only stated, dotted = not seen.
 * Every step also says it in words, so nothing depends on the line or on colour. When the timeline moves by one step a
 * point runs along that line: full where the traffic was seen, hollow where it is concluded, none where nobody saw it. The next
 * box lights up when the point arrives.
 * Boxes and steps are buttons in path order. Lists are keyed by id, so a live update changes the text of a box
 * and never draws the picture again.
 */
import { type Component, For, Show, createEffect, createMemo, createSignal, on, onCleanup, onMount } from 'solid-js';
import { EVIDENCE, KIND_TEXT, type ShownNode, type Step } from '../store/journey';
import { layout, type Dir } from '../store/journeyLayout';
import Icon from './Icon';

export type Pick = { type: 'node' | 'step'; id: string } | null;
/** `ms`: the most time the movement may take, so that it ends before the next step. */
export type Move = { id: string; dir: 1 | -1; ms: number } | null;

interface Props {
  nodes: ShownNode[];
  steps: Step[];
  dir: Dir;
  selected: Pick;
  /** Steps reached by the timeline. */
  reached: ReadonlySet<string>;
  /** Steps that pass the filters and the "before / after" choice. */
  lit: ReadonlySet<string>;
  onPick: (p: Pick) => void;
  folded: ReadonlySet<string>;
  onFold: (group: string) => void;
  /** The step the timeline has just moved along, and which way. */
  move: Move;
  /** How wide the picture may be, whenever that changes. */
  onRoom: (px: number) => void;
}

const ZOOM = [0.6, 0.75, 0.9, 1, 1.25, 1.5];
const STOP = { blocked: { icon: 'blocked', word: 'Blocked' }, dropped: { icon: 'close', word: 'Dropped' } } as const;

const JourneyCanvas: Component<Props> = (p) => {
  let view: HTMLDivElement | undefined;
  const [zoom, setZoom] = createSignal(1);
  const [room, setRoom] = createSignal(Infinity);
  const pic = createMemo(() => layout(p.nodes, p.steps, p.dir));
  const nodeById = createMemo(() => new Map(p.nodes.map((n) => [n.id, n])));
  const stepById = createMemo(() => new Map(p.steps.map((s) => [s.id, s])));
  const nodeIds = createMemo(() => p.nodes.map((n) => n.id));
  const stepIds = createMemo(() => p.steps.map((s) => s.id));
  const reaches = (id: string, not?: string) => id === p.nodes[0]?.id || p.steps.some((s) => s.id !== not && (s.to === id || s.from === id) && p.reached.has(s.id) && p.lit.has(s.id));
  /** The box the running point has not reached yet. */
  const [ahead, setAhead] = createSignal<string | null>(null);
  /** A box is lit once a lit step has reached it; the first box always is. */
  const nodeOn = (id: string) => ahead() !== id && reaches(id);

  const by = (n: number) => { const i = ZOOM.findIndex((z) => z >= zoom() - 0.001); setZoom(ZOOM[Math.max(0, Math.min(ZOOM.length - 1, (i < 0 ? 3 : i) + n))]); };
  /** The reader's choice, and only theirs: at less than 100% the words are smaller than the brand's smallest size. */
  const fit = () => { if (view) { setZoom(p.dir === 'column' ? 1 : Math.max(ZOOM[0], Math.min(1, view.clientWidth / pic().width))); view.scrollTo({ left: 0, top: 0 }); } };
  /** Playback and the timeline can choose something outside the visible part: bring it in, and move nothing that is in view. */
  const bringIn = () => {
    const id = p.selected?.id, b = id ? pic().wires[id]?.hit ?? pic().boxes[id] : undefined;
    if (!b || !view || p.dir === 'column') return;
    const l = b.x * zoom(), r = (b.x + b.w) * zoom();
    if (l < view.scrollLeft || r > view.scrollLeft + view.clientWidth) view.scrollTo({ left: Math.max(0, (l + r - view.clientWidth) / 2) });
  };

  onMount(() => {
    const measure = () => { setRoom(view!.clientWidth); p.onRoom(view!.clientWidth); };
    measure(); bringIn();
    const o = new ResizeObserver(measure); o.observe(view!); onCleanup(() => o.disconnect());
  });
  // Another picture starts at full size and from its beginning; a live update of the same path moves nothing.
  createEffect(on(() => `${p.dir} ${nodeIds().join(' ')}`, () => { setZoom(1); view?.scrollTo({ left: 0, top: 0 }); bringIn(); }, { defer: true }));
  createEffect(on(() => p.selected?.id, bringIn, { defer: true }));

  // The point that runs along a step. Position and opacity only, once, and never in the way of a click. The time is the brand's
  // token, which is 0 when the reader wants less motion: then the line lights up and nothing travels.
  let dot: HTMLSpanElement | undefined;
  let run: Animation | undefined;
  createEffect(on(() => p.move, (m) => {
    run?.cancel(); run = undefined; setAhead(null);
    const s = m && stepById().get(m.id), d = m && pic().wires[m.id]?.d;
    if (!m || !s || !d || !dot || s.evidence === 'unknown') return;
    const token = (name: string) => getComputedStyle(dot!).getPropertyValue(name).trim();
    const time = token('--hp-motion-duration-slower');
    const ms = Math.min(m.ms, parseFloat(time) * (time.endsWith('ms') ? 1 : 1000));
    if (!(ms > 0)) return;
    const n = (d.match(/-?[\d.]+/g) ?? []).map(Number);
    const pts = n.reduce<[number, number][]>((a, x, i) => { if (i % 2) a[a.length - 1][1] = x; else a.push([x, 0]); return a; }, []);
    if (m.dir < 0) pts.reverse();
    const far = pts.map((q, i) => (i ? Math.hypot(q[0] - pts[i - 1][0], q[1] - pts[i - 1][1]) : 0));
    const all = far.reduce((a, x) => a + x, 0) || 1;
    let sum = 0;
    dot.classList.toggle('jc-dot--hollow', s.evidence === 'inferred' || s.evidence === 'declared');
    const r = run = dot.animate(pts.map(([x, y], i) => ({ transform: `translate(${x}px, ${y}px)`, opacity: 1, offset: Math.min(1, (sum += far[i]) / all) })), { duration: ms, easing: token('--hp-motion-easing-standard') });
    if (m.dir > 0 && !reaches(s.to, s.id)) { setAhead(s.to); r.onfinish = () => { if (run === r) setAhead(null); }; }
  }, { defer: true }));
  onCleanup(() => run?.cancel());

  // Drag with a mouse to move the picture; a finger scrolls it as any other area.
  let from: { x: number; y: number; l: number; t: number } | null = null;
  const down = (e: PointerEvent) => {
    if (e.pointerType !== 'mouse' || e.button !== 0 || !view || (e.target as Element).closest('button')) return;
    from = { x: e.clientX, y: e.clientY, l: view.scrollLeft, t: view.scrollTop };
    view.setPointerCapture(e.pointerId);
  };
  const move = (e: PointerEvent) => { if (from && view) { view.scrollLeft = from.l - (e.clientX - from.x); view.scrollTop = from.t - (e.clientY - from.y); } };

  const px = (b: { x: number; y: number; w: number; h: number } | undefined) => (b ? { left: `${b.x}px`, top: `${b.y}px`, width: `${b.w}px`, height: `${b.h}px` } : { display: 'none' });

  return (
    <div class="jc">
      <div class="jc-view" ref={view} tabindex="0" role="group" aria-label="Path of the traffic, in order" onPointerDown={down} onPointerMove={move} onPointerUp={() => { from = null; }} onPointerCancel={() => { from = null; }}>
        <div style={{ width: `${pic().width * zoom()}px`, height: `${pic().height * zoom()}px` }}>
          <div class={`jc-pic jc-pic--${p.dir}`} style={{ width: `${pic().width}px`, height: `${pic().height}px`, transform: `scale(${zoom()})` }}>
            <svg width={pic().width} height={pic().height} aria-hidden="true">
              <For each={stepIds()}>{(id) => {
                const s = () => stepById().get(id);
                return (
                  <g class={`jw jw--${s()?.evidence}`} classList={{ 'jw--off': !p.reached.has(id) || !p.lit.has(id), 'jw--on': p.selected?.id === id, 'jw--alt': s()?.alt }}>
                    <path class="jw-line" d={pic().wires[id]?.d ?? ''} />
                    <Show when={s()?.evidence === 'verified'}><path class="jw-core" d={pic().wires[id]?.d ?? ''} /></Show>
                    <path class="jw-tip" d={pic().wires[id]?.tip ?? ''} />
                  </g>
                );
              }}</For>
            </svg>
            <For each={nodeIds()}>{(id) => {
              const n = () => nodeById().get(id);
              const stop = () => (n()?.stop ? STOP[n()!.stop!] : null);
              return (
                <div class="jn-place" style={px(pic().boxes[id])}>
                  <button class={`jn jn--${n()?.kind}${n()?.stop ? ` jn--${n()!.stop}` : ''}`} classList={{ 'jn--off': !nodeOn(id), 'jn--alt': !!n()?.lane }} data-node={id}
                    aria-pressed={p.selected?.id === id} title={n()?.title} onClick={() => p.onPick({ type: 'node', id })}>
                    <span class="jn-kind">{n() ? KIND_TEXT[n()!.kind] : ''}</span>
                    <span class="jn-title">{n()?.title}</span>
                    <Show when={n()?.severity}><span class="sr-only">Severity {n()!.severity}.</span></Show>
                    <Show when={stop()} fallback={<Show when={n()?.inside !== undefined || n()?.sub}><span class="jn-sub">{n()?.inside !== undefined ? `${n()!.inside} step${n()!.inside === 1 ? '' : 's'} inside${n()!.weakInside ? `, ${n()!.weakInside} not seen directly` : ''}` : n()?.sub}</span></Show>}>
                      <span class="jn-stop"><Icon name={stop()!.icon} inline /> {stop()!.word}</span>
                    </Show>
                  </button>
                  <Show when={n()?.severity}><span class={`sev sev--${n()!.severity} jn-sev`} aria-hidden="true">{n()!.severity!.toUpperCase()}</span></Show>
                </div>
              );
            }}</For>
            <For each={stepIds()}>{(id) => {
              const s = () => stepById().get(id);
              const e = () => EVIDENCE[s()?.evidence ?? 'unknown'];
              return (
                <button class="js" classList={{ 'js--off': !p.reached.has(id) || !p.lit.has(id), 'js--back': s()?.back, 'js--turn': s()?.alt }} style={px(pic().wires[id]?.hit)} data-step={id}
                  aria-pressed={p.selected?.id === id} aria-label={`${nodeById().get(s()?.from ?? '')?.title} ${s()?.verb} ${nodeById().get(s()?.to ?? '')?.title}. ${e().word}.`}
                  onClick={() => p.onPick({ type: 'step', id })}>
                  <span class="js-label"><span class="js-verb">{s()?.verb}</span><span class="js-class"><Icon name={e().icon} inline /> {e().word}</span></span>
                </button>
              );
            }}</For>
            <span class="jc-dot" ref={dot} aria-hidden="true" />
          </div>
        </div>
      </div>
      <div class="jc-foot">
        <Show when={p.nodes.some((n) => n.group)}>
          <button class="hp-btn" aria-expanded={!p.folded.has('gateway')} onClick={() => p.onFold('gateway')}>
            {p.folded.has('gateway') ? 'Show the steps inside this gateway' : 'Fold the steps inside this gateway'}
          </button>
        </Show>
        <Show when={p.dir === 'row' && pic().width * zoom() > room() + 1}><span class="pcard-note jc-more">{p.nodes.some((n) => n.group && !p.folded.has(n.group)) ? 'The path goes on to the side: drag it, or fold the steps.' : 'The path goes on to the side: drag it.'}</span></Show>
        <div class="jc-tools" role="group" aria-label="Picture">
          <button class="hp-btn" onClick={() => by(-1)} disabled={zoom() <= ZOOM[0]} aria-label="Zoom out">−</button>
          <button class="hp-btn" onClick={() => by(1)} disabled={zoom() >= ZOOM[ZOOM.length - 1]} aria-label="Zoom in">+</button>
          <button class="hp-btn" onClick={fit} title="Show the whole path, with smaller words if it is long">Fit</button>
          <span class="pcard-note" role="status">{Math.round(zoom() * 100)}%</span>
        </div>
      </div>
    </div>
  );
};

export default JourneyCanvas;
