/**
 * wifiCalibrationText — the pure half of the calibration view (no imports, unit-tested under node): the types of
 * `GET /api/wifi/calibration` as heqk's hal::ari::CalLog::write_json emits them, and their plain-words rendering.
 */
export interface CalOutcome { result: 'committed' | 'rolled_back' | 'escalated' | 'yielded'; recover_s?: number; why?: string }
export interface CalRecord {
  at: number;
  trigger: 'observe' | 'opportunistic' | 'scheduled' | 'regulatory' | 'operator';
  from: number;
  quality: 'measured' | 'modelled';
  candidates: number;
  active_clients: number;
  current: { lo: number; hi: number };
  best: { chanspec: number; lo: number; hi: number };
  decision: 'keep' | 'change' | 'halt';
  reason?: string;
  to?: number;
  method?: 'csa' | 'restart';
  forced?: boolean;
  outcome: CalOutcome | null;
}
export interface CalMonth { month: string; evaluations: number; changes: number; committed: number; rolled_back: number }
export interface CalView {
  enabled: boolean;
  reason?: string;
  window?: { period_days: number; dow: number; start_min: number; window_min: number; tz_offset_s: number };
  csa?: 'none' | 'same_block' | 'cross_block';
  busy?: boolean;
  calibration?: { seq: number; records: CalRecord[]; months: CalMonth[] };
}

/** A d11ac chanspec as people read it: "ch 36 · 80 MHz · 5 GHz". The primary comes from the centre and sideband. */
export function chanspecLabel(cs: number): string {
  if (!cs) return '—';
  const five = (cs & 0xc000) === 0xc000;
  const centre = cs & 0xff;
  const sb = (cs >> 8) & 0x7;
  let mhz = 20;
  let primary = centre;
  switch (cs & 0x3800) {
    case 0x1800: mhz = 40; primary = sb & 1 ? centre + 2 : centre - 2; break;
    case 0x2000: mhz = 80; primary = centre - 6 + 4 * (sb & 3); break;
    case 0x2800: mhz = 160; break;
  }
  return `ch ${primary} · ${mhz} MHz · ${five ? '5' : '2.4'} GHz`;
}

const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

/** "Weekly, Sunday 03:00 UTC" / "Daily, 03:00 UTC+2". */
export function windowLabel(w: NonNullable<CalView['window']>): string {
  const hh = String(Math.floor(w.start_min / 60)).padStart(2, '0');
  const mm = String(w.start_min % 60).padStart(2, '0');
  const off = w.tz_offset_s === 0 ? 'UTC' : `UTC${w.tz_offset_s > 0 ? '+' : '−'}${Math.abs(w.tz_offset_s) / 3600}`;
  return w.period_days === 7 ? `Weekly, ${DAYS[w.dow % 7]} ${hh}:${mm} ${off}` : `Daily, ${hh}:${mm} ${off}`;
}

const KEEP: Record<string, string> = {
  observing: 'watching',
  no_candidate: 'no other permitted channel',
  below_min_improvement: 'no channel was clearly better',
  not_degraded: 'the current channel is fine',
  not_persistent: 'the advantage has not lasted yet',
  min_dwell: 'held: it changed recently',
  clients_active: 'skipped: clients were active',
  rate_limited: 'held: already changed today',
  needs_csa: 'would disconnect clients; waits for the calibration window',
  owner_channel: 'you chose this channel',
};
const HALT: Record<string, string> = {
  no_regdomain_list: 'no channel list for the country',
  not_in_regdomain: 'the country does not permit the current channel',
};
const WHY: Record<string, string> = {
  chanspec_storm: 'the radio rejected the channel',
  readback: 'the radio did not land on the channel',
  not_serving: 'the network did not come back up',
  clients_not_recovered: 'devices did not reconnect in time',
  self_heal: 'Wi-Fi recovery took over',
  radar: 'radar was detected on the channel',
  external: 'another change moved the network',
};

/** One line per record, in plain words. */
export function recordText(r: CalRecord): string {
  const trig = r.trigger === 'operator' ? 'on request' : r.trigger === 'scheduled' ? 'scheduled' : r.trigger;
  if (r.decision === 'keep') return `${trig}: kept ${chanspecLabel(r.from)} — ${KEEP[r.reason ?? ''] ?? r.reason ?? ''}`;
  if (r.decision === 'halt') return `${trig}: Wi-Fi must stop — ${HALT[r.reason ?? ''] ?? r.reason ?? ''}`;
  const how = r.method === 'csa' ? 'switched without disconnecting' : 'restarted on';
  const head = `${trig}: ${how} ${chanspecLabel(r.to ?? 0)} (from ${chanspecLabel(r.from)})`;
  const o = r.outcome;
  if (!o) return `${head} — in progress`;
  if (o.result === 'committed') return `${head} — kept; devices back in ${o.recover_s ?? 0} s`;
  if (o.result === 'yielded') return `${head} — stopped: ${WHY[o.why ?? ''] ?? o.why}`;
  return `${head} — went back: ${WHY[o.why ?? ''] ?? o.why}`;
}
