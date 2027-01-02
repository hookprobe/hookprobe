/**
 * story — "what happened", in plain words (Home's "What happened today", the Timeline & Export
 * screen). Built from the device's own records: incidents (/api/incidents), detections
 * (/api/detections) and devices that joined (/api/devices first_seen). Every item links to the
 * evidence it came from (FR-06). With no device answering, a labelled sample story is used.
 */
import { createMemo, createRoot } from 'solid-js';
import { incidents, queueKnown, startInvestigateLive } from './investigateLive';
import { detections, detectKnown, detectStatus, startDetectLive } from './detectLive';
import { detectionSource, incidentRowSource, named, type Nameable } from './deviceNames';
import { devices, devicesFollow, devicesKnown, refetch as refetchDevices } from './obsLive';
import { substrate } from './mock';
import { CAMERA, SAMPLE_AT } from './sampleClock';
import { healthChecked } from './health';
import { incidentHref } from './routes';
import { isUnsynced, untilAnswered } from './timing';

export type StoryCat = 'Security' | 'Devices' | 'Shield' | 'Network';
export interface StoryEvent { ts: number; cat: StoryCat; title: string; sub: string; href: string; id: string }

let started = false;
export function startStory(): void {
  if (started) return;
  started = true;
  startInvestigateLive();
  startDetectLive();
  untilAnswered(refetchDevices, () => devicesKnown() || storySource() === 'sample');
  // The lines name a device by this list, so it follows the detections (`devicesFollow`).
  createRoot(() => devicesFollow(() => detections()[0]?.id, () => detectStatus() === 'live'));
}

/** 'sample' only when no device answered at all (preview build). */
export const storySource = (): 'live' | 'sample' | 'loading' =>
  substrate() ? 'live' : healthChecked() ? 'sample' : 'loading';

/** Whether everything a line can come from has been read. Before that, "nothing has happened" is not known. */
export const storyKnown = (): boolean => storySource() === 'sample' || (queueKnown() && detectKnown() && devicesKnown());

const devName = (d: Nameable & { ip: string }): string => named(d)?.name ?? d.ip;

const live = createMemo<StoryEvent[]>(() => {
  const out: StoryEvent[] = [];
  for (const i of incidents()) {
    out.push({ id: `inc-${i.id}`, ts: i.ts, cat: 'Security', title: i.title, sub: `${incidentRowSource(devices(), detections(), i).text} · ${i.priority} priority · ${i.status}`, href: incidentHref(i.id) });
  }
  // One line per rule and source (the device already collapses repeats; keep the newest).
  const seen = new Set<string>();
  for (const d of [...detections()].sort((a, b) => b.ts - a.ts)) {
    const k = `${d.rule_id}|${d.src_ip}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push({ id: `det-${d.id}`, ts: d.ts, cat: 'Security', title: d.rule_msg, sub: `${detectionSource(devices(), d)} → ${d.dst_ip}${d.dst_port ? `:${d.dst_port}` : ''}`, href: '/detect/feed' });
  }
  for (const d of devices()) {
    if (!d.first_seen) continue;
    const nm = devName(d);
    out.push({ id: `dev-${d.id}`, ts: d.first_seen, cat: 'Devices', title: 'New device joined', sub: nm === d.ip ? `Unnamed device · ${d.ip}` : `${nm} · ${d.ip}`, href: '/network/devices' });
  }
  return out.sort((a, b) => b.ts - a.ts);
});

function sample(): StoryEvent[] {
  return [
    { id: 's2', ts: CAMERA.scan, cat: 'Security', title: 'Kitchen camera contacted a malware host', sub: 'Reported, not blocked · you isolated it for 1 hour', href: '/investigate/queue' },
    { id: 's1', ts: SAMPLE_AT.wifiChannel, cat: 'Network', title: 'Wi-Fi channel changed', sub: 'Less interference on 5 GHz', href: '/network/wan' },
    { id: 's3', ts: SAMPLE_AT.unknownDevice, cat: 'Devices', title: 'New device joined', sub: 'Unnamed phone · waiting for a zone', href: '/network/zones' },
    { id: 's4', ts: SAMPLE_AT.trackers, cat: 'Shield', title: 'Blocked 1,204 trackers', sub: 'Mostly from the smart TV', href: '/network/dns' },
    { id: 's5', ts: SAMPLE_AT.bruteForce, cat: 'Security', title: 'Login attempts blocked', sub: '38 attempts on the router admin page from outside', href: '/investigate/queue' },
    { id: 's6', ts: SAMPLE_AT.update, cat: 'Network', title: 'Update installed', sub: 'HookProbe OS · no restart needed', href: '/admin/identity' },
  ];
}

export const storyEvents = (): StoryEvent[] => (storySource() === 'sample' ? sample() : live());

export { isUnsynced };

/** Local-midnight epoch seconds for `ts`'s day (0 for every unsynced timestamp: one group). */
export function dayKey(ts: number): number {
  if (isUnsynced(ts)) return 0;
  const d = new Date(ts * 1000); d.setHours(0, 0, 0, 0);
  return d.getTime() / 1000;
}

export function dayLabel(key: number): string {
  if (key === 0) return 'Since this device started (its clock is not set yet)';
  const today = dayKey(Date.now() / 1000);
  if (key === today) return 'Today';
  if (key === today - 86400) return 'Yesterday';
  return new Date(key * 1000).toLocaleDateString([], { weekday: 'long', day: 'numeric', month: 'short' });
}

/** Clock time, or time since boot while the device clock is unset. */
export const hhmm = (ts: number) => {
  if (isUnsynced(ts)) {
    const m = Math.floor(ts / 60);
    return `+${Math.floor(m / 60)}h${String(m % 60).padStart(2, '0')}`;
  }
  return new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
};

/** Events since local midnight (everything since boot while the device clock is unset). */
export const todayEvents = (): StoryEvent[] => {
  const t = dayKey(Date.now() / 1000);
  return storyEvents().filter((e) => isUnsynced(e.ts) || e.ts >= t);
};
