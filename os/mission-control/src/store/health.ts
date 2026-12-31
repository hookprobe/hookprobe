/**
 * health — one `/api/health` read per page load, shared by the TopBar and the LeftRail: the
 * device's real deployment mode + which engine is serving. Keeps the defaults when the API is
 * unreachable or has no such field (never invents a mode).
 */
import { fetchJson } from './api';
import { createSignal } from 'solid-js';
import { setDeployMode, setSubstrate, setDeviceStats, type DeployMode } from './mock';
import { setDeviceCapabilities, setBuildGrants, buildGrantsOf } from './capabilities';
import { setWifiDriver, parseWifiDriver, setWifiSelfHeal, parseWifiSelfHeal } from './wifiDriver';
import { setDeviceCert, parseDeviceCert } from './deviceCert';
import { setLanRelay, parseLanRelay } from './lanRelay';
import { setInspection, parseInspection } from './inspection';
import { setDeviceHealth, parseDeviceHealth, setDeviceHardware, parseDeviceHardware } from './deviceHealth';

const MODES: readonly DeployMode[] = ['standalone', 'cloud-linked', 'self-hosted'];
let once: Promise<void> | null = null;
let everOk = false;

/** True once the device answered before but has stopped answering: the top bar then says
 *  "degraded · enforcing last approved state" (FR-05). Never true on a box with no device at all. */
export const [degraded, setDegraded] = createSignal(false);
/** True after the first /api/health attempt finished (either way). */
export const [healthChecked, setHealthChecked] = createSignal(false);

interface Health {
  mode?: string;
  /** Platform Manifest grants, when the device reports them here (see store/capabilities.ts). */
  capabilities?: string[];
  substrate?: string;
  detections?: number;
  hosts_active?: number;
  detections_cap?: number;
  oldest_detection?: number;
  sealed_cap?: number;
  seen?: number;
  forwarded?: number;
  dropped?: number;
  rules_active?: number;
  last_reset?: string;
  clock?: string;
  /** ADR 0065: the out-of-kernel Wi-Fi driver's measured health (store/wifiDriver.ts). */
  wifi_driver?: unknown;
  /** The device certificate's coverage (store/deviceCert.ts). */
  tls?: unknown;
  /** Traffic between the device's own clients (store/lanRelay.ts). */
  lan_relay?: unknown;
  /** The wired port's counts, shown with `lan_relay` (store/lanRelay.ts). */
  lan_ports?: unknown;
  /** The inspection counters (store/inspection.ts). */
  inspection?: unknown;
  wan?: { up: boolean; ip: string; mode: string; ipv6: boolean; clients: number; pkts_out: number; pkts_in: number; dns_inspected: number; dns_blocked?: number; blocklist?: number };
}

/** 'ok' = the device answered · 'absent' = nothing serves the API here (HTTP 404: a preview build)
 *  · 'error' = a transient failure (slow TLS, network blip) — never taken as "no device". */
async function readHealth(): Promise<'ok' | 'absent' | 'error'> {
  try {
    const h = await fetchJson<Health>('/api/health');
    everOk = true;
    setDegraded(false);
    if (h.substrate) setSubstrate(h.substrate);
    if (Array.isArray(h.capabilities)) setDeviceCapabilities(h.capabilities);
    setWifiDriver(parseWifiDriver(h.wifi_driver));
    setWifiSelfHeal(parseWifiSelfHeal(h as unknown as Record<string, unknown>));
    setDeviceCert(parseDeviceCert(h.tls));
    setDeviceHealth(parseDeviceHealth(h));
    setLanRelay(parseLanRelay(h.lan_relay, h.lan_ports));
    setInspection(parseInspection(h.inspection));
    if (h.mode && (MODES as readonly string[]).includes(h.mode)) setDeployMode(h.mode as DeployMode);
    if (typeof h.hosts_active === 'number' && typeof h.detections_cap === 'number') {
      setDeviceStats({
        hostsActive: h.hosts_active,
        detections: h.detections ?? 0,
        detectionsCap: h.detections_cap,
        oldestDetection: h.oldest_detection ?? 0,
        sealedCap: h.sealed_cap ?? 0,
        seen: h.seen, forwarded: h.forwarded, dropped: h.dropped, rulesActive: h.rules_active,
        lastReset: h.last_reset, clock: h.clock,
        wan: h.wan ? { up: h.wan.up, ip: h.wan.ip, mode: h.wan.mode, ipv6: h.wan.ipv6, clients: h.wan.clients,
                       pktsOut: h.wan.pkts_out, pktsIn: h.wan.pkts_in, dnsInspected: h.wan.dns_inspected,
                       dnsBlocked: h.wan.dns_blocked ?? 0, blocklist: h.wan.blocklist ?? 0 } : null,
      });
    }
    return 'ok';
  } catch (e) {
    /* offline / unauthenticated: keep the defaults (and the last values) */
    if (everOk) setDegraded(true);
    return e instanceof Error && / HTTP 404$/.test(e.message) ? 'absent' : 'error';
  }
}

/** First read: settle only on an answer, a 404, or three failures in a row (1.5 s apart), so one
 *  transient error on a real device never flips every screen to "sample data". */
async function firstRead(): Promise<void> {
  for (let i = 0; i < 3; i++) {
    const r = await readHealth();
    if (r !== 'error') return;
    if (i < 2) await new Promise((res) => setTimeout(res, 1500));
  }
}

interface Capabilities { granted?: string[]; denied?: Record<string, string> }

/** `GET /api/capabilities` — the manifest's grants + reasons. Absent on older devices (404):
 *  then the sample manifest stays and every greyed reason says it is a sample. */
async function readCapabilities(): Promise<void> {
  try {
    const c = await fetchJson<Capabilities>('/api/capabilities');
    if (Array.isArray(c.granted)) setDeviceCapabilities(c.granted, c.denied ?? {});
    setBuildGrants(buildGrantsOf(c));
    setDeviceHardware(parseDeviceHardware(c));
  } catch {
    /* not served yet */
    setDeviceHardware(null);
  }
}

/** First read once per page; then a 30-s refresh so the counts stay current. */
export function loadHealth(): Promise<void> {
  if (!once) {
    once = firstRead().finally(() => setHealthChecked(true));
    void readCapabilities();
    setInterval(() => void readHealth(), 30_000);
  }
  return once;
}
