/**
 * LanAccessBlocked — Protect, Enforcement & isolation: the connections refused to private networks
 * upstream (A-01, `/api/lan-access`). Read only. The parent's tick refreshes the list.
 */
import { type Component, For, Show, onMount } from 'solid-js';
import { named } from '../store/deviceNames';
import { devices, refetch as refetchDevices } from '../store/obsLive';
import { lanBlocked, ownerRules, type LanBlock } from '../store/ownerRules';
import { refusalId, traceHref } from '../store/routes';

function nameFor(mac: string): string {
  const same = (m?: string | null) => m?.toLowerCase() === mac.toLowerCase();
  const rule = ownerRules()?.rules.find((r) => r.kind === 'device_label' && r.effective && same(r.target));
  if (rule) return rule.value;
  return named(devices().find((d) => same(d.mac) && named(d)))?.name ?? mac;
}

function where(b: LanBlock): string {
  const proto = b.proto === 'other' ? 'other protocol' : b.proto.toUpperCase();
  return b.proto === 'tcp' || b.proto === 'udp' ? `${b.dst}, port ${b.dport}, ${proto}` : `${b.dst}, ${proto}`;
}

const packets = (n: number) => `${n} ${n === 1 ? 'packet' : 'packets'}`;

export function ago(s: number): string {
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

const LanAccessBlocked: Component = () => {
  onMount(() => { void refetchDevices(); });
  const rows = () => [...(lanBlocked()?.list ?? [])].sort((a, b) => a.last_seen_s_ago - b.last_seen_s_ago);

  return (
    <section class="pcard span-12" aria-label="Refused to private networks upstream">
      <p class="l0-label">Refused to private networks upstream{lanBlocked() ? ` · ${rows().length}` : ''}</p>
      <p class="l0-card-sub">Private networks upstream are closed by default, and only the owner or a signed policy opens them.</p>
      <Show when={lanBlocked()} fallback={<p class="pcard-note">{lanBlocked() === undefined ? 'Reading from the device…' : 'Refused connections: not reported.'}</p>}>
        <Show when={rows().length > 0} fallback={
          <p class="pcard-note">{(lanBlocked()!.refused ?? 0) > 0
            ? `No refused connection is listed now. The device has counted ${lanBlocked()!.refused} refused packets since it started.`
            : 'Nothing was refused.'}</p>
        }>
          <For each={rows()}>{(b) => (
            <span class="prow" style={{ 'flex-wrap': 'wrap', 'overflow-wrap': 'anywhere' }}>
              <span>{nameFor(b.device)} → {where(b)}</span>
              <span>{packets(b.count)} · last tried {ago(b.last_seen_s_ago)} · <a class="prow-link" href={traceHref({ id: refusalId(b) })}>Follow the packet</a></span>
            </span>
          )}</For>
        </Show>
        <Show when={typeof lanBlocked()!.counts.allowed_by_owner === 'number'}>
          <p class="pcard-note">Let through by the owner's exceptions since the last start of the device: {packets(lanBlocked()!.counts.allowed_by_owner!)}.</p>
        </Show>
        <Show when={typeof lanBlocked()!.counts.allowed_by_policy === 'number'}>
          <p class="pcard-note">Let through by a signed policy since the last start of the device: {packets(lanBlocked()!.counts.allowed_by_policy!)}.</p>
        </Show>
        <Show when={(lanBlocked()!.counts.exception_refused_by_guardrail ?? 0) > 0}>
          <p class="pcard-note">Refused although an exception existed, since the last start of the device: {packets(lanBlocked()!.counts.exception_refused_by_guardrail!)}, because the address is protected or the sender may not reach local networks.</p>
        </Show>
      </Show>
      <p class="pcard-note">The list is kept in memory and starts empty after a restart.</p>
    </section>
  );
};

export default LanAccessBlocked;
