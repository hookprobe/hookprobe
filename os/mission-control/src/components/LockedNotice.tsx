/**
 * LockedNotice — the device could not read its trust record at this start (GET /api/anchor trust_record.state = "locked"):
 * the defaults of its image apply, and it takes no key, setting, pack, image or reset. Every page shows it, and so does
 * the first setup: a locked device has its first Wi-Fi again and looks like a new one.
 */
import { type Component, Show } from 'solid-js';
import { lockedWhy } from '../store/anchor';
import RestartButton from './RestartButton';

const LockedNotice: Component<{ /** where no other page is at hand */ restart?: boolean }> = (props) => (
  <Show when={lockedWhy() !== null}>
    <div class="hp-banner hp-banner--danger" role="alert" aria-label="Locked device" style={{ 'overflow-wrap': 'anywhere' }}>
      <strong>This device is locked</strong> When it started, it could not read its record of trusted keys. It now runs with the settings of its image and takes no changes. It leaves your stored settings as they are.{' '}
      <Show when={props.restart} fallback={<a href="/admin/config">Restart the device</a>}>Restart the device</Show> first. If it is still locked then, write a new image to it over USB. That erases the device.
      <Show when={lockedWhy()}>{' '}Reason: {lockedWhy()}.</Show>
      <Show when={props.restart}><div style={{ 'margin-top': 'var(--hp-space-8)' }}><RestartButton /></div></Show>
    </div>
  </Show>
);

export default LockedNotice;
