/**
 * OwnerChangePlan — one ADR 0055 owner-rule change as a plan-as-diff: the device's own dry-run
 * preview becomes the PlanDiff lines; Approve writes it (reason + owner key); the device's read-back
 * decides "Applied and verified" or the honest reason it did not take effect.
 *
 * One plan is for one change: it is taken once, and a caller shows another change with `<Show keyed>`. A caller builds
 * `change` from live data, and each poll makes an equal but new object: following it asked for the preview again and
 * threw the outcome away.
 */
import { type Component, Show, createResource, untrack } from 'solid-js';
import { whyFailed } from '../store/actions';
import { previewOwnerChange, applyOwnerChange, verifyOwnerChange, type OwnerChange } from '../store/ownerRules';
import PlanDiff from './PlanDiff';

const OwnerChangePlan: Component<{ change: OwnerChange; title?: string; onDone?: () => void; onVerified?: () => void }> = (props) => {
  const change = untrack(() => props.change);
  const [preview] = createResource(() => previewOwnerChange(change));
  return (
    <Show when={!preview.loading} fallback={<p class="pcard-note" role="status">Asking the device what this would change…</p>}>
      <Show when={!preview.error} fallback={<p class="plan-diff-warn" role="alert">{whyFailed(preview.error)}</p>}>
        <PlanDiff
          title={props.title ?? 'Proposed change'}
          lines={preview()!.lines}
          warnings={preview()!.warnings}
          onApprove={() => applyOwnerChange(change)}
          watch={verifyOwnerChange(change, props.onVerified)}
          onReject={props.onDone}
        />
      </Show>
    </Show>
  );
};

export default OwnerChangePlan;
