/**
 * PlanStep — one step of a plan's progress list: a check when it is done, a cross when it failed.
 * The marks of the other states come from the stylesheet, so the state is never shown by colour alone.
 */
import { type JSX, type ParentComponent, Show } from 'solid-js';
import Icon from './Icon';

const PlanStep: ParentComponent<{ cls: string; current?: JSX.LiHTMLAttributes<HTMLLIElement>['aria-current'] }> = (p) => (
  <li class={p.cls} aria-current={p.current}>
    <Show when={p.cls.includes('--done')}><Icon name="check" inline /> </Show>
    <Show when={p.cls.includes('--failed')}><Icon name="close" inline /> </Show>
    {p.children}
  </li>
);

export default PlanStep;
