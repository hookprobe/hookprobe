/**
 * Answer — what became of an action, for the eye too: many pages show it at their top or under the button, and on a phone that
 * is off the screen or under the tabs. It comes onto the screen by the shortest way, and stays where it is when it can be
 * read already. Only for the answer to something the owner pressed: a page must never move by itself.
 */
import { type Component, type JSX, Show } from 'solid-js';

const Answer: Component<{ text: string | false | null | undefined; class?: string; style?: JSX.CSSProperties }> = (props) => (
  <Show when={props.text} keyed>{(text) => (
    <p class={`answer ${props.class ?? 'pro-sub'}`} role="status" style={props.style} ref={(el) => { requestAnimationFrame(() => el.scrollIntoView({ block: 'nearest' })); }}>{text}</p>
  )}</Show>
);

export default Answer;
