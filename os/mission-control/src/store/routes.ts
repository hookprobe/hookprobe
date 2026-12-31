/**
 * routes — the one place that builds drill-down links (FR-06: every number links to evidence).
 *
 * One incident: canonical route `/investigate/:id` (MissionControl.md route map). The UI is a static
 * build; heqk serves `investigate/incident/index.html` for `/investigate/<one segment>` (http.rs), and
 * IncidentApp reads the id from that path. `/investigate/incident/?id=<id>` keeps working (preview
 * servers that do not map the path, old bookmarks).
 */
export const incidentHref = (id: string) => `/investigate/${encodeURIComponent(id)}`;

/** "Follow the packet": one trace by its device id (`at` = a detection's time, because its number is given out again after a
 *  restart), a demo journey, or a list narrowed to a device, a destination or an incident. */
export function traceHref(o: { id?: string; at?: string; demo?: string; device?: string; dst?: string; incident?: string } = {}): string {
  const q = new URLSearchParams(Object.entries(o).filter((e): e is [string, string] => !!e[1])).toString();
  return `/investigate/trace${q ? `?${q}` : ''}`;
}

/** What names a refused connection (a row of `blocked` in `GET /api/lan-access`) on the trace page: the device keeps one row for
 *  each device, destination, port and protocol. */
export const refusalId = (b: { device: string; dst: string; dport: number; proto: string }): string => `refused:${b.device}|${b.dst}|${b.dport}|${b.proto}`;

/** The incident id from `?id=` or a `/investigate/<id>` path (not `queue` / `incident`). */
export function incidentIdFromLocation(loc: { pathname: string; search: string }): string | null {
  const q = new URLSearchParams(loc.search).get('id');
  if (q) return q;
  const m = loc.pathname.replace(/\/+$/, '').match(/^\/investigate\/([^/]+)$/);
  if (m && m[1] !== 'queue' && m[1] !== 'incident') return decodeURIComponent(m[1]);
  return null;
}
