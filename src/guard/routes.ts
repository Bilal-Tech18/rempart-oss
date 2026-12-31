const ID = /^(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{16,}|c[a-z0-9]{24}|[0-9A-HJKMNP-TV-Z]{26})$/i;

/** « /factures/42?clientId=7 » devient la route « /factures/:id?clientId » et l'identifiant « 42,7 ». */
export function routeOf(url: string): { route: string; id: string } {
  const cut = url.indexOf("?");
  const ids: string[] = [];
  const path = (cut < 0 ? url : url.slice(0, cut)).slice(0, 500).split("/").map((s) => (ID.test(s) ? (ids.push(s), ":id") : s)).join("/");
  const names: string[] = [];
  if (cut >= 0) for (const [k, v] of new URLSearchParams(url.slice(cut + 1, cut + 1000))) if (/id$/i.test(k) && ID.test(v)) { ids.push(v); names.push(k); }
  return { route: `${path}${names.length ? `?${names.sort().join("&")}` : ""}`.toLowerCase(), id: ids.join(",") };
}
