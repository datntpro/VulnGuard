/* Asset inventory list: search box, filters, pager. Server does the work (GET /api/assets, X-Total-Count).
   Loaded by index.html; uses its globals: API, check401, errText, escHtml, loadAssets. */
(function () {
  const PAGE_SIZE = 50;
  const FIELDS = { q: 'asset-q', tag: 'asset-tag', owner: 'asset-owner', asset_type: 'asset-type', band: 'asset-band', stale: 'asset-stale' };
  const state = { page: 0, total: 0 };
  let debounce = null;

  function readHash() {
    // #assets?q=..&tag=..  (only for filters; ignores everything else)
    const m = location.hash.match(/^#assets\?(.*)$/);
    if (!m) return;
    const p = new URLSearchParams(m[1]);
    for (const [k, id] of Object.entries(FIELDS)) {
      const el = document.getElementById(id);
      if (el && p.has(k)) el.value = p.get(k).slice(0, 100);
    }
    state.page = Math.max(0, parseInt(p.get('page') || '0', 10) || 0);
  }

  function writeHash(p) {
    const f = new URLSearchParams();
    for (const k of Object.keys(FIELDS)) if (p.get(k)) f.set(k, p.get(k));
    if (state.page) f.set('page', String(state.page));
    const s = f.toString();
    try { history.replaceState(null, '', s ? '#assets?' + s : '#assets'); } catch (e) { /* hash is a convenience only */ }
  }

  window.invListParams = function () {
    const p = new URLSearchParams({
      sort: document.getElementById('asset-sort').value,
      min_risk: document.getElementById('asset-minrisk').value,
      limit: String(PAGE_SIZE), offset: String(state.page * PAGE_SIZE),
    });
    if (p.get('sort') === 'hostname') p.set('order', 'asc');
    const src = document.getElementById('asset-source').value;
    if (src) p.set('source', src);
    for (const [k, id] of Object.entries(FIELDS)) {
      const el = document.getElementById(id);
      const v = el ? el.value.trim() : '';
      if (v) p.set(k, v);          // tag: one tag (the API accepts up to 5 repeated values)
    }
    return p;
  };

  window.invFetchAssets = async function (params) {
    const r = await fetch(API + '/api/assets?' + params.toString());
    check401(r);
    if (!r.ok) throw new Error(errText(await r.text()));
    const rows = await r.json();
    state.total = parseInt(r.headers.get('X-Total-Count') || String(rows.length), 10) || 0;
    writeHash(params);
    return rows;
  };

  window.invRenderPager = function () {
    const el = document.getElementById('assets-pager');
    if (!el) return;
    const pages = Math.max(1, Math.ceil(state.total / PAGE_SIZE));
    if (state.page >= pages && state.total > 0) { state.page = pages - 1; window.loadAssets(); return; }
    const from = state.total ? state.page * PAGE_SIZE + 1 : 0;
    const to = Math.min(state.total, (state.page + 1) * PAGE_SIZE);
    el.innerHTML = `<span class="text-sm" style="color:var(--text2);">${from}–${to} / ${state.total}</span>` +
      `<button class="btn btn-ghost btn-sm" ${state.page <= 0 ? 'disabled' : ''} onclick="invGoto(${state.page - 1})">‹ Trước</button>` +
      `<span class="text-sm">Trang ${state.page + 1}/${pages}</span>` +
      `<button class="btn btn-ghost btn-sm" ${state.page + 1 >= pages ? 'disabled' : ''} onclick="invGoto(${state.page + 1})">Sau ›</button>`;
  };

  // CSV of the current filters (all matches, not just this page; the server caps it and marks truncation)
  window.invExportCsv = function () {
    const p = window.invListParams();
    p.delete('limit'); p.delete('offset');
    window.location.href = API + '/api/assets/export.csv?' + p.toString();
  };

  window.invGoto = function (n) { state.page = Math.max(0, n); window.loadAssets(); };
  window.invFilterChanged = function () { state.page = 0; window.loadAssets(); };
  window.invSearchTyped = function () {
    clearTimeout(debounce);
    debounce = setTimeout(window.invFilterChanged, 300);
  };
  window.invInit = readHash;
  document.addEventListener('DOMContentLoaded', readHash);
})();
