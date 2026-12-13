/* Asset drawer section: links to VulnGuard projects, web domains and container images, plus counts of what their
   latest scans hold. Loaded by index.html; uses its globals: api, escHtml, toast, jsStr. */
(function () {
  let currentAsset = null;

  function sevCounts(counts) {
    const parts = [];
    for (const [tool, sevs] of Object.entries(counts || {})) {
      parts.push(escHtml(tool) + ': ' + Object.entries(sevs).map(([s, n]) => escHtml(s) + ' ' + Number(n)).join(', '));
    }
    return parts.join(' · ') || 'chưa có kết quả scan';
  }

  window.invLinksRender = async function (assetId) {
    currentAsset = assetId;
    const body = document.getElementById('asset-drawer-body');
    if (!body) return;
    let box = document.getElementById('asset-links-box');
    if (!box) { box = document.createElement('div'); box.id = 'asset-links-box'; body.appendChild(box); }
    box.innerHTML = '<div class="field-hint">Đang tải liên kết…</div>';
    try {
      const [links, found] = await Promise.all([
        api('/api/assets/' + assetId + '/links'), api('/api/assets/' + assetId + '/linked-findings')]);
      if (currentAsset !== assetId) return;
      const info = {};
      for (const k of ['projects', 'domains', 'images']) for (const x of found[k] || []) info[x.link_id] = x;
      const rows = links.map(l => {
        const x = info[l.id] || {};
        const name = l.kind === 'image' ? l.image_ref + (l.match_all_tags ? ' (mọi tag)' : '') : (x.name || l.target_id);
        return `<div style="padding:6px 0;border-bottom:1px solid var(--border);">
          <div class="flex-between"><span><span class="chip">${escHtml(l.kind)}</span> <strong>${escHtml(name)}</strong></span>
          <button class="btn btn-ghost btn-sm" onclick="invLinkRemove('${jsStr(l.id)}')">Gỡ</button></div>
          <div class="field-hint">${sevCounts(x.counts)}</div></div>`;
      }).join('');
      box.innerHTML = `<div class="separator"></div><h4 style="margin:12px 0 6px;">Liên kết VulnGuard</h4>
        ${rows || '<div class="field-hint">Chưa liên kết với project, domain hoặc image nào.</div>'}
        <div class="flex" style="margin-top:8px;gap:6px;flex-wrap:wrap;">
          <select id="invlk-kind"><option value="project">Project</option><option value="domain">Domain</option><option value="image">Image</option></select>
          <input id="invlk-val" maxlength="300" placeholder="id project/domain hoặc image (nginx:1.25)" style="flex:1;min-width:180px;">
          <label class="text-sm"><input type="checkbox" id="invlk-alltags" style="width:auto;"> mọi tag</label>
          <button class="btn btn-primary btn-sm" onclick="invLinkAdd()">Thêm</button></div>`;
    } catch (e) {
      box.innerHTML = `<div class="notice warn">Lỗi liên kết: ${escHtml(e.message)}</div>`;
    }
  };

  window.invLinkAdd = async function () {
    const kind = document.getElementById('invlk-kind').value;
    const val = document.getElementById('invlk-val').value.trim();
    if (!val) return;
    const body = kind === 'image' ? { kind, image_ref: val, match_all_tags: document.getElementById('invlk-alltags').checked }
      : { kind, target_id: val };
    try {
      await api('/api/assets/' + currentAsset + '/links', { method: 'POST', body });
      toast('Đã thêm liên kết', 'success');
      window.invLinksRender(currentAsset);
    } catch (e) { toast('Lỗi: ' + e.message, 'error'); }
  };

  window.invLinkRemove = async function (id) {
    try {
      await api('/api/assets/' + currentAsset + '/links/' + id, { method: 'DELETE' });
      toast('Đã gỡ liên kết', 'success');
      window.invLinksRender(currentAsset);
    } catch (e) { toast('Lỗi: ' + e.message, 'error'); }
  };
})();
