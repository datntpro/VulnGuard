/* Asset inventory: "add asset" and "import CSV" dialogs (ADMIN for import). Built with DOM calls and textContent,
   so server-provided text (hostnames, errors, file names) is never interpreted as HTML.
   Uses globals of index.html: api, apiUpload, toast, isSignedInAdmin, loadAssets, openAssetDrawer. */
(function () {
  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === 'class') n.className = v;
      else if (k === 'text') n.textContent = v;
      else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v);
    }
    kids.forEach(c => c && n.appendChild(typeof c === 'string' ? document.createTextNode(c) : c));
    return n;
  }
  function field(label, input) { return el('div', { class: 'form-group' }, el('label', { text: label }), input); }
  function dialog(id, title, body, footer) {
    document.getElementById(id)?.remove();
    const ov = el('div', { class: 'modal-overlay open', id },
      el('div', { class: 'modal', style: 'max-width:640px;' },
        el('div', { class: 'modal-header' }, el('strong', { text: title }),
          el('button', { class: 'btn btn-ghost btn-sm', text: '✕', onclick: () => ov.remove() })),
        el('div', { class: 'modal-body' }, ...body),
        el('div', { class: 'modal-footer' }, ...footer)));
    document.body.appendChild(ov);
    return ov;
  }
  const CRIT = ['', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  const EXPO = ['', 'INTERNET', 'INTERNAL', 'ISOLATED', 'UNKNOWN'];
  const TYPES = ['', 'SERVER', 'WORKSTATION', 'NETWORK_DEVICE', 'HOST', 'SERVICE', 'UNKNOWN'];
  function select(id, values) {
    const s = el('select', { id });
    values.forEach(v => s.appendChild(el('option', { value: v, text: v || '—' })));
    return s;
  }

  // ── single asset ──
  window.invOpenCreateAsset = function () {
    const f = {
      hostname: el('input', { id: 'ac-hostname', maxlength: '253', placeholder: 'web-01.corp.local' }),
      ip: el('input', { id: 'ac-ip', maxlength: '64', placeholder: '10.0.0.10' }),
      mac: el('input', { id: 'ac-mac', maxlength: '64', placeholder: 'aa:bb:cc:dd:ee:ff' }),
      os: el('input', { id: 'ac-os', maxlength: '200' }),
      owner: el('input', { id: 'ac-owner', maxlength: '200' }),
      tags: el('input', { id: 'ac-tags', placeholder: 'prod, pci' }),
      asset_type: select('ac-type', TYPES), criticality: select('ac-crit', CRIT), exposure: select('ac-expo', EXPO),
    };
    const err = el('div', { class: 'text-sm', style: 'color:var(--critical);' });
    const save = async (merge) => {
      const body = {};
      for (const [k, n] of Object.entries(f)) {
        const v = n.value.trim();
        if (!v) continue;
        body[k] = k === 'tags' ? v.split(',').map(t => t.trim()).filter(Boolean) : v;
      }
      err.textContent = '';
      try {
        const r = await fetch('/api/assets' + (merge ? '?merge=true' : ''), {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        if (r.status === 409) {
          const j = await r.json();
          err.textContent = j.detail || 'Asset đã tồn tại';
          err.appendChild(document.createTextNode(' '));
          err.appendChild(el('a', { href: '#', text: 'Gộp vào asset đó', onclick: e => { e.preventDefault(); save(true); } }));
          return;
        }
        if (!r.ok) { err.textContent = (await r.text()).slice(0, 300); return; }
        const a = await r.json();
        document.getElementById('asset-create-modal')?.remove();
        toast('Đã thêm tài sản', 'success');
        loadAssets();
        if (a.id) openAssetDrawer(a.id);
      } catch (e) { err.textContent = String(e.message || e); }
    };
    dialog('asset-create-modal', 'Thêm tài sản', [
      field('Hostname', f.hostname), field('IP', f.ip), field('MAC', f.mac), field('Loại', f.asset_type),
      field('OS', f.os), field('Độ quan trọng', f.criticality), field('Mức phơi bày', f.exposure),
      field('Chủ sở hữu', f.owner), field('Tag (cách nhau bằng dấu phẩy)', f.tags),
      el('div', { class: 'field-hint', text: 'Cần ít nhất một trong hostname, IP hoặc MAC.' }), err,
    ], [
      el('button', { class: 'btn btn-ghost', text: 'Hủy', onclick: () => document.getElementById('asset-create-modal').remove() }),
      el('button', { class: 'btn btn-primary', text: 'Thêm', onclick: () => save(false) }),
    ]);
  };

  // ── CSV import (ADMIN) ──
  window.invOpenImport = function () {
    const kind = select('ai-kind', ['assets', 'software', 'cyclonedx']);
    kind.options[0].textContent = 'Tài sản'; kind.options[1].textContent = 'Phần mềm'; kind.options[2].textContent = 'SBOM CycloneDX (JSON)';
    // SBOM goes to one asset: an open asset drawer pre-fills its id
    const assetId = el('input', { id: 'ai-asset-id', maxlength: '64', placeholder: 'ID tài sản (mở từ ngăn chi tiết để tự điền)',
      value: (typeof assetEditId !== 'undefined' && assetEditId) ? assetEditId : '' });
    const assetRow = field('ID tài sản (chỉ cho SBOM)', assetId);
    assetRow.style.display = 'none';
    const file = el('input', { type: 'file', id: 'ai-file', accept: '.csv,text/csv' });
    const out = el('div', { id: 'ai-result', class: 'text-sm' });
    const tpl = el('a', { href: '/static/assets/templates/assets-template.csv', text: 'Tải mẫu CSV', download: '' });
    kind.addEventListener('change', () => {
      const sbom = kind.value === 'cyclonedx';
      assetRow.style.display = sbom ? '' : 'none';
      overrideRow.style.display = sbom ? 'none' : 'flex';
      file.setAttribute('accept', sbom ? '.json,application/json' : '.csv,text/csv');
      tpl.style.display = sbom ? 'none' : '';
      tpl.setAttribute('href', '/static/assets/templates/' + (kind.value === 'software' ? 'software' : 'assets') + '-template.csv');
    });
    let applyBtn;
    const override = el('input', { type: 'checkbox', id: 'ai-override' });
    const overrideRow = el('label', { style: 'display:flex;gap:8px;align-items:center;cursor:pointer;' }, override,
      el('span', { text: 'Ghi đè các trường do người dùng đặt (override_locks)' }));
    const resetApply = () => { if (applyBtn) applyBtn.disabled = true; };
    file.addEventListener('change', resetApply);
    kind.addEventListener('change', resetApply);
    override.addEventListener('change', resetApply);
    const run = async (dry) => {
      out.textContent = '';
      const sbom = kind.value === 'cyclonedx';
      if (!file.files[0]) { out.textContent = sbom ? 'Chọn file CycloneDX JSON (UTF-8, tối đa 20 MB)' : 'Chọn file CSV (UTF-8, tối đa 5 MB, 10 000 dòng)'; return; }
      if (sbom && !assetId.value.trim()) { out.textContent = 'Nhập ID tài sản'; return; }
      const fd = new FormData(); fd.append('file', file.files[0]);
      try {
        const r = await apiUpload('/api/assets/import?kind=' + kind.value + '&dry_run=' + dry + (override.checked ? '&override_locks=true' : '') +
          (sbom ? '&asset_id=' + encodeURIComponent(assetId.value.trim()) : ''), fd);
        render(r, dry);
      } catch (e) { out.textContent = String(e.message || e); if (applyBtn) applyBtn.disabled = true; }
    };
    const render = (r, dry) => {
      out.textContent = '';
      if (r.kind === 'cyclonedx') { renderSbom(r, dry); return; }
      const lines = [`Dòng: ${r.rows} · hợp lệ: ${r.valid_rows} · lỗi: ${r.errors_total}`];
      if (r.kind === 'assets') {
        lines.push(`Sẽ tạo: ${r.would_create} · sẽ cập nhật: ${r.would_update}`);
        if (r.locked_conflicts_total) lines.push(`⚠ ${r.locked_conflicts_total} trường do người dùng đặt sẽ được giữ nguyên` +
          (r.override_locks ? ' (đang ghi đè)' : ': ' + r.locked_conflicts.slice(0, 5).map(c => `dòng ${c.line} ${c.asset || ''} ${c.field}`).join('; ')));
        if (r.ip_only_merges_total) lines.push(`⚠ ${r.ip_only_merges_total} dòng chỉ có IP khớp host đã có tên (không đổi trường người dùng)`);
      }
      else lines.push(`Asset khớp: ${r.would_update} · không tìm thấy asset: ${r.unknown_assets}`);
      if (r.applied) lines.push('Đã ghi: ' + Object.entries(r.applied).map(([k, v]) => k + '=' + v).join(', '));
      lines.forEach(t => out.appendChild(el('div', { text: t })));
      (r.warnings || []).forEach(w => out.appendChild(el('div', { text: '⚠ ' + w, style: 'color:var(--medium);' })));
      if ((r.errors || []).length) {
        const tb = el('table', {}, el('thead', {}, el('tr', {}, el('th', { text: 'Dòng' }), el('th', { text: 'Trường' }), el('th', { text: 'Lý do' }))));
        const body = el('tbody');
        r.errors.forEach(e => body.appendChild(el('tr', {}, el('td', { text: String(e.line) }), el('td', { text: e.field }), el('td', { text: e.reason }))));
        tb.appendChild(body);
        out.appendChild(el('div', { class: 'table-wrap', style: 'max-height:240px;overflow:auto;margin-top:8px;' }, tb));
      }
      if (dry && applyBtn) applyBtn.disabled = r.valid_rows === 0;
      if (!dry) { toast('Đã nhập xong', 'success'); loadAssets(); if (applyBtn) applyBtn.disabled = true; }
    };
    const renderSbom = (r, dry) => {
      const lines = [`Component: ${r.components}/${r.components_seen} · không có purl: ${r.without_purl} · purl lỗi: ${r.purl_invalid} · bị loại: ${r.rejected_total}`,
        'Hệ sinh thái: ' + (Object.entries(r.by_ecosystem || {}).map(([k, v]) => k + '=' + v).join(', ') || '—'),
        'Loại: ' + (Object.entries(r.by_type || {}).map(([k, v]) => k + '=' + v).join(', ') || '—') + (r.distro ? ' · distro: ' + r.distro : ''),
        'Nguồn: ' + r.source + (r.replaces_rows ? ` (thay ${r.replaces_rows} dòng của lần nhập trước)` : '') +
          (r.other_sboms ? ` · asset có ${r.other_sboms} SBOM khác` : '')];
      if (r.truncated) lines.push(`⚠ ${r.truncated} component vượt giới hạn của SBOM này sẽ không được lưu`);
      if (r.applied) lines.push('Đã ghi: ' + r.applied.software + ' phần mềm');
      lines.forEach(t => out.appendChild(el('div', { text: t })));
      if ((r.rejected || []).length) {
        const body = el('tbody');
        r.rejected.forEach(e => body.appendChild(el('tr', {}, el('td', { text: String(e.index) }), el('td', { text: e.name }), el('td', { text: e.reason }))));
        out.appendChild(el('div', { class: 'table-wrap', style: 'max-height:200px;overflow:auto;margin-top:8px;' },
          el('table', {}, el('thead', {}, el('tr', {}, el('th', { text: '#' }), el('th', { text: 'Tên' }), el('th', { text: 'Lý do' }))), body)));
      }
      if (dry && applyBtn) applyBtn.disabled = r.components === 0;
      if (!dry) { toast('Đã nhập SBOM', 'success'); loadAssets(); if (applyBtn) applyBtn.disabled = true; }
    };
    applyBtn = el('button', { class: 'btn btn-primary', text: 'Xác nhận nhập', disabled: '', onclick: () => run(false) });
    dialog('asset-import-modal', 'Nhập dữ liệu', [
      el('div', { class: 'field-hint', text: 'Chỉ ADMIN. Giá trị được lưu nguyên dạng văn bản; công thức không bao giờ được thực thi và được vô hiệu hoá khi xuất CSV. Độ quan trọng/phơi bày/chủ sở hữu/tag trong file được coi là do người dùng đặt (connector không ghi đè).' }),
      field('Loại dữ liệu', kind), assetRow, field('File', file),
      overrideRow, el('div', {}, tpl), out,
    ], [
      el('button', { class: 'btn btn-ghost', text: 'Đóng', onclick: () => document.getElementById('asset-import-modal').remove() }),
      el('button', { class: 'btn btn-ghost', text: 'Xem trước', onclick: () => run(true) }),
      applyBtn,
    ]);
  };

  window.invImportInit = function () {
    const b = document.getElementById('assets-import-btn');
    if (b) b.style.display = isSignedInAdmin() ? '' : 'none';
  };
})();
