/* Asset drawer section: remediation of open vulnerabilities (assignee, SLA due date, workflow status).
   Loaded by index.html; uses its globals: api, escHtml, toast, jsStr, fmtDate, currentUser (role). */
(function () {
  let assetId = null;
  const LABEL = { NEW: 'Mới', IN_PROGRESS: 'Đang xử lý', RISK_ACCEPTED: 'Chấp nhận rủi ro', FALSE_POSITIVE: 'False positive' };

  function isAdmin() { return typeof isSignedInAdmin === 'function' && isSignedInAdmin(); }

  window.invRemediationRender = function (a) {
    assetId = a.id;
    const body = document.getElementById('asset-drawer-body');
    if (!body) return;
    let box = document.getElementById('asset-remediation-box');
    if (!box) { box = document.createElement('div'); box.id = 'asset-remediation-box'; body.appendChild(box); }
    const open = (a.vulns || []).filter(v => v.status === 'OPEN');
    // The row's current status is always an option (disabled for a non-admin when it is an admin decision), so the
    // select never shows a status the row does not have.
    const opts = (cur) => Object.keys(LABEL).filter(s => s === cur || isAdmin() || (s !== 'RISK_ACCEPTED' && s !== 'FALSE_POSITIVE'))
      .map(s => `<option value="${s}" ${s === cur ? 'selected' : ''} ${(s === cur && !isAdmin() && (s === 'RISK_ACCEPTED' || s === 'FALSE_POSITIVE')) ? 'disabled' : ''}>${LABEL[s]}</option>`).join('');
    const why = (v) => (v.workflow_status === 'RISK_ACCEPTED' || v.workflow_status === 'FALSE_POSITIVE')
      ? `<div class="field-hint">${escHtml(v.workflow_reason || '')}${v.accepted_until ? ' · đến ' + escHtml(String(v.accepted_until).slice(0, 10)) : ''}</div>` : '';
    const rows = open.map(v => `<tr data-id="${escHtml(v.id)}" data-assignee="${escHtml(v.assignee || '')}" data-due="${v.due_at ? escHtml(String(v.due_at).slice(0, 10)) : ''}" data-status="${escHtml(v.workflow_status || 'NEW')}">
        <td class="text-mono">${escHtml(v.cve)}</td>
        <td><input class="rem-assignee" maxlength="200" value="${escHtml(v.assignee || '')}" placeholder="người xử lý" style="width:130px;"></td>
        <td><input class="rem-due" type="date" value="${v.due_at ? escHtml(String(v.due_at).slice(0, 10)) : ''}">${v.overdue ? ' <span class="badge badge-critical">quá hạn</span>' : ''}</td>
        <td><select class="rem-status" ${(!isAdmin() && (v.workflow_status === 'RISK_ACCEPTED' || v.workflow_status === 'FALSE_POSITIVE')) ? 'disabled title="Chỉ ADMIN được đổi trạng thái"' : ''}>${opts(v.workflow_status)}</select>${v.reported_again ? ' <span class="badge badge-info" title="Scanner báo lại">báo lại</span>' : ''}${why(v)}</td>
        <td><button class="btn btn-ghost btn-sm" onclick="invRemSave('${jsStr(v.id)}', this)">Lưu</button></td></tr>`).join('');
    box.innerHTML = `<div class="separator"></div><h4 style="margin:12px 0 6px;">Xử lý lỗ hổng (SLA)</h4>` +
      (open.length ? `<div style="overflow-x:auto;"><table class="table"><thead><tr><th>CVE</th><th>Người xử lý</th><th>Hạn</th><th>Trạng thái</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`
        : '<div class="field-hint">Không có lỗ hổng đang mở.</div>');
  };

  window.invRemSave = async function (vulnId, btn) {
    const tr = btn.closest('tr');
    const body = {};
    // only what the user changed: saving never resets a status, reason or date it did not touch
    const assignee = tr.querySelector('.rem-assignee').value.trim();
    if (assignee !== tr.dataset.assignee) { if (assignee) body.assignee = assignee; else body.clear_assignee = true; }
    const due = tr.querySelector('.rem-due').value;
    if (due && due !== tr.dataset.due) body.due_at = due + 'T23:59:59';
    const status = tr.querySelector('.rem-status').value;
    if (status !== tr.dataset.status) {
      body.workflow_status = status;
      if (status === 'RISK_ACCEPTED' || status === 'FALSE_POSITIVE') {
        body.reason = prompt('Lý do (ít nhất 10 ký tự):') || '';
        if (status === 'RISK_ACCEPTED') {
          const days = parseInt(prompt('Chấp nhận trong bao nhiêu ngày (1-365)?', '90'), 10);
          if (!(days > 0 && days <= 365)) { toast('Số ngày không hợp lệ', 'error'); return; }
          body.accepted_until = new Date(Date.now() + days * 86400000).toISOString().slice(0, 19);
        }
      }
    }
    if (!Object.keys(body).length) { toast('Không có thay đổi', 'info'); return; }
    try {
      await api('/api/assets/' + assetId + '/vulns/' + vulnId, { method: 'PATCH', body });
      toast('Đã lưu', 'success');
      if (typeof openAssetDrawer === 'function') openAssetDrawer(assetId);
    } catch (e) { toast('Lỗi: ' + e.message, 'error'); }
  };
})();
