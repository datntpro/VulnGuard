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
    const opts = (cur) => Object.keys(LABEL).filter(s => isAdmin() || (s !== 'RISK_ACCEPTED' && s !== 'FALSE_POSITIVE'))
      .map(s => `<option value="${s}" ${s === cur ? 'selected' : ''}>${LABEL[s]}</option>`).join('');
    const rows = open.map(v => `<tr data-id="${escHtml(v.id)}">
        <td class="text-mono">${escHtml(v.cve)}</td>
        <td><input class="rem-assignee" maxlength="200" value="${escHtml(v.assignee || '')}" placeholder="người xử lý" style="width:130px;"></td>
        <td><input class="rem-due" type="date" value="${v.due_at ? escHtml(String(v.due_at).slice(0, 10)) : ''}">${v.overdue ? ' <span class="badge badge-critical">quá hạn</span>' : ''}</td>
        <td><select class="rem-status">${opts(v.workflow_status)}</select>${v.reported_again ? ' <span class="badge badge-info" title="Scanner báo lại">báo lại</span>' : ''}</td>
        <td><button class="btn btn-ghost btn-sm" onclick="invRemSave('${jsStr(v.id)}', this)">Lưu</button></td></tr>`).join('');
    box.innerHTML = `<div class="separator"></div><h4 style="margin:12px 0 6px;">Xử lý lỗ hổng (SLA)</h4>` +
      (open.length ? `<div style="overflow-x:auto;"><table class="table"><thead><tr><th>CVE</th><th>Người xử lý</th><th>Hạn</th><th>Trạng thái</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`
        : '<div class="field-hint">Không có lỗ hổng đang mở.</div>');
  };

  window.invRemSave = async function (vulnId, btn) {
    const tr = btn.closest('tr');
    const status = tr.querySelector('.rem-status').value;
    const body = { assignee: tr.querySelector('.rem-assignee').value.trim() || null,
                   clear_assignee: !tr.querySelector('.rem-assignee').value.trim() };
    const due = tr.querySelector('.rem-due').value;
    if (due) body.due_at = due + 'T23:59:59';
    body.workflow_status = status;
    if (status === 'RISK_ACCEPTED' || status === 'FALSE_POSITIVE') {
      body.reason = prompt('Lý do (ít nhất 10 ký tự):') || '';
      if (status === 'RISK_ACCEPTED') {
        const days = parseInt(prompt('Chấp nhận trong bao nhiêu ngày (1-365)?', '90'), 10);
        if (!(days > 0 && days <= 365)) { toast('Số ngày không hợp lệ', 'error'); return; }
        body.accepted_until = new Date(Date.now() + days * 86400000).toISOString().slice(0, 19);
      }
    }
    try {
      await api('/api/assets/' + assetId + '/vulns/' + vulnId, { method: 'PATCH', body });
      toast('Đã lưu', 'success');
      if (typeof openAssetDrawer === 'function') openAssetDrawer(assetId);
    } catch (e) { toast('Lỗi: ' + e.message, 'error'); }
  };
})();
