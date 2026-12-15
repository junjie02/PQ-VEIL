// PQ-VEIL Web Platform Frontend (Schema v1.0)
// Forward-compatible with Phase 2 ZKP proofs & Phase 3 incremental verification.

const state = {
  identities: [],
  images: [],
  lastIssuedSk: null,

  // Issuer tab
  issuerImageB64: null,
  issuerImgObj: null,
  issuerW: 0,
  issuerH: 0,
  issuerRules: [],

  // Editor & Sanitizer tab
  selectedImageDetail: null,
  editorImgObj: null,
  currentBundle: null,

  // Verifier tab
  verifierImageDetail: null,
};

const $ = (id) => document.getElementById(id);

function escHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function showToast(msg, isErr = false) {
  const t = $('toast');
  t.textContent = msg;
  t.className = isErr ? 'toast toast-err' : 'toast';
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => t.classList.add('hidden'), 3600);
}

async function api(path, options = {}) {
  const res = await fetch('/api/v1' + path, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  const data = await res.json();
  if (!res.ok || data.error) {
    const code = data.error_code ? `[${data.error_code}] ` : '';
    throw new Error(code + (data.message || `HTTP ${res.status}`));
  }
  return data;
}

function shortHex(h) {
  if (!h) return '-';
  return h.length > 20 ? `${h.slice(0, 12)}...${h.slice(-8)}` : h;
}

function downloadJson(filename, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// --- Tab Navigation ---
document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
    btn.classList.add('active');
    $('tab-' + btn.dataset.tab).classList.add('active');
    if (btn.dataset.tab === 'editor' || btn.dataset.tab === 'verifier') {
      refreshImages();
    }
  });
});

// --- Status & Identities ---
async function refreshStatus() {
  const s = await api('/status');
  $('ca-fp').textContent = `CA ML-DSA: ${s.ca_pk_fingerprint}`;
}

async function refreshIdentities() {
  const data = await api('/identities');
  state.identities = data.identities;

  const tbody = $('identities-tbody');
  tbody.innerHTML = '';
  for (const id of state.identities) {
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><strong>${escHtml(id.user_id)}</strong></td>
      <td><span class="role-tag">${escHtml(id.role)}</span></td>
      <td class="mono">${escHtml(id.pk_fingerprint)}</td>
      <td class="mono">${Number(id.pk_bytes_len)} B</td>
    `;
    tbody.appendChild(tr);
  }

  // Populate role dropdowns
  const issuers = state.identities.filter((i) => i.role === 'Issuer');
  const editors = state.identities.filter((i) => i.role === 'Editor');
  fillSelect('auth-issuer-select', issuers.map((i) => i.user_id));
  fillSelect('rule-editor-select', editors.map((i) => i.user_id));
  fillSelect('offline-editor-select', editors.map((i) => i.user_id));
}

function fillSelect(id, values) {
  const sel = $(id);
  const prev = sel.value;
  sel.innerHTML = '';
  for (const v of values) {
    const opt = document.createElement('option');
    opt.value = v;
    opt.textContent = v;
    sel.appendChild(opt);
  }
  if (values.includes(prev)) sel.value = prev;
}

$('btn-refresh-ids').addEventListener('click', () => refreshIdentities().then(() => showToast('已刷新身份列表')));

$('btn-issue-id').addEventListener('click', async () => {
  try {
    const user_id = $('id-user-input').value.trim();
    const role = $('id-role-select').value;
    const res = await api('/identities/issue', {
      method: 'POST',
      body: JSON.stringify({ user_id, role }),
    });
    state.lastIssuedSk = res;
    $('issued-sk-box').classList.remove('hidden');
    $('issued-sk-preview').textContent = JSON.stringify(
      {
        schema_version: res.schema_version,
        user_id: res.summary.user_id,
        role: res.summary.role,
        pk_fingerprint: res.summary.pk_fingerprint,
        sk_bytes_len: res.offline_secret_key.bytes.length,
      },
      null,
      2
    );
    $('id-user-input').value = '';
    await refreshIdentities();
    showToast(`已签发 ML-DSA-65 身份：${res.summary.user_id} (${res.summary.role})`);
  } catch (e) {
    showToast(e.message, true);
  }
});

$('btn-download-sk').addEventListener('click', () => {
  if (!state.lastIssuedSk) return;
  downloadJson(`${state.lastIssuedSk.summary.user_id}_ml_dsa_key.json`, state.lastIssuedSk);
});

// --- TAB 2: Issuer Workbench ---
function loadImageToIssuer(b64) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => {
      state.issuerImageB64 = b64;
      state.issuerImgObj = img;
      state.issuerW = img.width;
      state.issuerH = img.height;
      renderIssuerCanvas();
      $('issuer-canvas-meta').textContent = `图像尺寸: ${img.width} × ${img.height} px | 叶块: ${$('auth-block-size').value}×${$('auth-block-size').value}`;
      resolve();
    };
    img.onerror = reject;
    img.src = b64;
  });
}

function renderIssuerCanvas(dragRect = null) {
  const canvas = $('issuer-canvas');
  const ctx = canvas.getContext('2d');
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  if (!state.issuerImgObj) return;

  const w = state.issuerW;
  const h = state.issuerH;
  const scale = Math.min(384 / w, 384 / h);
  canvas.width = Math.round(w * scale);
  canvas.height = Math.round(h * scale);
  ctx.imageSmoothingEnabled = false;
  ctx.drawImage(state.issuerImgObj, 0, 0, canvas.width, canvas.height);

  const b = parseInt($('auth-block-size').value, 10) || 16;
  const allRects = state.issuerRules.map((r) => r.rect);
  if (dragRect) allRects.push(dragRect);

  // Highlight quadtree leaves covered by rules
  const gxMax = Math.ceil(w / b);
  const gyMax = Math.ceil(h / b);
  for (let by = 0; by < gyMax; by++) {
    for (let bx = 0; bx < gxMax; bx++) {
      const lx0 = bx * b, ly0 = by * b, lx1 = lx0 + b, ly1 = ly0 + b;
      let editablePixels = 0;
      let totalInImg = 0;
      for (let py = ly0; py < Math.min(ly1, h); py++) {
        for (let px = lx0; px < Math.min(lx1, w); px++) {
          totalInImg++;
          if (allRects.some((r) => px >= r.x0 && px < r.x1 && py >= r.y0 && py < r.y1)) {
            editablePixels++;
          }
        }
      }
      if (editablePixels > 0) {
        const isFull = editablePixels === b * b;
        ctx.fillStyle = isFull ? 'rgba(34,197,94,0.28)' : 'rgba(250,204,21,0.32)';
        ctx.fillRect(lx0 * scale, ly0 * scale, b * scale, b * scale);
      }
      ctx.strokeStyle = 'rgba(148,163,184,0.35)';
      ctx.lineWidth = 1;
      ctx.strokeRect(lx0 * scale, ly0 * scale, b * scale, b * scale);
    }
  }

  // Draw explicit rule rectangles
  state.issuerRules.forEach((rule, idx) => {
    const r = rule.rect;
    ctx.strokeStyle = idx % 2 === 0 ? '#38bdf8' : '#f472b6';
    ctx.lineWidth = 2;
    ctx.strokeRect(r.x0 * scale, r.y0 * scale, (r.x1 - r.x0) * scale, (r.y1 - r.y0) * scale);
    ctx.fillStyle = '#fff';
    ctx.font = 'bold 11px monospace';
    ctx.fillText(rule.editor_id, r.x0 * scale + 4, r.y0 * scale + 13);
  });

  if (dragRect) {
    ctx.strokeStyle = '#fbbf24';
    ctx.setLineDash([4, 3]);
    ctx.lineWidth = 2;
    ctx.strokeRect(
      dragRect.x0 * scale,
      dragRect.y0 * scale,
      (dragRect.x1 - dragRect.x0) * scale,
      (dragRect.y1 - dragRect.y0) * scale
    );
    ctx.setLineDash([]);
  }
}

function attachCanvasDrag(canvasId, getDims, onDrag, onEnd) {
  const canvas = $(canvasId);
  let start = null;
  const toImgCoords = (e) => {
    const dims = getDims();
    if (!dims) return null;
    const rect = canvas.getBoundingClientRect();
    const x = Math.max(0, Math.min(dims.w, Math.round(((e.clientX - rect.left) / rect.width) * dims.w)));
    const y = Math.max(0, Math.min(dims.h, Math.round(((e.clientY - rect.top) / rect.height) * dims.h)));
    return { x, y };
  };
  canvas.addEventListener('mousedown', (e) => {
    start = toImgCoords(e);
  });
  canvas.addEventListener('mousemove', (e) => {
    if (!start) return;
    const cur = toImgCoords(e);
    if (!cur) return;
    const r = {
      x0: Math.min(start.x, cur.x),
      y0: Math.min(start.y, cur.y),
      x1: Math.max(start.x, cur.x),
      y1: Math.max(start.y, cur.y),
    };
    onDrag(r);
  });
  window.addEventListener('mouseup', () => {
    if (!start) return;
    start = null;
    onEnd();
  });
}

attachCanvasDrag(
  'issuer-canvas',
  () => (state.issuerImgObj ? { w: state.issuerW, h: state.issuerH } : null),
  (r) => {
    $('rule-x0').value = r.x0;
    $('rule-y0').value = r.y0;
    $('rule-x1').value = r.x1;
    $('rule-y1').value = r.y1;
    renderIssuerCanvas(r);
  },
  () => renderIssuerCanvas()
);

$('auth-block-size').addEventListener('change', () => {
  if (state.issuerImgObj) {
    $('issuer-canvas-meta').textContent = `图像尺寸: ${state.issuerW} × ${state.issuerH} px | 叶块: ${$('auth-block-size').value}×${$('auth-block-size').value}`;
    renderIssuerCanvas();
  }
});

$('btn-load-sample').addEventListener('click', async () => {
  try {
    const data = await api('/sample-image');
    await loadImageToIssuer(data.image_b64);
    showToast('已加载内置 128×128 敏感区域演示样图');
  } catch (e) {
    showToast(e.message, true);
  }
});

$('issuer-file-input').addEventListener('change', (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => loadImageToIssuer(reader.result).then(() => showToast(`已载入图像：${file.name}`));
  reader.readAsDataURL(file);
});

function renderRulesList() {
  const ul = $('rules-list');
  ul.innerHTML = '';
  state.issuerRules.forEach((r, idx) => {
    const opsDesc = r.allowed_ops
      .map((o) => {
        if (o === 'Redact') return 'Redact';
        if (o.BoxBlur) return `BoxBlur(≤${o.BoxBlur.max_radius})`;
        if (o.Mosaic) return `Mosaic(≤${o.Mosaic.max_cell_size})`;
        return JSON.stringify(o);
      })
      .join(', ');
    const li = document.createElement('li');
    li.innerHTML = `
      <span><strong>${escHtml(r.editor_id)}</strong> · [${r.rect.x0},${r.rect.y0})→[${r.rect.x1},${r.rect.y1}) · <code>${escHtml(opsDesc)}</code></span>
      <button class="btn btn-sm btn-danger" data-idx="${idx}">删除</button>
    `;
    li.querySelector('button').addEventListener('click', () => {
      state.issuerRules.splice(idx, 1);
      renderRulesList();
      renderIssuerCanvas();
    });
    ul.appendChild(li);
  });
}

$('btn-add-rule').addEventListener('click', () => {
  const editor_id = $('rule-editor-select').value;
  if (!editor_id) return showToast('请先选择编辑者', true);
  const rect = {
    x0: parseInt($('rule-x0').value, 10),
    y0: parseInt($('rule-y0').value, 10),
    x1: parseInt($('rule-x1').value, 10),
    y1: parseInt($('rule-y1').value, 10),
  };
  if (rect.x1 <= rect.x0 || rect.y1 <= rect.y0) {
    return showToast('矩形区域无效（需要 x1 > x0 且 y1 > y0）', true);
  }
  const allowed_ops = [];
  if ($('op-allow-blur').checked) {
    allowed_ops.push({ BoxBlur: { max_radius: parseInt($('op-max-radius').value, 10) || 2 } });
  }
  if ($('op-allow-redact').checked) {
    allowed_ops.push('Redact');
  }
  if ($('op-allow-mosaic').checked) {
    allowed_ops.push({ Mosaic: { max_cell_size: parseInt($('op-max-cell').value, 10) || 8 } });
  }
  if (allowed_ops.length === 0) return showToast('请至少勾选一种允许的编辑操作', true);

  state.issuerRules.push({ editor_id, rect, allowed_ops });
  renderRulesList();
  renderIssuerCanvas();
});

$('btn-add-dual-preset').addEventListener('click', async () => {
  if (!state.issuerImgObj) {
    const data = await api('/sample-image');
    await loadImageToIssuer(data.image_b64);
  }
  state.issuerRules = [
    {
      editor_id: 'editor_alice',
      rect: { x0: 12, y0: 12, x1: 60, y1: 60 },
      allowed_ops: [{ BoxBlur: { max_radius: 2 } }],
    },
    {
      editor_id: 'editor_bob',
      rect: { x0: 64, y0: 72, x1: 120, y1: 116 },
      allowed_ops: ['Redact', { Mosaic: { max_cell_size: 8 } }],
    },
  ];
  renderRulesList();
  renderIssuerCanvas();
  showToast('已载入双编辑者预设规则（Alice 模糊头像区 + Bob 遮挡/打码铭牌区）');
});

$('btn-clear-rules').addEventListener('click', () => {
  state.issuerRules = [];
  renderRulesList();
  renderIssuerCanvas();
});

$('btn-sign-auth').addEventListener('click', async () => {
  try {
    if (!state.issuerImageB64) return showToast('请先加载或上传图像', true);
    if (state.issuerRules.length === 0) return showToast('请至少添加一条授权规则', true);
    const body = {
      title: $('auth-title').value,
      issuer_id: $('auth-issuer-select').value,
      image_b64: state.issuerImageB64,
      block_size: parseInt($('auth-block-size').value, 10),
      lch_profile: $('auth-lch-profile').value,
      rules: state.issuerRules,
    };
    const res = await api('/auth/sign', { method: 'POST', body: JSON.stringify(body) });
    const s = res.summary;
    const box = $('sign-auth-result');
    box.className = 'result-box result-ok';
    box.innerHTML = `
      <strong>✓ 来源授权凭证 (AuthCert) 签发成功</strong>（耗时 <strong>${s.sign_elapsed_ms.toFixed(1)} ms</strong>）
      <div class="mono" style="margin-top:6px;">
        img_id: ${shortHex(s.img_id_hex)}<br/>
        R_orig: ${shortHex(s.r_orig_hex)}<br/>
        R_auth (稳定授权根): <strong>${shortHex(s.r_auth_hex)}</strong><br/>
        四叉树: depth=${s.depth}, 可编辑叶块=${s.editable_leaves_count}/${s.total_leaves_count}, LCH=${s.lch_profile}
      </div>
    `;
    await refreshImages(s.img_id_hex);
    showToast('AuthCert 签发成功！可切换至 Tab ③ 进行离线编辑与净化实验');
  } catch (e) {
    const box = $('sign-auth-result');
    box.className = 'result-box result-err';
    box.textContent = `签发失败：${e.message}`;
    showToast(e.message, true);
  }
});

// --- Shared Image List & Detail ---
async function refreshImages(selectId = null) {
  const data = await api('/images');
  state.images = data.images;

  for (const selId of ['editor-image-select', 'verifier-image-select']) {
    const sel = $(selId);
    const prev = selectId || sel.value;
    sel.innerHTML = '';
    if (state.images.length === 0) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = '（暂无已授权图像，请先在 Tab ② 签发 AuthCert）';
      sel.appendChild(opt);
    } else {
      for (const img of state.images) {
        const opt = document.createElement('option');
        opt.value = img.img_id_hex;
        opt.textContent = `${img.title} (${img.width}×${img.height}, 已编辑 ${img.edit_count} 次) [${img.img_id_hex.slice(0, 8)}]`;
        sel.appendChild(opt);
      }
      if (state.images.some((i) => i.img_id_hex === prev)) sel.value = prev;
    }
  }

  if ($('editor-image-select').value) {
    await loadEditorImage($('editor-image-select').value);
  }
  if ($('verifier-image-select').value) {
    await loadVerifierImage($('verifier-image-select').value);
  }
}

$('btn-refresh-images-editor').addEventListener('click', () => refreshImages());
$('btn-refresh-images-verifier').addEventListener('click', () => refreshImages());
$('editor-image-select').addEventListener('change', (e) => loadEditorImage(e.target.value));
$('verifier-image-select').addEventListener('change', (e) => loadVerifierImage(e.target.value));

// --- TAB 3: Offline Editor & Sanitizer ---
async function loadEditorImage(imgIdHex) {
  if (!imgIdHex) return;
  const detail = await api(`/images/${imgIdHex}`);
  state.selectedImageDetail = detail;

  const img = new Image();
  img.onload = () => {
    state.editorImgObj = img;
    renderEditorCanvas();
  };
  img.src = detail.current_png_b64;

  // Update roots & timeline
  const s = detail.summary;
  $('chain-roots-box').innerHTML = `
    <div class="mono">
      R_orig (初始内容根): ${shortHex(s.r_orig_hex)}<br/>
      R_curr (当前内容根): <strong>${shortHex(s.r_current_hex)}</strong><br/>
      R_auth (稳定授权根): <strong style="color:#4ade80">${shortHex(s.r_auth_hex)}</strong>（全程恒定不变）<br/>
      已认证编辑次数: <strong>${s.edit_count}</strong> | 当前随机量叶块数: ${detail.current_randomness_leaves}
    </div>
  `;

  const tl = $('steps-timeline');
  if (detail.steps.length === 0) {
    tl.innerHTML = '<div class="hint">尚无编辑记录（当前为原始授权版本）。</div>';
  } else {
    tl.innerHTML = detail.steps
      .map(
        (st) => `
      <div class="step-card">
        <div class="row-between">
          <strong>Step #${Number(st.step_index)} · ${escHtml(st.editor_id)}</strong>
          <span class="mono">${st.elapsed_ms.toFixed(1)} ms</span>
        </div>
        <div class="mono">
          op=${escHtml(JSON.stringify(st.op))} | 适配叶块=${Number(st.adapted_leaves_count)} | proof=${escHtml(st.proof_mode)}<br/>
          ${escHtml(shortHex(st.r_old_hex))} → ${escHtml(shortHex(st.r_new_hex))}
        </div>
      </div>`
      )
      .join('');
  }
}

function renderEditorCanvas(dragRect = null) {
  const canvas = $('editor-canvas');
  const ctx = canvas.getContext('2d');
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  if (!state.editorImgObj || !state.selectedImageDetail) return;

  const detail = state.selectedImageDetail;
  const w = detail.summary.width;
  const h = detail.summary.height;
  const scale = Math.min(384 / w, 384 / h);
  canvas.width = Math.round(w * scale);
  canvas.height = Math.round(h * scale);
  ctx.imageSmoothingEnabled = false;
  ctx.drawImage(state.editorImgObj, 0, 0, canvas.width, canvas.height);

  // Draw authorized rule boxes (dashed)
  detail.rules.forEach((rule, idx) => {
    const r = rule.rect;
    ctx.strokeStyle = idx % 2 === 0 ? 'rgba(56,189,248,0.85)' : 'rgba(244,114,182,0.85)';
    ctx.setLineDash([5, 3]);
    ctx.lineWidth = 1.5;
    ctx.strokeRect(r.x0 * scale, r.y0 * scale, (r.x1 - r.x0) * scale, (r.y1 - r.y0) * scale);
    ctx.fillStyle = '#fff';
    ctx.font = 'bold 11px monospace';
    ctx.fillText(rule.editor_id, r.x0 * scale + 3, r.y0 * scale + 12);
  });
  ctx.setLineDash([]);

  // Draw selected edit box
  const er = dragRect || {
    x0: parseInt($('edit-x0').value, 10) || 0,
    y0: parseInt($('edit-y0').value, 10) || 0,
    x1: parseInt($('edit-x1').value, 10) || 0,
    y1: parseInt($('edit-y1').value, 10) || 0,
  };
  if (er.x1 > er.x0 && er.y1 > er.y0) {
    ctx.fillStyle = 'rgba(251,191,36,0.22)';
    ctx.fillRect(er.x0 * scale, er.y0 * scale, (er.x1 - er.x0) * scale, (er.y1 - er.y0) * scale);
    ctx.strokeStyle = '#fbbf24';
    ctx.lineWidth = 2;
    ctx.strokeRect(er.x0 * scale, er.y0 * scale, (er.x1 - er.x0) * scale, (er.y1 - er.y0) * scale);
  }
}

attachCanvasDrag(
  'editor-canvas',
  () =>
    state.selectedImageDetail
      ? { w: state.selectedImageDetail.summary.width, h: state.selectedImageDetail.summary.height }
      : null,
  (r) => {
    $('edit-x0').value = r.x0;
    $('edit-y0').value = r.y0;
    $('edit-x1').value = r.x1;
    $('edit-y1').value = r.y1;
    renderEditorCanvas(r);
  },
  () => renderEditorCanvas()
);

$('offline-op-type').addEventListener('change', () => {
  const t = $('offline-op-type').value;
  const lbl = $('offline-param-label');
  const inp = $('offline-param-val');
  if (t === 'BoxBlur') {
    lbl.textContent = '模糊半径 radius (1..32)';
    inp.value = 2;
    inp.disabled = false;
  } else if (t === 'Mosaic') {
    lbl.textContent = '马赛克格子 cell_size (2..64)';
    inp.value = 8;
    inp.disabled = false;
  } else {
    lbl.textContent = '遮挡颜色（固定纯黑 [0,0,0]）';
    inp.value = 0;
    inp.disabled = true;
  }
});

$('btn-create-bundle').addEventListener('click', async () => {
  try {
    const img_id_hex = $('editor-image-select').value;
    if (!img_id_hex) return showToast('请先选择已授权图像', true);
    const editor_id = $('offline-editor-select').value;
    const rect = {
      x0: parseInt($('edit-x0').value, 10),
      y0: parseInt($('edit-y0').value, 10),
      x1: parseInt($('edit-x1').value, 10),
      y1: parseInt($('edit-y1').value, 10),
    };
    const opType = $('offline-op-type').value;
    const paramVal = parseInt($('offline-param-val').value, 10) || 2;
    let op;
    if (opType === 'BoxBlur') op = { BoxBlur: { radius: paramVal } };
    else if (opType === 'Mosaic') op = { Mosaic: { cell_size: paramVal } };
    else op = { Redact: { color: [0, 0, 0] } };

    const res = await api('/offline/create-bundle', {
      method: 'POST',
      body: JSON.stringify({ img_id_hex, editor_id, rect, op }),
    });
    state.currentBundle = res.versioned_bundle;

    $('bundle-preview-box').classList.remove('hidden');
    $('bundle-preview-img').src = res.preview_png_b64;
    $('bundle-meta').innerHTML = `
      <div><strong>req_id:</strong> <code>${escHtml(res.versioned_bundle.bundle.request.req_id)}</code></div>
      <div><strong>编辑者:</strong> ${escHtml(editor_id)}</div>
      <div><strong>写入叶块 W:</strong> ${Number(res.write_leaves_count)} | <strong>只读邻域叶块 N:</strong> ${Number(res.neighborhood_leaves_count)}</div>
      <div><strong>证明载体:</strong> <code>${escHtml(res.versioned_bundle.proof_payload.mode)}</code></div>
      <div><strong>离线打包耗时:</strong> ${res.elapsed_ms.toFixed(1)} ms</div>
    `;
    showToast('离线编辑包 EditBundle 已生成！点击右侧「提交执行净化」');
  } catch (e) {
    showToast(e.message, true);
  }
});

$('btn-download-bundle').addEventListener('click', () => {
  if (!state.currentBundle) return;
  downloadJson(`${state.currentBundle.bundle.request.req_id}_bundle.json`, state.currentBundle);
});

async function submitBundleToSanitizer(versionedBundle) {
  const box = $('sanitize-result-box');
  try {
    const res = await api('/sanitizer/submit', {
      method: 'POST',
      body: JSON.stringify({ versioned_bundle: versionedBundle }),
    });
    box.className = 'result-box result-ok';
    box.innerHTML = `
      <strong>✓ 平台净化成功，已签发 <code>EditReceipt</code></strong>（耗时 <strong>${res.elapsed_ms.toFixed(1)} ms</strong>）
      <div class="mono" style="margin-top:6px;">
        R_auth 保持不变: <strong style="color:#4ade80">${res.r_auth_preserved ? 'YES ✓' : 'NO'}</strong> (${shortHex(res.r_auth_hex)})<br/>
        内容根更新: ${shortHex(res.r_old_hex)} → ${shortHex(res.r_new_hex)}<br/>
        MP12-LCH 适配叶块数: ${res.adapted_leaves_count} | 累计编辑次数: ${res.edit_count}
      </div>
    `;
    await refreshImages(versionedBundle.img_id_hex);
    showToast('净化成功！稳定授权根 R_auth 严格保持不变');
  } catch (e) {
    box.className = 'result-box result-err';
    box.innerHTML = `<strong>✗ 平台净化拒绝</strong><div style="margin-top:4px;">${escHtml(e.message)}</div>`;
    showToast(e.message, true);
  }
}

$('btn-submit-bundle').addEventListener('click', () => {
  if (!state.currentBundle) return showToast('请先在左侧生成离线编辑包', true);
  submitBundleToSanitizer(state.currentBundle);
});

$('import-bundle-file').addEventListener('change', (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    try {
      const parsed = JSON.parse(reader.result);
      submitBundleToSanitizer(parsed);
    } catch (err) {
      showToast('Bundle JSON 解析失败：' + err.message, true);
    }
  };
  reader.readAsText(file);
});

// --- TAB 4: Verifier ---
async function loadVerifierImage(imgIdHex) {
  if (!imgIdHex) return;
  const detail = await api(`/images/${imgIdHex}`);
  state.verifierImageDetail = detail;
  $('verify-orig-img').src = detail.orig_png_b64;
  $('verify-curr-img').src = detail.current_png_b64;
}

$('btn-run-verify').addEventListener('click', async () => {
  try {
    const img_id_hex = $('verifier-image-select').value;
    if (!img_id_hex) return showToast('请先选择待验证图像', true);
    const verify_mode = $('verify-mode-select').value;
    const fault_injection = $('verify-fault-select').value;

    const res = await api('/verifier/verify', {
      method: 'POST',
      body: JSON.stringify({ img_id_hex, verify_mode, fault_injection }),
    });

    const box = $('verify-verdict-box');
    const cls = res.ok ? 'verdict-banner verdict-ok' : 'verdict-banner verdict-err';
    const icon = res.ok ? '✓' : '✗';
    box.className = cls;
    box.innerHTML = `
      <h3>${icon} ${escHtml(res.verdict)}</h3>
      <p style="margin:0 0 10px;">${escHtml(res.detail)}</p>
      <div class="mono">
        验证模式: ${escHtml(res.verify_mode)} | 注入反例: ${escHtml(res.fault_injection)} | 耗时: ${res.elapsed_ms.toFixed(1)} ms<br/>
        ${res.error_code ? `错误码: <strong>${escHtml(res.error_code)}</strong><br/>` : ''}
        R_orig: ${escHtml(shortHex(res.r_orig_hex))}<br/>
        R_curr: ${escHtml(shortHex(res.r_current_hex))}<br/>
        R_auth (预期稳定根): ${escHtml(shortHex(res.r_auth_expected_hex))}
      </div>
    `;
  } catch (e) {
    const box = $('verify-verdict-box');
    box.className = 'verdict-banner verdict-err';
    box.innerHTML = `<h3>✗ 验证请求被拦截</h3><p style="margin:0;">${escHtml(e.message)}</p>`;
    showToast(e.message, true);
  }
});

// --- Bootstrap ---
(async function init() {
  try {
    await refreshStatus();
    await refreshIdentities();
    await refreshImages();
  } catch (e) {
    showToast('连接后端失败：' + e.message, true);
  }
})();
