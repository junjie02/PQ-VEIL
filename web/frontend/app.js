// PQ-VEIL Web Platform Frontend (v3.0 — Phase 1 + Phase 2 HierFold-PQ + Phase 3 Incremental Cache)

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
  showToast._timer = setTimeout(() => t.classList.add('hidden'), 3800);
}

async function withBusy(btn, busyText, fn) {
  if (!btn) return fn();
  const prevText = btn.textContent;
  btn.disabled = true;
  btn.textContent = busyText;
  try {
    return await fn();
  } finally {
    btn.disabled = false;
    btn.textContent = prevText;
  }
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
function switchTab(tabName) {
  document.querySelectorAll('.tab-btn').forEach((b) => {
    b.classList.toggle('active', b.dataset.tab === tabName);
  });
  document.querySelectorAll('.tab-panel').forEach((p) => {
    p.classList.toggle('active', p.id === 'tab-' + tabName);
  });
  if (tabName === 'editor' || tabName === 'verifier') {
    refreshImages();
  }
}

document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

document.addEventListener('click', (e) => {
  const gotoBtn = e.target.closest('[data-goto-tab]');
  if (gotoBtn) {
    switchTab(gotoBtn.dataset.gotoTab);
  }
});

// --- Status & Identities ---
async function refreshStatus() {
  const s = await api('/status');
  $('ca-fp').textContent = `CA ML-DSA: ${s.ca_pk_fingerprint} · 缓存 ${s.cached_images_count || 0}`;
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

$('btn-refresh-ids').addEventListener('click', () =>
  refreshIdentities().then(() => showToast('已刷新身份列表'))
);

$('btn-issue-id').addEventListener('click', async () => {
  await withBusy($('btn-issue-id'), '正在签发 ML-DSA-65...', async () => {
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
});

$('btn-download-sk').addEventListener('click', () => {
  if (!state.lastIssuedSk) return;
  downloadJson(`${state.lastIssuedSk.summary.user_id}_ml_dsa_key.json`, state.lastIssuedSk);
});

// --- One-Click Quick Demo ---
$('btn-quick-demo').addEventListener('click', async () => {
  await withBusy($('btn-quick-demo'), '正在初始化演示场景...', async () => {
    try {
      const sample = await api('/sample-image');
      await loadImageToIssuer(sample.image_b64);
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

      const res = await api('/auth/sign', {
        method: 'POST',
        body: JSON.stringify({
          title: '医疗脱敏演示图 (Quick Demo)',
          issuer_id: $('auth-issuer-select').value || 'issuer_hospital',
          image_b64: state.issuerImageB64,
          block_size: 16,
          lch_profile: 'fast_test',
          rules: state.issuerRules,
        }),
      });
      await refreshImages(res.summary.img_id_hex);
      await refreshStatus();
      switchTab('editor');
      fillEditorAllowedRegion();
      showToast('演示场景已就绪！可直接点击「离线执行编辑并生成零知识证明包」');
    } catch (e) {
      showToast('一键初始化失败：' + e.message, true);
    }
  });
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

  const gxMax = Math.ceil(w / b);
  const gyMax = Math.ceil(h / b);
  for (let by = 0; by < gyMax; by++) {
    for (let bx = 0; bx < gxMax; bx++) {
      const lx0 = bx * b, ly0 = by * b, lx1 = lx0 + b, ly1 = ly0 + b;
      let editablePixels = 0;
      for (let py = ly0; py < Math.min(ly1, h); py++) {
        for (let px = lx0; px < Math.min(lx1, w); px++) {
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
      ctx.strokeStyle = 'rgba(148,163,184,0.32)';
      ctx.lineWidth = 1;
      ctx.strokeRect(lx0 * scale, ly0 * scale, b * scale, b * scale);
    }
  }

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
  canvas.addEventListener('mousedown', (e) => { start = toImgCoords(e); });
  canvas.addEventListener('mousemove', (e) => {
    if (!start) return;
    const cur = toImgCoords(e);
    if (!cur) return;
    onDrag({
      x0: Math.min(start.x, cur.x),
      y0: Math.min(start.y, cur.y),
      x1: Math.max(start.x, cur.x),
      y1: Math.max(start.y, cur.y),
    });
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
      <span><strong>${escHtml(r.editor_id)}</strong> · [${Number(r.rect.x0)},${Number(r.rect.y0)})→[${Number(r.rect.x1)},${Number(r.rect.y1)}) · <code>${escHtml(opsDesc)}</code></span>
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
  if ($('op-allow-redact').checked) allowed_ops.push('Redact');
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
  await withBusy($('btn-sign-auth'), '正在构建双根并签发 AuthCert...', async () => {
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
        <div class="row-between">
          <strong>✓ 来源授权凭证 (AuthCert) 签发成功（${s.sign_elapsed_ms.toFixed(1)} ms）</strong>
          <button class="btn btn-sm btn-primary" data-goto-tab="editor">下一步：前往离线编辑 →</button>
        </div>
        <div class="mono" style="margin-top:6px;">
          img_id: ${escHtml(shortHex(s.img_id_hex))}<br/>
          R_orig: ${escHtml(shortHex(s.r_orig_hex))}<br/>
          R_auth (稳定授权根): <strong>${escHtml(shortHex(s.r_auth_hex))}</strong><br/>
          四叉树: depth=${Number(s.depth)}, 可编辑叶块=${Number(s.editable_leaves_count)}/${Number(s.total_leaves_count)}, LCH=${escHtml(s.lch_profile)}
        </div>
      `;
      await refreshImages(s.img_id_hex);
      showToast('AuthCert 签发成功！可进入 Step 3 进行离线编辑与 ZKP 净化');
    } catch (e) {
      const box = $('sign-auth-result');
      box.className = 'result-box result-err';
      box.textContent = `签发失败：${e.message}`;
      showToast(e.message, true);
    }
  });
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
      opt.textContent = '（暂无已授权图像，请点击顶部「🚀 一键初始化演示场景」）';
      sel.appendChild(opt);
    } else {
      for (const img of state.images) {
        const opt = document.createElement('option');
        opt.value = img.img_id_hex;
        const cacheMark = img.cached_in_verifier ? ' · 已缓存' : '';
        opt.textContent = `${img.title} (${img.width}×${img.height}, 已编辑 ${img.edit_count} 次${cacheMark}) [${img.img_id_hex.slice(0, 8)}]`;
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

  const s = detail.summary;
  $('chain-roots-box').innerHTML = `
    <div class="mono">
      R_orig (初始内容根): ${escHtml(shortHex(s.r_orig_hex))}<br/>
      R_curr (当前内容根): <strong>${escHtml(shortHex(s.r_current_hex))}</strong><br/>
      R_auth (稳定授权根): <strong style="color:#4ade80">${escHtml(shortHex(s.r_auth_hex))}</strong>（全程恒定不变）<br/>
      已认证编辑次数: <strong>${Number(s.edit_count)}</strong> | 当前随机量叶块数: ${Number(detail.current_randomness_leaves)}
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
          op=${escHtml(JSON.stringify(st.op))} | 适配叶块=${Number(st.adapted_leaves_count)} | proof=<strong>${escHtml(st.proof_mode)}</strong><br/>
          ${escHtml(shortHex(st.r_old_hex))} → ${escHtml(shortHex(st.r_new_hex))}
        </div>
      </div>`
      )
      .join('');
  }
}

function fillEditorAllowedRegion() {
  if (!state.selectedImageDetail) return;
  const editorId = $('offline-editor-select').value;
  const rule = state.selectedImageDetail.rules.find((r) => r.editor_id === editorId);
  if (!rule) {
    showToast(`当前图像未给 ${editorId} 分配授权区域`, true);
    return;
  }
  $('edit-x0').value = rule.rect.x0;
  $('edit-y0').value = rule.rect.y0;
  $('edit-x1').value = rule.rect.x1;
  $('edit-y1').value = rule.rect.y1;

  // Pick first allowed op automatically
  const firstOp = rule.allowed_ops[0];
  if (firstOp === 'Redact') {
    $('offline-op-type').value = 'Redact';
  } else if (firstOp && firstOp.Mosaic) {
    $('offline-op-type').value = 'Mosaic';
  } else {
    $('offline-op-type').value = 'BoxBlur';
  }
  $('offline-op-type').dispatchEvent(new Event('change'));
  if (firstOp && firstOp.BoxBlur) $('offline-param-val').value = firstOp.BoxBlur.max_radius;
  if (firstOp && firstOp.Mosaic) $('offline-param-val').value = Math.min(4, firstOp.Mosaic.max_cell_size);
  renderEditorCanvas();
}

$('btn-fill-allowed-rect').addEventListener('click', () => {
  fillEditorAllowedRegion();
  showToast('已自动填充当前编辑者的合法授权区域与允许算子');
});

$('btn-fill-outofbounds-rect').addEventListener('click', () => {
  if (!state.selectedImageDetail) return;
  const w = state.selectedImageDetail.summary.width;
  const h = state.selectedImageDetail.summary.height;
  $('edit-x0').value = 0;
  $('edit-y0').value = 0;
  $('edit-x1').value = Math.min(w, 80);
  $('edit-y1').value = Math.min(h, 80);
  renderEditorCanvas();
  showToast('已填入越界区域 [0,0)→[80,80)，提交净化时将触发 POLICY_VIOLATION 拦截');
});

$('offline-editor-select').addEventListener('change', () => {
  if (state.selectedImageDetail) fillEditorAllowedRegion();
});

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
    inp.value = 4;
    inp.disabled = false;
  } else {
    lbl.textContent = '遮挡颜色（固定纯黑 [0,0,0]）';
    inp.value = 0;
    inp.disabled = true;
  }
});

$('btn-create-bundle').addEventListener('click', async () => {
  await withBusy($('btn-create-bundle'), '正在生成 HierFold-PQ 128-bit 零知识证明...', async () => {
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

      const enable_hierfold_zkp = $('enable-hierfold-zkp').checked;

      const res = await api('/offline/create-bundle', {
        method: 'POST',
        body: JSON.stringify({ img_id_hex, editor_id, rect, op, enable_hierfold_zkp }),
      });
      state.currentBundle = res.versioned_bundle;

      $('bundle-preview-box').classList.remove('hidden');
      $('bundle-preview-img').src = res.preview_png_b64;
      const zkpHtml = res.zkp_prove_ms != null
        ? `<div style="color:#6ee7b7"><strong>HierFold-PQ ZKP:</strong> ${res.zkp_prove_ms.toFixed(1)} ms · <strong>${res.zkp_proof_kb.toFixed(2)} KB</strong> (C1+C2+C3)</div>`
        : `<div><strong>证明模式:</strong> Phase 1 确定性参考（未启用 ZKP）</div>`;

      $('bundle-meta').innerHTML = `
        <div><strong>req_id:</strong> <code>${escHtml(res.versioned_bundle.bundle.request.req_id)}</code></div>
        <div><strong>编辑者:</strong> ${escHtml(editor_id)}</div>
        <div><strong>写入叶块 W:</strong> ${Number(res.write_leaves_count)} | <strong>只读邻域 N:</strong> ${Number(res.neighborhood_leaves_count)}</div>
        ${zkpHtml}
        <div><strong>离线总耗时:</strong> ${res.elapsed_ms.toFixed(1)} ms</div>
      `;
      showToast('离线编辑包已生成！点击「立即提交右侧净化」完成上链适配');
    } catch (e) {
      showToast(e.message, true);
    }
  });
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
      <div class="row-between">
        <strong>✓ 平台净化成功，已签发 <code>EditReceipt</code>（${res.elapsed_ms.toFixed(1)} ms）</strong>
        <button class="btn btn-sm btn-primary" data-goto-tab="verifier">下一步：前往验证者核验 →</button>
      </div>
      <div class="mono" style="margin-top:6px;">
        R_auth 保持不变: <strong style="color:#4ade80">${res.r_auth_preserved ? 'YES ✓' : 'NO'}</strong> (${escHtml(shortHex(res.r_auth_hex))})<br/>
        内容根更新: ${escHtml(shortHex(res.r_old_hex))} → ${escHtml(shortHex(res.r_new_hex))}<br/>
        MP12-LCH 适配叶块数: ${Number(res.adapted_leaves_count)} | 累计编辑次数: ${Number(res.edit_count)}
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
  withBusy($('btn-submit-bundle'), '正在核验 ZKP 并执行 LCH 适配...', () =>
    submitBundleToSanitizer(state.currentBundle)
  );
});

$('btn-quick-submit').addEventListener('click', () => {
  if (!state.currentBundle) return;
  withBusy($('btn-quick-submit'), '正在净化...', () =>
    submitBundleToSanitizer(state.currentBundle)
  );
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

// --- TAB 4: Verifier & Phase 3 Incremental Cache ---
async function loadVerifierImage(imgIdHex) {
  if (!imgIdHex) return;
  const detail = await api(`/images/${imgIdHex}`);
  state.verifierImageDetail = detail;
  $('verify-orig-img').src = detail.orig_png_b64;
  $('verify-curr-img').src = detail.current_png_b64;

  const badge = $('verifier-cache-badge');
  if (detail.summary.cached_in_verifier) {
    badge.className = 'pill pill-ok';
    badge.textContent = '可信子树已缓存 ✓';
  } else {
    badge.className = 'pill pill-reserved';
    badge.textContent = '未缓存（首次将冷启动）';
  }
}

function renderVerifyResult(res) {
  const box = $('verify-verdict-box');
  const cls = res.ok ? 'verdict-banner verdict-ok' : 'verdict-banner verdict-err';
  const icon = res.ok ? '✓' : '✗';
  box.className = cls;
  box.innerHTML = `
    <h3>${icon} ${escHtml(res.verdict)}</h3>
    <p style="margin:0 0 8px;">${escHtml(res.detail)}</p>
    ${res.zkp_detail ? `<p style="margin:0 0 8px; color:#93c5fd; font-size:12px;">🔐 ${escHtml(res.zkp_detail)}</p>` : ''}
    <div class="mono">
      验证模式: <strong>${escHtml(res.verify_mode)}</strong> | 注入反例: ${escHtml(res.fault_injection)} | 总耗时: <strong>${res.elapsed_ms.toFixed(2)} ms</strong><br/>
      ${res.error_code ? `错误码: <strong>${escHtml(res.error_code)}</strong><br/>` : ''}
      R_orig: ${escHtml(shortHex(res.r_orig_hex))}<br/>
      R_curr: ${escHtml(shortHex(res.r_current_hex))}<br/>
      R_auth: ${escHtml(shortHex(res.r_auth_expected_hex))}
    </div>
  `;

  const telBox = $('verify-telemetry-box');
  telBox.classList.remove('hidden');
  const reusePct = res.total_leaves > 0 ? Math.round((res.reused_leaves / res.total_leaves) * 100) : 0;
  telBox.innerHTML = `
    <div class="metric-box">
      <div class="metric-label">可信缓存状态</div>
      <div class="metric-val" style="color:${res.cache_hit ? '#4ade80' : '#94a3b8'}">${res.cache_hit ? 'HIT 命中' : 'COLD 冷启动'}</div>
    </div>
    <div class="metric-box">
      <div class="metric-label">叶块复用率 (${Number(res.reused_leaves)}/${Number(res.total_leaves)})</div>
      <div class="metric-val">${reusePct}%</div>
      <div class="progress-track"><div class="progress-fill" style="width:${reusePct}%"></div></div>
    </div>
    <div class="metric-box">
      <div class="metric-label">重算叶块 / 内部节点</div>
      <div class="metric-val">${Number(res.recomputed_leaves)} / ${Number(res.recomputed_internal_nodes)}</div>
    </div>
    <div class="metric-box">
      <div class="metric-label">本次校验步数</div>
      <div class="metric-val">${Number(res.verified_new_steps)} 步</div>
    </div>
    <div class="metric-box">
      <div class="metric-label">缓存摘要占用</div>
      <div class="metric-val">${(res.cache_digest_bytes / 1024).toFixed(2)} KB</div>
    </div>
    <div class="metric-box">
      <div class="metric-label">端到端验证耗时</div>
      <div class="metric-val">${res.elapsed_ms.toFixed(2)} ms</div>
    </div>
  `;
}

async function runVerify(fault_injection = 'none') {
  const img_id_hex = $('verifier-image-select').value;
  if (!img_id_hex) return showToast('请先选择待验证图像', true);
  const verify_mode = $('verify-mode-select').value;
  try {
    const res = await api('/verifier/verify', {
      method: 'POST',
      body: JSON.stringify({ img_id_hex, verify_mode, fault_injection }),
    });
    renderVerifyResult(res);
    await refreshStatus();
    await loadVerifierImage(img_id_hex);
    if (fault_injection !== 'none') {
      showToast(res.ok ? '警告：攻击未被拦截！' : `🛡️ 攻击已成功拦截 (${res.error_code || 'INVALID'})`, res.ok);
    } else {
      showToast(`验证完成：${res.verdict} (${res.elapsed_ms.toFixed(2)} ms)`);
    }
  } catch (e) {
    const box = $('verify-verdict-box');
    box.className = 'verdict-banner verdict-err';
    box.innerHTML = `<h3>✗ 验证请求被拦截</h3><p style="margin:0;">${escHtml(e.message)}</p>`;
    showToast(e.message, true);
  }
}

$('btn-run-verify').addEventListener('click', () =>
  withBusy($('btn-run-verify'), '正在执行密码学验证...', () => runVerify('none'))
);

document.querySelectorAll('.btn-attack').forEach((btn) => {
  btn.addEventListener('click', () => {
    const fault = btn.dataset.fault;
    runVerify(fault);
  });
});

$('btn-clear-cache').addEventListener('click', async () => {
  try {
    const res = await api('/verifier/cache/clear', { method: 'POST' });
    await refreshStatus();
    await refreshImages($('verifier-image-select').value);
    showToast(res.message);
  } catch (e) {
    showToast(e.message, true);
  }
});

$('btn-compare-modes').addEventListener('click', async () => {
  const img_id_hex = $('verifier-image-select').value;
  if (!img_id_hex) return showToast('请先选择待验证图像', true);

  await withBusy($('btn-compare-modes'), '正在实测 Full vs. 增量缓存...', async () => {
    try {
      await api('/verifier/cache/clear', { method: 'POST' });
      const resFull = await api('/verifier/verify', {
        method: 'POST',
        body: JSON.stringify({ img_id_hex, verify_mode: 'full', fault_injection: 'none' }),
      });
      const resInc = await api('/verifier/verify', {
        method: 'POST',
        body: JSON.stringify({ img_id_hex, verify_mode: 'cached_incremental', fault_injection: 'none' }),
      });
      renderVerifyResult(resInc);
      await refreshStatus();
      await loadVerifierImage(img_id_hex);

      const fullMs = Math.max(resFull.elapsed_ms, 0.01);
      const incMs = Math.max(resInc.elapsed_ms, 0.01);
      const speedup = fullMs / incMs;
      const maxMs = Math.max(fullMs, incMs);

      const incLabel = resInc.recomputed_leaves === 0
        ? `热缓存重验，复用 ${Number(resInc.reused_leaves)}/${Number(resInc.total_leaves)}`
        : `增量更新，复用 ${Number(resInc.reused_leaves)}/${Number(resInc.total_leaves)}`;

      $('compare-modes-box').classList.remove('hidden');
      $('compare-speedup-pill').textContent = `加速比 ${speedup.toFixed(1)}×`;
      $('compare-bars-wrap').innerHTML = `
        <div class="bar-row">
          <span><strong>Full</strong>（全树 ${Number(resFull.recomputed_leaves)} 叶块）</span>
          <div class="bar-track"><div class="bar-fill-full" style="width:${(fullMs / maxMs * 100).toFixed(1)}%"></div></div>
          <span class="mono"><strong>${fullMs.toFixed(2)} ms</strong></span>
        </div>
        <div class="bar-row">
          <span><strong>CachedIncremental</strong>（${incLabel}）</span>
          <div class="bar-track"><div class="bar-fill-inc" style="width:${Math.max(4, (incMs / maxMs * 100)).toFixed(1)}%"></div></div>
          <span class="mono" style="color:#4ade80"><strong>${incMs.toFixed(2)} ms</strong></span>
        </div>
        <div class="hint" style="margin:2px 0 0;">提示：此对比测试同一版本下的全树重算 vs. 热缓存命中重验；若在 Tab ③ 再执行 1 次新局部编辑后直接点击「执行正常密码学验证」，可观察真实增量叶块更新耗时。</div>
      `;
      showToast(`对比完成：Full ${fullMs.toFixed(2)} ms → 增量缓存 ${incMs.toFixed(2)} ms (${speedup.toFixed(1)}× 加速)`);
    } catch (e) {
      showToast(e.message, true);
    }
  });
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
