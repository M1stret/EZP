/* EZP — логика интерфейса. Общается с Rust через Tauri IPC (invoke). */
'use strict';

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);

const PDF_FILTER = [{ name: 'PDF', extensions: ['pdf'] }];
const ANY_FILTER = [{ name: 'Все файлы', extensions: ['*'] }];
const FONT_FILTER = [{ name: 'Шрифты', extensions: ['ttf', 'otf'] }];

const ACTION_LABELS = {
  sign_pdf: 'Подписание PDF', sign_file: 'Подписание файла', verify_pdf: 'Проверка PDF',
  verify_file: 'Проверка файла', generate_cert: 'Создание сертификата', batch_sign: 'Пакет',
};

const state = {
  cfg: null, info: null,
  signPath: null, filePath: null, batchFolder: null,
  verifyPath: null, verifySigPath: null, lastSign: null, lastSignFile: null,
  signMode: 'pdf', verifyMode: 'pdf',
};

// ---------------------------------------------------------------------------
// Утилиты
// ---------------------------------------------------------------------------
function icon(name) { return `<svg class="icon"><use href="#i-${name}"/></svg>`; }
function baseName(p) { if (!p) return '—'; const parts = String(p).split(/[\\/]/); return parts[parts.length - 1] || p; }
function dirName(p) { if (!p) return ''; const s = String(p); const i = Math.max(s.lastIndexOf('/'), s.lastIndexOf('\\')); return i >= 0 ? s.slice(0, i) : s; }
function fmtSize(n) { if (n == null) return ''; if (n < 1024) return n + ' Б'; if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' КБ'; return (n / 1024 / 1024).toFixed(2) + ' МБ'; }
function fmtMmss(sec) { const m = Math.floor(sec / 60), s = sec % 60; return `${m}:${String(s).padStart(2, '0')}`; }
function groupFp(fp) { return String(fp || '').replace(/(.{4})/g, '$1 ').trim(); }
function escapeHtml(s) { return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }

function toast(msg, kind = 'ok', ms = 4200) {
  const el = document.createElement('div');
  el.className = 'toast' + (kind === 'ok' ? '' : ' ' + kind);
  el.innerHTML = icon(kind === 'ok' ? 'check' : kind === 'warn' ? 'alert' : 'alert') + `<span>${escapeHtml(msg)}</span>`;
  $('toasts').appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transition = 'opacity .3s'; setTimeout(() => el.remove(), 320); }, ms);
}
function busy(text) { $('busyText').textContent = text; $('busy').classList.remove('hidden'); }
function busyOff() { $('busy').classList.add('hidden'); }

function confirmDialog(title, text, yesLabel = 'Да') {
  return new Promise((resolve) => {
    $('confirmTitle').textContent = title;
    $('confirmText').textContent = text;
    $('confirmYes').textContent = yesLabel;
    $('confirmModal').classList.remove('hidden');
    const done = (v) => { $('confirmModal').classList.add('hidden'); $('confirmYes').onclick = null; $('confirmNo').onclick = null; resolve(v); };
    $('confirmYes').onclick = () => done(true);
    $('confirmNo').onclick = () => done(false);
  });
}

async function pickFile(filters, title) {
  const r = await invoke('plugin:dialog|open', { options: { multiple: false, directory: false, title, filters } });
  return Array.isArray(r) ? (r[0] ?? null) : (r ?? null);
}
async function pickFolder(title) {
  const r = await invoke('plugin:dialog|open', { options: { multiple: false, directory: true, title } });
  return Array.isArray(r) ? (r[0] ?? null) : (r ?? null);
}
async function pickSave(defaultPath, filters, title) {
  return (await invoke('plugin:dialog|save', { options: { defaultPath, filters, title } })) ?? null;
}

async function fileMeta(path) {
  try { return await invoke('file_meta', { path }); } catch { return null; }
}
async function describe(path) {
  const m = await fileMeta(path);
  if (!m) return path;
  return `${fmtSize(m.size)} · ${m.modified ? 'изменён ' + m.modified : ''} · ${dirName(path)}`;
}

// ---------------------------------------------------------------------------
// Пароль
// ---------------------------------------------------------------------------
function openPasswordModal() {
  return new Promise((resolve) => {
    $('pwError').classList.add('hidden');
    $('pwInput').value = '';
    $('pwModal').classList.remove('hidden');
    setTimeout(() => $('pwInput').focus(), 30);
    const close = (v) => { $('pwModal').classList.add('hidden'); $('pwOk').onclick = null; $('pwCancel').onclick = null; $('pwInput').onkeydown = null; resolve(v); };
    const submit = async () => {
      const pw = $('pwInput').value;
      $('pwOk').disabled = true;
      try {
        await invoke('unlock', { password: pw.length ? pw : null });
        updateSecretState();
        close(true);
      } catch (e) {
        $('pwError').textContent = String(e.message || e);
        $('pwError').classList.remove('hidden');
      } finally { $('pwOk').disabled = false; }
    };
    $('pwOk').onclick = submit;
    $('pwCancel').onclick = () => close(false);
    $('pwInput').onkeydown = (ev) => { if (ev.key === 'Enter') submit(); if (ev.key === 'Escape') close(false); };
  });
}

async function ensurePassword() {
  const st = await invoke('secret_state');
  if (st.set) return true;
  return openPasswordModal();
}

async function updateSecretState() {
  let st;
  try { st = await invoke('secret_state'); } catch { return; }
  const pill = $('ttlPill'), box = $('lockCard'), txt = $('lockText'), sub = $('lockSub'), btn = $('lockBtn'), ic = $('lockIcon');
  box.className = 'keybox';
  if (st.set) {
    box.classList.add('unlocked');
    pill.className = 'pill success'; pill.innerHTML = icon('unlock') + `Ключ разблокирован · ${fmtMmss(st.ttl_left)}`;
    ic.innerHTML = '<use href="#i-unlock"/>';
    txt.textContent = 'Ключ разблокирован'; sub.textContent = `Действует ещё ${fmtMmss(st.ttl_left)}`;
    btn.textContent = 'Заблокировать';
    btn.onclick = async () => { await invoke('lock'); updateSecretState(); };
  } else if (st.locked_for > 0) {
    box.classList.add('locked');
    pill.className = 'pill warning'; pill.innerHTML = icon('clock') + `Блокировка на ${st.locked_for} с`;
    ic.innerHTML = '<use href="#i-lock"/>';
    txt.textContent = 'Слишком много попыток'; sub.textContent = `Повторно через ${st.locked_for} с`;
    btn.textContent = 'Ждите…'; btn.onclick = null;
  } else {
    box.classList.add('locked');
    pill.className = 'pill'; pill.innerHTML = icon('lock') + 'Ключ не разблокирован';
    ic.innerHTML = '<use href="#i-lock"/>';
    txt.textContent = 'Ключ заблокирован'; sub.textContent = 'Пароль не введён';
    btn.textContent = 'Ввести…';
    btn.onclick = () => openPasswordModal();
  }
}

// ---------------------------------------------------------------------------
// Навигация
// ---------------------------------------------------------------------------
const PAGE_TITLES = { sign: 'Подписание документов', batch: 'Пакетная подпись', verify: 'Проверка подписей', cert: 'Сертификат и ключ', journal: 'Журнал действий', settings: 'Настройки' };
function showPage(name) {
  document.querySelectorAll('.page').forEach((p) => p.classList.toggle('active', p.id === 'page-' + name));
  document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.page === name));
  $('pageTitle').textContent = PAGE_TITLES[name] || name;
  if (name === 'journal') refreshJournal();
  if (name === 'cert') refreshCert();
  if (name === 'settings') fillSettings();
}
document.querySelectorAll('.nav-item').forEach((b) => (b.onclick = () => showPage(b.dataset.page)));

// ---------------------------------------------------------------------------
// Drag & drop (окно принимает перетаскивание целиком)
// ---------------------------------------------------------------------------
function activeDropzone() {
  if (document.querySelector('#page-sign.active')) return state.signMode === 'pdf' ? $('dzSign') : $('dzFile');
  if (document.querySelector('#page-batch.active')) return $('dzBatch');
  if (document.querySelector('#page-verify.active')) return state.verifyMode === 'pdf' ? $('dzVerify') : $('dzVerifySig');
  return null;
}
async function setupDnD() {
  await listen('tauri://drag-enter', () => activeDropzone()?.classList.add('over'));
  await listen('tauri://drag-leave', () => activeDropzone()?.classList.remove('over'));
  await listen('tauri://drag-drop', async (ev) => {
    const dz = activeDropzone(); dz?.classList.remove('over');
    const paths = (ev.payload && ev.payload.paths) || [];
    if (!paths.length) return;
    const p = paths[0];
    if (dz === $('dzSign')) await setSignPath(p);
    else if (dz === $('dzFile')) await setFilePath(p);
    else if (dz === $('dzBatch')) await setBatchFolder(p);
    else if (dz === $('dzVerify')) await setVerifyPath(p);
    else if (dz === $('dzVerifySig')) await setVerifySigPath(p);
  });
}

// ---------------------------------------------------------------------------
// Подписание
// ---------------------------------------------------------------------------
function setFileCard(cardId, nameId, metaId, path, meta) {
  $(cardId).classList.remove('hidden');
  $(nameId).textContent = baseName(path);
  $(metaId).textContent = meta;
}

async function setSignPath(p) {
  if (!/\.pdf$/i.test(p)) { toast('Нужен PDF-файл', 'err'); return; }
  state.signPath = p;
  setFileCard('signFileCard', 'signFileName', 'signFileMeta', p, await describe(p));
  $('btnSign').disabled = false; $('btnSignAndOpen').disabled = false;
}
async function setFilePath(p) {
  if (/\.sig$/i.test(p)) { toast('Это файл подписи. Выберите сам документ.', 'warn'); return; }
  state.filePath = p;
  setFileCard('fileCard', 'fileName', 'fileMeta', p, await describe(p));
  $('btnSignFile').disabled = false;
}
async function setBatchFolder(p) {
  state.batchFolder = p;
  $('batchCard').classList.remove('hidden');
  $('batchName').textContent = baseName(p) || p;
  const m = await invoke('count_pdfs', { folder: p }).catch(() => null);
  $('batchMeta').textContent = (m ? `${m.count} PDF для подписания · ` : '') + p;
  $('btnBatch').disabled = false;
}

function defaultOut(path) { return path.replace(/\.pdf$/i, '') + '_signed.pdf'; }

async function handleNeedsPassword(e) {
  const msg = String(e.message || e);
  if (/пароль/i.test(msg) && /введите|разблокир/i.test(msg)) { await openPasswordModal(); return true; }
  return false;
}

async function doSign(openAfter) {
  if (!state.signPath) return;
  if (!(await ensurePassword())) return;
  let outPath = null;
  if ($('optAskOut').checked) {
    outPath = await pickSave(defaultOut(state.signPath), PDF_FILTER, 'Куда сохранить подписанный PDF');
    if (!outPath) return;
  }
  busy('Подписываем документ…');
  try {
    const res = await invoke('sign_pdf', { path: state.signPath, outPath, invisible: $('optInvisible').checked, allowActive: $('optAllowActive').checked });
    state.lastSign = res;
    showSignResult(res);
    toast('Подписано: ' + baseName(res.dst));
    if (openAfter) invoke('open_folder', { path: res.dst });
  } catch (e) {
    const msg = String(e.message || e);
    if (/активн/i.test(msg)) {
      if (await confirmDialog('Активное содержимое', `${msg}\n\nПодписать документ всё равно?`, 'Подписать')) {
        $('optAllowActive').checked = true;
        busyOff(); return doSign(openAfter);
      }
    } else if (await handleNeedsPassword(e)) {
      busyOff(); return doSign(openAfter);
    } else {
      toast(msg, 'err', 7000);
    }
  } finally { busyOff(); }
}

function showSignResult(res) {
  $('signEmpty').classList.add('hidden'); $('signFileResult').classList.add('hidden');
  $('signResult').classList.remove('hidden');
  $('resPath').textContent = res.dst;
  $('resPades').textContent = res.pades;
  $('resStamp').textContent = res.invisible ? 'Невидимая подпись' : 'Штамп с QR-кодом';
  $('resTsa').textContent = res.tsa ? res.tsa : 'Нет (подпись без метки времени)';
}

async function doSignFile() {
  if (!state.filePath) return;
  if (!(await ensurePassword())) return;
  busy('Создаём отсоединённую подпись…');
  try {
    const res = await invoke('sign_file', { path: state.filePath });
    state.lastSignFile = res;
    $('signEmpty').classList.add('hidden'); $('signResult').classList.add('hidden');
    $('signFileResult').classList.remove('hidden');
    $('resSigPath').textContent = res.sig_path;
    $('resSigHash').textContent = res.hash;
    toast('Подпись создана: ' + baseName(res.sig_path));
  } catch (e) {
    if (!(await handleNeedsPassword(e))) toast(String(e.message || e), 'err', 7000);
  } finally { busyOff(); }
}

function setupSign() {
  $('dzSign').onclick = async () => { const p = await pickFile(PDF_FILTER, 'Выберите PDF для подписания'); if (p) await setSignPath(p); };
  $('dzSign').onkeydown = (ev) => { if (ev.key === 'Enter' || ev.key === ' ') $('dzSign').click(); };
  $('signFileClear').onclick = () => { state.signPath = null; $('signFileCard').classList.add('hidden'); $('btnSign').disabled = true; $('btnSignAndOpen').disabled = true; };
  $('btnSign').onclick = () => doSign(false);
  $('btnSignAndOpen').onclick = () => doSign(true);
  $('btnOpenFolder').onclick = () => state.lastSign && invoke('open_folder', { path: state.lastSign.dst });
  $('btnVerifyResult').onclick = async () => {
    if (!state.lastSign) return;
    showPage('verify'); setVerifyMode('pdf');
    await setVerifyPath(state.lastSign.dst);
    await doVerifyPdf();
  };

  $('dzFile').onclick = async () => { const p = await pickFile(ANY_FILTER, 'Выберите файл'); if (p) await setFilePath(p); };
  $('fileClear').onclick = () => { state.filePath = null; $('fileCard').classList.add('hidden'); $('btnSignFile').disabled = true; };
  $('btnSignFile').onclick = doSignFile;
  $('btnOpenSigFolder').onclick = () => state.lastSignFile && invoke('open_folder', { path: state.lastSignFile.sig_path });
  $('btnCopyHash').onclick = async () => {
    try { await navigator.clipboard.writeText($('resSigHash').textContent); toast('Скопировано'); } catch { toast('Не удалось скопировать', 'err'); }
  };

  document.querySelectorAll('#signMode .seg-btn').forEach((b) => (b.onclick = () => setSignMode(b.dataset.mode)));
}
function setSignMode(mode) {
  state.signMode = mode;
  document.querySelectorAll('#signMode .seg-btn').forEach((b) => b.classList.toggle('active', b.dataset.mode === mode));
  $('signPdfPane').classList.toggle('hidden', mode !== 'pdf');
  $('signFilePane').classList.toggle('hidden', mode !== 'file');
  const showFile = mode === 'file' && state.lastSignFile;
  $('signResult').classList.toggle('hidden', showFile || !state.lastSign);
  $('signFileResult').classList.toggle('hidden', !showFile);
  $('signEmpty').classList.toggle('hidden', showFile || (mode === 'pdf' && state.lastSign));
}

// ---------------------------------------------------------------------------
// Пакет
// ---------------------------------------------------------------------------
async function doBatch() {
  if (!state.batchFolder) return;
  if (!(await ensurePassword())) return;
  const ok = await confirmDialog('Пакетное подписание', `Все PDF из папки\n${state.batchFolder}\nбудут подписаны в подпапку signed/. Продолжить?`, 'Подписать');
  if (!ok) return;
  $('batchProgress').classList.remove('hidden'); $('batchBar').style.width = '0%'; $('batchText').textContent = '0 / 0';
  $('batchEmpty').classList.add('hidden'); $('batchTable').classList.add('hidden'); $('batchSummary').classList.add('hidden');
  busy('Пакетное подписание…');
  try {
    const rep = await invoke('sign_batch', { folder: state.batchFolder, invisible: $('batchInvisible').checked, allowActive: $('batchAllowActive').checked });
    renderBatch(rep);
  } catch (e) {
    if (!(await handleNeedsPassword(e))) toast(String(e.message || e), 'err', 7000);
  } finally { busyOff(); }
}
function renderBatch(rep) {
  $('batchTable').classList.remove('hidden');
  const tb = $('batchTable').querySelector('tbody'); tb.innerHTML = '';
  for (const it of rep.items) {
    const tr = document.createElement('tr');
    const tag = it.status === 'ok' ? '<span class="tag success">Подписан</span>' : it.status === 'active' ? '<span class="tag warning">Пропущен</span>' : '<span class="tag error">Ошибка</span>';
    tr.innerHTML = `<td>${escapeHtml(it.name)}</td><td>${tag}</td><td class="muted">${escapeHtml(it.message)}</td>`;
    tb.appendChild(tr);
  }
  const s = $('batchSummary'); s.classList.remove('hidden');
  s.innerHTML = `<span class="tag success">Подписано: ${rep.done}</span><span class="tag warning">Пропущено: ${rep.skipped}</span><span class="tag error">Ошибок: ${rep.failed}</span>`;
  $('btnBatchOpen').classList.remove('hidden');
  $('btnBatchOpen').onclick = () => invoke('open_folder', { path: rep.out_dir });
  toast(`Готово: подписано ${rep.done}, пропущено ${rep.skipped}, ошибок ${rep.failed}`, rep.failed ? 'warn' : 'ok');
}
function setupBatch() {
  $('dzBatch').onclick = async () => { const p = await pickFolder('Выберите папку с PDF'); if (p) await setBatchFolder(p); };
  $('batchClear').onclick = () => { state.batchFolder = null; $('batchCard').classList.add('hidden'); $('btnBatch').disabled = true; };
  $('btnBatch').onclick = doBatch;
  listen('batch-progress', (ev) => {
    const p = ev.payload || {}; const total = p.total || 0; const done = p.done || 0;
    $('batchBar').style.width = total ? `${Math.round(done / total * 100)}%` : '0%';
    $('batchText').textContent = `${done} / ${total}`;
  });
}

// ---------------------------------------------------------------------------
// Проверка
// ---------------------------------------------------------------------------
async function setVerifyPath(p) {
  if (!/\.pdf$/i.test(p)) { toast('Нужен PDF-файл', 'err'); return; }
  state.verifyPath = p;
  setFileCard('verifyCard', 'verifyName', 'verifyMeta', p, await describe(p));
  $('btnVerify').disabled = false;
}
async function setVerifySigPath(p) {
  let target = p, sig = null;
  if (/\.sig$/i.test(p)) { sig = p; target = p.replace(/\.sig$/i, ''); } else { sig = p + '.sig'; }
  state.verifySigPath = { target, sig };
  const m = await fileMeta(sig);
  $('verifySigCard').classList.remove('hidden');
  $('verifySigName').textContent = baseName(target) + ' + ' + baseName(sig);
  $('verifySigMeta').textContent = (m ? 'Подпись найдена · ' : 'Подпись .sig не найдена рядом · ') + dirName(target);
  $('btnVerifySig').disabled = false;
}
function statusLine(kind, ic, text) { return `<div class="status-line ${kind}">${icon(ic)}<span>${escapeHtml(text)}</span></div>`; }

async function doVerifyPdf() {
  if (!state.verifyPath) return;
  busy('Проверяем подписи…');
  try {
    const res = await invoke('verify_pdf', { path: state.verifyPath });
    renderVerifyPdf(res);
  } catch (e) {
    renderVerifyFail(String(e.message || e));
  } finally { busyOff(); }
}
function renderVerifyPdf(res) {
  $('verifyEmpty').classList.add('hidden');
  const box = $('verifyResult'); box.classList.remove('hidden'); box.innerHTML = '';
  box.insertAdjacentHTML('beforeend', res.ok
    ? statusLine('ok', 'check', 'Документ подлинный и не изменялся')
    : statusLine('bad', 'alert', 'Проверка не пройдена'));
  for (const s of res.signatures) {
    const good = s.intact && s.valid && s.matched_by && !s.revoked;
    const card = document.createElement('div');
    card.className = 'sig-card';
    const trust = s.matched_by ? s.matched_by : (s.trusted ? 'Цепочка доверенная, но сертификат не из вашего хранилища' : 'Нет');
    const row = (k, v) => `<div><span>${k}</span><span>${escapeHtml(v)}</span></div>`;
    card.innerHTML = `
      <div class="sig-head"><span>Подпись ${s.n}</span><span class="tag ${good ? 'success' : 'error'}">${good ? 'Верна' : 'Есть замечания'}</span></div>
      <dl class="kv" style="margin-bottom:8px"><dt>Подписант</dt><dd>${escapeHtml(s.signer)}</dd></dl>
      <div class="sig-grid">
        ${row('Целостность', s.intact ? 'не нарушена' : 'НАРУШЕНА')}
        ${row('Криптография', s.valid ? 'верна' : 'НЕ ВЕРНА')}
        ${row('Доверие', trust)}
        ${row('Отзыв', s.revoked ? 'СЕРТИФИКАТ ОТОЗВАН' : 'не отозван')}
      </div>
      <dl class="kv" style="margin-top:8px"><dt>Отпечаток</dt><dd><code class="wrap">${groupFp(s.fingerprint)}</code></dd></dl>`;
    box.appendChild(card);
  }
  toast(res.ok ? 'Подпись верна' : 'Проверка не пройдена', res.ok ? 'ok' : 'err');
}
function renderVerifyFail(msg) {
  $('verifyEmpty').classList.add('hidden');
  const box = $('verifyResult'); box.classList.remove('hidden');
  box.innerHTML = statusLine('bad', 'alert', 'Проверка не пройдена') + `<p class="muted">${escapeHtml(msg)}</p>`;
  toast(msg, 'err', 7000);
}
async function doVerifySig() {
  if (!state.verifySigPath) return;
  busy('Проверяем отсоединённую подпись…');
  try {
    const r = await invoke('verify_file', { path: state.verifySigPath.target, sigPath: state.verifySigPath.sig });
    const ok = r.ok && r.trusted_label;
    const box = $('verifyResult'); $('verifyEmpty').classList.add('hidden'); box.classList.remove('hidden');
    const head = ok ? statusLine('ok', 'check', 'Подпись верна, файл не изменялся')
      : r.ok ? statusLine('warn', 'alert', 'Подпись верна, но подписант не из вашего хранилища')
      : statusLine('bad', 'alert', 'Подпись не соответствует файлу');
    box.innerHTML = `${head}
      <dl class="kv">
        <dt>Файл</dt><dd>${escapeHtml(state.verifySigPath.target)}</dd>
        <dt>Доверие</dt><dd>${escapeHtml(r.trusted_label || 'Нет')}</dd>
        <dt>Отпечаток подписанта</dt><dd><code class="wrap">${groupFp(r.signer_fingerprint)}</code></dd>
      </dl>`;
    toast(ok ? 'Подпись верна' : 'Проверка не пройдена', ok ? 'ok' : 'err');
  } catch (e) { renderVerifyFail(String(e.message || e)); } finally { busyOff(); }
}
function setVerifyMode(mode) {
  state.verifyMode = mode;
  document.querySelectorAll('#verifyMode .seg-btn').forEach((b) => b.classList.toggle('active', b.dataset.mode === mode));
  $('verifyPdfPane').classList.toggle('hidden', mode !== 'pdf');
  $('verifySigPane').classList.toggle('hidden', mode !== 'sig');
  $('verifyResult').classList.add('hidden'); $('verifyEmpty').classList.remove('hidden');
}
function setupVerify() {
  document.querySelectorAll('#verifyMode .seg-btn').forEach((b) => (b.onclick = () => setVerifyMode(b.dataset.mode)));
  $('dzVerify').onclick = async () => { const p = await pickFile(PDF_FILTER, 'Выберите подписанный PDF'); if (p) await setVerifyPath(p); };
  $('verifyClear').onclick = () => { state.verifyPath = null; $('verifyCard').classList.add('hidden'); $('btnVerify').disabled = true; };
  $('btnVerify').onclick = doVerifyPdf;
  $('dzVerifySig').onclick = async () => { const p = await pickFile(ANY_FILTER, 'Выберите файл (подпись .sig — рядом)'); if (p) await setVerifySigPath(p); };
  $('verifySigClear').onclick = () => { state.verifySigPath = null; $('verifySigCard').classList.add('hidden'); $('btnVerifySig').disabled = true; };
  $('btnVerifySig').onclick = doVerifySig;
}

// ---------------------------------------------------------------------------
// Сертификат
// ---------------------------------------------------------------------------
async function refreshCert() {
  const st = await invoke('cert_status');
  $('certEmpty').classList.toggle('hidden', st.exists);
  $('certInfo').classList.toggle('hidden', !st.exists);
  $('genTitle').textContent = st.exists ? 'Пересоздать ключ (старый будет архивирован)' : 'Создать ключ и сертификат';
  const b = $('certBadge');
  if (!st.exists) { b.textContent = 'Нет ключа'; b.className = 'tag warning'; return; }
  const i = st.info; if (!i) return;
  $('cCn').textContent = i.common_name || '—';
  $('cOrg').textContent = i.organization || '—';
  $('cSerial').textContent = i.serial_hex || '—';
  $('cValid').textContent = `${i.not_before} — ${i.not_after}`;
  const d = i.days_left;
  $('cDays').textContent = d == null ? '—' : d >= 0 ? `${d} дн.` : 'Истёк';
  $('cFp').textContent = groupFp(i.fingerprint_grouped.replace(/\s+/g, ''));
  if (d != null && d <= 30) { b.textContent = d < 0 ? 'Истёк' : `Истекает через ${d} дн.`; b.className = 'tag error'; }
  else { b.textContent = 'Действует'; b.className = 'tag success'; }
}
function pwWarnings() {
  const pw = $('genPw').value; const w = [];
  if (pw && pw.length < 10) w.push('Короче 10 символов');
  if (pw && /^\d+$/.test(pw)) w.push('Только цифры');
  if (pw && pw.length >= 10) {
    const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].map((r) => r.test(pw)).filter(Boolean).length;
    if (classes < 3) w.push('Мало разнообразия: нужны буквы обоих регистров, цифры или символы');
  }
  if (['password', '12345678', 'qwerty123', 'пароль'].includes(pw.toLowerCase())) w.push('Словарный пароль');
  $('genWarnings').innerHTML = w.map((x) => `<div>${escapeHtml(x)}</div>`).join('');
}
function setupCert() {
  $('btnCopyFp').onclick = async () => { try { await navigator.clipboard.writeText($('cFp').textContent.replace(/\s+/g, '')); toast('Отпечаток скопирован'); } catch { toast('Не удалось скопировать', 'err'); } };
  $('btnOpenCertDir').onclick = () => invoke('open_folder', { path: state.info.cert_path });
  $('genPw').oninput = $('genPw2').oninput = pwWarnings;
  $('btnGen').onclick = async () => {
    const pw = $('genPw').value, pw2 = $('genPw2').value;
    if (pw !== pw2) { toast('Пароли не совпадают', 'err'); return; }
    if (pw && pw.length < 10) { toast('Пароль короче 10 символов — это небезопасно', 'warn'); }
    if (!pw) { if (!(await confirmDialog('Ключ без пароля', 'Создать ключ БЕЗ пароля? Любой, кто получит cert.pfx, сможет подписывать от вашего имени.', 'Создать без пароля'))) return; }
    const exists = !$('certInfo').classList.contains('hidden');
    if (exists && !(await confirmDialog('Пересоздать ключ', 'Текущий сертификат будет перенесён в архив. Старые подписи продолжат проверяться, но новые документы будут подписываться уже новым ключом. Продолжить?', 'Пересоздать'))) return;
    busy('Создаём RSA-ключ и сертификат…');
    try {
      const bits = Number($('genBits').value), days = Number($('genDays').value), cn = $('genCn').value.trim();
      const cur = await invoke('load_config');
      cur.key_size = bits; cur.valid_days = days; if (cn) cur.common_name = cn;
      await invoke('save_config', { cfg: cur }); state.cfg = cur;
      const info = await invoke('generate_cert', { password: pw || null });
      toast('Ключ и сертификат созданы');
      if (info.archived) toast('Старый сертификат архивирован: ' + baseName(info.archived), 'warn', 7000);
      $('genPw').value = ''; $('genPw2').value = '';
      await refreshCert(); await updateSecretState(); fillSettings();
    } catch (e) { toast(String(e.message || e), 'err', 8000); } finally { busyOff(); }
  };
}

// ---------------------------------------------------------------------------
// Журнал
// ---------------------------------------------------------------------------
async function refreshJournal() {
  try {
    const ch = await invoke('journal_chain');
    const b = $('chainBadge');
    b.textContent = `Цепочка: ${ch.intact ? 'целостна' : 'НАРУШЕНА'} · ${ch.count} зап.`;
    b.className = 'tag ' + (ch.intact ? 'success' : 'error');
    const rows = await invoke('journal', { limit: 500 });
    const tb = $('journalBody'); tb.innerHTML = '';
    if (!rows.length) { tb.innerHTML = '<tr><td colspan="5" class="muted">Журнал пуст.</td></tr>'; return; }
    for (const r of rows) {
      const tr = document.createElement('tr');
      const rc = r.result === 'ok' ? 'success' : r.result === 'fail' ? 'error' : '';
      tr.innerHTML = `<td>${r.id}</td><td class="mono">${escapeHtml(r.ts)}</td><td>${escapeHtml(ACTION_LABELS[r.action] || r.action)}</td><td title="${escapeHtml(r.input_path)}">${escapeHtml(baseName(r.input_path) || '—')}</td><td><span class="tag ${rc}">${escapeHtml(r.result)}</span></td>`;
      tb.appendChild(tr);
    }
  } catch (e) { $('journalBody').innerHTML = `<tr><td colspan="5" class="muted">${escapeHtml(String(e.message || e))}</td></tr>`; }
}
function setupJournal() {
  $('btnRefreshJournal').onclick = refreshJournal;
  $('btnExportCsv').onclick = async () => {
    const p = await pickSave('audit_export.csv', [{ name: 'CSV', extensions: ['csv'] }], 'Экспорт журнала');
    if (!p) return;
    try { await invoke('export_csv', { path: p }); toast('CSV сохранён: ' + baseName(p)); } catch (e) { toast(String(e.message || e), 'err'); }
  };
}

// ---------------------------------------------------------------------------
// Настройки
// ---------------------------------------------------------------------------
function fillSettings() {
  const c = state.cfg; if (!c) return;
  const f = $('settingsForm');
  f.querySelectorAll('[name]').forEach((el) => {
    const n = el.name;
    if (n.startsWith('stamp_box_')) { el.value = c.stamp_box[Number(n.slice(-1))]; return; }
    if (n === 'stamp_color_pick') { el.value = /^#[0-9a-f]{6}$/i.test(c.stamp_color) ? c.stamp_color : '#21305f'; return; }
    if (el.type === 'checkbox') el.checked = !!c[n]; else el.value = c[n] ?? '';
  });
  drawStampPreview();
}
function readSettings() {
  const c = { ...state.cfg, stamp_box: [...state.cfg.stamp_box] };
  $('settingsForm').querySelectorAll('[name]').forEach((el) => {
    const n = el.name;
    if (n === 'stamp_color_pick') return;
    if (n.startsWith('stamp_box_')) { c.stamp_box[Number(n.slice(-1))] = Number(el.value); return; }
    if (el.type === 'checkbox') c[n] = el.checked;
    else if (el.type === 'number') c[n] = Number(el.value);
    else c[n] = el.value;
  });
  return c;
}
function setupSettings() {
  $('settingsForm').addEventListener('submit', (ev) => ev.preventDefault()); // Enter в поле не перезагружает страницу
  $('btnSaveSettings').onclick = async () => {
    const c = readSettings();
    try {
      await invoke('save_config', { cfg: c }); state.cfg = c;
      $('saveMsg').textContent = 'Настройки сохранены в config.json.';
      toast('Настройки сохранены');
    } catch (e) { $('saveMsg').textContent = String(e.message || e); toast(String(e.message || e), 'err', 7000); }
  };
  $('btnReloadSettings').onclick = async () => { state.cfg = await invoke('load_config'); fillSettings(); $('saveMsg').textContent = ''; };
  $('btnOpenDataDir').onclick = () => invoke('open_folder', { path: state.info.data_dir });
  $('btnPickFont').onclick = async () => { const p = await pickFile(FONT_FILTER, 'Выберите TTF/OTF с кириллицей'); if (p) { $('settingsForm').font_path.value = p; } };
  $('settingsForm').querySelectorAll('[name]').forEach((el) => (el.oninput = drawStampPreview));
  $('settingsForm').stamp_color_pick.oninput = () => { $('settingsForm').stamp_color.value = $('settingsForm').stamp_color_pick.value; drawStampPreview(); };
  $('settingsForm').stamp_color.oninput = () => { const v = $('settingsForm').stamp_color.value; if (/^#[0-9a-f]{6}$/i.test(v)) $('settingsForm').stamp_color_pick.value = v; drawStampPreview(); };
}
// Пример штампа: пропорции stamp_box, цвет, размер шрифта, QR слева.
function drawStampPreview() {
  const f = $('settingsForm'); const cv = $('stampCanvas'); const ctx = cv.getContext('2d');
  const [x, y, w, h] = [0, 1, 2, 3].map((i) => Number(f['stamp_box_' + i].value) || 100);
  const color = /^#[0-9a-f]{6}$/i.test(f.stamp_color.value) ? f.stamp_color.value : '#21305f';
  const fs = Number(f.stamp_font_size.value) || 8, leading = Number(f.stamp_leading.value) || fs + 2;
  const k = cv.width / Math.max(w, 1); cv.height = Math.round(h * k);
  ctx.setTransform(1, 0, 0, 1, 0, 0); ctx.clearRect(0, 0, cv.width, cv.height);
  ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, cv.width, cv.height);
  ctx.strokeStyle = color; ctx.lineWidth = k; ctx.strokeRect(k / 2, k / 2, cv.width - k, cv.height - k);
  let textX = 9 * k;
  const url = f.verify_url.value.trim();
  if (url) {
    const side = (h - 12) * k; const ox = 9 * k, oy = 6 * k; const n = 21, m = side / n;
    for (let i = 0; i < n; i++) for (let j = 0; j < n; j++) {
      const finder = (i < 7 && j < 7) || (i >= n - 7 && j < 7) || (i < 7 && j >= n - 7);
      const on = finder ? !((i === 1 || i === 5 || j === 1 || j === 5) && i < 7 && j < 7 && !(i === 2 || i === 3 || i === 4 || j === 2 || j === 3 || j === 4)) || (i >= 2 && i <= 4 && j >= 2 && j <= 4) : ((i * 7 + j * 13 + i * j) % 5 < 2);
      ctx.fillStyle = on ? '#000' : '#fff'; ctx.fillRect(ox + j * m, oy + i * m, m, m);
    }
    textX = ox + side + 6 * k;
  }
  const fp = 'ABCD EFGH 1234 5678 9ABC DEF0 1122 3344'.split(' ');
  const lines = [f.stamp_header.value || 'Документ подписан электронной подписью', state.cfg?.common_name || 'Иванов Иван Иванович', '08.12.2026 10:00 UTC', 'Сертификат (SHA-256):', fp.slice(0, 4).join(' ') + ' ' + fp.slice(4, 8).join(' '), fp.slice(8).join(' '), 'Самоподписанный сертификат'];
  ctx.fillStyle = color; ctx.font = `${fs * k}px "Segoe UI", Arial, sans-serif`; ctx.textBaseline = 'top';
  let yy = 5 * k;
  for (const ln of lines) { ctx.fillText(ln, textX, yy, cv.width - textX - 5 * k); yy += leading * k; }
}

// ---------------------------------------------------------------------------
// Старт
// ---------------------------------------------------------------------------
(async function init() {
  try {
    state.info = await invoke('app_info');
    $('version').textContent = 'Версия ' + state.info.version;
    $('setDataDir').textContent = state.info.data_dir;
    $('setConfigPath').textContent = state.info.config_path;
    $('setAuditPath').textContent = state.info.audit_path;
    $('setTrustDir').textContent = state.info.trust_dir;
    $('setPageLocked').textContent = state.info.page_locked ? 'Страницы памяти с паролем заблокированы (mlock/VirtualLock)' : 'Обычная память';
  } catch (e) { console.error(e); }
  state.cfg = await invoke('load_config');
  setupSign(); setupBatch(); setupVerify(); setupCert(); setupJournal(); setupSettings();
  await setupDnD();
  fillSettings(); updateSecretState(); refreshCert(); refreshJournal();
  setInterval(updateSecretState, 1000);
})();
