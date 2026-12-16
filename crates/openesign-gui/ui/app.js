/* OpenESign — логика интерфейса. Общается с Rust через Tauri IPC (invoke). */
'use strict';

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);

const PDF_FILTER = [{ name: 'PDF', extensions: ['pdf'] }];
const ANY_FILTER = [{ name: 'Все файлы', extensions: ['*'] }];
const FONT_FILTER = [{ name: 'Шрифты', extensions: ['ttf', 'otf'] }];
const MODULE_FILTER = [
  { name: 'Модуль PKCS#11', extensions: ['dll', 'so', 'dylib'] },
  { name: 'Все файлы', extensions: ['*'] },
];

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
// Недавние файлы
// ---------------------------------------------------------------------------
const RECENT_ACTION_LABEL = { sign: 'Подпись', 'sign-file': 'Файл', verify: 'Проверка', batch: 'Папка' };
const RECENT_ACTION_ICON = { sign: 'pen', 'sign-file': 'file', verify: 'shield', batch: 'folder' };

async function addHistory(action, path) {
  try { await invoke('history_add', { action, path }); await refreshHistory(); } catch (e) { console.error(e); }
}
async function refreshHistory() {
  const block = $('recentBlock'), list = $('recentList');
  if (!block || !list) return;
  let items = [];
  try { items = await invoke('history_list', { limit: 8 }); } catch (e) { console.error(e); return; }
  if (!items.length) { block.classList.add('hidden'); return; }
  block.classList.remove('hidden');
  list.innerHTML = '';
  for (const it of items) {
    const b = document.createElement('button');
    b.className = 'recent-item';
    b.title = it.path;
    b.innerHTML = `${icon(RECENT_ACTION_ICON[it.action] || 'file')}<span class="recent-name">${escapeHtml(baseName(it.path))}</span><span class="recent-action">${escapeHtml(RECENT_ACTION_LABEL[it.action] || it.action)}</span>`;
    b.onclick = () => openRecent(it);
    list.appendChild(b);
  }
}
async function openRecent(it) {
  try {
    if (it.action === 'sign') { showPage('sign'); setSignMode('pdf'); await setSignPath(it.path); }
    else if (it.action === 'sign-file') { showPage('sign'); setSignMode('file'); await setFilePath(it.path); }
    else if (it.action === 'verify') { showPage('verify'); setVerifyMode('pdf'); await setVerifyPath(it.path); }
    else if (it.action === 'batch') { showPage('batch'); await setBatchFolder(it.path); }
  } catch (e) { toast(String(e.message || e), 'err'); }
}

// ---------------------------------------------------------------------------
// Профили настроек
// ---------------------------------------------------------------------------
async function refreshProfiles(selected) {
  const sel = $('profileSelect'); if (!sel) return;
  let names = [];
  try { names = await invoke('profiles_list'); } catch (e) { console.error(e); }
  sel.innerHTML = '<option value="">— без профиля —</option>';
  for (const n of names) {
    const o = document.createElement('option'); o.value = n; o.textContent = n; sel.appendChild(o);
  }
  if (selected && names.includes(selected)) sel.value = selected;
}
function setupProfiles() {
  const sel = $('profileSelect'); if (!sel) return;
  $('btnProfileSave').onclick = async () => {
    const name = $('profileName').value.trim();
    if (!name) { toast('Введите имя профиля', 'warn'); return; }
    try {
      const names = await invoke('profile_save', { name, cfg: readSettings() });
      $('profileName').value = '';
      await refreshProfiles(name);
      toast('Профиль «' + name + '» сохранён (' + names.length + ')');
    } catch (e) { toast(String(e.message || e), 'err'); }
  };
  $('btnProfileDelete').onclick = async () => {
    const name = sel.value;
    if (!name) { toast('Выберите профиль для удаления', 'warn'); return; }
    if (!(await confirmDialog('Удалить профиль', `Удалить профиль «${name}»?`, 'Удалить'))) return;
    try { await invoke('profile_delete', { name }); await refreshProfiles(); toast('Профиль удалён'); }
    catch (e) { toast(String(e.message || e), 'err'); }
  };
  sel.onchange = async () => {
    const name = sel.value;
    if (!name) return;
    if (!(await confirmDialog('Применить профиль', `Заполнить форму значениями профиля «${name}»?\nНесохранённые изменения формы будут потеряны.`, 'Применить'))) { await refreshProfiles(); return; }
    try {
      const cfg = await invoke('profile_apply', { name });
      fillSettings(cfg);
      toast('Профиль «' + name + '» применён — проверьте и нажмите «Сохранить»');
    } catch (e) { toast(String(e.message || e), 'err'); }
  };
  refreshProfiles();
}

// ---------------------------------------------------------------------------
// Проверка обновлений
// ---------------------------------------------------------------------------
async function checkUpdates() {
  try {
    const info = await invoke('update_check');
    if (!info || !info.update_available) return;
    if (sessionStorage.getItem('openesign_update_dismissed') === info.latest) return;
    $('updateText').textContent = `Доступна новая версия OpenESign ${info.latest} (у вас ${info.current})`;
    $('updateOpenBtn').onclick = () => invoke('open_url', { url: info.url });
    $('updateDismissBtn').onclick = () => {
      sessionStorage.setItem('openesign_update_dismissed', info.latest);
      $('updateBanner').classList.add('hidden');
    };
    $('updateBanner').classList.remove('hidden');
  } catch (e) { console.error('update check failed', e); }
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
document.addEventListener('keydown', (ev) => {
  if (!(ev.ctrlKey || ev.metaKey) || ev.key !== 'Enter') return;
  if ($('page-sign').classList.contains('active')) {
    if (state.signMode === 'pdf' && !$('btnSign').disabled) $('btnSign').click();
    else if (state.signMode === 'file' && !$('btnSignFile').disabled) $('btnSignFile').click();
  } else if ($('page-verify').classList.contains('active')) {
    if (state.verifyMode === 'pdf' && !$('btnVerify').disabled) $('btnVerify').click();
    else if (state.verifyMode === 'sig' && !$('btnVerifySig').disabled) $('btnVerifySig').click();
  }
});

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
  const note = $('signExistingSigs');
  if (note) {
    try {
      const n = await invoke('pdf_signature_count', { path: p });
      if (n > 0) {
        note.textContent = `В PDF уже есть подписей: ${n} — будет добавлена ${n + 1}-я. DocMDP применяется только к первой (сертифицирующей) подписи.`;
        note.classList.remove('hidden');
      } else {
        note.classList.add('hidden');
      }
    } catch { note.classList.add('hidden'); }
  }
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
  const useToken = tokenSignEnabled();
  if (!useToken && !(await ensurePassword())) return;
  let outPath = null;
  if ($('optAskOut').checked) {
    outPath = await pickSave(defaultOut(state.signPath), PDF_FILTER, 'Куда сохранить подписанный PDF');
    if (!outPath) return;
  }
  busy(useToken ? 'Подписываем токеном…' : 'Подписываем документ…');
  try {
    let res;
    if (useToken) {
      res = await tokenSign((pin) => invoke('sign_pdf_token', { path: state.signPath, outPath, invisible: $('optInvisible').checked, allowActive: $('optAllowActive').checked, pin }), 'Введите PIN токена');
      if (!res) { busyOff(); return; }
    } else {
      res = await invoke('sign_pdf', { path: state.signPath, outPath, invisible: $('optInvisible').checked, allowActive: $('optAllowActive').checked });
    }
    state.lastSign = res;
    showSignResult(res);
    addHistory('sign', state.signPath);
    toast('Подписано: ' + baseName(res.dst));
    if (openAfter) invoke('open_folder', { path: res.dst });
  } catch (e) {
    const msg = String(e.message || e);
    if (/активн/i.test(msg)) {
      if (await confirmDialog('Активное содержимое', `${msg}\n\nПодписать документ всё равно?`, 'Подписать')) {
        $('optAllowActive').checked = true;
        busyOff(); return doSign(openAfter);
      }
    } else if (!useToken && await handleNeedsPassword(e)) {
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
  const useToken = tokenSignEnabled();
  if (!useToken && !(await ensurePassword())) return;
  busy(useToken ? 'Подписываем токеном…' : 'Создаём отсоединённую подпись…');
  try {
    let res;
    if (useToken) {
      res = await tokenSign((pin) => invoke('sign_file_token', { path: state.filePath, pin }), 'Введите PIN токена');
      if (!res) return;
    } else {
      res = await invoke('sign_file', { path: state.filePath });
    }
    state.lastSignFile = res;
    addHistory('sign-file', state.filePath);
    $('signEmpty').classList.add('hidden'); $('signResult').classList.add('hidden');
    $('signFileResult').classList.remove('hidden');
    $('resSigPath').textContent = res.sig_path;
    $('resSigHash').textContent = res.hash;
    toast('Подпись создана: ' + baseName(res.sig_path));
  } catch (e) {
    if (useToken || !(await handleNeedsPassword(e))) toast(String(e.message || e), 'err', 7000);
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
  const useToken = tokenSignEnabled();
  if (!useToken && !(await ensurePassword())) return;
  const ok = await confirmDialog('Пакетное подписание', `Все PDF из папки\n${state.batchFolder}\nбудут подписаны в подпапку signed/. Продолжить?`, 'Подписать');
  if (!ok) return;
  $('batchProgress').classList.remove('hidden'); $('batchBar').style.width = '0%'; $('batchText').textContent = '0 / 0';
  $('batchEmpty').classList.add('hidden'); $('batchTable').classList.add('hidden'); $('batchSummary').classList.add('hidden');
  busy(useToken ? 'Пакетное подписание токеном…' : 'Пакетное подписание…');
  try {
    let rep;
    if (useToken) {
      rep = await tokenSign((pin) => invoke('sign_batch_token', { folder: state.batchFolder, invisible: $('batchInvisible').checked, allowActive: $('batchAllowActive').checked, pin }), 'Введите PIN токена (один раз на всю папку)');
      if (!rep) return;
    } else {
      rep = await invoke('sign_batch', { folder: state.batchFolder, invisible: $('batchInvisible').checked, allowActive: $('batchAllowActive').checked });
    }
    addHistory('batch', state.batchFolder);
    renderBatch(rep);
  } catch (e) {
    if (useToken || !(await handleNeedsPassword(e))) toast(String(e.message || e), 'err', 7000);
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
    addHistory('verify', state.verifyPath);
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
  $('testKeyCard').classList.toggle('hidden', st.exists);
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
  $('btnJournalClear').onclick = async () => {
    if (!window.confirm('Удалить ВСЕ записи журнала без возможности восстановления?\n\nХэш-цепочка начнётся заново. Экспортируйте CSV, если журнал нужен.')) return;
    try {
      const n = await invoke('journal_clear');
      toast(n > 0 ? `Журнал очищен (удалено записей: ${n})` : 'Журнал и так пуст');
      refreshJournal();
    } catch (e) { toast(String(e.message || e), 'err', 7000); }
  };
  $('btnExportCsv').onclick = async () => {
    const p = await pickSave('audit_export.csv', [{ name: 'CSV', extensions: ['csv'] }], 'Экспорт журнала');
    if (!p) return;
    try { await invoke('export_csv', { path: p }); toast('CSV сохранён: ' + baseName(p)); } catch (e) { toast(String(e.message || e), 'err'); }
  };
}

// ---------------------------------------------------------------------------
// Токен (PKCS#11): подпись ключом, который не покидает устройство.
// Модуль/метка/слот — не секреты; PIN запрашивается перед каждой операцией
// и нигде не сохраняется.
// ---------------------------------------------------------------------------
const tokenOf = () => (state.cfg && state.cfg.token) || null;
const tokenSignEnabled = () => { const t = tokenOf(); return !!(t && t.enabled); };
const tokenHint = (cfg) => {
  const t = (cfg || state.cfg || {}).token || {};
  const slot = String(t.slot || '').trim() ? String(t.slot).trim() : '—';
  return 'Метка: ' + (t.key_label || '?') + ' · Слот: ' + slot;
};
function renderTokenChip(cfg) {
  const c = cfg || state.cfg;
  const on = !!(c && c.token && c.token.enabled);
  document.querySelectorAll('.token-chip').forEach((el) => el.classList.toggle('hidden', !on));
  document.querySelectorAll('.token-chip-hint').forEach((el) => { el.textContent = tokenHint(c); });
}
// PIN-диалог для токена. resolve(pin) после подтверждения, resolve(null) при отмене.
const openPinModal = (message, hint) => new Promise((resolve) => {
  $('pinModalMessage').textContent = message;
  $('pinModalHint').textContent = hint || '';
  $('pinInput').value = '';
  $('pinError').textContent = '';
  $('pinError').classList.add('hidden');
  $('pinModal').classList.remove('hidden');
  const ok = $('btnPinOk'), cancel = $('btnPinCancel');
  const cleanup = () => { $('pinModal').classList.add('hidden'); ok.onclick = null; cancel.onclick = null; $('pinInput').onkeydown = null; };
  ok.onclick = () => {
    const pin = $('pinInput').value;
    if (!pin) { $('pinError').textContent = 'Введите PIN.'; $('pinError').classList.remove('hidden'); return; }
    cleanup(); resolve(pin);
  };
  cancel.onclick = () => { cleanup(); resolve(null); };
  $('pinInput').onkeydown = (ev) => { if (ev.key === 'Enter') ok.click(); else if (ev.key === 'Escape') cancel.click(); };
  setTimeout(() => $('pinInput').focus(), 30);
});
// Общая обёртка: проверить настройки токена, запросить PIN, выполнить run(pin).
// resolve(null) = отменено пользователем или токен не настроен (ошибка уже показана).
const tokenSign = async (run, modalText) => {
  const t = tokenOf();
  if (!t || !String(t.module || '').trim() || !String(t.key_label || '').trim()) {
    toast('Сначала настройте токен: Настройки → «Токен (PKCS#11)».', 'err', 7000);
    return null;
  }
  const pin = await openPinModal(modalText || 'Введите PIN токена', tokenHint());
  if (pin === null) return null;
  return run(pin);
};
// «Проверить модуль»: слоты/сертификаты/ключи. С галочкой «С PIN» — как token-info --login.
async function renderTokenInventory() {
  const f = $('settingsForm');
  const modulePath = f.token_module.value.trim();
  if (!modulePath) { toast('Укажите путь к модулю PKCS#11.', 'err'); return; }
  const slotRaw = String(f.token_slot.value || '').trim();
  const slot = slotRaw === '' ? null : Number(slotRaw);
  if (slot !== null && (!Number.isInteger(slot) || slot < 0)) { toast('Слот — целое число или пусто.', 'err'); return; }
  let pin = null;
  if ($('tokenInventoryLogin').checked) {
    pin = await openPinModal('PIN токена', 'Нужен для просмотра меток закрытых ключей');
    if (pin === null) return;
  }
  const box = $('tokenInventoryBox'), list = $('tokenInventoryList');
  box.classList.remove('hidden');
  list.innerHTML = '<div class="token-inv-empty">Опрашиваю модуль…</div>';
  try {
    const inv = await invoke('token_inventory', { module: modulePath, slot, pin });
    const items = [];
    if (!inv.slots || !inv.slots.length) {
      items.push('<div class="token-inv-empty">Слоты со вставленным токеном не найдены.</div>');
    }
    for (const sl of inv.slots || []) {
      items.push('<div class="token-inv-slot"><b>Слот ' + sl.slot_id + '</b> · ' + escapeHtml(String(sl.label || '').trim() || '(без метки)') +
        ' · ' + escapeHtml(String(sl.model || '').trim() || '—') +
        ' · S/N ' + escapeHtml(String(sl.serial || '').trim() || '—') +
        (sl.initialized ? '' : ' · <span class="token-inv-warn">не инициализирован</span>') + '</div>');
      for (const c of sl.certs || []) {
        items.push('<div class="token-inv-item static"><div><b>' + escapeHtml(c.label || '(сертификат)') + '</b><br>' +
          '<span class="muted small">' + escapeHtml(c.subject || '') + '</span><br>' +
          '<span class="muted small">действует до ' + escapeHtml(c.not_after || '—') +
          (c.fingerprint_sha256 ? ' · SHA-256 ' + escapeHtml(groupFp(c.fingerprint_sha256)) : '') + '</span></div></div>');
      }
      for (const k of sl.private_key_labels || []) {
        const label = String(k).replace(/\s*\((RSA|EC|\?)\)\s*$/u, '');
        items.push('<button type="button" class="token-inv-item pick" data-label="' + escapeHtml(label) + '"><b>' + escapeHtml(k) +
          '</b><span class="muted small">закрытый ключ — нажмите, чтобы выбрать для подписи</span></button>');
      }
      if ((sl.private_key_labels || []).length === 0) {
        items.push('<div class="token-inv-empty small">Метки закрытых ключей не показаны — отметьте «С PIN» выше или выполните «esign token-info --login».</div>');
      }
    }
    list.innerHTML = items.join('');
    list.querySelectorAll('.token-inv-item.pick').forEach((b) => {
      b.onclick = () => { f.token_key_label.value = b.getAttribute('data-label'); toast('Выбран ключ «' + b.getAttribute('data-label') + '».'); };
    });
  } catch (e) {
    list.innerHTML = '<div class="token-inv-empty error">' + escapeHtml(String(e.message || e)) + '</div>';
  }
}

// ---------------------------------------------------------------------------
// Настройки
// ---------------------------------------------------------------------------
function setSelectNumber(sel, value) {
  const v = String(value ?? 0);
  if (![...sel.options].some((o) => o.value === v)) {
    const o = document.createElement('option');
    o.value = v; o.textContent = 'Страница ' + v;
    sel.appendChild(o);
  }
  sel.value = v;
}
function buildStampPageOptions() {
  const sel = $('stampPageSelect');
  sel.innerHTML = '<option value="0">Первая страница</option><option value="-1">Последняя страница</option>';
  for (let i = 1; i <= 16; i++) {
    const o = document.createElement('option');
    o.value = String(i); o.textContent = 'Страница ' + i;
    sel.appendChild(o);
  }
}
function fillSettings(override) {
  const c = override || state.cfg; if (!c) return;
  const f = $('settingsForm');
  f.querySelectorAll('[name]').forEach((el) => {
    const n = el.name;
    if (n.startsWith('stamp_box_')) { el.value = c.stamp_box[Number(n.slice(-1))]; return; }
    if (n === 'stamp_color_pick') { el.value = /^#[0-9a-f]{6}$/i.test(c.stamp_color) ? c.stamp_color : '#21305f'; return; }
    if (n === 'stamp_page') { setSelectNumber(el, c.stamp_page); return; }
    if (n.startsWith('token_')) {
      const t = c.token || {};
      if (n === 'token_enabled') { el.checked = !!t.enabled; return; }
      if (n === 'token_slot') { el.value = String(t.slot ?? ''); return; }
      el.value = t[n.slice(6)] ?? ''; return;
    }
    if (el.type === 'checkbox') el.checked = !!c[n]; else el.value = c[n] ?? '';
  });
  syncPadesLevelFromConfig(c);
  renderTokenChip(c);
  drawStampPreview();
}
function padesLevelOf(c) {
  if (c && c.pades_lta) return 'lta';
  if (c && String(c.tsa_url || '').trim()) return 'timestamp';
  return 'simple';
}
function syncPadesLevelFromConfig(c) {
  const lvl = $('padesLevelSelect'); if (!lvl) return;
  lvl.value = padesLevelOf(c);
  updatePadesHint();
}
function updatePadesHint() {
  const lvl = $('padesLevelSelect'); const hint = $('padesLevelHint'); if (!lvl || !hint) return;
  const tsa = String(($('settingsForm').tsa_url || {}).value || '').trim();
  const v = lvl.value;
  if (v === 'timestamp' && !tsa) hint.textContent = '⚠ TSA-адрес пуст — подпись будет простой (B-B). Укажите TSA выше.';
  else if (v === 'lta' && !tsa) hint.textContent = '⚠ LTA требует TSA — без него будет B-B/B-T. Укажите TSA выше.';
  else if (v === 'lta') hint.textContent = 'B-LTA: метка времени на весь документ поверх LTV/DSS.';
  else if (v === 'timestamp') hint.textContent = 'B-T: метка времени TSA вкладывается в подпись.';
  else hint.textContent = 'Простая подпись (B-B, или B-T при заполненном TSA).';
}
function readSettings() {
  const c = { ...state.cfg, stamp_box: [...state.cfg.stamp_box] };
  $('settingsForm').querySelectorAll('[name]').forEach((el) => {
    const n = el.name;
    if (n === 'stamp_color_pick') return;
    if (n.startsWith('stamp_box_')) { c.stamp_box[Number(n.slice(-1))] = Math.round(Number(el.value) || 0); return; }
    if (n === 'stamp_page') { c.stamp_page = Number(el.value); return; }
    if (n === 'key_size') { c.key_size = Number(el.value); return; }
    if (n.startsWith('token_')) {
      const t = (c.token = { enabled: false, module: '', key_label: '', slot: '', cert_path: '', ...(state.cfg && state.cfg.token ? state.cfg.token : {}) });
      if (n === 'token_enabled') { t.enabled = el.checked; return; }
      const v = String(el.value ?? '').trim();
      if (n === 'token_slot') { t.slot = v; return; }
      t[n.slice(6)] = v; return;
    }
    if (el.type === 'checkbox') c[n] = el.checked;
    else if (el.type === 'number') c[n] = Number(el.value);
    else c[n] = el.value;
  });
  // Целочисленные поля Rust (u32/i64/i32) — округляем, иначе serde падает
  // «invalid type: floating point …, expected i64/u32» и настройки не сохраняются.
  for (const k of ['key_size', 'valid_days', 'stamp_font_size', 'stamp_leading', 'stamp_logo_height', 'stamp_page']) {
    const v = Number(c[k]);
    if (Number.isFinite(v)) c[k] = Math.round(v);
  }
  return c;
}
function setupSettings() {
  $('settingsForm').addEventListener('submit', (ev) => ev.preventDefault()); // Enter в поле не перезагружает страницу
  $('btnPickModule').onclick = async () => {
    const p = await pickFile(MODULE_FILTER, 'Выберите модуль PKCS#11');
    if (p) $('settingsForm').token_module.value = p;
  };
  $('btnPickTokenCert').onclick = async () => {
    const p = await pickFile([{ name: 'Сертификат (PEM/DER)', extensions: ['pem', 'crt', 'cer', 'der'] }, { name: 'Все файлы', extensions: ['*'] }], 'Выберите сертификат (PEM или DER)');
    if (p) $('settingsForm').token_cert_path.value = p;
  };
  $('btnTokenInventory').onclick = renderTokenInventory;
  $('settingsForm').token_module.addEventListener('input', () => $('tokenInventoryBox').classList.add('hidden'));
  $('settingsForm').token_slot.addEventListener('input', () => $('tokenInventoryBox').classList.add('hidden'));
  $('btnSaveSettings').onclick = saveSettings;
  $('btnReloadSettings').onclick = async () => { state.cfg = await invoke('load_config'); fillSettings(); $('saveMsg').textContent = ''; };
  $('btnOpenDataDir').onclick = () => invoke('open_folder', { path: state.info.data_dir });
  $('btnPickFont').onclick = async () => { const p = await pickFile(FONT_FILTER, 'Выберите TTF/OTF с кириллицей'); if (p) { $('settingsForm').font_path.value = p; renderStampPreview(); } };
  $('btnPickLogo').onclick = async () => { const p = await pickFile(LOGO_FILTER, 'Выберите PNG-логотип'); if (p) checkLogo(p); };
  $('btnClearLogo').onclick = () => { $('settingsForm').stamp_logo_path.value = ''; $('logoMeta').textContent = ''; renderStampPreview(); };
  $('btnPlace').onclick = openPlaceModal;
  $('btnTrustInstall').onclick = async () => {
    if (state.info && state.info.os === 'windows') {
      busy('Устанавливаем сертификат (нужно подтверждение UAC)…');
      try { $('trustMsg').textContent = await invoke('install_root_cert'); $('trustMsg').classList.remove('hidden'); toast('Сертификат установлен в доверенные'); }
      catch (e) { $('trustMsg').textContent = String(e.message || e); $('trustMsg').classList.remove('hidden'); toast('Не установлено — см. подсказку', 'warn', 8000); }
      finally { busyOff(); }
    } else {
      try { $('trustMsg').textContent = await invoke('install_root_cert'); $('trustMsg').classList.remove('hidden'); }
      catch (e) { $('trustMsg').textContent = String(e.message || e); $('trustMsg').classList.remove('hidden'); }
    }
  };
  $('btnExportCert').onclick = async () => {
    const p = await pickSave('openesign-certificate.pem', [{ name: 'Сертификат (PEM)', extensions: ['pem', 'crt', 'cer'] }], 'Экспортировать публичный сертификат');
    if (!p) return;
    try { await invoke('export_cert', { dest: p }); toast('Сертификат сохранён: ' + baseName(p)); } catch (e) { toast(String(e.message || e), 'err'); }
  };
  const padesSel = $('padesLevelSelect');
  if (padesSel) {
    padesSel.onchange = () => {
      const f = $('settingsForm');
      const v = padesSel.value;
      if (v === 'lta') { f.embed_validation_info.checked = true; f.pades_lta.checked = true; }
      else { f.embed_validation_info.checked = false; f.pades_lta.checked = false; }
      updatePadesHint();
    };
    const syncFromFlags = () => {
      const f = $('settingsForm');
      padesSel.value = f.pades_lta.checked ? 'lta' : (String(f.tsa_url.value || '').trim() ? 'timestamp' : 'simple');
      updatePadesHint();
    };
    const f = $('settingsForm');
    f.embed_validation_info.addEventListener('change', syncFromFlags);
    f.pades_lta.addEventListener('change', syncFromFlags);
    f.tsa_url.addEventListener('input', updatePadesHint);
  }
  $('settingsForm').querySelectorAll('[name]').forEach((el) => (el.oninput = drawStampPreview));
  $('settingsForm').stamp_color_pick.oninput = () => { $('settingsForm').stamp_color.value = $('settingsForm').stamp_color_pick.value; drawStampPreview(); };
  $('settingsForm').stamp_color.oninput = () => { const v = $('settingsForm').stamp_color.value; if (/^#[0-9a-f]{6}$/i.test(v)) $('settingsForm').stamp_color_pick.value = v; drawStampPreview(); };
}
// Предпросмотр настоящего штампа (тем же кодом, что и при подписании).
let _previewTimer = null;
let _previewSeq = 0;
function drawStampPreview() {
  clearTimeout(_previewTimer);
  _previewTimer = setTimeout(renderStampPreview, 220);
}
async function renderStampPreview() {
  const img = $('stampPreviewImg'); if (!img) return;
  const seq = ++_previewSeq;
  try {
    const cfg = readSettings();
    const pv = await invoke('stamp_preview', { cfg });
    if (seq !== _previewSeq) return;
    img.src = pv.png;
    img.style.aspectRatio = `${pv.width_pt} / ${pv.height_pt}`;
    $('stampPreviewMeta').textContent = `${pv.width_pt.toFixed(0)} × ${pv.height_pt.toFixed(0)} pt · ${pv.lines.length} строк текста`;
  } catch (e) {
    if (seq !== _previewSeq) return;
    $('stampPreviewMeta').textContent = 'Предпросмотр недоступен: ' + String(e.message || e);
  }
}

async function saveSettings() {
  const c = readSettings();
  try {
    await invoke('save_config', { cfg: c }); state.cfg = c;
    renderTokenChip();
    $('saveMsg').textContent = 'Настройки сохранены в config.json.';
    toast('Настройки сохранены');
    return true;
  } catch (e) { $('saveMsg').textContent = String(e.message || e); toast(String(e.message || e), 'err', 7000); return false; }
}

const LOGO_FILTER = [{ name: 'PNG-изображения', extensions: ['png'] }];
function checkLogo(p) {
  $('settingsForm').stamp_logo_path.value = p;
  $('logoMeta').textContent = 'Загружен: ' + baseName(p);
  renderStampPreview();
  toast('Логотип выбран — см. предпросмотр');
}

// ---------------------------------------------------------------------------
// Визуальный редактор расположения штампа
// ---------------------------------------------------------------------------
const place = { pdfPath: null, info: null, box: [40, 56, 244, 140], img: null, imgAspect: 140 / 244, drag: null, pageCanvas: null, pageSeq: 0 };

async function openPlaceModal() {
  place.pdfPath = state.signPath || state.verifyPath || null;
  const f = $('settingsForm');
  place.box = [0, 1, 2, 3].map((i) => Math.round(Number(f['stamp_box_' + i].value) || 0));
  if (!(place.box[2] > 0)) place.box[2] = 244;
  if (!(place.box[3] > 0)) place.box[3] = 140;
  place.drag = null;
  $('placeModal').classList.remove('hidden');
  await refreshPlaceInfo();
}

async function refreshPlaceInfo(page) {
  const sel = $('placePage');
  if (place.pdfPath) {
    const reqPage = page ?? (Number($('settingsForm').stamp_page.value) || 0);
    try {
      const info = await invoke('pdf_page_info', { path: place.pdfPath, page: reqPage });
      place.info = info;
      $('placePdfName').textContent = baseName(place.pdfPath);
      sel.disabled = false;
      sel.innerHTML = '';
      for (let i = 1; i <= info.total_pages; i++) {
        const o = document.createElement('option');
        o.value = String(i); o.textContent = String(i) + ' / ' + info.total_pages;
        sel.appendChild(o);
      }
      sel.value = String(info.page);
    } catch (e) {
      place.pdfPath = null;
      toast('PDF не прочитан: ' + String(e.message || e), 'err', 7000);
      return refreshPlaceInfo(page);
    }
  } else {
    place.info = { width: 595.28, height: 841.89, total_pages: 1, page: 1 };
    $('placePdfName').textContent = 'A4 · PDF не выбран';
    sel.disabled = true; sel.innerHTML = '<option value="1">1 / 1</option>'; sel.value = '1';
  }
  await Promise.all([renderPdfPage(place.info.page), loadStampImage()]);
  drawPlaceCanvas();
}

// Растеризация реальной страницы PDF в оффскрин-канвас (pdf.js, только локально).
// При любой ошибке фон остаётся белым — предпросмотр не должен ломаться.
async function renderPdfPage(pageNum) {
  place.pageCanvas = null;
  const seq = ++place.pageSeq;
  if (!place.pdfPath || typeof pdfjsLib === 'undefined') return;
  try {
    if (!pdfjsLib.GlobalWorkerOptions.workerSrc) pdfjsLib.GlobalWorkerOptions.workerSrc = 'vendor/pdf.worker.min.js';
    const b64 = await invoke('read_pdf_bytes', { path: place.pdfPath });
    if (seq !== place.pageSeq) return;
    const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    const doc = await pdfjsLib.getDocument({ data: bytes, useSystemFonts: true, isEvalSupported: false }).promise;
    if (seq !== place.pageSeq) return;
    const page = await doc.getPage(pageNum);
    const unit = page.getViewport({ scale: 1 });
    const scale = Math.min(2.5, 1500 / unit.width, 1800 / unit.height);
    const viewport = page.getViewport({ scale });
    const cv = document.createElement('canvas');
    cv.width = Math.max(1, Math.floor(viewport.width));
    cv.height = Math.max(1, Math.floor(viewport.height));
    await page.render({ canvasContext: cv.getContext('2d'), viewport }).promise;
    if (seq !== place.pageSeq) return;
    place.pageCanvas = cv;
  } catch (e) {
    toast('Страница PDF не отрисована (показывается белый фон): ' + String((e && e.message) || e), 'warn', 8000);
  }
}

async function loadStampImage() {
  place.img = null;
  try {
    const pv = await invoke('stamp_preview', { cfg: readSettings() });
    await new Promise((res) => {
      const im = new Image();
      im.onload = () => { place.img = im; place.imgAspect = pv.height_pt / pv.width_pt; res(); };
      im.onerror = () => res();
      im.src = pv.png;
    });
  } catch { /* предпросмотр недоступен — рисуем заглушку */ }
}

// Координаты: конфиг хранит Y от нижнего края (PDF), холст рисует от верхнего.
function placeScale() {
  const cw = 520, ch = 600;
  const s = Math.min(cw / place.info.width, ch / place.info.height);
  const w = Math.round(place.info.width * s), h = Math.round(place.info.height * s);
  return { s, w, h, ox: Math.round((cw - w) / 2), oy: Math.round((ch - h) / 2), cw, ch };
}
const boxToTop = (box, pageH) => pageH - box[1] - box[3];

function drawPlaceCanvas() {
  const cv = $('placeCanvas'); const ctx = cv.getContext('2d');
  const { s, w, h, ox, oy, cw, ch } = placeScale();
  cv.width = cw; cv.height = ch;
  ctx.fillStyle = '#e9eaee'; ctx.fillRect(0, 0, cw, ch);
  ctx.save(); ctx.shadowColor = 'rgba(0,0,0,.25)'; ctx.shadowBlur = 14; ctx.shadowOffsetY = 3;
  ctx.fillStyle = '#ffffff'; ctx.fillRect(ox, oy, w, h); ctx.restore();
  if (place.pageCanvas) { try { ctx.drawImage(place.pageCanvas, ox, oy, w, h); } catch { /* битый растр — остаётся белая страница */ } }
  ctx.strokeStyle = 'rgba(0,0,0,.12)'; ctx.lineWidth = 1; ctx.strokeRect(ox + .5, oy + .5, w - 1, h - 1);

  const bw = place.box[2];
  const yTop = boxToTop(place.box, place.info.height);
  const imgH = bw * place.imgAspect; // реальная высота штампа (при auto_height больше box[3])
  const effH = place.img ? imgH : place.box[3];
  const rx = ox + place.box[0] * s, ry = oy + yTop * s, rw = bw * s;
  if (place.img) ctx.drawImage(place.img, rx, ry, rw, imgH * s);
  else { ctx.fillStyle = '#21305F'; ctx.fillRect(rx, ry, rw, Math.max(effH * s, 8)); }
  ctx.setLineDash([5, 4]); ctx.strokeStyle = '#21305F'; ctx.lineWidth = 1.5;
  ctx.strokeRect(rx, ry, rw, effH * s); ctx.setLineDash([]);
  const m = 6;
  ctx.fillStyle = '#21305F';
  ctx.fillRect(rx + rw - m, ry + effH * s - m, m * 2, m * 2);
  const grows = place.img && imgH - place.box[3] > 1;
  $('placeReadout').textContent =
    `X ${place.box[0].toFixed(0)} pt · Y ${place.box[1].toFixed(0)} pt от нижнего края · Ш ${bw.toFixed(0)} pt · В ${place.box[3].toFixed(0)} pt` +
    (grows ? ' · штамп выше поля (высота подстраивается под текст)' : '');
}

function placeEventPt(ev) {
  const cv = $('placeCanvas'); const r = cv.getBoundingClientRect();
  const { s, ox, oy } = placeScale();
  const kx = cv.width / r.width, ky = cv.height / r.height; // холст мог быть сжат CSS
  return { x: ((ev.clientX - r.left) * kx - ox) / s, yTop: ((ev.clientY - r.top) * ky - oy) / s };
}
function effStampH() { return place.img ? place.box[2] * place.imgAspect : place.box[3]; }
function placeHit(ev) {
  const p = placeEventPt(ev); const pageH = place.info.height;
  const yTop = boxToTop(place.box, pageH), hEff = effStampH();
  const m = 14 / placeScale().s;
  if (Math.abs(p.x - (place.box[0] + place.box[2])) < m && Math.abs(p.yTop - (yTop + hEff)) < m) return 'resize';
  if (p.x >= place.box[0] && p.x <= place.box[0] + place.box[2] && p.yTop >= yTop && p.yTop <= yTop + hEff) return 'move';
  return null;
}
function placeClamp() {
  const pageW = place.info.width, pageH = place.info.height;
  place.box[2] = Math.min(Math.max(place.box[2], 60), pageW);
  place.box[3] = Math.min(Math.max(place.box[3], 20), pageH);
  place.box[0] = Math.min(Math.max(place.box[0], 0), pageW - place.box[2]);
  place.box[1] = Math.min(Math.max(place.box[1], 0), pageH - place.box[3]);
}
function setupPlaceModal() {
  $('placePickPdf').onclick = async () => { const p = await pickFile(PDF_FILTER, 'Выберите PDF для точного предпросмотра'); if (p) { place.pdfPath = p; await refreshPlaceInfo(); } };
  $('placePage').onchange = (ev) => refreshPlaceInfo(Number(ev.target.value));
  $('placeCancel').onclick = () => $('placeModal').classList.add('hidden');
  $('placeDefault').onclick = () => { place.box = [40, 56, 244, 140]; placeClamp(); drawPlaceCanvas(); };
  $('placeApply').onclick = async () => {
    placeClamp();
    const f = $('settingsForm');
    for (let i = 0; i < 4; i++) f['stamp_box_' + i].value = String(Math.round(place.box[i]));
    $('placeModal').classList.add('hidden');
    if (await saveSettings()) drawStampPreview();
  };
  const cv = $('placeCanvas');
  cv.addEventListener('pointerdown', (ev) => {
    const hit = placeHit(ev);
    if (!hit) return;
    cv.setPointerCapture(ev.pointerId);
    const p = placeEventPt(ev); const pageH = place.info.height;
    place.drag = { mode: hit, dx: p.x - place.box[0], dyTop: p.yTop - boxToTop(place.box, pageH),
      startW: place.box[2], startH: place.box[3], startX: p.x, startYTop: p.yTop, startTop: boxToTop(place.box, pageH) };
  });
  cv.addEventListener('pointermove', (ev) => {
    if (!place.drag) { cv.style.cursor = placeHit(ev) === 'resize' ? 'nwse-resize' : (placeHit(ev) === 'move' ? 'move' : 'default'); return; }
    const p = placeEventPt(ev); const pageH = place.info.height;
    if (place.drag.mode === 'move') {
      place.box[0] = p.x - place.drag.dx;
      const newYTop = p.yTop - place.drag.dyTop;
      place.box[1] = pageH - newYTop - place.box[3];
    } else {
      place.box[2] = place.drag.startW + (p.x - place.drag.startX);
      place.box[3] = p.yTop - place.drag.startTop;
      place.box[1] = pageH - place.drag.startTop - place.box[3];
    }
    placeClamp();
    drawPlaceCanvas();
  });
  const endDrag = () => { place.drag = null; };
  cv.addEventListener('pointerup', endDrag);
  cv.addEventListener('pointercancel', endDrag);
}

// ---------------------------------------------------------------------------
// Тестовый ключ на странице подписания
// ---------------------------------------------------------------------------
async function setupTestKeyCta() {
  $('btnMakeTestKey').onclick = async () => {
    busy('Создаём тестовый ключ (RSA-3072)…');
    try {
      await invoke('generate_test_cert');
      toast('Тестовый ключ создан и разблокирован — можно подписывать');
      await refreshCert(); await updateSecretState(); await refreshTestKeyCta();
    } catch (e) { toast(String(e.message || e), 'err', 8000); } finally { busyOff(); }
  };
  $('btnGoCert').onclick = () => showPage('cert');
  refreshTestKeyCta();
}
async function refreshTestKeyCta() {
  try { const st = await invoke('cert_status'); $('testKeyCard').classList.toggle('hidden', st.exists); } catch { /* ok */ }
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
  if (state.info && state.info.os && state.info.os !== 'windows') $('btnTrustInstall').textContent = 'Показать инструкцию по установке';
  buildStampPageOptions();
  state.cfg = await invoke('load_config');
  setupSign(); setupBatch(); setupVerify(); setupCert(); setupJournal(); setupSettings(); setupPlaceModal(); setupTestKeyCta(); setupProfiles();
  await setupDnD();
  fillSettings(); updateSecretState(); refreshCert(); refreshJournal(); refreshHistory(); checkUpdates();
  setInterval(updateSecretState, 1000);
})();
