/**
 * Secretik 2.0 — Client Application
 * Zero-Knowledge E2E AES-256-GCM, QR Scanner & Generator, Personal Cabinet, Admin & Excel Reports
 */

const DEFAULT_POLICIES = [
  { id: 1, label: '10 минут', minutes: 10, is_default: false, is_active: true },
  { id: 2, label: '1 час', minutes: 60, is_default: true, is_active: true },
  { id: 3, label: '24 часа', minutes: 1440, is_default: false, is_active: true },
  { id: 4, label: '7 дней', minutes: 10080, is_default: false, is_active: true }
];

const state = {
  policies: [...DEFAULT_POLICIES],
  user: null,
  maxPayloadBytes: 4 * 1024 * 1024,
  routeCleanup: null,
  routeRev: 0
};

// --- Web Crypto API (AES-256-GCM) ---
async function generateClientKey() {
  return window.crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
}

async function exportKeyToBase64(key) {
  const raw = await window.crypto.subtle.exportKey('raw', key);
  return btoa(String.fromCharCode(...new Uint8Array(raw)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

async function importKeyFromBase64(base64Key) {
  let str = base64Key.replace(/-/g, '+').replace(/_/g, '/');
  while (str.length % 4) str += '=';
  const binary = atob(str);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return window.crypto.subtle.importKey(
    'raw',
    bytes,
    { name: 'AES-GCM' },
    false,
    ['decrypt']
  );
}

function uint8ArrayToBase64(bytes) {
  let binary = '';
  const chunkSize = 32768;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function base64ToUint8Array(base64Str) {
  const binary = atob(base64Str);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function clientEncrypt(text, key) {
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(text);
  const ciphertext = await window.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    encoded
  );
  const combined = new Uint8Array(iv.length + ciphertext.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(ciphertext), iv.length);
  return uint8ArrayToBase64(combined);
}

async function clientDecrypt(base64Data, key) {
  const bytes = base64ToUint8Array(base64Data);
  const iv = bytes.slice(0, 12);
  const data = bytes.slice(12);
  const decrypted = await window.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    key,
    data
  );
  return new TextDecoder().decode(decrypted);
}

// --- Formatting & UI Helpers ---
function formatBytes(bytes) {
  if (!bytes || bytes < 1024) return `${bytes || 0} Б`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} КБ`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} МБ`;
}

function formatDateTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('ru-RU', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str == null ? '' : String(str);
  return div.innerHTML;
}

let toastTimer = null;
function showToast(message) {
  const el = document.getElementById('toast');
  if (!el) return;
  clearTimeout(toastTimer);
  el.textContent = message;
  el.hidden = false;
  toastTimer = setTimeout(() => {
    el.hidden = true;
  }, 3000);
}

async function api(path, options = {}) {
  const opts = {
    method: options.method || 'GET',
    headers: { ...(options.headers || {}) },
    credentials: 'same-origin'
  };
  if (options.body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = typeof options.body === 'string' ? options.body : JSON.stringify(options.body);
  }
  const res = await fetch(path, opts);
  let data = null;
  const ct = res.headers.get('content-type') || '';
  if (ct.includes('application/json')) {
    try {
      data = await res.json();
    } catch {
      data = null;
    }
  } else if (res.status !== 204) {
    try {
      const txt = await res.text();
      try {
        data = JSON.parse(txt);
      } catch {
        data = { message: txt };
      }
    } catch {
      data = null;
    }
  }
  return { ok: res.ok, status: res.status, data };
}

async function confirmAction(title, text, okLabel = 'Подтвердить') {
  const dlg = document.getElementById('confirm-dialog');
  if (!dlg || typeof dlg.showModal !== 'function') {
    return window.confirm(`${title}\n\n${text}`);
  }
  document.getElementById('confirm-title').textContent = title;
  document.getElementById('confirm-text').textContent = text;
  document.getElementById('confirm-ok').textContent = okLabel;
  dlg.returnValue = 'cancel';
  dlg.showModal();
  return new Promise((resolve) => {
    dlg.addEventListener('close', () => resolve(dlg.returnValue === 'ok'), { once: true });
  });
}

function openFormDialog({ title, okLabel = 'Сохранить', fieldsHtml, onSubmit }) {
  const dlg = document.getElementById('form-dialog');
  const form = document.getElementById('form-dialog-form');
  const titleEl = document.getElementById('form-dialog-title');
  const fieldsEl = document.getElementById('form-dialog-fields');
  const errEl = document.getElementById('form-dialog-error');
  const okBtn = document.getElementById('form-dialog-ok');
  const cancelBtn = document.getElementById('form-dialog-cancel');

  titleEl.textContent = title;
  okBtn.textContent = okLabel;
  fieldsEl.innerHTML = fieldsHtml;
  errEl.hidden = true;
  errEl.textContent = '';

  const close = () => {
    if (typeof dlg.close === 'function') dlg.close();
  };
  cancelBtn.onclick = close;

  form.onsubmit = async (e) => {
    e.preventDefault();
    errEl.hidden = true;
    okBtn.disabled = true;
    try {
      await onSubmit(new FormData(form), close, (msg) => {
        errEl.textContent = msg;
        errEl.hidden = false;
      });
    } finally {
      okBtn.disabled = false;
    }
  };

  if (typeof dlg.showModal === 'function') {
    dlg.showModal();
  }
}

// --- SVG to PNG Download Helper ---
async function downloadQrPng(svgContainer, filename = 'secretik-qr.png') {
  const svg = svgContainer?.querySelector('svg');
  if (!svg) return;
  const svgData = new XMLSerializer().serializeToString(svg);
  const svgBlob = new Blob([svgData], { type: 'image/svg+xml;charset=utf-8' });
  const url = URL.createObjectURL(svgBlob);
  try {
    const img = new Image();
    img.decoding = 'async';
    await new Promise((resolve, reject) => {
      img.onload = resolve;
      img.onerror = reject;
      img.src = url;
    });
    const canvas = document.createElement('canvas');
    canvas.width = 512;
    canvas.height = 512;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
    const pngUrl = canvas.toDataURL('image/png');
    const a = document.createElement('a');
    a.href = pngUrl;
    a.download = filename;
    document.body.append(a);
    a.click();
    a.remove();
    showToast('QR-код сохранён в PNG');
  } catch {
    downloadQrSvg(svgContainer, filename.replace(/\.png$/, '.svg'));
  } finally {
    URL.revokeObjectURL(url);
  }
}

function downloadQrSvg(svgContainer, filename = 'secretik-qr.svg') {
  const svg = svgContainer?.querySelector('svg');
  if (!svg) return;
  const url = URL.createObjectURL(new Blob([svg.outerHTML], { type: 'image/svg+xml' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  showToast('QR-код сохранён в SVG');
}

// --- Session & Navigation ---
function updateSessionUI() {
  const loginLink = document.getElementById('session-login');
  const userBox = document.getElementById('session-user');
  const nameEl = document.getElementById('session-name');
  const roleEl = document.getElementById('session-role');
  const navMy = document.querySelector('[data-nav="my"]');
  const navAdmin = document.querySelector('[data-nav="admin"]');

  if (state.user) {
    loginLink.hidden = true;
    userBox.hidden = false;
    nameEl.textContent = state.user.display_name || state.user.login;
    roleEl.textContent = state.user.role === 'admin' ? 'Админ' : 'Пользователь';
    if (navMy) navMy.hidden = false;
    if (navAdmin) navAdmin.hidden = state.user.role !== 'admin';
  } else {
    loginLink.hidden = false;
    userBox.hidden = true;
    if (navMy) navMy.hidden = true;
    if (navAdmin) navAdmin.hidden = true;
  }
}

async function loadConfig() {
  try {
    const res = await api('/api/v1/config');
    if (res.ok && res.data) {
      if (Array.isArray(res.data.policies) && res.data.policies.length > 0) {
        state.policies = res.data.policies;
      }
      state.user = res.data.user || null;
      if (res.data.max_payload_bytes) {
        state.maxPayloadBytes = res.data.max_payload_bytes;
      }
    }
  } catch {
    // fallback to defaults
  }
  updateSessionUI();
}

// --- View: Create Secret ---
function mountCreate(root) {
  const tpl = document.getElementById('tpl-create');
  root.replaceChildren(tpl.content.cloneNode(true));

  const q = (part) => root.querySelector(`[data-part="${part}"]`);
  const form = q('form');
  const textInput = root.querySelector('#secret-text');
  const counter = q('counter');
  const ttlSelect = q('ttl');
  const passwordInput = root.querySelector('#secret-password');
  const togglePwd = q('toggle-password');
  const labelField = q('label-field');
  const labelInput = root.querySelector('#secret-label');
  const ownerNote = q('owner-note');
  const guestNote = q('guest-note');
  const dropzone = q('dropzone');
  const fileInput = q('file');
  const fileChip = q('file-chip');
  const fileNameEl = q('file-name');
  const fileSizeEl = q('file-size');
  const fileRemoveBtn = q('file-remove');
  const errEl = q('error');
  const submitBtn = q('submit');
  const resultBox = q('result');

  // Populate TTL options
  ttlSelect.replaceChildren();
  const policies = state.policies.length ? state.policies : DEFAULT_POLICIES;
  for (const p of policies) {
    const opt = document.createElement('option');
    opt.value = String(p.id);
    opt.dataset.minutes = String(p.minutes);
    opt.textContent = p.label;
    if (p.is_default) opt.selected = true;
    ttlSelect.append(opt);
  }

  if (state.user) {
    ownerNote.textContent = state.user.login;
    labelField.hidden = false;
    guestNote.hidden = true;
  } else {
    ownerNote.textContent = '';
    labelField.hidden = true;
    guestNote.hidden = false;
  }

  let attachedFile = null;
  const setError = (msg) => {
    errEl.textContent = msg;
    errEl.hidden = !msg;
  };

  textInput.addEventListener('input', () => {
    const len = textInput.value.length;
    counter.textContent = `${len.toLocaleString('ru-RU')} / 10 000`;
    textInput.removeAttribute('aria-invalid');
    if (!errEl.hidden) setError('');
  });

  textInput.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      form.requestSubmit();
    }
  });

  togglePwd.addEventListener('click', () => {
    const show = passwordInput.type === 'password';
    passwordInput.type = show ? 'text' : 'password';
    togglePwd.setAttribute('aria-pressed', String(show));
    togglePwd.setAttribute('aria-label', show ? 'Скрыть пароль' : 'Показать пароль');
  });

  function setFile(file) {
    if (!file) {
      attachedFile = null;
      fileInput.value = '';
      fileChip.hidden = true;
      dropzone.hidden = false;
      return;
    }
    if (file.size > 2 * 1024 * 1024) {
      setError('Файл слишком большой: максимальный размер вложения — 2 МБ.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      attachedFile = {
        name: file.name,
        size: file.size,
        type: file.type || 'application/octet-stream',
        data: typeof reader.result === 'string' ? reader.result.split(',')[1] : ''
      };
      fileNameEl.textContent = file.name;
      fileNameEl.title = file.name;
      fileSizeEl.textContent = formatBytes(file.size);
      dropzone.hidden = true;
      fileChip.hidden = false;
      setError('');
    };
    reader.readAsDataURL(file);
  }

  fileInput.addEventListener('change', () => {
    if (fileInput.files?.[0]) setFile(fileInput.files[0]);
  });
  fileRemoveBtn.addEventListener('click', () => setFile(null));

  dropzone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropzone.classList.add('is-dragover');
  });
  dropzone.addEventListener('dragleave', () => dropzone.classList.remove('is-dragover'));
  dropzone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropzone.classList.remove('is-dragover');
    if (e.dataTransfer?.files?.[0]) setFile(e.dataTransfer.files[0]);
  });

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    setError('');
    if (!window.crypto?.subtle) {
      setError('Для шифрования в браузере требуется HTTPS или localhost.');
      return;
    }

    const rawText = textInput.value;
    if (!rawText.trim() && !attachedFile) {
      setError('Введите текст секрета или прикрепите файл.');
      textInput.setAttribute('aria-invalid', 'true');
      textInput.focus();
      return;
    }
    if (rawText.length > 10000) {
      setError('Сообщение превышает 10 000 символов.');
      textInput.setAttribute('aria-invalid', 'true');
      return;
    }
    const password = passwordInput.value;
    if (new TextEncoder().encode(password).length > 72) {
      setError('Пароль слишком длинный (максимум 72 байта UTF-8).');
      passwordInput.setAttribute('aria-invalid', 'true');
      return;
    }

    const selectedOpt = ttlSelect.selectedOptions[0];
    const policyId = parseInt(ttlSelect.value, 10) || 2;
    const ttlMinutes = parseInt(selectedOpt?.dataset.minutes || '60', 10);
    const ttlLabel = selectedOpt?.textContent || '1 час';

    submitBtn.disabled = true;
    submitBtn.setAttribute('aria-busy', 'true');
    submitBtn.textContent = 'Шифруем и запечатываем…';

    try {
      let plaintext = rawText;
      if (attachedFile) {
        plaintext = JSON.stringify({
          __ots_v: 2,
          text: rawText,
          file: attachedFile
        });
      }

      const key = await generateClientKey();
      const ciphertext = await clientEncrypt(plaintext, key);
      const keyBase64 = await exportKeyToBase64(key);

      const res = await api('/api/v1/secret', {
        method: 'POST',
        body: {
          data: ciphertext,
          password: password || undefined,
          ttl_policy_id: policyId,
          ttl: ttlMinutes,
          label: state.user && labelInput ? labelInput.value.trim() : '',
          has_attachment: Boolean(attachedFile)
        }
      });

      if (!res.ok || !res.data?.slug) {
        throw new Error(res.data?.message || `Ошибка сервера (${res.status})`);
      }

      const secretUrl = `${window.location.origin}/#/secret/${res.data.slug}#${keyBase64}`;
      q('link').value = secretUrl;
      q('r-ttl').textContent = ttlLabel;
      q('r-expires').textContent = res.data.expires_at ? formatDateTime(res.data.expires_at) : ttlLabel;
      q('r-password').textContent = password ? 'Установлен' : 'Без пароля';
      q('local-warning').hidden = true;

      const qrHolder = q('qr');
      qrHolder.replaceChildren();
      try {
        if (window.renderQRCodeSVG) {
          qrHolder.innerHTML = window.renderQRCodeSVG(secretUrl, 160);
        }
      } catch {
        // link remains valid even if QR fails
      }

      if (state.user) q('to-my').hidden = false;

      textInput.value = '';
      passwordInput.value = '';
      if (labelInput) labelInput.value = '';
      counter.textContent = '0 / 10 000';
      setFile(null);

      form.hidden = true;
      resultBox.hidden = false;
      resultBox.focus();
    } catch (err) {
      setError(err.message || 'Не удалось создать ссылку. Проверьте соединение с сервером.');
    } finally {
      submitBtn.disabled = false;
      submitBtn.removeAttribute('aria-busy');
      submitBtn.textContent = 'Зашифровать и создать ссылку';
    }
  });

  q('copy').addEventListener('click', () => {
    const linkInput = q('link');
    linkInput.select();
    navigator.clipboard.writeText(linkInput.value).then(() => {
      showToast('Ссылка скопирована в буфер обмена');
    }).catch(() => {
      showToast('Выделите ссылку и скопируйте вручную');
    });
  });

  q('qr-png').addEventListener('click', () => downloadQrPng(q('qr'), 'secretik-qr.png'));
  q('qr-svg').addEventListener('click', () => downloadQrSvg(q('qr'), 'secretik-qr.svg'));

  q('again').addEventListener('click', () => {
    resultBox.hidden = true;
    form.hidden = false;
    textInput.focus();
  });
}

// --- View: Open Secret ---
function mountOpen(root, slug, keyPart) {
  const tpl = document.getElementById('tpl-open');
  root.replaceChildren(tpl.content.cloneNode(true));
  const rev = state.routeRev;

  const q = (part) => root.querySelector(`[data-part="${part}"]`);
  const promptBox = q('prompt');
  const revealedBox = q('revealed');
  const goneBox = q('gone');
  const slugEl = q('slug');
  const expiresEl = q('expires');
  const pwdField = q('password-field');
  const pwdInput = root.querySelector('#open-password');
  const attemptsEl = q('attempts');
  const errEl = q('error');
  const revealBtn = q('reveal');
  const burnBtn = q('burn');
  const form = q('form');

  slugEl.textContent = slug;

  const setError = (msg) => {
    errEl.textContent = msg;
    errEl.hidden = !msg;
  };

  const showGone = (title, text) => {
    promptBox.hidden = true;
    revealedBox.hidden = true;
    goneBox.hidden = false;
    if (title) q('gone-title').textContent = title;
    if (text) q('gone-text').textContent = text;
  };

  // Preflight status check
  api(`/api/v1/secret/${encodeURIComponent(slug)}/status`).then((res) => {
    if (rev !== state.routeRev) return;
    if (res.status === 404) {
      showGone();
      return;
    }
    if (res.ok && res.data) {
      if (res.data.expires_at) {
        expiresEl.textContent = formatDateTime(res.data.expires_at);
      }
      if (res.data.has_password !== undefined) {
        pwdField.hidden = !res.data.has_password;
      } else {
        pwdField.hidden = false;
      }
    } else {
      pwdField.hidden = false;
    }
  }).catch(() => {
    if (rev !== state.routeRev) return;
    pwdField.hidden = false;
  });

  burnBtn.addEventListener('click', async () => {
    const ok = await confirmAction(
      'Уничтожить секрет?',
      'Секрет будет немедленно удалён с сервера без возможности прочтения.',
      'Уничтожить'
    );
    if (!ok) return;
    burnBtn.disabled = true;
    await api(`/api/v1/secret/${encodeURIComponent(slug)}`, { method: 'DELETE' });
    showGone('Секрет уничтожен', 'Зашифрованные данные удалены с сервера вручную без прочтения.');
    showToast('Секрет уничтожен');
  });

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    setError('');

    let clientKey = null;
    if (keyPart) {
      if (!window.crypto?.subtle) {
        setError('Для расшифровки нужен безопасный контекст (HTTPS или localhost). Секрет не вскрыт.');
        return;
      }
      if (!/^[A-Za-z0-9_-]{43}$/.test(keyPart)) {
        setError('Ключ в ссылке повреждён или неполный. Секрет не запрашивался с сервера.');
        return;
      }
      try {
        clientKey = await importKeyFromBase64(keyPart);
      } catch {
        setError('Не удалось разобрать ключ из ссылки.');
        return;
      }
    }

    revealBtn.disabled = true;
    revealBtn.setAttribute('aria-busy', 'true');
    revealBtn.textContent = 'Вскрываем…';

    try {
      const res = await api(`/api/v1/secret/${encodeURIComponent(slug)}`, {
        method: 'POST',
        body: { password: pwdInput.value || undefined }
      });
      if (rev !== state.routeRev) return;

      if (res.status === 401) {
        pwdField.hidden = false;
        const left = res.data?.attempts_left ?? Math.max(0, (parseInt(attemptsEl.textContent, 10) || 3) - 1);
        attemptsEl.textContent = String(left);
        setError(res.data?.message || 'Неверный пароль. Проверьте раскладку и попробуйте снова.');
        pwdInput.setAttribute('aria-invalid', 'true');
        pwdInput.focus();
        return;
      }
      if (res.status === 403) {
        showGone('Секрет заблокирован', 'Превышено число попыток ввода пароля. Зашифрованные данные уничтожены.');
        return;
      }
      if (res.status === 404) {
        showGone();
        return;
      }
      if (!res.ok || !res.data) {
        throw new Error(res.data?.message || `Ошибка (${res.status})`);
      }

      let plaintext = res.data.data;
      if (clientKey) {
        try {
          plaintext = await clientDecrypt(plaintext, clientKey);
        } catch {
          showGone('Ошибка расшифровки', 'Ключ из ссылки не подошёл. Копия на сервере уже уничтожена — попросите отправителя создать новый секрет.');
          return;
        }
      }

      let fileObj = null;
      if (plaintext && plaintext.startsWith('{"__ots_v":2,')) {
        try {
          const parsed = JSON.parse(plaintext);
          if (parsed && parsed.__ots_v === 2) {
            plaintext = parsed.text || '';
            fileObj = parsed.file || null;
          }
        } catch {
          // keep plaintext
        }
      }

      const textEl = q('text');
      const copyBtn = q('copy');
      const fileCard = q('file');
      const hasText = Boolean(plaintext && plaintext.trim());

      if (hasText || !fileObj) {
        textEl.textContent = plaintext || '(Пустое сообщение)';
        textEl.hidden = false;
        copyBtn.hidden = false;
      } else {
        textEl.textContent = '';
        textEl.hidden = true;
        copyBtn.hidden = true;
      }

      if (fileObj) {
        const fnEl = q('file-name');
        fnEl.textContent = fileObj.name;
        fnEl.title = fileObj.name;
        q('file-size').textContent = formatBytes(fileObj.size);
        q('download').onclick = () => {
          const bytes = base64ToUint8Array(fileObj.data);
          const blob = new Blob([bytes], { type: fileObj.type || 'application/octet-stream' });
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = fileObj.name;
          document.body.append(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
          showToast('Файл сохранён');
        };
        fileCard.hidden = false;
      } else {
        fileCard.hidden = true;
      }

      copyBtn.onclick = () => {
        navigator.clipboard.writeText(textEl.textContent).then(() => {
          showToast('Текст секрета скопирован');
        }).catch(() => {
          showToast('Выделите текст и скопируйте вручную');
        });
      };

      q('hide').onclick = async () => {
        const ok = await confirmAction('Скрыть секрет с экрана?', 'Вернуть его без повторной отправки не получится.', 'Скрыть');
        if (!ok) return;
        textEl.textContent = '';
        fileCard.hidden = true;
        showGone('Секрет скрыт', 'Содержимое очищено с экрана.');
      };

      promptBox.hidden = true;
      revealedBox.hidden = false;
      revealedBox.focus();
    } catch (err) {
      setError(err.message || 'Не удалось получить секрет.');
    } finally {
      revealBtn.disabled = false;
      revealBtn.removeAttribute('aria-busy');
      revealBtn.textContent = 'Вскрыть и прочитать';
    }
  });
}

// --- View: Login & Register ---
function mountAuth(root, mode) {
  const tpl = document.getElementById(mode === 'register' ? 'tpl-register' : 'tpl-login');
  root.replaceChildren(tpl.content.cloneNode(true));
  const form = root.querySelector('[data-part="form"]');
  const errEl = root.querySelector('[data-part="error"]');
  const submitBtn = root.querySelector('[data-part="submit"]');

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    errEl.hidden = true;
    const fd = new FormData(form);
    const payload = Object.fromEntries(fd.entries());

    submitBtn.disabled = true;
    try {
      const endpoint = mode === 'register' ? '/api/v1/auth/register' : '/api/v1/auth/login';
      const res = await api(endpoint, { method: 'POST', body: payload });
      if (!res.ok) {
        errEl.textContent = res.data?.message || 'Ошибка авторизации. Проверьте введённые данные.';
        errEl.hidden = false;
        return;
      }
      state.user = res.data.user;
      updateSessionUI();
      showToast(mode === 'register' ? 'Учётная запись создана' : `Добро пожаловать, ${state.user.display_name}`);
      window.location.hash = state.user.role === 'admin' ? '#/admin' : '#/my';
    } finally {
      submitBtn.disabled = false;
    }
  });
}

// --- View: My Secrets ---
function statusBadgeHtml(code, name) {
  const map = {
    active: 'badge-active',
    read: 'badge-read',
    burned: 'badge-burned',
    expired: 'badge-expired',
    locked: 'badge-locked'
  };
  return `<span class="badge ${map[code] || 'badge-expired'}">${escapeHtml(name || code)}</span>`;
}

function mountMy(root) {
  if (!state.user) {
    window.location.hash = '#/login';
    return;
  }
  const tpl = document.getElementById('tpl-my');
  root.replaceChildren(tpl.content.cloneNode(true));

  const statsEl = root.querySelector('[data-part="stats"]');
  const filterEl = root.querySelector('[data-part="filter"]');
  const searchInput = root.querySelector('[data-part="search"]');
  const listEl = root.querySelector('[data-part="list"]');

  let currentStatus = '';
  const statuses = [
    ['', 'Все'],
    ['active', 'Активные'],
    ['read', 'Прочитаны'],
    ['burned', 'Уничтожены'],
    ['expired', 'Истекли'],
    ['locked', 'Заблокированы']
  ];

  filterEl.innerHTML = statuses.map(([code, label]) =>
    `<button type="button" data-status="${code}" class="${code === currentStatus ? 'is-active' : ''}">${label}</button>`
  ).join('');

  async function refresh() {
    const params = new URLSearchParams();
    if (currentStatus) params.set('status', currentStatus);
    if (searchInput.value.trim()) params.set('q', searchInput.value.trim());

    const res = await api(`/api/v1/my/secrets?${params.toString()}`);
    if (!res.ok) return;

    const st = res.data.stats || {};
    statsEl.innerHTML = [
      ['Всего создано', st.total || 0],
      ['Ожидают прочтения', st.active || 0],
      ['Прочитаны', st.read || 0],
      ['Уничтожены / истекли', (st.burned || 0) + (st.expired || 0) + (st.locked || 0)]
    ].map(([lbl, num]) => `<div class="tally-card"><span class="tally-num">${num}</span><span class="tally-label">${lbl}</span></div>`).join('');

    const items = res.data.items || [];
    if (!items.length) {
      listEl.innerHTML = '<div class="empty-state">Записей не найдено. Создайте секрет на главной странице.</div>';
      return;
    }

    listEl.innerHTML = `
      <table class="data-table">
        <thead>
          <tr>
            <th>Номер</th>
            <th>Заметка</th>
            <th>Статус</th>
            <th>Защита</th>
            <th>Создан</th>
            <th>Срок / Закрыт</th>
            <th>Действия</th>
          </tr>
        </thead>
        <tbody>
          ${items.map((item) => `
            <tr>
              <td class="mono"><strong>${escapeHtml(item.slug)}</strong></td>
              <td>${item.label ? escapeHtml(item.label) : '<span class="muted">—</span>'}</td>
              <td>${statusBadgeHtml(item.status, item.status_name)}</td>
              <td>${item.has_password ? 'Пароль' : 'Ключ в ссылке'}${item.has_attachment ? ' · Файл' : ''}</td>
              <td class="mono">${formatDateTime(item.created_at)}</td>
              <td class="mono">${formatDateTime(item.closed_at || item.expires_at)}</td>
              <td>
                <div class="btn-row">
                  <button type="button" class="btn btn-quiet btn-sm" data-action="events" data-slug="${escapeHtml(item.slug)}">Журнал</button>
                  ${item.status === 'active' ? `<button type="button" class="btn btn-danger-quiet btn-sm" data-action="burn" data-slug="${escapeHtml(item.slug)}">Сжечь</button>` : ''}
                </div>
              </td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  }

  filterEl.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-status]');
    if (!btn) return;
    currentStatus = btn.dataset.status;
    filterEl.querySelectorAll('button').forEach((b) => b.classList.toggle('is-active', b === btn));
    refresh();
  });

  let searchTimer = null;
  searchInput.addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(refresh, 200);
  });

  listEl.addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-action]');
    if (!btn) return;
    const slug = btn.dataset.slug;
    if (btn.dataset.action === 'burn') {
      const ok = await confirmAction('Уничтожить секрет?', `Секрет ${slug} будет немедленно стёрт из базы данных.`, 'Уничтожить');
      if (!ok) return;
      const res = await api(`/api/v1/my/secrets/${encodeURIComponent(slug)}`, { method: 'DELETE' });
      if (res.ok) {
        showToast('Секрет уничтожен');
        refresh();
      }
    } else if (btn.dataset.action === 'events') {
      const res = await api(`/api/v1/my/secrets/${encodeURIComponent(slug)}/events`);
      const evs = res.data?.items || [];
      openFormDialog({
        title: `Журнал секрета ${slug}`,
        okLabel: 'Закрыть',
        fieldsHtml: evs.length ? `
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Время</th><th>Событие</th><th>Клиент</th><th>Детали</th></tr></thead>
              <tbody>
                ${evs.map((ev) => `<tr><td class="mono">${formatDateTime(ev.created_at)}</td><td>${escapeHtml(ev.type_name)}</td><td class="mono">${escapeHtml(ev.client_hash || '—')}</td><td>${escapeHtml(ev.details || '—')}</td></tr>`).join('')}
              </tbody>
            </table>
          </div>
        ` : '<p class="muted">Событий пока нет.</p>',
        onSubmit: async (_, close) => close()
      });
    }
  });

  refresh();
}

// --- View: QR Scanner & Generator ---
let jsQrPromise = null;
function ensureJsQR() {
  if (window.jsQR) return Promise.resolve(window.jsQR);
  if (!jsQrPromise) {
    jsQrPromise = new Promise((resolve, reject) => {
      const s = document.createElement('script');
      s.src = '/vendor/jsQR.js';
      s.onload = () => resolve(window.jsQR);
      s.onerror = reject;
      document.head.append(s);
    });
  }
  return jsQrPromise;
}

function mountScan(root) {
  const tpl = document.getElementById('tpl-scan');
  root.replaceChildren(tpl.content.cloneNode(true));
  const q = (part) => root.querySelector(`[data-part="${part}"]`);

  const video = q('video');
  const idle = q('idle');
  const startBtn = q('start');
  const torchBtn = q('torch');
  const imageInput = q('image');
  const capsBox = q('caps');
  const statusEl = q('status');
  const qrText = root.querySelector('#qr-text');
  const genBtn = q('generate');
  const genResult = q('gen-result');
  const genQr = q('gen-qr');
  const genSave = q('gen-save');

  let stream = null;
  let rafId = null;
  let torchOn = false;

  function showStatus(msg, kind = 'ok') {
    statusEl.className = `feedback feedback-${kind}`;
    statusEl.textContent = msg;
    statusEl.hidden = !msg;
  }

  function handleDecodedValue(raw) {
    if (!raw) return;
    stopCamera();
    try {
      const parsed = new URL(raw, window.location.origin);
      if (parsed.hash.startsWith('#/secret/') || parsed.pathname.startsWith('/secret/')) {
        showStatus(`Найден секрет: переход по ссылке…`, 'ok');
        window.location.href = parsed.hash.startsWith('#/secret/') ? parsed.hash : `#/secret/${parsed.pathname.replace('/secret/', '')}${parsed.hash}`;
        return;
      }
    } catch {
      // plain text
    }
    showStatus(`Распознано: ${raw}`, 'ok');
    qrText.value = raw;
  }

  function stopCamera() {
    if (rafId) cancelAnimationFrame(rafId);
    rafId = null;
    if (stream) {
      stream.getTracks().forEach((t) => t.stop());
      stream = null;
    }
    video.srcObject = null;
    idle.hidden = false;
    torchBtn.hidden = true;
    startBtn.textContent = 'Включить камеру';
  }

  startBtn.addEventListener('click', async () => {
    if (stream) {
      stopCamera();
      return;
    }
    showStatus('');
    if (!navigator.mediaDevices?.getUserMedia) {
      showStatus('Доступ к камере недоступен в этом браузере. Используйте кнопку «Из фото».', 'error');
      return;
    }
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 }, height: { ideal: 720 } }
      });
      video.srcObject = stream;
      await video.play();
      idle.hidden = true;
      startBtn.textContent = 'Остановить камеру';

      const track = stream.getVideoTracks()[0];
      const caps = typeof track.getCapabilities === 'function' ? track.getCapabilities() : {};
      capsBox.hidden = false;

      if (Array.isArray(caps.focusMode) && caps.focusMode.includes('continuous')) {
        try {
          await track.applyConstraints({ advanced: [{ focusMode: 'continuous' }] });
        } catch { /* ignore */ }
        q('cap-focus').textContent = 'Активирован';
      } else {
        q('cap-focus').textContent = 'Системный';
      }

      if (caps.torch) {
        torchBtn.hidden = false;
        q('cap-torch').textContent = 'Доступна';
        torchBtn.onclick = async () => {
          torchOn = !torchOn;
          try {
            await track.applyConstraints({ advanced: [{ torch: torchOn }] });
            torchBtn.setAttribute('aria-pressed', String(torchOn));
          } catch { /* ignore */ }
        };
      } else {
        q('cap-torch').textContent = 'Нет на устройстве';
      }

      const hasNative = 'BarcodeDetector' in window;
      const detector = hasNative ? new window.BarcodeDetector({ formats: ['qr_code'] }) : null;
      if (!hasNative) await ensureJsQR();
      q('cap-engine').textContent = hasNative ? 'BarcodeDetector API' : 'jsQR (WebCanvas)';

      const canvas = document.createElement('canvas');
      const ctx = canvas.getContext('2d', { willReadFrequently: true });

      const tick = async () => {
        if (!stream) return;
        if (video.readyState >= HTMLMediaElement.HAVE_ENOUGH_DATA) {
          if (detector) {
            try {
              const codes = await detector.detect(video);
              if (codes.length > 0 && codes[0].rawValue) {
                handleDecodedValue(codes[0].rawValue);
                return;
              }
            } catch { /* fallback */ }
          } else if (window.jsQR) {
            canvas.width = video.videoWidth;
            canvas.height = video.videoHeight;
            ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
            const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const code = window.jsQR(imgData.data, imgData.width, imgData.height);
            if (code?.data) {
              handleDecodedValue(code.data);
              return;
            }
          }
        }
        rafId = requestAnimationFrame(tick);
      };
      rafId = requestAnimationFrame(tick);
    } catch {
      showStatus('Не удалось получить доступ к камере. Проверьте разрешения браузера.', 'error');
    }
  });

  imageInput.addEventListener('change', async () => {
    const file = imageInput.files?.[0];
    if (!file) return;
    showStatus('');
    try {
      await ensureJsQR();
      const bmp = await createImageBitmap(file);
      const canvas = document.createElement('canvas');
      canvas.width = bmp.width;
      canvas.height = bmp.height;
      const ctx = canvas.getContext('2d');
      ctx.drawImage(bmp, 0, 0);
      const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = window.jsQR(imgData.data, imgData.width, imgData.height);
      if (code?.data) {
        handleDecodedValue(code.data);
      } else {
        showStatus('QR-код на изображении не обнаружен.', 'warn');
      }
    } catch {
      showStatus('Не удалось прочитать изображение.', 'error');
    } finally {
      imageInput.value = '';
    }
  });

  qrText.value = window.location.origin + '/#/';
  genBtn.addEventListener('click', () => {
    const val = qrText.value.trim();
    if (!val) return;
    if (window.renderQRCodeSVG) {
      genQr.innerHTML = window.renderQRCodeSVG(val, 160);
      genResult.hidden = false;
    }
  });
  genSave.addEventListener('click', () => downloadQrPng(genQr, 'secretik-custom-qr.png'));

  return () => stopCamera();
}

// --- View: Administration Panel (6 Tabs) ---
function mountAdmin(root) {
  if (!state.user || state.user.role !== 'admin') {
    window.location.hash = '#/login';
    return;
  }
  const tpl = document.getElementById('tpl-admin');
  root.replaceChildren(tpl.content.cloneNode(true));

  const tabsEl = root.querySelector('[data-part="tabs"]');
  const panelEl = root.querySelector('[data-part="panel"]');
  let activeTab = 'overview';

  function selectTab(tab) {
    activeTab = tab;
    tabsEl.querySelectorAll('[role="tab"]').forEach((btn) => {
      btn.setAttribute('aria-selected', String(btn.dataset.tab === tab));
    });
    if (tab === 'overview') renderOverview();
    else if (tab === 'secrets') renderSecrets();
    else if (tab === 'users') renderUsers();
    else if (tab === 'policies') renderPolicies();
    else if (tab === 'events') renderEvents();
    else if (tab === 'reports') renderReports();
  }

  tabsEl.addEventListener('click', (e) => {
    const btn = e.target.closest('[role="tab"]');
    if (btn) selectTab(btn.dataset.tab);
  });

  async function renderOverview() {
    const res = await api('/api/v1/admin/stats');
    if (!res.ok) return;
    const d = res.data;
    const bs = d.by_status || {};
    const daily = d.daily || [];
    const maxVal = Math.max(1, ...daily.flatMap((x) => [x.created || 0, x.opened || 0]));

    panelEl.innerHTML = `
      <div class="tally">
        <div class="tally-card"><span class="tally-num">${d.secrets_total || 0}</span><span class="tally-label">Всего секретов в БД</span></div>
        <div class="tally-card"><span class="tally-num">${bs.active || 0}</span><span class="tally-label">Ожидают получателя</span></div>
        <div class="tally-card"><span class="tally-num">${bs.read || 0}</span><span class="tally-label">Успешно прочитаны</span></div>
        <div class="tally-card"><span class="tally-num">${d.users_total || 0}</span><span class="tally-label">Пользователей (${d.users_active || 0} акт.)</span></div>
        <div class="tally-card"><span class="tally-num">${d.events_24h || 0}</span><span class="tally-label">Событий за 24 часа</span></div>
        <div class="tally-card"><span class="tally-num">${d.warnings_24h || 0}</span><span class="tally-label">Инцидентов за 24 часа</span></div>
      </div>

      <div class="chart-card">
        <div class="chart-head">
          <h2 class="chart-title">Динамика создания и прочтения секретов (14 дней)</h2>
          <div class="chart-legend">
            <span><i class="legend-dot" style="background:var(--seal)"></i>Создано</span>
            <span><i class="legend-dot" style="background:var(--ok)"></i>Прочитано</span>
          </div>
        </div>
        <div class="bar-chart">
          ${daily.map((day) => {
            const cH = Math.round(((day.created || 0) / maxVal) * 100);
            const oH = Math.round(((day.opened || 0) / maxVal) * 100);
            const shortDate = (day.date || '').slice(5);
            return `
              <div class="bar-col" title="${escapeHtml(day.date)}: создано ${day.created}, прочитано ${day.opened}">
                <div class="bar-pair">
                  <div class="bar-fill-created" style="height:${Math.max(3, cH)}%"></div>
                  <div class="bar-fill-opened" style="height:${Math.max(3, oH)}%"></div>
                </div>
                <span class="bar-label">${escapeHtml(shortDate)}</span>
              </div>
            `;
          }).join('')}
        </div>
      </div>
    `;
  }

  async function renderSecrets() {
    panelEl.innerHTML = `
      <form class="filter-bar" id="adm-sec-filter">
        <div class="field"><label for="f-sec-q">Номер или заметка</label><input type="search" id="f-sec-q" name="q" placeholder="Поиск…"></div>
        <div class="field"><label for="f-sec-owner">Владелец (логин)</label><input type="text" id="f-sec-owner" name="owner" placeholder="admin…"></div>
        <div class="field">
          <label for="f-sec-status">Статус</label>
          <select id="f-sec-status" name="status">
            <option value="">Все статусы</option>
            <option value="active">Ожидает получателя</option>
            <option value="read">Прочитан</option>
            <option value="burned">Уничтожен вручную</option>
            <option value="expired">Истёк срок</option>
            <option value="locked">Заблокирован</option>
          </select>
        </div>
        <div class="field">
          <label for="f-sec-pwd">Пароль</label>
          <select id="f-sec-pwd" name="has_password">
            <option value="">Любой</option>
            <option value="true">С паролем</option>
            <option value="false">Без пароля</option>
          </select>
        </div>
        <div class="field"><label for="f-sec-from">С даты</label><input type="date" id="f-sec-from" name="from"></div>
        <div class="field"><label for="f-sec-to">По дату</label><input type="date" id="f-sec-to" name="to"></div>
        <button type="submit" class="btn btn-primary">Найти</button>
      </form>
      <div class="table-wrap" id="adm-sec-table"></div>
    `;

    const filterForm = document.getElementById('adm-sec-filter');
    const tableWrap = document.getElementById('adm-sec-table');

    async function loadTable() {
      const fd = new FormData(filterForm);
      const params = new URLSearchParams();
      for (const [k, v] of fd.entries()) {
        if (String(v).trim()) params.set(k, String(v).trim());
      }
      const res = await api(`/api/v1/admin/secrets?${params.toString()}`);
      const items = res.data?.items || [];
      if (!items.length) {
        tableWrap.innerHTML = '<div class="empty-state">Секреты по заданным условиям не найдены.</div>';
        return;
      }
      tableWrap.innerHTML = `
        <table class="data-table">
          <thead>
            <tr><th>Номер</th><th>Владелец</th><th>Заметка</th><th>Статус</th><th>Политика TTL</th><th>Размер</th><th>Создан</th><th>Действие</th></tr>
          </thead>
          <tbody>
            ${items.map((s) => `
              <tr>
                <td class="mono"><strong>${escapeHtml(s.slug)}</strong></td>
                <td>${s.owner_login ? escapeHtml(s.owner_login) : '<span class="muted">гость</span>'}</td>
                <td>${s.label ? escapeHtml(s.label) : '<span class="muted">—</span>'}</td>
                <td>${statusBadgeHtml(s.status, s.status_name)}</td>
                <td>${escapeHtml(s.ttl_label)}</td>
                <td class="mono">${formatBytes(s.payload_size)}</td>
                <td class="mono">${formatDateTime(s.created_at)}</td>
                <td>${s.status === 'active' ? `<button type="button" class="btn btn-danger-quiet btn-sm" data-burn="${escapeHtml(s.slug)}">Сжечь</button>` : '<span class="muted">закрыт</span>'}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      `;
    }

    filterForm.addEventListener('submit', (e) => {
      e.preventDefault();
      loadTable();
    });
    tableWrap.addEventListener('click', async (e) => {
      const btn = e.target.closest('button[data-burn]');
      if (!btn) return;
      const slug = btn.dataset.burn;
      const ok = await confirmAction('Принудительно уничтожить секрет?', `Секрет ${slug} будет немедленно удалён.`, 'Уничтожить');
      if (!ok) return;
      await api(`/api/v1/admin/secrets/${encodeURIComponent(slug)}`, { method: 'DELETE' });
      showToast(`Секрет ${slug} уничтожен`);
      loadTable();
    });
    loadTable();
  }

  async function renderUsers() {
    const res = await api('/api/v1/admin/users');
    const items = res.data?.items || [];

    panelEl.innerHTML = `
      <div class="toolbar">
        <span class="muted">Зарегистрировано пользователей: <strong>${items.length}</strong></span>
        <button type="button" class="btn btn-primary btn-sm" id="adm-add-user">Добавить пользователя</button>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr><th>ID</th><th>Логин</th><th>Имя</th><th>Роль</th><th>Статус</th><th>Секретов</th><th>Последний вход</th><th>Действия</th></tr>
          </thead>
          <tbody>
            ${items.map((u) => `
              <tr>
                <td class="mono">${u.id}</td>
                <td class="mono"><strong>${escapeHtml(u.login)}</strong></td>
                <td>${escapeHtml(u.display_name)}</td>
                <td><span class="badge badge-${u.role}">${escapeHtml(u.role_name || u.role)}</span></td>
                <td><span class="badge ${u.is_active ? 'badge-ok' : 'badge-critical'}">${u.is_active ? 'Активен' : 'Заблокирован'}</span></td>
                <td class="mono">${u.secrets_count || 0}</td>
                <td class="mono">${formatDateTime(u.last_login_at)}</td>
                <td>
                  <div class="btn-row">
                    <button type="button" class="btn btn-quiet btn-sm" data-edit-user="${u.id}">Изменить</button>
                    ${u.id !== state.user.id ? `<button type="button" class="btn btn-danger-quiet btn-sm" data-del-user="${u.id}">Удалить</button>` : ''}
                  </div>
                </td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    `;

    document.getElementById('adm-add-user').onclick = () => {
      openFormDialog({
        title: 'Новый пользователь',
        okLabel: 'Создать',
        fieldsHtml: `
          <div class="field"><label>Логин</label><input type="text" name="login" required minlength="3" maxlength="32"></div>
          <div class="field"><label>Отображаемое имя</label><input type="text" name="display_name" required maxlength="64"></div>
          <div class="field"><label>Пароль</label><input type="password" name="password" required minlength="8"></div>
          <div class="field"><label>Роль</label><select name="role"><option value="user">Пользователь</option><option value="admin">Администратор</option></select></div>
        `,
        onSubmit: async (fd, close, showErr) => {
          const r = await api('/api/v1/admin/users', { method: 'POST', body: Object.fromEntries(fd.entries()) });
          if (!r.ok) return showErr(r.data?.message || 'Ошибка создания');
          close();
          showToast('Пользователь добавлен');
          renderUsers();
        }
      });
    };

    panelEl.querySelectorAll('[data-edit-user]').forEach((btn) => {
      btn.onclick = () => {
        const u = items.find((x) => String(x.id) === btn.dataset.editUser);
        if (!u) return;
        openFormDialog({
          title: `Редактирование: ${u.login}`,
          fieldsHtml: `
            <div class="field"><label>Отображаемое имя</label><input type="text" name="display_name" value="${escapeHtml(u.display_name)}" required></div>
            <div class="field"><label>Роль</label><select name="role"><option value="user" ${u.role === 'user' ? 'selected' : ''}>Пользователь</option><option value="admin" ${u.role === 'admin' ? 'selected' : ''}>Администратор</option></select></div>
            <div class="field"><label>Статус</label><select name="is_active"><option value="true" ${u.is_active ? 'selected' : ''}>Активен</option><option value="false" ${!u.is_active ? 'selected' : ''}>Заблокирован</option></select></div>
            <div class="field"><label>Новый пароль (оставьте пустым, чтобы не менять)</label><input type="password" name="password" minlength="8"></div>
          `,
          onSubmit: async (fd, close, showErr) => {
            const body = {
              display_name: fd.get('display_name'),
              role: fd.get('role'),
              is_active: fd.get('is_active') === 'true'
            };
            if (fd.get('password')) body.password = fd.get('password');
            const r = await api(`/api/v1/admin/users/${u.id}`, { method: 'PATCH', body });
            if (!r.ok) return showErr(r.data?.message || 'Ошибка сохранения');
            close();
            showToast('Изменения сохранены');
            renderUsers();
          }
        });
      };
    });

    panelEl.querySelectorAll('[data-del-user]').forEach((btn) => {
      btn.onclick = async () => {
        const u = items.find((x) => String(x.id) === btn.dataset.delUser);
        if (!u) return;
        const ok = await confirmAction('Удалить пользователя?', `Учётная запись ${u.login} будет удалена.`, 'Удалить');
        if (!ok) return;
        const r = await api(`/api/v1/admin/users/${u.id}`, { method: 'DELETE' });
        if (r.ok) {
          showToast('Пользователь удалён');
          renderUsers();
        } else {
          showToast(r.data?.message || 'Не удалось удалить');
        }
      };
    });
  }

  async function renderPolicies() {
    const res = await api('/api/v1/admin/policies');
    const items = res.data?.items || [];

    panelEl.innerHTML = `
      <div class="toolbar">
        <span class="muted">Доступные варианты срока хранения секретов</span>
        <button type="button" class="btn btn-primary btn-sm" id="adm-add-policy">Добавить срок</button>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr><th>ID</th><th>Название</th><th>Длительность (мин.)</th><th>По умолчанию</th><th>Статус</th><th>Секретов</th><th>Действия</th></tr>
          </thead>
          <tbody>
            ${items.map((p) => `
              <tr>
                <td class="mono">${p.id}</td>
                <td><strong>${escapeHtml(p.label)}</strong></td>
                <td class="mono">${p.minutes}</td>
                <td>${p.is_default ? '<span class="badge badge-admin">По умолчанию</span>' : '—'}</td>
                <td><span class="badge ${p.is_active ? 'badge-ok' : 'badge-expired'}">${p.is_active ? 'Активен' : 'Скрыт'}</span></td>
                <td class="mono">${p.usage_count || 0}</td>
                <td>
                  <div class="btn-row">
                    <button type="button" class="btn btn-quiet btn-sm" data-edit-pol="${p.id}">Изменить</button>
                    ${!p.is_default && !p.usage_count ? `<button type="button" class="btn btn-danger-quiet btn-sm" data-del-pol="${p.id}">Удалить</button>` : ''}
                  </div>
                </td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    `;

    document.getElementById('adm-add-policy').onclick = () => {
      openFormDialog({
        title: 'Новый срок хранения',
        okLabel: 'Добавить',
        fieldsHtml: `
          <div class="field"><label>Название (например: «3 часа»)</label><input type="text" name="label" required maxlength="32"></div>
          <div class="field"><label>Длительность в минутах (5 – 43200)</label><input type="number" name="minutes" required min="5" max="43200" value="180"></div>
        `,
        onSubmit: async (fd, close, showErr) => {
          const r = await api('/api/v1/admin/policies', {
            method: 'POST',
            body: { label: fd.get('label'), minutes: parseInt(fd.get('minutes'), 10), is_default: false, is_active: true }
          });
          if (!r.ok) return showErr(r.data?.message || 'Ошибка сохранения');
          await loadConfig();
          close();
          showToast('Срок хранения добавлен');
          renderPolicies();
        }
      });
    };

    panelEl.querySelectorAll('[data-edit-pol]').forEach((btn) => {
      btn.onclick = () => {
        const p = items.find((x) => String(x.id) === btn.dataset.editPol);
        if (!p) return;
        openFormDialog({
          title: `Изменить политику: ${p.label}`,
          fieldsHtml: `
            <div class="field"><label>Название</label><input type="text" name="label" value="${escapeHtml(p.label)}" required maxlength="32"></div>
            <div class="field"><label>Минуты</label><input type="number" name="minutes" value="${p.minutes}" required min="5" max="43200"></div>
            <div class="field"><label>По умолчанию</label><select name="is_default"><option value="true" ${p.is_default ? 'selected' : ''}>Да</option><option value="false" ${!p.is_default ? 'selected' : ''}>Нет</option></select></div>
            <div class="field"><label>Доступность</label><select name="is_active"><option value="true" ${p.is_active ? 'selected' : ''}>Активен</option><option value="false" ${!p.is_active ? 'selected' : ''}>Скрыт</option></select></div>
          `,
          onSubmit: async (fd, close, showErr) => {
            const r = await api(`/api/v1/admin/policies/${p.id}`, {
              method: 'PATCH',
              body: {
                label: fd.get('label'),
                minutes: parseInt(fd.get('minutes'), 10),
                is_default: fd.get('is_default') === 'true',
                is_active: fd.get('is_active') === 'true'
              }
            });
            if (!r.ok) return showErr(r.data?.message || 'Ошибка сохранения');
            await loadConfig();
            close();
            showToast('Справочник обновлён');
            renderPolicies();
          }
        });
      };
    });

    panelEl.querySelectorAll('[data-del-pol]').forEach((btn) => {
      btn.onclick = async () => {
        const r = await api(`/api/v1/admin/policies/${btn.dataset.delPol}`, { method: 'DELETE' });
        if (r.ok) {
          await loadConfig();
          showToast('Политика удалена');
          renderPolicies();
        } else {
          showToast(r.data?.message || 'Нельзя удалить используемую политику');
        }
      };
    });
  }

  async function renderEvents() {
    panelEl.innerHTML = `
      <form class="filter-bar" id="adm-ev-filter">
        <div class="field"><label for="f-ev-slug">Номер секрета</label><input type="text" id="f-ev-slug" name="slug" placeholder="aB3dE9…"></div>
        <div class="field"><label for="f-ev-user">Пользователь</label><input type="text" id="f-ev-user" name="user" placeholder="admin…"></div>
        <div class="field">
          <label for="f-ev-sev">Уровень</label>
          <select id="f-ev-sev" name="severity">
            <option value="">Все уровни</option>
            <option value="info">Инфо</option>
            <option value="warning">Предупреждение</option>
            <option value="critical">Критический</option>
          </select>
        </div>
        <button type="submit" class="btn btn-primary">Обновить</button>
      </form>
      <div class="table-wrap" id="adm-ev-table"></div>
    `;

    const form = document.getElementById('adm-ev-filter');
    const wrap = document.getElementById('adm-ev-table');

    async function load() {
      const fd = new FormData(form);
      const params = new URLSearchParams();
      for (const [k, v] of fd.entries()) if (String(v).trim()) params.set(k, String(v).trim());
      const res = await api(`/api/v1/admin/events?${params.toString()}`);
      const items = res.data?.items || [];
      if (!items.length) {
        wrap.innerHTML = '<div class="empty-state">События не найдены.</div>';
        return;
      }
      wrap.innerHTML = `
        <table class="data-table">
          <thead><tr><th>Время</th><th>Событие</th><th>Уровень</th><th>Секрет</th><th>Пользователь</th><th>Клиент (SHA-256)</th><th>Детали</th></tr></thead>
          <tbody>
            ${items.map((ev) => `
              <tr>
                <td class="mono">${formatDateTime(ev.created_at)}</td>
                <td><strong>${escapeHtml(ev.type_name)}</strong></td>
                <td><span class="badge badge-${ev.severity}">${escapeHtml(ev.severity)}</span></td>
                <td class="mono">${ev.slug ? escapeHtml(ev.slug) : '—'}</td>
                <td>${ev.user_login ? escapeHtml(ev.user_login) : '—'}</td>
                <td class="mono">${escapeHtml(ev.client_hash || '—')}</td>
                <td>${escapeHtml(ev.details || '—')}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      `;
    }
    form.addEventListener('submit', (e) => { e.preventDefault(); load(); });
    load();
  }

  async function renderReports() {
    const dictRes = await api('/api/v1/admin/dictionaries');
    const dicts = dictRes.data || { roles: [], statuses: [], event_types: [] };

    panelEl.innerHTML = `
      <div class="sheet stack">
        <h2 class="sheet-title">Выгрузка отчёта в Excel (XLSX и CSV)</h2>
        <p class="muted">Сводный отчёт формируется в формате книги Microsoft Excel (.xlsx) из 4 листов: «Сводка», «Секреты», «Пользователи» и «Журнал событий».</p>
        <div class="grid-3">
          <div class="field"><label for="rep-from">Период с</label><input type="date" id="rep-from"></div>
          <div class="field"><label for="rep-to">Период по</label><input type="date" id="rep-to"></div>
        </div>
        <div class="btn-row">
          <button type="button" class="btn btn-primary" id="btn-dl-xlsx">Скачать полный отчёт (.xlsx)</button>
          <button type="button" class="btn btn-quiet" data-csv="secrets">CSV: Секреты</button>
          <button type="button" class="btn btn-quiet" data-csv="users">CSV: Пользователи</button>
          <button type="button" class="btn btn-quiet" data-csv="events">CSV: Журнал</button>
        </div>
      </div>

      <div class="grid-3">
        <div class="sheet stack">
          <h3 class="chart-title">Роли пользователей</h3>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Код</th><th>Наименование</th></tr></thead>
              <tbody>${(dicts.roles || []).map((r) => `<tr><td class="mono">${escapeHtml(r.code)}</td><td>${escapeHtml(r.name)}</td></tr>`).join('')}</tbody>
            </table>
          </div>
        </div>
        <div class="sheet stack">
          <h3 class="chart-title">Статусы секретов</h3>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Код</th><th>Наименование</th></tr></thead>
              <tbody>${(dicts.statuses || []).map((s) => `<tr><td class="mono">${escapeHtml(s.code)}</td><td>${escapeHtml(s.name)}</td></tr>`).join('')}</tbody>
            </table>
          </div>
        </div>
        <div class="sheet stack">
          <h3 class="chart-title">Типы событий</h3>
          <div class="table-wrap">
            <table class="data-table">
              <thead><tr><th>Код</th><th>Событие</th></tr></thead>
              <tbody>${(dicts.event_types || []).map((t) => `<tr><td class="mono">${escapeHtml(t.code)}</td><td>${escapeHtml(t.name)}</td></tr>`).join('')}</tbody>
            </table>
          </div>
        </div>
      </div>
    `;

    const buildQuery = (extra = {}) => {
      const p = new URLSearchParams(extra);
      const from = document.getElementById('rep-from').value;
      const to = document.getElementById('rep-to').value;
      if (from) p.set('from', from);
      if (to) p.set('to', to);
      return p.toString();
    };

    document.getElementById('btn-dl-xlsx').onclick = () => {
      const q = buildQuery();
      window.location.href = `/api/v1/admin/reports/export.xlsx${q ? '?' + q : ''}`;
      showToast('Формирование Excel-отчёта…');
    };

    panelEl.querySelectorAll('[data-csv]').forEach((btn) => {
      btn.onclick = () => {
        const q = buildQuery({ entity: btn.dataset.csv });
        window.location.href = `/api/v1/admin/reports/export.csv?${q}`;
      };
    });
  }

  selectTab(activeTab);
}

// --- Router ---
function parseRoute() {
  const hash = window.location.hash || '#/';
  const pathname = window.location.pathname || '/';

  if (hash.startsWith('#/secret/')) {
    const rest = hash.slice('#/secret/'.length);
    const [slug, keyPart] = rest.split('#');
    return { name: 'open', slug, keyPart: keyPart || null };
  }
  if (pathname.startsWith('/secret/') || pathname.startsWith('/s/')) {
    const slug = pathname.replace(/^\/(secret|s)\//, '').split('/')[0];
    const keyPart = hash.startsWith('#key=') ? hash.slice(5) : (hash.startsWith('#') ? hash.slice(1) : null);
    if (slug) return { name: 'open', slug, keyPart };
  }
  if (hash === '#/login') return { name: 'login' };
  if (hash === '#/register') return { name: 'register' };
  if (hash === '#/my') return { name: 'my' };
  if (hash === '#/scan') return { name: 'scan' };
  if (hash === '#/admin') return { name: 'admin' };
  if (hash === '#/' || hash === '#' || hash === '' || hash === '#view') return { name: 'create' };
  return { name: 'notfound' };
}

function handleRoute() {
  if (window.location.hash === '#view') return;
  state.routeRev++;
  if (typeof state.routeCleanup === 'function') {
    state.routeCleanup();
    state.routeCleanup = null;
  }

  const route = parseRoute();
  const view = document.getElementById('view');

  document.querySelectorAll('.mainnav a[data-nav]').forEach((a) => {
    a.classList.toggle('is-active', a.dataset.nav === route.name);
  });

  if (route.name === 'create') mountCreate(view);
  else if (route.name === 'open') mountOpen(view, route.slug, route.keyPart);
  else if (route.name === 'login') mountAuth(view, 'login');
  else if (route.name === 'register') mountAuth(view, 'register');
  else if (route.name === 'my') mountMy(view);
  else if (route.name === 'scan') state.routeCleanup = mountScan(view);
  else if (route.name === 'admin') mountAdmin(view);
  else {
    const tpl = document.getElementById('tpl-notfound');
    view.replaceChildren(tpl.content.cloneNode(true));
  }
}

// --- Bootstrap ---
window.addEventListener('hashchange', handleRoute);

document.getElementById('session-logout')?.addEventListener('click', async () => {
  await api('/api/v1/auth/logout', { method: 'POST' });
  state.user = null;
  updateSessionUI();
  showToast('Вы вышли из системы');
  window.location.hash = '#/';
});

(async function init() {
  await loadConfig();
  handleRoute();
  if ('serviceWorker' in navigator && (window.location.protocol === 'https:' || window.location.hostname === 'localhost')) {
    navigator.serviceWorker.register('/sw.js').catch(() => {});
  }
})();
