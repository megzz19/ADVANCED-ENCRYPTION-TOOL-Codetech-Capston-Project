/**
 * CipherVault — Core Cryptographic Engine & UI Controller
 * =========================================================
 * Algorithm : AES-256-GCM  (Authenticated Encryption)
 * KDF       : PBKDF2-SHA256, 100,000 iterations
 * Output fmt: [Magic 4B][Salt 16B][IV 12B][Ciphertext + 16B auth tag]
 *
 * 100% client-side — files never leave the user's device.
 */

'use strict';

/* ─────────────────────────────────────────────────────────────────────────────
   Constants
   ───────────────────────────────────────────────────────────────────────────── */
const MAGIC       = new Uint8Array([0x43, 0x56, 0x31, 0x00]); // "CV1\0"
const SALT_BYTES  = 16;
const IV_BYTES    = 12;
const PBKDF2_ITER = 100_000;
const PBKDF2_HASH = 'SHA-256';
const AES_KEY_LEN = 256;            // bits
const HEADER_SIZE = MAGIC.length + SALT_BYTES + IV_BYTES; // 32 bytes total
const ENC_EXT     = '.cvault';

/* ─────────────────────────────────────────────────────────────────────────────
   DOM References
   ───────────────────────────────────────────────────────────────────────────── */
const $ = id => document.getElementById(id);
const btnEncrypt     = $('btn-encrypt');
const btnDecrypt     = $('btn-decrypt');
const dropZone       = $('drop-zone');
const fileInput      = $('file-input');
const fileChip       = $('file-chip');
const chipName       = $('chip-name');
const chipClear      = $('chip-clear');
const dzIconUpload   = $('dz-icon-upload');
const dzIconFile     = $('dz-icon-file');
const dzLabel        = $('dz-label');
const dzPrimary      = $('dz-primary');
const dzSecondary    = $('dz-secondary');
const passwordInput  = $('password');
const confirmInput   = $('password-confirm');
const confirmGroup   = $('confirm-group');
const togglePassBtn  = $('toggle-password');
const strengthBar    = $('strength-bar');
const strengthLabel  = $('strength-label');
const matchLabel     = $('match-label');
const strengthWrap   = $('strength-wrap');
const actionBtn      = $('action-btn');
const btnText        = $('btn-text');
const btnSpinner     = $('btn-spinner');
const statusArea     = $('status-area');

/* ─────────────────────────────────────────────────────────────────────────────
   State
   ───────────────────────────────────────────────────────────────────────────── */
let currentMode = 'encrypt';  // 'encrypt' | 'decrypt'
let selectedFile = null;

/* ─────────────────────────────────────────────────────────────────────────────
   Cryptographic Helpers
   ───────────────────────────────────────────────────────────────────────────── */

/** Import raw password bytes as a PBKDF2 key material */
async function importPasswordKey(password) {
  const enc = new TextEncoder();
  return crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );
}

/**
 * Derive a 256-bit AES-GCM key from password + salt via PBKDF2.
 * @param {CryptoKey} keyMaterial
 * @param {Uint8Array} salt
 * @returns {Promise<CryptoKey>}
 */
async function deriveAesKey(keyMaterial, salt) {
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt,
      iterations: PBKDF2_ITER,
      hash: PBKDF2_HASH
    },
    keyMaterial,
    { name: 'AES-GCM', length: AES_KEY_LEN },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt an ArrayBuffer with AES-256-GCM.
 * @param {ArrayBuffer} plainData
 * @param {string} password
 * @returns {Promise<Uint8Array>}  formatted output bytes
 */
async function encryptBuffer(plainData, password) {
  const salt       = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv         = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const keyMat     = await importPasswordKey(password);
  const aesKey     = await deriveAesKey(keyMat, salt);

  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    aesKey,
    plainData
  );

  // Pack: Magic | Salt | IV | Ciphertext
  const result = new Uint8Array(HEADER_SIZE + ciphertext.byteLength);
  let offset = 0;
  result.set(MAGIC,                    offset); offset += MAGIC.length;
  result.set(salt,                     offset); offset += SALT_BYTES;
  result.set(iv,                       offset); offset += IV_BYTES;
  result.set(new Uint8Array(ciphertext), offset);

  return result;
}

/**
 * Decrypt an ArrayBuffer produced by {@link encryptBuffer}.
 * @param {ArrayBuffer} encData
 * @param {string} password
 * @returns {Promise<ArrayBuffer>}  plain data
 */
async function decryptBuffer(encData, password) {
  const bytes = new Uint8Array(encData);

  // Validate magic header
  for (let i = 0; i < MAGIC.length; i++) {
    if (bytes[i] !== MAGIC[i]) {
      throw new Error('Invalid file format. This file was not encrypted by CipherVault.');
    }
  }

  let offset = MAGIC.length;
  const salt = bytes.slice(offset, offset + SALT_BYTES); offset += SALT_BYTES;
  const iv   = bytes.slice(offset, offset + IV_BYTES);   offset += IV_BYTES;
  const ciphertext = bytes.slice(offset);

  const keyMat = await importPasswordKey(password);
  const aesKey = await deriveAesKey(keyMat, salt);

  try {
    const plainData = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      ciphertext
    );
    return plainData;
  } catch {
    throw new Error('Decryption failed. The password is incorrect or the file is corrupted.');
  }
}

/* ─────────────────────────────────────────────────────────────────────────────
   File Download Helper
   ───────────────────────────────────────────────────────────────────────────── */

/**
 * Trigger browser file download of the given data.
 * @param {Uint8Array|ArrayBuffer} data
 * @param {string} filename
 * @param {string} mimeType
 */
function downloadBlob(data, filename, mimeType = 'application/octet-stream') {
  const blob = new Blob([data], { type: mimeType });
  const url  = URL.createObjectURL(blob);
  const a    = document.createElement('a');
  a.href     = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 2000);
}

/* ─────────────────────────────────────────────────────────────────────────────
   Password Strength Evaluator
   ───────────────────────────────────────────────────────────────────────────── */

/**
 * Returns a score 0–4 and a label for the given password.
 */
function evaluateStrength(pwd) {
  if (!pwd) return { score: 0, label: '', color: '' };

  let score = 0;
  if (pwd.length >= 8)  score++;
  if (pwd.length >= 14) score++;
  if (/[A-Z]/.test(pwd) && /[a-z]/.test(pwd)) score++;
  if (/\d/.test(pwd))   score++;
  if (/[^A-Za-z0-9]/.test(pwd)) score++;

  const levels = [
    { label: '',         color: 'transparent' },
    { label: 'Very weak',   color: '#f55858' },
    { label: 'Weak',        color: '#f59e0b' },
    { label: 'Fair',        color: '#eab308' },
    { label: 'Strong',      color: '#34d67b' },
    { label: 'Very strong', color: '#00e5ff' },
  ];

  const idx = Math.min(score, 5);
  return { score: idx, label: levels[idx].label, color: levels[idx].color };
}

function updateStrengthUI(pwd) {
  const { score, label, color } = evaluateStrength(pwd);
  const pct = (score / 5) * 100;
  strengthBar.style.width    = `${pct}%`;
  strengthBar.style.background = color;
  strengthLabel.textContent  = label;
  strengthLabel.style.color  = color;
}

function updateMatchUI() {
  const pass    = passwordInput.value;
  const confirm = confirmInput.value;
  if (!confirm) { matchLabel.textContent = ''; return; }
  if (pass === confirm) {
    matchLabel.textContent = '✓ Passwords match';
    matchLabel.style.color = '#34d67b';
  } else {
    matchLabel.textContent = '✗ Passwords do not match';
    matchLabel.style.color = '#f55858';
  }
}

/* ─────────────────────────────────────────────────────────────────────────────
   UI State Helpers
   ───────────────────────────────────────────────────────────────────────────── */

function showStatus(message, type = 'info') {
  statusArea.textContent = message;
  statusArea.className   = `status-area visible ${type}`;
}

function clearStatus() {
  statusArea.textContent = '';
  statusArea.className   = 'status-area';
}

function setLoading(isLoading, message = '') {
  if (isLoading) {
    actionBtn.classList.add('loading');
    btnText.textContent = message;
    btnSpinner.style.display = 'block';
    actionBtn.disabled = true;
  } else {
    actionBtn.classList.remove('loading');
    btnSpinner.style.display = 'none';
    actionBtn.disabled = false;
    refreshActionButton();
  }
}

function refreshActionButton() {
  const hasFile = selectedFile !== null;
  const hasPass = passwordInput.value.length > 0;
  const passmatch = currentMode === 'decrypt' || passwordInput.value === confirmInput.value;
  const ready  = hasFile && hasPass && passmatch;

  actionBtn.disabled = !ready;
  actionBtn.setAttribute('aria-disabled', String(!ready));

  if (!hasFile) {
    btnText.textContent = 'Select a file to continue';
  } else if (!hasPass) {
    btnText.textContent = 'Enter a password';
  } else if (currentMode === 'encrypt' && passwordInput.value !== confirmInput.value) {
    btnText.textContent = 'Passwords must match';
  } else {
    btnText.textContent = currentMode === 'encrypt'
      ? `🔒  Encrypt  ${selectedFile.name}`
      : `🔓  Decrypt  ${selectedFile.name}`;
  }
}

/* ─────────────────────────────────────────────────────────────────────────────
   File Selection
   ───────────────────────────────────────────────────────────────────────────── */

function setSelectedFile(file) {
  selectedFile = file;
  if (file) {
    chipName.textContent = file.name;
    fileChip.classList.add('visible');
    dzIconUpload.classList.add('hidden');
    dzIconFile.classList.remove('hidden');
    dzPrimary.textContent   = 'File ready';
    dzSecondary.textContent = formatBytes(file.size);
    clearStatus();
  } else {
    fileChip.classList.remove('visible');
    dzIconUpload.classList.remove('hidden');
    dzIconFile.classList.add('hidden');
    dzPrimary.textContent   = 'Drop your file here';
    dzSecondary.innerHTML   = 'or <u>click to browse</u>';
  }
  refreshActionButton();
}

function formatBytes(bytes) {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
}

/* ─────────────────────────────────────────────────────────────────────────────
   Mode Switch
   ───────────────────────────────────────────────────────────────────────────── */

function switchMode(mode) {
  currentMode = mode;
  btnEncrypt.classList.toggle('active', mode === 'encrypt');
  btnDecrypt.classList.toggle('active', mode === 'decrypt');
  btnEncrypt.setAttribute('aria-pressed', String(mode === 'encrypt'));
  btnDecrypt.setAttribute('aria-pressed', String(mode === 'decrypt'));

  if (mode === 'decrypt') {
    confirmGroup.classList.add('hidden-field');
    strengthWrap.style.display = 'none';
    strengthLabel.style.display = 'none';
  } else {
    confirmGroup.classList.remove('hidden-field');
    strengthWrap.style.display = 'block';
    strengthLabel.style.display = 'block';
  }

  clearStatus();
  refreshActionButton();
}

/* ─────────────────────────────────────────────────────────────────────────────
   Main Action (Encrypt / Decrypt)
   ───────────────────────────────────────────────────────────────────────────── */

async function handleAction() {
  if (!selectedFile || !passwordInput.value) return;
  clearStatus();

  const password = passwordInput.value;
  const file     = selectedFile;

  if (currentMode === 'encrypt') {
    if (password !== confirmInput.value) {
      showStatus('Passwords do not match. Please re-check.', 'error');
      return;
    }
    setLoading(true, 'Encrypting…');
    try {
      const plainData   = await file.arrayBuffer();
      const encBytes    = await encryptBuffer(plainData, password);
      const outName     = file.name + ENC_EXT;
      downloadBlob(encBytes, outName);
      showStatus(
        `✅  Encryption successful! Downloading "${outName}" (${formatBytes(encBytes.byteLength)}).`,
        'success'
      );
    } catch (err) {
      console.error(err);
      showStatus(`❌  Encryption error: ${err.message}`, 'error');
    } finally {
      setLoading(false);
    }

  } else {
    // Decrypt mode
    setLoading(true, 'Decrypting…');
    try {
      const encData   = await file.arrayBuffer();
      const plainData = await decryptBuffer(encData, password);

      // Attempt to restore original filename (strip .cvault if present)
      let outName = file.name.endsWith(ENC_EXT)
        ? file.name.slice(0, -ENC_EXT.length)
        : 'decrypted_' + file.name;

      downloadBlob(plainData, outName);
      showStatus(
        `✅  Decryption successful! Downloading "${outName}" (${formatBytes(plainData.byteLength)}).`,
        'success'
      );
    } catch (err) {
      console.error(err);
      showStatus(`❌  ${err.message}`, 'error');
    } finally {
      setLoading(false);
    }
  }
}

/* ─────────────────────────────────────────────────────────────────────────────
   Event Listeners
   ───────────────────────────────────────────────────────────────────────────── */

// Mode toggle
btnEncrypt.addEventListener('click', () => switchMode('encrypt'));
btnDecrypt.addEventListener('click', () => switchMode('decrypt'));

// File input via <input type="file">
fileInput.addEventListener('change', () => {
  if (fileInput.files.length > 0) setSelectedFile(fileInput.files[0]);
});

// Drag & Drop
dropZone.addEventListener('click', (e) => {
  // Don't double-trigger if chip-clear was clicked
  if (!e.target.closest('#chip-clear')) fileInput.click();
});

dropZone.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput.click(); }
});

dropZone.addEventListener('dragenter', (e) => {
  e.preventDefault(); dropZone.classList.add('drag-over');
});
dropZone.addEventListener('dragover', (e) => {
  e.preventDefault(); dropZone.classList.add('drag-over');
});
dropZone.addEventListener('dragleave', (e) => {
  if (!dropZone.contains(e.relatedTarget)) dropZone.classList.remove('drag-over');
});
dropZone.addEventListener('drop', (e) => {
  e.preventDefault();
  dropZone.classList.remove('drag-over');
  const dt = e.dataTransfer;
  if (dt.files.length > 0) {
    setSelectedFile(dt.files[0]);
    // Also update native file input so the user can re-select later
    try {
      const container = new DataTransfer();
      container.items.add(dt.files[0]);
      fileInput.files = container.files;
    } catch { /* Firefox fallback — DataTransfer ctor unsupported */ }
  }
});

// Clear chip
chipClear.addEventListener('click', (e) => {
  e.stopPropagation();
  fileInput.value = '';
  setSelectedFile(null);
  clearStatus();
});

// Password inputs
passwordInput.addEventListener('input', () => {
  if (currentMode === 'encrypt') updateStrengthUI(passwordInput.value);
  updateMatchUI();
  refreshActionButton();
});

confirmInput.addEventListener('input', () => {
  updateMatchUI();
  refreshActionButton();
});

// Show / hide password
togglePassBtn.addEventListener('click', () => {
  const isPass = passwordInput.type === 'password';
  passwordInput.type   = isPass ? 'text' : 'password';
  confirmInput.type    = isPass ? 'text' : 'password';
  togglePassBtn.title  = isPass ? 'Hide password' : 'Show password';
  togglePassBtn.setAttribute('aria-label', isPass ? 'Hide password' : 'Show password');
  const eyeIcon = $('eye-icon');
  if (isPass) {
    eyeIcon.innerHTML = `<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/>`;
  } else {
    eyeIcon.innerHTML = `<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/>`;
  }
});

// Action button
actionBtn.addEventListener('click', handleAction);

// Global paste support
document.addEventListener('paste', (e) => {
  const items = e.clipboardData?.items;
  if (!items) return;
  for (const item of items) {
    if (item.kind === 'file') {
      const f = item.getAsFile();
      if (f) { setSelectedFile(f); break; }
    }
  }
});

/* ─────────────────────────────────────────────────────────────────────────────
   Init
   ───────────────────────────────────────────────────────────────────────────── */
switchMode('encrypt');
refreshActionButton();

console.log(
  '%c🔐 CipherVault Engine Loaded',
  'color:#4f8eff;font-size:14px;font-weight:bold;',
  '\nAlgorithm: AES-256-GCM | KDF: PBKDF2-SHA256 (100k iters)'
);
