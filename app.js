import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
import {
  SUPABASE_URL,
  SUPABASE_ANON_KEY,
  SITE_BASE_URL,
  DOWNLOAD_ANDROID_URL,
  DOWNLOAD_WINDOWS_URL,
} from './config.js';
import {
  assertWebCryptoAvailable,
  generateKeyPair,
  exportPublicKey,
  encryptPrivateKey,
  decryptPrivateKey,
  exportPrivateKeyPkcs8,
  importPrivateKeyPkcs8,
  encryptMessage,
  decryptMessage,
} from './crypto.js';

const THEME_STORAGE_KEY = 'ngl-theme';
const SESSION_PRIVATE_KEY = 'ngl_unlocked_pk';
const SESSION_PROFILE_META = 'ngl_profile_meta';
const USERNAME_REGEX = /^[a-z0-9_]{3,24}$/;
const MAX_MESSAGE_LENGTH = 1000;

const MONTH_NAMES_ID = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'Mei',
  'Jun',
  'Jul',
  'Agu',
  'Sep',
  'Okt',
  'Nov',
  'Des',
];

function createAuthClient() {
  return createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
    auth: {
      persistSession: true,
      autoRefreshToken: true,
      detectSessionInUrl: true,
    },
  });
}

function createAnonymousClient() {
  return createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false,
    },
  });
}

/* -------------------------------------------------------------------------- */
/* Theme Handling                                                             */
/* -------------------------------------------------------------------------- */

function getPreferredTheme() {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'light' || saved === 'dark') {
      return saved;
    }
  } catch {
    // Ignore storage access issues
  }
  return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches
    ? 'dark'
    : 'light';
}

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  try {
    localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // Ignore storage access issues
  }

  document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
    const isDark = theme === 'dark';
    btn.setAttribute('aria-label', isDark ? 'Ganti ke tema terang' : 'Ganti ke tema gelap');
    btn.setAttribute('title', isDark ? 'Tema terang' : 'Tema gelap');
    const sun = btn.querySelector('.icon-sun');
    const moon = btn.querySelector('.icon-moon');
    if (sun && moon) {
      sun.hidden = !isDark;
      moon.hidden = isDark;
    }
  });
}

function initThemeToggle() {
  applyTheme(getPreferredTheme());
  document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const current = document.documentElement.getAttribute('data-theme') || 'light';
      applyTheme(current === 'dark' ? 'light' : 'dark');
    });
  });
}

/* -------------------------------------------------------------------------- */
/* Shared UI & Validation Helpers                                             */
/* -------------------------------------------------------------------------- */

function normalizeUsername(raw) {
  return String(raw || '').trim().toLowerCase();
}

function isValidUsername(username) {
  return USERNAME_REGEX.test(username);
}

function setBanner(element, message, variant = 'error') {
  if (!element) return;
  if (!message) {
    element.textContent = '';
    element.hidden = true;
    element.className = 'notice';
    return;
  }
  element.textContent = message;
  element.className = `notice notice-${variant}`;
  element.hidden = false;
}

function setButtonLoading(button, isLoading, loadingLabel, defaultLabel) {
  if (!button) return;
  button.disabled = isLoading;
  if (isLoading) {
    button.setAttribute('aria-busy', 'true');
    if (loadingLabel) button.textContent = loadingLabel;
  } else {
    button.removeAttribute('aria-busy');
    if (defaultLabel) button.textContent = defaultLabel;
  }
}

let toastTimer = null;
function showToast(message) {
  const toast = document.getElementById('toast');
  if (!toast) return;
  toast.textContent = message;
  toast.hidden = false;
  requestAnimationFrame(() => {
    toast.classList.add('is-visible');
  });
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toast.classList.remove('is-visible');
    setTimeout(() => {
      if (!toast.classList.contains('is-visible')) {
        toast.hidden = true;
      }
    }, 220);
  }, 2800);
}

function formatMessageCode(uuid) {
  const clean = String(uuid || '').replace(/-/g, '');
  return `#${clean.slice(0, 6).toUpperCase() || '000000'}`;
}

function formatTimestamp(isoString) {
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return '—';
  const day = String(date.getDate()).padStart(2, '0');
  const month = MONTH_NAMES_ID[date.getMonth()];
  const year = date.getFullYear();
  const hours = String(date.getHours()).padStart(2, '0');
  const minutes = String(date.getMinutes()).padStart(2, '0');
  return `${day} ${month} ${year} · ${hours}:${minutes}`;
}

function getShareUrl(username) {
  const base = SITE_BASE_URL.replace(/\/+$/, '');
  return `${base}/send.html?u=${encodeURIComponent(username)}`;
}

function saveUnlockedKeyToSession(pkcs8Base64, profileMeta) {
  sessionStorage.setItem(SESSION_PRIVATE_KEY, pkcs8Base64);
  if (profileMeta) {
    sessionStorage.setItem(SESSION_PROFILE_META, JSON.stringify(profileMeta));
  }
}

function clearUnlockedKeyFromSession() {
  sessionStorage.removeItem(SESSION_PRIVATE_KEY);
  sessionStorage.removeItem(SESSION_PROFILE_META);
}

async function loadUnlockedKeyFromSession() {
  const pkcs8Base64 = sessionStorage.getItem(SESSION_PRIVATE_KEY);
  if (!pkcs8Base64) return null;
  try {
    return await importPrivateKeyPkcs8(pkcs8Base64);
  } catch {
    clearUnlockedKeyFromSession();
    return null;
  }
}

async function ensureProfileRow(supabase, user) {
  const { data: existing, error: fetchError } = await supabase
    .from('profiles')
    .select('id, username, public_key, encrypted_private_key, private_key_salt, private_key_iv')
    .eq('id', user.id)
    .maybeSingle();

  if (fetchError) {
    throw new Error(`Gagal memuat profil: ${fetchError.message}`);
  }

  if (existing) {
    return existing;
  }

  // Fallback for accounts registered while email confirmation was enabled:
  // on first confirmed login, persist the already-encrypted key bundle from metadata.
  const meta = user.user_metadata || {};
  if (
    meta.username &&
    meta.public_key &&
    meta.encrypted_private_key &&
    meta.private_key_salt &&
    meta.private_key_iv
  ) {
    const row = {
      id: user.id,
      username: normalizeUsername(meta.username),
      public_key: meta.public_key,
      encrypted_private_key: meta.encrypted_private_key,
      private_key_salt: meta.private_key_salt,
      private_key_iv: meta.private_key_iv,
    };

    const { error: insertError } = await supabase.from('profiles').insert(row);
    if (insertError) {
      if (insertError.code === '23505') {
        throw new Error('Username sudah digunakan akun lain. Silakan daftar dengan username berbeda.');
      }
      throw new Error(`Gagal menyimpan profil: ${insertError.message}`);
    }
    return row;
  }

  throw new Error('Data profil terenkripsi tidak ditemukan untuk akun ini.');
}

async function copyTextToClipboard(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  textarea.select();
  const ok = document.execCommand('copy');
  document.body.removeChild(textarea);
  if (!ok) {
    throw new Error('Gagal menyalin otomatis.');
  }
}

/* -------------------------------------------------------------------------- */
/* Page: index.html (Landing + Login / Register)                              */
/* -------------------------------------------------------------------------- */

async function initIndexPage() {
  const supabase = createAuthClient();

  const tabLogin = document.getElementById('tab-login');
  const tabRegister = document.getElementById('tab-register');
  const loginForm = document.getElementById('login-form');
  const registerForm = document.getElementById('register-form');
  const forgotForm = document.getElementById('forgot-form');
  const forgotPasswordLink = document.getElementById('forgot-password-link');
  const forgotBackBtn = document.getElementById('forgot-back-btn');
  const forgotEmailInput = document.getElementById('forgot-email');
  const forgotSubmitBtn = document.getElementById('forgot-submit');
  const noticeEl = document.getElementById('auth-notice');
  const sessionBanner = document.getElementById('session-banner');
  const sessionSignoutBtn = document.getElementById('session-signout-btn');

  function switchTab(mode) {
    const isLogin = mode === 'login';
    tabLogin.setAttribute('aria-selected', String(isLogin));
    tabRegister.setAttribute('aria-selected', String(!isLogin));
    tabLogin.classList.toggle('is-active', isLogin);
    tabRegister.classList.toggle('is-active', !isLogin);
    loginForm.hidden = !isLogin;
    registerForm.hidden = isLogin;
    forgotForm.hidden = true;
    setBanner(noticeEl, '');
  }

  tabLogin.addEventListener('click', () => switchTab('login'));
  tabRegister.addEventListener('click', () => switchTab('register'));

  forgotPasswordLink.addEventListener('click', () => {
    const loginEmailVal = document.getElementById('login-email').value.trim();
    if (loginEmailVal) {
      forgotEmailInput.value = loginEmailVal;
    }
    loginForm.hidden = true;
    registerForm.hidden = true;
    forgotForm.hidden = false;
    setBanner(noticeEl, '');
    forgotEmailInput.focus();
  });

  forgotBackBtn.addEventListener('click', () => {
    switchTab('login');
  });

  forgotForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    setBanner(noticeEl, '');

    const email = forgotEmailInput.value.trim();
    if (!email) {
      setBanner(noticeEl, 'Masukkan alamat email akun Anda.');
      forgotEmailInput.focus();
      return;
    }

    const redirectTo = `${SITE_BASE_URL.replace(/\/+$/, '')}/reset.html`;
    setButtonLoading(forgotSubmitBtn, true, 'Mengirim link...', 'Kirim link reset');

    try {
      const { error } = await supabase.auth.resetPasswordForEmail(email, {
        redirectTo,
      });

      if (error) {
        if (/rate limit|too many/i.test(error.message)) {
          throw new Error('Terlalu banyak permintaan. Tunggu beberapa saat sebelum mencoba lagi.');
        }
        throw new Error(error.message);
      }

      setBanner(
        noticeEl,
        'Jika email terdaftar, link reset password telah dikirim. Cek inbox atau folder spam Anda.',
        'success'
      );
      forgotForm.reset();
    } catch (err) {
      setBanner(noticeEl, err.message || 'Gagal mengirim link reset password.');
    } finally {
      setButtonLoading(forgotSubmitBtn, false, '', 'Kirim link reset');
    }
  });

  // Live username sanitization feedback
  const regUsernameInput = document.getElementById('register-username');
  const regUsernamePreview = document.getElementById('username-preview');
  regUsernameInput.addEventListener('input', () => {
    const clean = normalizeUsername(regUsernameInput.value);
    regUsernamePreview.textContent = clean ? `ngl.tahuwalik.site/send.html?u=${clean}` : 'ngl.tahuwalik.site/send.html?u=username';
  });

  // Check if already logged in
  const {
    data: { session },
  } = await supabase.auth.getSession();

  if (session?.user) {
    const unlocked = await loadUnlockedKeyFromSession();
    if (unlocked) {
      window.location.replace('inbox.html');
      return;
    }
    sessionBanner.hidden = false;
    const loginEmailInput = document.getElementById('login-email');
    if (loginEmailInput && session.user.email) {
      loginEmailInput.value = session.user.email;
    }
    sessionSignoutBtn.addEventListener('click', async () => {
      clearUnlockedKeyFromSession();
      await supabase.auth.signOut();
      sessionBanner.hidden = true;
      setBanner(noticeEl, 'Anda telah keluar dari sesi sebelumnya.', 'info');
    });
  }

  // Handle Login
  loginForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    setBanner(noticeEl, '');

    const email = document.getElementById('login-email').value.trim();
    const password = document.getElementById('login-password').value;
    const submitBtn = document.getElementById('login-submit');

    if (!email || !password) {
      setBanner(noticeEl, 'Masukkan email dan password Anda.');
      return;
    }

    setButtonLoading(submitBtn, true, 'Membuka kunci...', 'Masuk');

    try {
      assertWebCryptoAvailable();
      const { data, error } = await supabase.auth.signInWithPassword({
        email,
        password,
      });

      if (error) {
        if (/invalid login credentials/i.test(error.message)) {
          throw new Error('Email atau password tidak sesuai.');
        }
        if (/email not confirmed/i.test(error.message)) {
          throw new Error('Email belum dikonfirmasi. Cek inbox email Anda terlebih dahulu.');
        }
        throw new Error(error.message);
      }

      const profile = await ensureProfileRow(supabase, data.user);
      const privateKey = await decryptPrivateKey(
        profile.encrypted_private_key,
        profile.private_key_salt,
        profile.private_key_iv,
        password
      );
      const pkcs8Base64 = await exportPrivateKeyPkcs8(privateKey);

      saveUnlockedKeyToSession(pkcs8Base64, {
        id: profile.id,
        username: profile.username,
      });

      window.location.replace('inbox.html');
    } catch (err) {
      clearUnlockedKeyFromSession();
      // Keep clean session state if key decryption failed after auth
      if (/kunci privat|profil/i.test(err.message)) {
        await supabase.auth.signOut().catch(() => {});
      }
      setBanner(noticeEl, err.message || 'Gagal masuk. Silakan coba lagi.');
    } finally {
      setButtonLoading(submitBtn, false, '', 'Masuk');
    }
  });

  // Handle Register
  registerForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    setBanner(noticeEl, '');

    const username = normalizeUsername(document.getElementById('register-username').value);
    const email = document.getElementById('register-email').value.trim();
    const password = document.getElementById('register-password').value;
    const confirmPassword = document.getElementById('register-password-confirm').value;
    const submitBtn = document.getElementById('register-submit');

    if (!isValidUsername(username)) {
      setBanner(
        noticeEl,
        'Username harus 3–24 karakter dan hanya berisi huruf kecil, angka, atau underscore (_).'
      );
      return;
    }

    if (!email) {
      setBanner(noticeEl, 'Masukkan alamat email yang valid.');
      return;
    }

    if (password.length < 8) {
      setBanner(noticeEl, 'Password minimal 8 karakter.');
      return;
    }

    if (password !== confirmPassword) {
      setBanner(noticeEl, 'Konfirmasi password tidak cocok.');
      return;
    }

    setButtonLoading(submitBtn, true, 'Menyiapkan kunci...', 'Buat akun');

    try {
      assertWebCryptoAvailable();

      // Check username availability first using anonymous public lookup
      const anonClient = createAnonymousClient();
      const { data: existingUsername, error: checkError } = await anonClient
        .from('profiles')
        .select('id')
        .eq('username', username)
        .maybeSingle();

      if (checkError) {
        throw new Error(`Gagal memeriksa username: ${checkError.message}`);
      }
      if (existingUsername) {
        throw new Error(`Username @${username} sudah dipakai. Pilih username lain.`);
      }

      // Generate RSA-OAEP keypair locally and encrypt private key with salted PBKDF2-SHA256
      const keyPair = await generateKeyPair();
      const publicKeyBase64 = await exportPublicKey(keyPair.publicKey);
      const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(
        keyPair.privateKey,
        password
      );

      // Register via Supabase Auth (handles bcrypt + per-user random salt)
      const { data, error } = await supabase.auth.signUp({
        email,
        password,
        options: {
          data: {
            username,
            public_key: publicKeyBase64,
            encrypted_private_key: encryptedPrivateKey,
            private_key_salt: salt,
            private_key_iv: iv,
          },
        },
      });

      if (error) {
        if (/already registered/i.test(error.message)) {
          throw new Error('Email ini sudah terdaftar. Silakan masuk melalui tab Masuk.');
        }
        throw new Error(error.message);
      }

      // Supabase returns empty identities when email already exists and confirmation is active
      if (data.user && Array.isArray(data.user.identities) && data.user.identities.length === 0) {
        throw new Error('Email ini sudah terdaftar. Silakan masuk melalui tab Masuk.');
      }

      if (data.session && data.user) {
        const { error: profileError } = await supabase.from('profiles').insert({
          id: data.user.id,
          username,
          public_key: publicKeyBase64,
          encrypted_private_key: encryptedPrivateKey,
          private_key_salt: salt,
          private_key_iv: iv,
        });

        if (profileError) {
          if (profileError.code === '23505') {
            throw new Error(`Username @${username} baru saja diambil. Gunakan username lain.`);
          }
          throw new Error(`Gagal membuat profil: ${profileError.message}`);
        }

        const pkcs8Base64 = await exportPrivateKeyPkcs8(keyPair.privateKey);
        saveUnlockedKeyToSession(pkcs8Base64, {
          id: data.user.id,
          username,
        });

        window.location.replace('inbox.html');
        return;
      }

      // Email confirmation required flow
      registerForm.reset();
      regUsernamePreview.textContent = 'ngl.tahuwalik.site/send.html?u=username';
      switchTab('login');
      document.getElementById('login-email').value = email;
      setBanner(
        noticeEl,
        'Akun dibuat. Cek email Anda untuk verifikasi, lalu masuk untuk mengaktifkan inbox terenkripsi.',
        'success'
      );
    } catch (err) {
      setBanner(noticeEl, err.message || 'Gagal mendaftar. Silakan coba lagi.');
    } finally {
      setButtonLoading(submitBtn, false, '', 'Buat akun');
    }
  });
}

/* -------------------------------------------------------------------------- */
/* Page: send.html (Public Anonymous Message Sender)                          */
/* -------------------------------------------------------------------------- */

async function initSendPage() {
  // Always use anonymous client so sender identity is never attached
  const supabase = createAnonymousClient();

  const loadingState = document.getElementById('send-loading');
  const errorState = document.getElementById('send-error');
  const errorText = document.getElementById('send-error-text');
  const formCard = document.getElementById('send-form-card');
  const successState = document.getElementById('send-success');

  const recipientHandle = document.getElementById('recipient-handle');
  const sendForm = document.getElementById('send-form');
  const messageInput = document.getElementById('message-input');
  const charCounter = document.getElementById('char-counter');
  const sendNotice = document.getElementById('send-notice');
  const sendSubmitBtn = document.getElementById('send-submit');
  const sendAnotherBtn = document.getElementById('send-another-btn');
  const sentToHandle = document.getElementById('sent-to-handle');

  const params = new URLSearchParams(window.location.search);
  const username = normalizeUsername(params.get('u'));

  function showSendError(msg) {
    loadingState.hidden = true;
    formCard.hidden = true;
    successState.hidden = true;
    errorText.textContent = msg;
    errorState.hidden = false;
  }

  if (!username || !isValidUsername(username)) {
    showSendError('Link tidak valid atau parameter username (?u=...) belum diisi.');
    return;
  }

  let recipient;
  try {
    const { data, error } = await supabase
      .from('profiles')
      .select('id, username, public_key')
      .eq('username', username)
      .maybeSingle();

    if (error) {
      throw new Error(error.message);
    }
    if (!data || !data.public_key) {
      showSendError(`Pengguna @${username} tidak ditemukan.`);
      return;
    }
    recipient = data;
  } catch (err) {
    showSendError(err.message || 'Gagal memuat kunci publik penerima.');
    return;
  }

  document.title = `Kirim pesan ke @${recipient.username} — ngl.tahuwalik`;
  recipientHandle.textContent = `@${recipient.username}`;
  sentToHandle.textContent = `@${recipient.username}`;
  loadingState.hidden = true;
  formCard.hidden = false;

  function updateCounter() {
    const length = messageInput.value.length;
    charCounter.textContent = `${length} / ${MAX_MESSAGE_LENGTH}`;
    charCounter.classList.toggle('is-limit', length >= MAX_MESSAGE_LENGTH);
  }

  messageInput.setAttribute('maxlength', String(MAX_MESSAGE_LENGTH));
  messageInput.addEventListener('input', updateCounter);
  updateCounter();

  // Ctrl/Cmd + Enter shortcut
  messageInput.addEventListener('keydown', (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
      event.preventDefault();
      sendForm.requestSubmit();
    }
  });

  sendForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    setBanner(sendNotice, '');

    const plaintext = messageInput.value.trim();
    if (!plaintext) {
      setBanner(sendNotice, 'Tulis pesan terlebih dahulu.');
      messageInput.focus();
      return;
    }
    if (plaintext.length > MAX_MESSAGE_LENGTH) {
      setBanner(sendNotice, `Pesan maksimal ${MAX_MESSAGE_LENGTH} karakter.`);
      return;
    }

    setButtonLoading(sendSubmitBtn, true, 'Mengenkripsi & mengirim...', 'Kirim pesan');

    try {
      assertWebCryptoAvailable();
      const { encryptedContent, encryptedKey, iv } = await encryptMessage(
        plaintext,
        recipient.public_key
      );

      // INSERT only — do not chain .select() because anon cannot read messages
      const { error } = await supabase.from('messages').insert({
        recipient_id: recipient.id,
        encrypted_content: encryptedContent,
        encrypted_key: encryptedKey,
        iv,
      });

      if (error) {
        throw new Error(error.message);
      }

      messageInput.value = '';
      updateCounter();
      formCard.hidden = true;
      successState.hidden = false;
    } catch (err) {
      setBanner(sendNotice, err.message || 'Gagal mengirim pesan. Coba lagi sebentar.');
    } finally {
      setButtonLoading(sendSubmitBtn, false, '', 'Kirim pesan');
    }
  });

  sendAnotherBtn.addEventListener('click', () => {
    setBanner(sendNotice, '');
    successState.hidden = true;
    formCard.hidden = false;
    messageInput.focus();
  });
}

/* -------------------------------------------------------------------------- */
/* Page: inbox.html (Sealed Inbox + Local Decrypt + Burn-After-Reading)       */
/* -------------------------------------------------------------------------- */

async function initInboxPage() {
  const supabase = createAuthClient();

  const loadingState = document.getElementById('inbox-loading');
  const unlockView = document.getElementById('unlock-view');
  const unlockForm = document.getElementById('unlock-form');
  const unlockHandle = document.getElementById('unlock-handle');
  const unlockPassword = document.getElementById('unlock-password');
  const unlockNotice = document.getElementById('unlock-notice');
  const unlockSubmitBtn = document.getElementById('unlock-submit');
  const unlockSignoutBtn = document.getElementById('unlock-signout');

  const inboxContent = document.getElementById('inbox-content');
  const inboxHandle = document.getElementById('inbox-handle');
  const shareLinkText = document.getElementById('share-link-text');
  const copyLinkBtn = document.getElementById('copy-link-btn');
  const openSendLink = document.getElementById('open-send-link');
  const messageCount = document.getElementById('message-count');
  const refreshBtn = document.getElementById('refresh-btn');
  const logoutBtn = document.getElementById('logout-btn');
  const inboxNotice = document.getElementById('inbox-notice');
  const messagesList = document.getElementById('messages-list');
  const emptyState = document.getElementById('empty-state');

  // Reading Modal
  const readModal = document.getElementById('read-modal');
  const readModalCode = document.getElementById('read-modal-code');
  const readModalTime = document.getElementById('read-modal-time');
  const readModalBody = document.getElementById('read-modal-body');
  const readModalStatus = document.getElementById('read-modal-status');
  const readModalCloseX = document.getElementById('read-modal-close-x');
  const readModalCloseBtn = document.getElementById('read-modal-close-btn');

  // Burn Confirmation Modal
  const burnModal = document.getElementById('confirm-burn-modal');
  const burnCancelBtn = document.getElementById('burn-cancel-btn');
  const burnConfirmBtn = document.getElementById('burn-confirm-btn');
  const burnNotice = document.getElementById('burn-notice');

  let currentUser = null;
  let currentProfile = null;
  let privateKey = null;
  let messages = [];
  let activeMessage = null;
  let lastTriggerEl = null;
  let isDeleting = false;

  async function performLogout() {
    clearUnlockedKeyFromSession();
    privateKey = null;
    activeMessage = null;
    readModalBody.textContent = '';
    await supabase.auth.signOut().catch(() => {});
    window.location.replace('index.html');
  }

  logoutBtn.addEventListener('click', performLogout);
  unlockSignoutBtn.addEventListener('click', performLogout);

  // Verify session
  const {
    data: { session },
  } = await supabase.auth.getSession();

  if (!session?.user) {
    clearUnlockedKeyFromSession();
    window.location.replace('index.html');
    return;
  }

  currentUser = session.user;

  try {
    currentProfile = await ensureProfileRow(supabase, currentUser);
  } catch (err) {
    loadingState.hidden = true;
    inboxContent.hidden = false;
    setBanner(inboxNotice, err.message || 'Gagal memuat profil akun.');
    return;
  }

  const shareUrl = getShareUrl(currentProfile.username);
  inboxHandle.textContent = `@${currentProfile.username}`;
  unlockHandle.textContent = `@${currentProfile.username}`;
  shareLinkText.textContent = shareUrl;
  openSendLink.setAttribute('href', `send.html?u=${encodeURIComponent(currentProfile.username)}`);

  // Try restoring tab-scoped unlocked private key from sessionStorage
  privateKey = await loadUnlockedKeyFromSession();

  function showUnlockScreen() {
    loadingState.hidden = true;
    inboxContent.hidden = true;
    unlockView.hidden = false;
    unlockPassword.focus();
  }

  async function enterInbox() {
    unlockView.hidden = true;
    loadingState.hidden = true;
    inboxContent.hidden = false;
    await fetchMessages();
  }

  // Unlock form when user opens inbox in a new tab without sessionStorage key
  unlockForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    setBanner(unlockNotice, '');
    const password = unlockPassword.value;
    if (!password) {
      setBanner(unlockNotice, 'Masukkan password akun Anda.');
      return;
    }

    setButtonLoading(unlockSubmitBtn, true, 'Membuka kunci...', 'Buka inbox');
    try {
      assertWebCryptoAvailable();
      const unlocked = await decryptPrivateKey(
        currentProfile.encrypted_private_key,
        currentProfile.private_key_salt,
        currentProfile.private_key_iv,
        password
      );
      const pkcs8Base64 = await exportPrivateKeyPkcs8(unlocked);
      saveUnlockedKeyToSession(pkcs8Base64, {
        id: currentProfile.id,
        username: currentProfile.username,
      });
      privateKey = unlocked;
      unlockPassword.value = '';
      await enterInbox();
    } catch (err) {
      setBanner(unlockNotice, err.message || 'Password salah atau kunci gagal dibuka.');
    } finally {
      setButtonLoading(unlockSubmitBtn, false, '', 'Buka inbox');
    }
  });

  // Copy public link
  copyLinkBtn.addEventListener('click', async () => {
    try {
      await copyTextToClipboard(shareUrl);
      const original = copyLinkBtn.textContent;
      copyLinkBtn.textContent = 'Tersalin';
      showToast('Link publik berhasil disalin.');
      setTimeout(() => {
        copyLinkBtn.textContent = original;
      }, 1800);
    } catch (err) {
      showToast(err.message || 'Gagal menyalin link.');
    }
  });

  // Build sealed message item strictly with textContent (no raw innerHTML)
  function renderMessages() {
    while (messagesList.firstChild) {
      messagesList.removeChild(messagesList.firstChild);
    }

    const count = messages.length;
    messageCount.textContent = count === 1 ? '1 pesan' : `${count} pesan`;

    if (count === 0) {
      emptyState.hidden = false;
      messagesList.hidden = true;
      return;
    }

    emptyState.hidden = true;
    messagesList.hidden = false;

    messages.forEach((msg) => {
      const li = document.createElement('li');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'sealed-item';
      btn.setAttribute('aria-label', `Buka pesan tersegel ${formatMessageCode(msg.id)}`);

      const left = document.createElement('div');
      left.className = 'sealed-item-meta';

      const codeRow = document.createElement('div');
      codeRow.className = 'sealed-item-code-row';

      const code = document.createElement('span');
      code.className = 'mono sealed-code';
      code.textContent = formatMessageCode(msg.id);

      const badge = document.createElement('span');
      badge.className = 'sealed-badge';
      badge.textContent = 'tersegel';

      codeRow.appendChild(code);
      codeRow.appendChild(badge);

      const time = document.createElement('span');
      time.className = 'mono sealed-time';
      time.textContent = formatTimestamp(msg.created_at);

      left.appendChild(codeRow);
      left.appendChild(time);

      const action = document.createElement('span');
      action.className = 'sealed-action';
      action.textContent = 'Buka';

      btn.appendChild(left);
      btn.appendChild(action);
      btn.addEventListener('click', () => openMessageModal(msg, btn));

      li.appendChild(btn);
      messagesList.appendChild(li);
    });
  }

  async function fetchMessages({ silent = false } = {}) {
    if (!silent) {
      setBanner(inboxNotice, '');
      refreshBtn.disabled = true;
    }

    try {
      const { data, error } = await supabase
        .from('messages')
        .select('id, encrypted_content, encrypted_key, iv, created_at')
        .eq('recipient_id', currentUser.id)
        .order('created_at', { ascending: false });

      if (error) {
        throw new Error(error.message);
      }

      messages = Array.isArray(data) ? data : [];
      renderMessages();
    } catch (err) {
      setBanner(inboxNotice, `Gagal memuat inbox: ${err.message}`);
    } finally {
      refreshBtn.disabled = false;
    }
  }

  refreshBtn.addEventListener('click', () => fetchMessages());

  // Quietly refresh inbox when returning to this tab if no modal is open
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && privateKey && readModal.hidden && burnModal.hidden) {
      fetchMessages({ silent: true });
    }
  });

  // Warn if user attempts to reload/close tab while a decrypted message is open
  function handleBeforeUnload(event) {
    if (!readModal.hidden) {
      event.preventDefault();
      event.returnValue = '';
    }
  }
  window.addEventListener('beforeunload', handleBeforeUnload);

  async function openMessageModal(msg, triggerEl) {
    if (!privateKey) {
      showUnlockScreen();
      return;
    }

    activeMessage = msg;
    lastTriggerEl = triggerEl || null;

    readModalCode.textContent = formatMessageCode(msg.id);
    readModalTime.textContent = formatTimestamp(msg.created_at);
    readModalBody.textContent = '';
    setBanner(readModalStatus, 'Mendekripsi pesan di browser...', 'info');
    setBanner(burnNotice, '');
    burnModal.hidden = true;
    readModal.hidden = false;
    document.body.classList.add('modal-open');
    readModalCloseBtn.focus();

    try {
      const plaintext = await decryptMessage(
        msg.encrypted_content,
        msg.encrypted_key,
        msg.iv,
        privateKey
      );
      setBanner(readModalStatus, '');
      readModalBody.textContent = plaintext;
    } catch {
      readModalBody.textContent = '';
      setBanner(
        readModalStatus,
        'Pesan ini gagal didekripsi. Ciphertext mungkin rusak atau dibuat dengan kunci berbeda.',
        'error'
      );
    }
  }

  function requestBurnConfirmation() {
    if (readModal.hidden || !activeMessage) return;
    if (!burnModal.hidden) return;
    setBanner(burnNotice, '');
    burnModal.hidden = false;
    burnCancelBtn.focus();
  }

  function cancelBurnConfirmation() {
    if (isDeleting) return;
    burnModal.hidden = true;
    readModalCloseBtn.focus();
  }

  function closeAllModals() {
    burnModal.hidden = true;
    readModal.hidden = true;
    document.body.classList.remove('modal-open');
    readModalBody.textContent = '';
    setBanner(readModalStatus, '');
    setBanner(burnNotice, '');
    activeMessage = null;
    if (lastTriggerEl && document.body.contains(lastTriggerEl)) {
      lastTriggerEl.focus();
    }
    lastTriggerEl = null;
  }

  async function confirmBurnAndClose() {
    if (!activeMessage || isDeleting) return;
    isDeleting = true;
    setBanner(burnNotice, '');
    setButtonLoading(burnConfirmBtn, true, 'Menghapus...', 'Hapus & tutup');
    burnCancelBtn.disabled = true;

    const targetId = activeMessage.id;
    try {
      const { error } = await supabase
        .from('messages')
        .delete()
        .eq('id', targetId)
        .eq('recipient_id', currentUser.id);

      if (error) {
        throw new Error(error.message);
      }

      messages = messages.filter((item) => item.id !== targetId);
      renderMessages();
      closeAllModals();
      showToast('Pesan telah dihapus permanen.');
    } catch (err) {
      setBanner(burnNotice, `Gagal menghapus pesan: ${err.message}. Silakan coba lagi.`);
    } finally {
      isDeleting = false;
      setButtonLoading(burnConfirmBtn, false, '', 'Hapus & tutup');
      burnCancelBtn.disabled = false;
    }
  }

  // Intercept EVERY attempt to close the reading modal
  readModalCloseX.addEventListener('click', requestBurnConfirmation);
  readModalCloseBtn.addEventListener('click', requestBurnConfirmation);
  readModal.addEventListener('click', (event) => {
    if (event.target === readModal) {
      requestBurnConfirmation();
    }
  });

  // Confirm burn dialog controls
  burnCancelBtn.addEventListener('click', cancelBurnConfirmation);
  burnConfirmBtn.addEventListener('click', confirmBurnAndClose);
  burnModal.addEventListener('click', (event) => {
    if (event.target === burnModal) {
      cancelBurnConfirmation();
    }
  });

  // Keyboard Escape handling:
  // - If burn confirmation dialog is open -> safely cancel ("Tetap baca")
  // - If reading modal is open -> intercept & show burn confirmation dialog
  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    if (!burnModal.hidden) {
      event.preventDefault();
      cancelBurnConfirmation();
    } else if (!readModal.hidden) {
      event.preventDefault();
      requestBurnConfirmation();
    }
  });

  if (privateKey) {
    await enterInbox();
  } else {
    showUnlockScreen();
  }
}

/* -------------------------------------------------------------------------- */
/* Page: reset.html (Zero-Knowledge Password Recovery & Key Rotation)         */
/* -------------------------------------------------------------------------- */

async function initResetPage() {
  const supabase = createAuthClient();

  const loadingState = document.getElementById('reset-loading');
  const invalidState = document.getElementById('reset-invalid');
  const invalidText = document.getElementById('reset-invalid-text');
  const formCard = document.getElementById('reset-form-card');
  const emailLabel = document.getElementById('reset-email-label');
  const noticeEl = document.getElementById('reset-notice');
  const resetForm = document.getElementById('reset-form');
  const passwordInput = document.getElementById('reset-password');
  const confirmInput = document.getElementById('reset-password-confirm');
  const confirmCheckbox = document.getElementById('reset-confirm-checkbox');
  const submitBtn = document.getElementById('reset-submit');

  let recoveryUser = null;
  let resolved = false;
  let fallbackTimer = null;

  function showInvalid(message) {
    if (resolved) return;
    resolved = true;
    if (fallbackTimer) clearTimeout(fallbackTimer);
    loadingState.hidden = true;
    formCard.hidden = true;
    if (message) {
      invalidText.textContent = message;
    }
    invalidState.hidden = false;
  }

  function showRecoveryForm(user) {
    if (resolved && !formCard.hidden) return;
    resolved = true;
    if (fallbackTimer) clearTimeout(fallbackTimer);
    recoveryUser = user;
    clearUnlockedKeyFromSession();
    emailLabel.textContent = user.email ? user.email : '';
    loadingState.hidden = true;
    invalidState.hidden = true;
    formCard.hidden = false;
    passwordInput.focus();
  }

  // Detect expired/invalid link errors returned by Supabase in URL hash or query
  const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  const queryParams = new URLSearchParams(window.location.search);
  const urlError = hashParams.get('error') || queryParams.get('error');
  const urlErrorCode = hashParams.get('error_code') || queryParams.get('error_code');
  const urlErrorDesc =
    hashParams.get('error_description') || queryParams.get('error_description');

  if (urlError || urlErrorCode) {
    const friendly =
      urlErrorCode === 'otp_expired'
        ? 'Link reset password sudah kedaluwarsa atau pernah digunakan. Minta link reset baru dari halaman Masuk.'
        : urlErrorDesc || 'Link reset password tidak valid. Silakan minta link reset baru.';
    showInvalid(friendly);
    return;
  }

  const hasRecoveryHint =
    hashParams.get('type') === 'recovery' ||
    Boolean(hashParams.get('access_token')) ||
    Boolean(queryParams.get('code'));

  // Listen for PASSWORD_RECOVERY before checking getSession()
  const {
    data: { subscription },
  } = supabase.auth.onAuthStateChange((event, session) => {
    if (event === 'PASSWORD_RECOVERY' && session?.user) {
      showRecoveryForm(session.user);
    }
  });

  // Fallback wait for PKCE/hash exchange or direct visit detection
  const {
    data: { session },
  } = await supabase.auth.getSession();

  if (session?.user && hasRecoveryHint) {
    showRecoveryForm(session.user);
  } else if (!hasRecoveryHint) {
    showInvalid();
  } else {
    fallbackTimer = setTimeout(async () => {
      if (resolved) return;
      const {
        data: { session: retrySession },
      } = await supabase.auth.getSession();
      if (retrySession?.user) {
        showRecoveryForm(retrySession.user);
      } else {
        showInvalid(
          'Sesi pemulihan tidak ditemukan atau tautan sudah kedaluwarsa. Silakan minta link reset baru.'
        );
      }
    }, 3500);
  }

  confirmCheckbox.addEventListener('change', () => {
    submitBtn.disabled = !confirmCheckbox.checked;
  });

  resetForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    setBanner(noticeEl, '');

    if (!recoveryUser) {
      setBanner(noticeEl, 'Sesi pemulihan tidak aktif. Silakan buka kembali link dari email.');
      return;
    }

    const newPassword = passwordInput.value;
    const confirmPassword = confirmInput.value;

    if (newPassword.length < 8) {
      setBanner(noticeEl, 'Password baru minimal 8 karakter.');
      passwordInput.focus();
      return;
    }

    if (newPassword !== confirmPassword) {
      setBanner(noticeEl, 'Konfirmasi password baru tidak cocok.');
      confirmInput.focus();
      return;
    }

    if (!confirmCheckbox.checked) {
      setBanner(
        noticeEl,
        'Centang konfirmasi terlebih dahulu bahwa Anda memahami pesan lama akan hangus.'
      );
      confirmCheckbox.focus();
      return;
    }

    setButtonLoading(
      submitBtn,
      true,
      'Merotasi kunci & menyimpan...',
      'Reset password & buat kunci baru'
    );
    confirmCheckbox.disabled = true;

    try {
      assertWebCryptoAvailable();

      // 1. Update password via Supabase Auth
      const { error: updateAuthError } = await supabase.auth.updateUser({
        password: newPassword,
      });
      if (updateAuthError) {
        throw new Error(`Gagal memperbarui password: ${updateAuthError.message}`);
      }

      // 2. Generate brand-new RSA-OAEP 2048-bit keypair + salted AES-GCM wrapping
      const keyPair = await generateKeyPair();
      const publicKeyBase64 = await exportPublicKey(keyPair.publicKey);
      const { encryptedPrivateKey, salt, iv } = await encryptPrivateKey(
        keyPair.privateKey,
        newPassword
      );

      // 3. Update encrypted keys on user's profiles row
      const { data: updatedProfile, error: profileUpdateError } = await supabase
        .from('profiles')
        .update({
          public_key: publicKeyBase64,
          encrypted_private_key: encryptedPrivateKey,
          private_key_salt: salt,
          private_key_iv: iv,
        })
        .eq('id', recoveryUser.id)
        .select('id, username')
        .maybeSingle();

      if (profileUpdateError) {
        throw new Error(
          `Password sudah diperbarui, tetapi gagal memperbarui kunci profil (${profileUpdateError.message}). Pastikan patch GRANT UPDATE & RLS di schema.sql sudah dijalankan.`
        );
      }

      if (!updatedProfile) {
        throw new Error(
          'Password sudah diperbarui, tetapi baris profil tidak ditemukan atau tidak memiliki izin UPDATE. Jalankan patch schema.sql lalu coba lagi.'
        );
      }

      // 4. Delete all old unopened messages encrypted with the lost key
      const { error: deleteMessagesError } = await supabase
        .from('messages')
        .delete()
        .eq('recipient_id', recoveryUser.id);

      if (deleteMessagesError) {
        throw new Error(
          `Kunci baru sudah disimpan, tetapi gagal menghapus pesan lama (${deleteMessagesError.message}).`
        );
      }

      // 5. Save unlocked new private key only in tab-scoped sessionStorage
      const pkcs8Base64 = await exportPrivateKeyPkcs8(keyPair.privateKey);
      saveUnlockedKeyToSession(pkcs8Base64, {
        id: updatedProfile.id,
        username: updatedProfile.username,
      });

      subscription.unsubscribe();
      window.location.replace('inbox.html');
    } catch (err) {
      setBanner(noticeEl, err.message || 'Gagal menyelesaikan reset password.');
      confirmCheckbox.disabled = false;
      setButtonLoading(submitBtn, false, '', 'Reset password & buat kunci baru');
      submitBtn.disabled = !confirmCheckbox.checked;
    }
  });
}

/* -------------------------------------------------------------------------- */
/* Download Menu (Android .apk / Windows .exe / PWA fallback)                 */
/* -------------------------------------------------------------------------- */

function initInstallPrompt() {
  const downloadBtn = document.getElementById('install-app-btn');
  if (!downloadBtn) return;

  const downloadModal = document.getElementById('download-modal');
  const closeX = document.getElementById('download-modal-close-x');
  const androidLink = document.getElementById('download-android-link');
  const androidStatus = document.getElementById('download-android-status');
  const windowsLink = document.getElementById('download-windows-link');
  const windowsStatus = document.getElementById('download-windows-status');
  const pwaLink = document.getElementById('download-pwa-link');
  const pwaHint = document.getElementById('download-pwa-hint');

  const IOS_HINT_TEXT = 'Ketuk ikon Share (↑) di bawah, lalu pilih Add to Home Screen.';
  const GENERIC_PWA_HINT = 'Gunakan menu browser Anda untuk memasang halaman ini sebagai aplikasi.';
  let deferredPrompt = null;

  const standaloneMedia =
    window.matchMedia && window.matchMedia('(display-mode: standalone)');

  function isInsideInstalledApp() {
    const ua = window.navigator.userAgent || '';
    const isStandalone = Boolean(
      (standaloneMedia && standaloneMedia.matches) || window.navigator.standalone === true
    );
    const isElectron = /Electron/i.test(ua);
    return isStandalone || isElectron;
  }

  function isIosDevice() {
    const ua = window.navigator.userAgent || '';
    const isClassicIos = /iPad|iPhone|iPod/.test(ua);
    const isIpadOs =
      window.navigator.platform === 'MacIntel' && window.navigator.maxTouchPoints > 1;
    return (isClassicIos || isIpadOs) && !window.MSStream;
  }

  function isSafeDownloadUrl(url) {
    if (!url || typeof url !== 'string') return false;
    const trimmed = url.trim();
    if (!trimmed) return false;
    try {
      const parsed = new URL(trimmed);
      return parsed.protocol === 'https:' || parsed.protocol === 'http:';
    } catch {
      return false;
    }
  }

  function configureDownloadOption(anchorEl, statusEl, url) {
    if (!anchorEl || !statusEl) return;
    if (isSafeDownloadUrl(url)) {
      anchorEl.setAttribute('href', url.trim());
      anchorEl.setAttribute('target', '_blank');
      anchorEl.setAttribute('rel', 'noopener noreferrer');
      anchorEl.classList.remove('is-disabled');
      anchorEl.removeAttribute('aria-disabled');
      anchorEl.removeAttribute('tabindex');
      statusEl.textContent = 'unduh';
    } else {
      anchorEl.setAttribute('href', '#');
      anchorEl.removeAttribute('target');
      anchorEl.removeAttribute('rel');
      anchorEl.classList.add('is-disabled');
      anchorEl.setAttribute('aria-disabled', 'true');
      anchorEl.setAttribute('tabindex', '-1');
      statusEl.textContent = 'segera hadir';
    }
  }

  function hideDownloadButton() {
    downloadBtn.hidden = true;
  }

  function openDownloadModal() {
    if (!downloadModal) return;
    if (pwaHint) {
      pwaHint.textContent = '';
      pwaHint.hidden = true;
    }
    downloadModal.hidden = false;
    document.body.classList.add('modal-open');
    if (closeX) closeX.focus();
  }

  function closeDownloadModal() {
    if (!downloadModal || downloadModal.hidden) return;
    downloadModal.hidden = true;
    const readModal = document.getElementById('read-modal');
    if (!readModal || readModal.hidden) {
      document.body.classList.remove('modal-open');
    }
    downloadBtn.focus();
  }

  // Hide inside installed PWA (standalone) or Electron desktop app
  if (isInsideInstalledApp()) {
    hideDownloadButton();
    return;
  }

  configureDownloadOption(androidLink, androidStatus, DOWNLOAD_ANDROID_URL);
  configureDownloadOption(windowsLink, windowsStatus, DOWNLOAD_WINDOWS_URL);
  downloadBtn.hidden = false;

  // Capture Android / Chrome / Edge PWA install prompt for the PWA link
  window.addEventListener('beforeinstallprompt', (event) => {
    event.preventDefault();
    deferredPrompt = event;
  });

  downloadBtn.addEventListener('click', openDownloadModal);

  if (pwaLink) {
    pwaLink.addEventListener('click', async () => {
      if (deferredPrompt) {
        try {
          deferredPrompt.prompt();
          const choice = await deferredPrompt.userChoice;
          if (choice && choice.outcome === 'accepted') {
            closeDownloadModal();
            hideDownloadButton();
          }
        } catch {
          // Ignore dismissed prompt errors
        } finally {
          deferredPrompt = null;
        }
        return;
      }

      if (pwaHint) {
        pwaHint.textContent = isIosDevice() ? IOS_HINT_TEXT : GENERIC_PWA_HINT;
        pwaHint.hidden = false;
      }
    });
  }

  window.addEventListener('appinstalled', () => {
    deferredPrompt = null;
    closeDownloadModal();
    hideDownloadButton();
    showToast('Aplikasi berhasil dipasang.');
  });

  if (standaloneMedia && typeof standaloneMedia.addEventListener === 'function') {
    standaloneMedia.addEventListener('change', (event) => {
      if (event.matches) {
        deferredPrompt = null;
        closeDownloadModal();
        hideDownloadButton();
      }
    });
  }

  if (closeX) closeX.addEventListener('click', closeDownloadModal);
  if (downloadModal) {
    downloadModal.addEventListener('click', (event) => {
      if (event.target === downloadModal) {
        closeDownloadModal();
      }
    });
    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && !downloadModal.hidden) {
        event.preventDefault();
        closeDownloadModal();
      }
    });
  }
}

/* -------------------------------------------------------------------------- */
/* Bootstrap                                                                  */
/* -------------------------------------------------------------------------- */

function bootstrap() {
  initThemeToggle();
  initInstallPrompt();
  const page = document.body.getAttribute('data-page');

  if (page === 'index') {
    initIndexPage();
  } else if (page === 'send') {
    initSendPage();
  } else if (page === 'inbox') {
    initInboxPage();
  } else if (page === 'reset') {
    initResetPage();
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', bootstrap);
} else {
  bootstrap();
}
