/**
 * LibriPulse — app.js
 * Zero-Trust Supabase Auth, PostgreSQL RLS + Atomic RPCs, Realtime Sync,
 * Live Camera QR/Barcode Integration & Librarian QR Label Studio.
 */

/* ================================================================
   SECURITY HELPERS & TOAST NOTIFICATIONS
   ================================================================ */
function escapeHtml(val) {
  return String(val == null ? '' : val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function isSafeCoverUrl(url) {
  if (!url || typeof url !== 'string') return false;
  return /^(https:\/\/|http:\/\/localhost(?::\d+)?\/|\/(?!\/)|data:image\/(?:png|jpeg|webp|svg\+xml);)/i.test(url.trim());
}

function showToast(type, message) {
  const container = document.getElementById('toast-container');
  if (!container) return;

  const icons = {
    success: '✅',
    error: '⚠️',
    info: 'ℹ️',
    warning: '⏳'
  };

  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.innerHTML = `
    <span class="toast-icon" aria-hidden="true">${icons[type] || '🔔'}</span>
    <span class="toast-msg">${escapeHtml(message)}</span>
    <button type="button" class="toast-close" aria-label="Dismiss notification">&times;</button>
  `;

  const closeBtn = toast.querySelector('.toast-close');
  const dismiss = () => {
    if (toast.classList.contains('hide')) return;
    toast.classList.add('hide');
    setTimeout(() => {
      if (toast.parentNode) toast.parentNode.removeChild(toast);
    }, 280);
  };

  if (closeBtn) closeBtn.addEventListener('click', dismiss);
  container.appendChild(toast);
  setTimeout(dismiss, 3800);
}

function showScanStatus(type, message) {
  showToast(type, message);
  const box = document.getElementById('scan-status');
  const icon = document.getElementById('scan-status-icon');
  const text = document.getElementById('scan-status-text');
  if (!box || !text) return;

  box.className = `alert-box alert-${type === 'error' ? 'error' : type === 'success' ? 'success' : 'info'}`;
  if (icon) icon.textContent = type === 'error' ? '⚠️' : type === 'success' ? '✅' : 'ℹ️';
  text.textContent = message;
}

function showBarcodeToast(message) {
  showToast('success', message);
}

/* ================================================================
   CONSTANTS & STATE
   ================================================================ */
let sbClient = null;
let backendMode = 'supabase'; // 'supabase' | 'sandbox'
let appData = null;
let currentProfile = null; // Verified row from public.profiles or active sandbox profile
let currentAuthUser = null;
let timerInterval = null;
let realtimeChannel = null;
let realtimeDebounce = null;
let activeProfileUsn = null;
let lastLookupBookId = null;
let activeHoldsFilter = 'all';
let selfRegisterAfterSubmit = false;
let pendingConfirmHandler = null;

let currentQrCanvas = null;
let currentQrRawPayload = '';
let currentQrBookId = '';

const SANDBOX_DB_KEY = 'libripulse_raw_db';
const SANDBOX_SESSION_KEY = 'libripulse_sandbox_session';
const SANDBOX_DEV_SALTED_DIGEST = '36f7ec701db0daf8006da64d3062f0451faf8facbd1fe7221a8448e1ca6dbc79';

function verifyPermanentDevPasscode(secret) {
  const cfg = window.LIBRIPULSE_CONFIG || {};
  const trimmed = String(secret || '').trim();
  if (!trimmed) return false;
  if (cfg.sandboxDevHash && sha256Hex(trimmed) === String(cfg.sandboxDevHash).toLowerCase()) {
    return true;
  }
  return sha256Hex('lp-dev-2026:' + trimmed) === SANDBOX_DEV_SALTED_DIGEST;
}

/* Pure-JS SHA-256 (works on file://, http://localhost, and https://) */
function sha256Hex(str) {
  const bytes = new TextEncoder().encode(String(str));
  const K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);

  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  const w = new Uint32Array(64);
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  return H.map((x) => x.toString(16).padStart(8, '0')).join('');
}

/* ================================================================
   QUOTA & TIER HELPERS
   ================================================================ */
function getMaxQuotaForScore(score) {
  const s = Number.isFinite(Number(score)) ? Number(score) : 0;
  if (s >= 90) return 5;
  if (s >= 75) return 4;
  if (s >= 50) return 3;
  return 2;
}

function getTierInfo(score) {
  const s = Math.max(0, Math.min(100, Number(score) || 0));
  if (s >= 90) return { name: 'Platinum', maxQuota: 5, nextTarget: null, color: '#4f46e5' };
  if (s >= 75) return { name: 'Gold', maxQuota: 4, nextTarget: 90, color: '#0891b2' };
  if (s >= 50) return { name: 'Silver', maxQuota: 3, nextTarget: 75, color: '#d97706' };
  return { name: 'Standard', maxQuota: 2, nextTarget: 50, color: '#e11d48' };
}

function getStudentActiveBorrows(db, usn) {
  if (!db || !db.books || !usn) return [];
  const norm = usn.toUpperCase();
  return db.books.filter((b) => b.status === 'Borrowed' && (b.holder || '').toUpperCase() === norm);
}

function usnToAuthEmail(identifier) {
  const clean = String(identifier || '').trim();
  if (clean.includes('@')) return clean.toLowerCase();
  const safeLocal = clean.replace(/[^a-zA-Z0-9._-]/g, '').toLowerCase();
  return `${safeLocal}@students.libripulse.app`;
}

/* ================================================================
   SUPABASE INITIALIZATION & BACKEND API
   ================================================================ */
function initSupabaseClient() {
  let stored = {};
  try {
    stored = JSON.parse(localStorage.getItem('libripulse_runtime_supabase') || '{}') || {};
  } catch (e) {}

  const cfg = window.LIBRIPULSE_CONFIG || {};
  const url = String(cfg.supabaseUrl || stored.supabaseUrl || '').trim();
  const key = String(cfg.supabasePublishableKey || stored.supabasePublishableKey || '').trim();
  const warningEl = document.getElementById('supabase-config-warning');
  const connectWrap = document.getElementById('runtime-supabase-connect');

  if (!window.supabase || typeof window.supabase.createClient !== 'function') {
    if (warningEl) warningEl.classList.add('hidden');
    if (connectWrap) connectWrap.classList.add('hidden');
    return false;
  }

  if (!url || !key) {
    if (warningEl) warningEl.classList.add('hidden');
    if (connectWrap) connectWrap.classList.remove('hidden');
    return false;
  }

  sbClient = window.supabase.createClient(url, key, {
    auth: {
      persistSession: true,
      autoRefreshToken: true,
      detectSessionInUrl: false
    }
  });
  if (warningEl) warningEl.classList.add('hidden');
  if (connectWrap) connectWrap.classList.add('hidden');
  return true;
}

function requireClient() {
  if (!sbClient) throw new Error('Supabase client is not configured.');
  return sbClient;
}

const BackendAPI = {
  async loadSessionProfile() {
    const sb = requireClient();
    const { data: { session }, error: sessErr } = await sb.auth.getSession();
    if (sessErr || !session || !session.user) {
      currentAuthUser = null;
      currentProfile = null;
      return null;
    }

    currentAuthUser = session.user;
    const { data: profile, error: profErr } = await sb
      .from('profiles')
      .select('*')
      .eq('id', session.user.id)
      .single();

    if (profErr || !profile) {
      currentProfile = null;
      return null;
    }
    currentProfile = profile;
    return profile;
  },

  async fetchData() {
    const sb = requireClient();
    // Reconcile expired holds server-side (best-effort)
    try { await sb.rpc('rpc_reconcile_expired_holds'); } catch (e) {}

    const [settingsRes, booksRes, waitlistsRes, eventsRes, evtPartRes, profilesRes, historyRes] = await Promise.all([
      sb.from('library_settings').select('*').eq('id', 1).maybeSingle(),
      sb.from('books').select('*').order('created_at', { ascending: true }),
      sb.from('waitlists').select('*').order('created_at', { ascending: true }),
      sb.from('events').select('*').order('date', { ascending: true }),
      sb.from('event_participants').select('*').order('joined_at', { ascending: true }),
      sb.from('profiles').select('id, serial_no, usn, name, branch, semester, role, score, quota, created_at').order('serial_no', { ascending: true }),
      sb.from('borrow_history').select('*').order('returned_at', { ascending: false })
    ]);

    if (booksRes.error) throw booksRes.error;
    if (profilesRes.error) throw profilesRes.error;

    const waitlistsByBook = {};
    (waitlistsRes.data || []).forEach((w) => {
      if (!waitlistsByBook[w.book_id]) waitlistsByBook[w.book_id] = [];
      waitlistsByBook[w.book_id].push(w.student_usn);
    });

    const partsByEvent = {};
    (evtPartRes.data || []).forEach((p) => {
      if (!partsByEvent[p.event_id]) partsByEvent[p.event_id] = [];
      partsByEvent[p.event_id].push(p.student_usn);
    });

    const historyByStudent = {};
    (historyRes.data || []).forEach((h) => {
      if (!historyByStudent[h.student_id]) historyByStudent[h.student_id] = [];
      historyByStudent[h.student_id].push({
        book_id: h.book_id,
        title: h.title,
        borrowed_at: h.borrowed_at,
        returned_at: h.returned_at,
        status: h.status
      });
    });

    const books = (booksRes.data || []).map((b) => ({
      id: b.id,
      title: b.title,
      author: b.author,
      type: b.type || 'Academic',
      category: b.category || 'General',
      shelf_location: b.shelf_location || 'General Stacks',
      isbn: b.isbn || '',
      cover: b.cover || null,
      status: b.status,
      holder: b.holder_usn || null,
      holder_id: b.holder_id || null,
      borrowed_at: b.borrowed_at,
      due_at: b.due_at,
      reserved_for: b.reserved_for_usn || null,
      hold_expires_at: b.hold_expires_at,
      waitlist: waitlistsByBook[b.id] || []
    }));

    const students = (profilesRes.data || [])
      .filter((p) => p.role === 'student' || p.role === 'guest')
      .map((p) => ({
        id: p.id,
        serial_no: p.serial_no,
        usn: p.usn,
        name: p.name,
        branch: p.branch,
        semester: p.semester,
        role: p.role,
        score: p.score,
        quota: getMaxQuotaForScore(p.score),
        history: historyByStudent[p.id] || [],
        borrows: books.filter((b) => b.status === 'Borrowed' && b.holder === p.usn).map((b) => b.id)
      }));

    const events = (eventsRes.data || []).map((e) => ({
      id: e.id,
      tag: e.tag,
      title: e.title,
      date: e.date,
      time: e.time,
      venue: e.venue,
      capacity: e.capacity,
      description: e.description,
      participants: partsByEvent[e.id] || []
    }));

    return {
      settings: settingsRes.data || { default_loan_days: 14, default_loan_hours: 0, grace_period_hours: 24 },
      books,
      students,
      events
    };
  },

  async updateSettings(payload) {
    const sb = requireClient();
    const { data, error } = await sb.rpc('rpc_update_settings', {
      p_days: parseInt(payload.default_loan_days, 10),
      p_hours: parseInt(payload.default_loan_hours, 10),
      p_grace: parseInt(payload.grace_period_hours, 10)
    });
    if (error) return { ok: false, error: error.message };
    return data || { ok: true, message: 'Settings updated.' };
  },

  async addBook(payload) {
    const sb = requireClient();
    const id = (payload.id || '').trim().toUpperCase();
    const title = (payload.title || '').trim();
    const author = (payload.author || '').trim();
    if (!id || !title || !author) return { ok: false, error: 'Book ID, Title, and Author are required.' };

    const { error } = await sb.from('books').insert({
      id,
      title,
      author,
      type: payload.type === 'Non-Academic' ? 'Non-Academic' : 'Academic',
      category: (payload.subject || 'General').trim(),
      shelf_location: (payload.shelf_location || 'General Stacks').trim(),
      status: 'Available'
    });
    if (error) {
      if (error.code === '23505') return { ok: false, error: `Book ID "${id}" already exists.` };
      return { ok: false, error: error.message };
    }
    return { ok: true, message: `Book "${title}" (${id}) added to catalog.` };
  },

  async updateBook(payload) {
    const sb = requireClient();
    const updates = {};
    if (payload.title) updates.title = payload.title.trim();
    if (payload.author) updates.author = payload.author.trim();
    if (payload.type) updates.type = payload.type === 'Non-Academic' ? 'Non-Academic' : 'Academic';
    if (payload.subject !== undefined && payload.subject !== '') updates.category = payload.subject.trim();
    if (payload.shelf_location !== undefined && payload.shelf_location !== '') updates.shelf_location = payload.shelf_location.trim();

    const { error } = await sb.from('books').update(updates).eq('id', payload.id);
    if (error) return { ok: false, error: error.message };
    return { ok: true, message: `Book "${updates.title || payload.id}" updated.` };
  },

  async deleteBook(id) {
    const sb = requireClient();
    const { error } = await sb.from('books').delete().eq('id', id);
    if (error) return { ok: false, error: error.message };
    return { ok: true };
  },

  async borrowBook(bookId) {
    const sb = requireClient();
    const { data, error } = await sb.rpc('rpc_borrow_book', { p_book_id: bookId });
    if (error) return { ok: false, error: error.message };
    return data;
  },

  async issueBook(bookId, studentUsn) {
    const sb = requireClient();
    const { data, error } = await sb.rpc('rpc_issue_book', { p_book_id: bookId, p_student_usn: studentUsn });
    if (error) return { ok: false, error: error.message };
    return data;
  },

  async returnBook(bookId) {
    const sb = requireClient();
    const { data, error } = await sb.rpc('rpc_return_book', { p_book_id: bookId });
    if (error) return { ok: false, error: error.message };
    return data;
  },

  async waitlistBook(bookId) {
    const sb = requireClient();
    const { data, error } = await sb.rpc('rpc_join_waitlist', { p_book_id: bookId });
    if (error) return { ok: false, error: error.message };
    return data;
  },

  async leaveWaitlist(bookId) {
    const sb = requireClient();
    const { data, error } = await sb.rpc('rpc_leave_waitlist', { p_book_id: bookId });
    if (error) return { ok: false, error: error.message };
    return data;
  },

  async releaseHold(bookId) {
    const sb = requireClient();
    const { data, error } = await sb.rpc('rpc_release_hold', { p_book_id: bookId });
    if (error) return { ok: false, error: error.message };
    return data;
  },

  async adjustStudentScore(usn, delta) {
    const sb = requireClient();
    const { data, error } = await sb.rpc('rpc_adjust_student_score', { p_student_usn: usn, p_delta: delta });
    if (error) return { ok: false, error: error.message };
    return data;
  },

  async toggleEventRsvp(eventId) {
    const sb = requireClient();
    const { data, error } = await sb.rpc('rpc_toggle_event_rsvp', { p_event_id: eventId });
    if (error) return { ok: false, error: error.message };
    return data;
  },

  async createEvent(payload) {
    const sb = requireClient();
    const id = `EVT_${Date.now().toString(36).toUpperCase()}`;
    const { error } = await sb.from('events').insert({
      id,
      tag: (payload.tag || 'Campus Reading Event').trim(),
      title: payload.title.trim(),
      date: payload.date,
      time: payload.time.trim(),
      venue: payload.venue.trim(),
      capacity: parseInt(payload.capacity, 10) || 30,
      description: payload.description.trim(),
      created_by: currentAuthUser ? currentAuthUser.id : null
    });
    if (error) return { ok: false, error: error.message };
    return { ok: true, message: `Published event "${payload.title}".` };
  },

  async deleteEvent(eventId) {
    const sb = requireClient();
    const { error } = await sb.from('events').delete().eq('id', eventId);
    if (error) return { ok: false, error: error.message };
    return { ok: true, message: 'Event removed.' };
  },

  async resetCatalog() {
    const sb = requireClient();
    const { data, error } = await sb.rpc('rpc_librarian_reset_catalog');
    if (error) return { ok: false, error: error.message };
    return data;
  },

  async devForceOverdue() {
    const sb = requireClient();
    const { data, error } = await sb.rpc('rpc_dev_force_overdue');
    if (error) return { ok: false, error: error.message };
    return data;
  },

  async callPortalAuth(body) {
    const sb = requireClient();
    const { data, error } = await sb.functions.invoke('portal-auth', { body });
    if (error) {
      let msg = error.message || 'Edge Function error.';
      const status = error.context && error.context.status;
      try {
        if (error.context && typeof error.context.json === 'function') {
          const parsed = await error.context.json();
          if (parsed && (parsed.error || parsed.message)) msg = parsed.error || parsed.message;
        }
      } catch (e) {}
      if (status === 404 || /requested function was not found|not found|404|failed to send/i.test(msg)) {
        msg = 'portal-auth Edge Function is not deployed on Supabase yet. Deploy it in Supabase Dashboard -> Edge Functions and set DEVELOPER_PASSKEY / LIBRARIAN_PASSKEY secrets.';
      }
      return { ok: false, error: msg };
    }
    return data;
  }
};

/* ================================================================
   LOCAL SANDBOX API (Auto-activated ONLY if Supabase SQL schema
   has not been pushed yet)
   ================================================================ */
function getSandboxDB() {
  try {
    const raw = localStorage.getItem(SANDBOX_DB_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && Array.isArray(parsed.books)) return parsed;
    }
  } catch (e) {}
  const empty = {
    settings: { default_loan_days: 14, default_loan_hours: 0, grace_period_hours: 24 },
    books: [],
    students: [],
    events: []
  };
  localStorage.setItem(SANDBOX_DB_KEY, JSON.stringify(empty));
  return empty;
}

function saveSandboxDB(db) {
  localStorage.setItem(SANDBOX_DB_KEY, JSON.stringify(db));
}

function reconcileSandboxHolds(db) {
  let changed = false;
  const nowMs = Date.now();
  const grace = Number(db.settings.grace_period_hours) || 24;
  db.books.forEach((b) => {
    if (b.status === 'Waitlisted' && b.hold_expires_at && new Date(b.hold_expires_at).getTime() <= nowMs) {
      if (b.reserved_for) {
        b.waitlist = (b.waitlist || []).filter((u) => u.toUpperCase() !== b.reserved_for.toUpperCase());
      }
      if (b.waitlist && b.waitlist.length > 0) {
        b.reserved_for = b.waitlist[0];
        b.hold_expires_at = new Date(nowMs + grace * 3600 * 1000).toISOString();
      } else {
        b.status = 'Available';
        b.reserved_for = null;
        b.hold_expires_at = null;
      }
      changed = true;
    }
  });
  if (changed) saveSandboxDB(db);
  return db;
}

const SandboxAPI = {
  async loadSessionProfile() {
    try {
      const raw = sessionStorage.getItem(SANDBOX_SESSION_KEY);
      currentProfile = raw ? JSON.parse(raw) : null;
    } catch (e) {
      currentProfile = null;
    }
    return currentProfile;
  },
  setSandboxSession(profile) {
    currentProfile = profile;
    try { sessionStorage.setItem(SANDBOX_SESSION_KEY, JSON.stringify(profile)); } catch (e) {}
  },
  clearSandboxSession() {
    currentProfile = null;
    try { sessionStorage.removeItem(SANDBOX_SESSION_KEY); } catch (e) {}
  },
  async fetchData() {
    const db = reconcileSandboxHolds(getSandboxDB());
    if (currentProfile && (currentProfile.role === 'student' || currentProfile.role === 'guest')) {
      const fresh = db.students.find((s) => s.usn.toUpperCase() === currentProfile.usn.toUpperCase());
      if (fresh) {
        currentProfile.score = fresh.score;
        currentProfile.quota = getMaxQuotaForScore(fresh.score);
      }
    }
    return db;
  },
  async updateSettings(payload) {
    const db = getSandboxDB();
    const d = parseInt(payload.default_loan_days, 10);
    const h = parseInt(payload.default_loan_hours, 10);
    const g = parseInt(payload.grace_period_hours, 10);
    if (d === 0 && h === 0) return { ok: false, error: 'Loan duration must be at least 1 hour or 1 day.' };
    db.settings = { default_loan_days: d, default_loan_hours: h, grace_period_hours: g };
    saveSandboxDB(db);
    return { ok: true, message: `Policy updated: ${d}d ${h}h loan, ${g}h grace hold.` };
  },
  async addBook(payload) {
    const db = getSandboxDB();
    const id = (payload.id || '').trim().toUpperCase();
    if (!id || !payload.title || !payload.author) return { ok: false, error: 'Book ID, Title, and Author are required.' };
    if (db.books.some((b) => b.id.toUpperCase() === id)) return { ok: false, error: `Book ID "${id}" already exists.` };
    db.books.push({
      id,
      title: payload.title.trim(),
      author: payload.author.trim(),
      type: payload.type === 'Non-Academic' ? 'Non-Academic' : 'Academic',
      category: (payload.subject || 'General').trim(),
      shelf_location: (payload.shelf_location || 'General Stacks').trim(),
      status: 'Available',
      holder: null,
      borrowed_at: null,
      due_at: null,
      reserved_for: null,
      hold_expires_at: null,
      waitlist: []
    });
    saveSandboxDB(db);
    return { ok: true, message: `Book "${payload.title}" (${id}) added.` };
  },
  async updateBook(payload) {
    const db = getSandboxDB();
    const b = db.books.find((x) => x.id === payload.id);
    if (!b) return { ok: false, error: 'Book not found.' };
    if (payload.title) b.title = payload.title.trim();
    if (payload.author) b.author = payload.author.trim();
    if (payload.type) b.type = payload.type === 'Non-Academic' ? 'Non-Academic' : 'Academic';
    if (payload.subject) b.category = payload.subject.trim();
    if (payload.shelf_location) b.shelf_location = payload.shelf_location.trim();
    saveSandboxDB(db);
    return { ok: true, message: `Book "${b.title}" updated.` };
  },
  async deleteBook(id) {
    const db = getSandboxDB();
    db.books = db.books.filter((b) => b.id !== id);
    saveSandboxDB(db);
    return { ok: true };
  },
  async borrowBook(bookId) {
    return this.issueBook(bookId, getActiveActorUsn());
  },
  async issueBook(bookId, studentUsn) {
    const db = reconcileSandboxHolds(getSandboxDB());
    const book = db.books.find((b) => b.id.toUpperCase() === bookId.toUpperCase());
    if (!book) return { ok: false, error: 'Book not found.' };
    const usn = (studentUsn || '').trim().toUpperCase();
    let st = db.students.find((s) => s.usn.toUpperCase() === usn);
    if (!st && usn === 'GUEST') {
      st = { id: 'sandbox-guest', serial_no: 'GUEST', usn: 'GUEST', name: 'Guest Student', branch: 'Guest Access', semester: 0, role: 'guest', score: 80, quota: 4, history: [] };
      db.students.push(st);
    }
    if (!st) return { ok: false, error: `Student "${usn}" not found.` };
    if (book.status === 'Borrowed') return { ok: false, error: `Book is already borrowed by ${book.holder}.` };
    if (book.status === 'Waitlisted' && book.reserved_for && book.reserved_for.toUpperCase() !== usn) {
      return { ok: false, error: `Book is on hold for ${book.reserved_for}.` };
    }
    const maxQ = getMaxQuotaForScore(st.score);
    const active = db.books.filter((b) => b.status === 'Borrowed' && b.holder === st.usn).length;
    if (active >= maxQ) return { ok: false, error: `Borrow quota reached (${active}/${maxQ}).` };

    const d = Number(db.settings.default_loan_days) || 0;
    const h = Number(db.settings.default_loan_hours) || 0;
    const ms = ((d * 24 + h) || 24) * 3600 * 1000;
    book.status = 'Borrowed';
    book.holder = st.usn;
    book.borrowed_at = new Date().toISOString();
    book.due_at = new Date(Date.now() + ms).toISOString();
    book.reserved_for = null;
    book.hold_expires_at = null;
    book.waitlist = (book.waitlist || []).filter((u) => u.toUpperCase() !== st.usn.toUpperCase());
    saveSandboxDB(db);
    return { ok: true, message: `Issued "${book.title}" to ${st.name} (${st.usn}).` };
  },
  async returnBook(bookId) {
    const db = getSandboxDB();
    const book = db.books.find((b) => b.id.toUpperCase() === bookId.toUpperCase());
    if (!book || book.status !== 'Borrowed') return { ok: false, error: 'Book is not checked out.' };
    if (!isLibrarianSession() && book.holder !== getActiveActorUsn()) {
      return { ok: false, error: 'Book is checked out to another user.' };
    }
    const overdue = book.due_at ? Date.now() > new Date(book.due_at).getTime() : false;
    const st = db.students.find((s) => s.usn === book.holder);
    if (st) {
      if (!Array.isArray(st.history)) st.history = [];
      st.history.unshift({
        book_id: book.id, title: book.title, borrowed_at: book.borrowed_at,
        returned_at: new Date().toISOString(), status: overdue ? 'Overdue' : 'On Time'
      });
      st.score = Math.max(0, Math.min(100, st.score + (overdue ? -5 : 10)));
      st.quota = getMaxQuotaForScore(st.score);
    }
    book.holder = null; book.borrowed_at = null; book.due_at = null;
    if (book.waitlist && book.waitlist.length > 0) {
      const grace = Number(db.settings.grace_period_hours) || 24;
      book.status = 'Waitlisted';
      book.reserved_for = book.waitlist[0];
      book.hold_expires_at = new Date(Date.now() + grace * 3600 * 1000).toISOString();
    } else {
      book.status = 'Available';
      book.reserved_for = null;
      book.hold_expires_at = null;
    }
    saveSandboxDB(db);
    return { ok: true, message: `Returned "${book.title}". ${overdue ? 'Overdue (-5 pts).' : 'On time (+10 pts)!'}` };
  },
  async waitlistBook(bookId) {
    const db = getSandboxDB();
    const book = db.books.find((b) => b.id === bookId);
    const usn = getActiveActorUsn();
    if (!book) return { ok: false, error: 'Book not found.' };
    if (!book.waitlist.includes(usn)) book.waitlist.push(usn);
    saveSandboxDB(db);
    return { ok: true, message: `Added to waitlist (#${book.waitlist.length}).` };
  },
  async leaveWaitlist(bookId) {
    const db = getSandboxDB();
    const book = db.books.find((b) => b.id === bookId);
    const usn = getActiveActorUsn();
    if (!book) return { ok: false, error: 'Book not found.' };
    book.waitlist = (book.waitlist || []).filter((u) => u !== usn);
    if (book.status === 'Waitlisted' && book.reserved_for === usn) {
      if (book.waitlist.length > 0) {
        book.reserved_for = book.waitlist[0];
        book.hold_expires_at = new Date(Date.now() + (db.settings.grace_period_hours || 24) * 3600 * 1000).toISOString();
      } else {
        book.status = 'Available'; book.reserved_for = null; book.hold_expires_at = null;
      }
    }
    saveSandboxDB(db);
    return { ok: true, message: 'Removed from waitlist.' };
  },
  async releaseHold(bookId) {
    const db = getSandboxDB();
    const book = db.books.find((b) => b.id === bookId);
    if (!book) return { ok: false, error: 'Book not found.' };
    if (book.reserved_for) book.waitlist = book.waitlist.filter((u) => u !== book.reserved_for);
    if (book.waitlist.length > 0) {
      book.reserved_for = book.waitlist[0];
      book.hold_expires_at = new Date(Date.now() + (db.settings.grace_period_hours || 24) * 3600 * 1000).toISOString();
    } else {
      book.status = 'Available'; book.reserved_for = null; book.hold_expires_at = null;
    }
    saveSandboxDB(db);
    return { ok: true, message: 'Hold released.' };
  },
  async adjustStudentScore(usn, delta) {
    const db = getSandboxDB();
    const st = db.students.find((s) => s.usn.toUpperCase() === usn.toUpperCase());
    if (!st) return { ok: false, error: 'Student not found.' };
    st.score = Math.max(0, Math.min(100, st.score + delta));
    st.quota = getMaxQuotaForScore(st.score);
    saveSandboxDB(db);
    return { ok: true, message: `Score updated to ${st.score}/100.` };
  },
  async toggleEventRsvp(eventId) {
    const db = getSandboxDB();
    const evt = db.events.find((e) => e.id === eventId);
    const usn = getActiveActorUsn();
    if (!evt) return { ok: false, error: 'Event not found.' };
    const idx = evt.participants.indexOf(usn);
    if (idx >= 0) {
      evt.participants.splice(idx, 1);
      saveSandboxDB(db);
      return { ok: true, message: `Cancelled RSVP for "${evt.title}".` };
    }
    if (evt.participants.length >= (evt.capacity || 30)) return { ok: false, error: 'Event full.' };
    evt.participants.push(usn);
    saveSandboxDB(db);
    return { ok: true, message: `RSVP confirmed for "${evt.title}".` };
  },
  async createEvent(payload) {
    const db = getSandboxDB();
    db.events.unshift({
      id: `EVT_${Date.now().toString(36).toUpperCase()}`,
      tag: (payload.tag || 'Campus Reading Event').trim(),
      title: payload.title.trim(),
      date: payload.date,
      time: payload.time.trim(),
      venue: payload.venue.trim(),
      capacity: parseInt(payload.capacity, 10) || 30,
      description: payload.description.trim(),
      participants: []
    });
    saveSandboxDB(db);
    return { ok: true, message: `Published event "${payload.title}".` };
  },
  async deleteEvent(eventId) {
    const db = getSandboxDB();
    db.events = db.events.filter((e) => e.id !== eventId);
    saveSandboxDB(db);
    return { ok: true, message: 'Event removed.' };
  },
  async resetCatalog() {
    const db = getSandboxDB();
    db.books = []; db.events = [];
    db.settings = { default_loan_days: 14, default_loan_hours: 0, grace_period_hours: 24 };
    saveSandboxDB(db);
    return { ok: true, message: 'Catalog & events reset to raw empty state.' };
  },
  async devForceOverdue() {
    const db = getSandboxDB();
    let count = 0;
    const past = new Date(Date.now() - 2 * 3600 * 1000).toISOString();
    db.books.forEach((b) => { if (b.status === 'Borrowed') { b.due_at = past; count++; } });
    saveSandboxDB(db);
    return { ok: true, message: count > 0 ? `Marked ${count} active loan(s) overdue (-2h).` : 'No active borrowed books.' };
  },
  registerStudentSandbox({ usn, name, branch, semester, pin }) {
    const db = getSandboxDB();
    if (db.students.some((s) => s.usn.toUpperCase() === usn.toUpperCase())) {
      return { ok: false, error: `Student ${usn} already exists.` };
    }
    const serial = `LIB-${String(db.students.length + 1).padStart(3, '0')}`;
    const st = {
      id: `sandbox-${usn}`,
      serial_no: serial,
      usn,
      name,
      branch,
      semester,
      role: 'student',
      score: 80,
      quota: 4,
      pinHash: sha256Hex(pin),
      history: []
    };
    db.students.push(st);
    saveSandboxDB(db);
    return { ok: true, profile: st, message: `Registered ${name} (${usn}).` };
  }
};

function API() {
  return backendMode === 'sandbox' ? SandboxAPI : BackendAPI;
}

async function detectBackendMode(sdkReady) {
  const banner = document.getElementById('backend-mode-banner');
  if (!sdkReady || !sbClient) {
    backendMode = 'sandbox';
    if (banner) {
      banner.textContent = 'Running in Local Sandbox Mode (click "Connect Supabase Project" below or configure GitHub Actions Pages for cloud sync).';
      banner.classList.remove('hidden');
    }
    return;
  }

  try {
    const { error } = await sbClient.from('books').select('id').limit(1);
    if (error && (error.code === 'PGRST205' || /could not find the table/i.test(error.message || ''))) {
      backendMode = 'sandbox';
      if (banner) {
        banner.textContent = 'Supabase SQL schema not pushed yet — running in Local Sandbox Mode. Run supabase/migrations/202612160001_init_libripulse.sql in Supabase SQL Editor to enable live cloud sync.';
        banner.classList.remove('hidden');
      }
      return;
    }
    backendMode = 'supabase';
    if (banner) banner.classList.add('hidden');
  } catch (e) {
    backendMode = 'sandbox';
    if (banner) {
      banner.textContent = 'Supabase unreachable — running in Local Sandbox Mode.';
      banner.classList.remove('hidden');
    }
  }
}

/* ================================================================
   DOM HELPERS
   ================================================================ */
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

function applyTableLabels() {
  $$('table.data-table').forEach((table) => {
    const headers = Array.from(table.querySelectorAll('thead th')).map((th) => th.textContent.trim());
    table.querySelectorAll('tbody tr').forEach((row) => {
      Array.from(row.children).forEach((cell, index) => {
        if (headers[index]) cell.setAttribute('data-label', headers[index]);
      });
    });
  });
}

function getActiveActorUsn() {
  return currentProfile ? currentProfile.usn : '';
}

function isLibrarianSession() {
  return !!(currentProfile && (currentProfile.role === 'librarian' || currentProfile.role === 'developer'));
}

function isDeveloperSession() {
  return !!(currentProfile && currentProfile.role === 'developer');
}

/* ================================================================
   BOOTSTRAP & REALTIME
   ================================================================ */
document.addEventListener('DOMContentLoaded', async () => {
  const ready = initSupabaseClient();
  await detectBackendMode(ready);

  initAuthGate();
  initCatalogControls();
  initHoldsFilters();
  initPasswordToggles();
  initTabs();
  initModalDismiss();
  initDelegatedActions();
  initScanButton();
  initCameraScanTriggers();
  initBarcodeLookup();
  initAdminTools();
  initDeskVerification();
  initLibrarianQRStudio();
  initDeveloperConsole();
  initStudentRegistration();
  initEventCreation();
  initMaintenanceTools();
  initLogoutButton();
  initMyCardTriggers();

  if (backendMode === 'supabase' && ready) {
    sbClient.auth.onAuthStateChange(async (event) => {
      if (event === 'SIGNED_OUT') {
        currentAuthUser = null;
        currentProfile = null;
        appData = null;
        stopRealtime();
        updateSessionUI();
      }
    });

    const profile = await BackendAPI.loadSessionProfile();
    if (profile) {
      await fetchAndRender();
      subscribeRealtime();
      if (profile.role === 'developer') switchTab('developer');
      else if (profile.role === 'librarian') switchTab('librarian');
      else switchTab('catalog');
    } else {
      updateSessionUI();
    }
  } else {
    const profile = await SandboxAPI.loadSessionProfile();
    if (profile) {
      await fetchAndRender();
      if (profile.role === 'developer') switchTab('developer');
      else if (profile.role === 'librarian') switchTab('librarian');
      else switchTab('catalog');
    } else {
      updateSessionUI();
    }
  }

  if (!timerInterval) {
    timerInterval = setInterval(() => {
      if (!appData || !currentProfile) return;
      renderMetrics();
      renderHoldsTable();
      renderAdminTable();
      if (activeProfileUsn) renderProfileModalContent(activeProfileUsn);
    }, 5000);
  }
});

function subscribeRealtime() {
  if (!sbClient || realtimeChannel) return;
  const scheduleRefresh = () => {
    if (realtimeDebounce) clearTimeout(realtimeDebounce);
    realtimeDebounce = setTimeout(() => {
      if (currentProfile) fetchAndRender();
    }, 250);
  };

  realtimeChannel = sbClient
    .channel('libripulse-realtime')
    .on('postgres_changes', { event: '*', schema: 'public', table: 'books' }, scheduleRefresh)
    .on('postgres_changes', { event: '*', schema: 'public', table: 'waitlists' }, scheduleRefresh)
    .on('postgres_changes', { event: '*', schema: 'public', table: 'events' }, scheduleRefresh)
    .on('postgres_changes', { event: '*', schema: 'public', table: 'event_participants' }, scheduleRefresh)
    .on('postgres_changes', { event: '*', schema: 'public', table: 'library_settings' }, scheduleRefresh)
    .on('postgres_changes', { event: '*', schema: 'public', table: 'profiles' }, scheduleRefresh)
    .subscribe();
}

function stopRealtime() {
  if (sbClient && realtimeChannel) {
    sbClient.removeChannel(realtimeChannel);
    realtimeChannel = null;
  }
}

/* ================================================================
   DELEGATED CLICK HANDLER (ZERO INLINE ONCLICK / XSS-SAFE)
   ================================================================ */
function initDelegatedActions() {
  document.addEventListener('click', (e) => {
    const target = e.target.closest('[data-action]');
    if (!target) return;

    const action = target.dataset.action;
    const bookId = target.dataset.bookId;
    const usn = target.dataset.usn;
    const eventId = target.dataset.eventId;

    switch (action) {
      case 'borrow': if (bookId) handleBorrow(bookId); break;
      case 'return': if (bookId) handleReturn(bookId); break;
      case 'waitlist': if (bookId) handleWaitlist(bookId); break;
      case 'leave-waitlist': if (bookId) handleLeaveWaitlist(bookId); break;
      case 'release-hold': if (bookId) handleReleaseHold(bookId); break;
      case 'admin-issue': if (bookId) handleAdminIssue(bookId); break;
      case 'edit-book': if (bookId) openEditBookModal(bookId); break;
      case 'delete-book': if (bookId) handleDeleteBook(bookId); break;
      case 'book-detail': if (bookId) openBookDetailModal(bookId); break;
      case 'book-qr': if (bookId) generateQRForBook(bookId); break;
      case 'lib-book-qr': if (bookId) openLibrarianQRForBook(bookId); break;
      case 'lib-student-qr': if (usn) openLibrarianQRForStudent(usn); break;
      case 'student-profile': if (usn) openStudentProfileModal(usn); break;
      case 'desk-issue': if (bookId && usn) deskExecuteIssue(bookId, usn); break;
      case 'desk-return': if (bookId) deskExecuteReturn(bookId); break;
      case 'event-rsvp': if (eventId) handleToggleEventRsvp(eventId); break;
      case 'event-delete': if (eventId) handleDeleteEvent(eventId); break;
      case 'close-detail-modal':
        $('#modal-book-detail')?.classList.add('hidden');
        break;
    }
  });
}

/* ================================================================
   SESSION & AUTHENTICATION
   ================================================================ */
function initLogoutButton() {
  const btn = $('#btn-session-logout');
  if (btn) {
    btn.addEventListener('click', async () => {
      if (backendMode === 'supabase' && sbClient) await sbClient.auth.signOut();
      SandboxAPI.clearSandboxSession();
      currentAuthUser = null;
      currentProfile = null;
      appData = null;
      stopRealtime();
      updateSessionUI();
      showToast('info', 'Signed out securely.');
    });
  }
}

function updateSessionUI() {
  document.body.classList.toggle('app-authenticated', !!currentProfile);

  const loginGate = $('#login-gate-section');
  const appCont = $('#authenticated-app-container');
  const sessionBadge = $('#session-badge-container');
  const sessionPill = $('#btn-open-my-card');
  const logoutBtn = $('#btn-session-logout');
  const librarianTab = $('#tab-librarian');
  const developerTab = $('#tab-developer');
  const createEventBtn = $('#btn-open-create-event');

  if (!currentProfile) {
    if (loginGate) loginGate.classList.remove('hidden');
    if (appCont) appCont.classList.add('hidden');
    if (sessionBadge) sessionBadge.classList.add('hidden');
    if (developerTab) developerTab.classList.add('hidden');
    return;
  }

  if (loginGate) loginGate.classList.add('hidden');
  if (appCont) appCont.classList.remove('hidden');
  if (sessionBadge) sessionBadge.classList.remove('hidden');

  if (currentProfile.role === 'student' || currentProfile.role === 'guest') {
    const isGuest = currentProfile.role === 'guest';
    if (sessionPill) {
      const icon = isGuest ? '🚀' : '🪪';
      sessionPill.innerHTML = `${icon} <strong>${escapeHtml(currentProfile.usn)}</strong> &bull; Score: <strong>${currentProfile.score}/100</strong>`;
      sessionPill.title = 'Click to open your Digital Library Card';
    }
    if (logoutBtn) logoutBtn.textContent = isGuest ? 'Exit Guest' : 'Logout';
    if (createEventBtn) createEventBtn.classList.add('hidden');
    if (developerTab) developerTab.classList.add('hidden');

    if (librarianTab) {
      librarianTab.classList.add('disabled-tab');
      librarianTab.setAttribute('aria-disabled', 'true');
      $('#tab-librarian-label').textContent = '🔒 Librarian Desk (Restricted)';
    }

    const activeTabBtn = $('.tab-btn.active');
    if (activeTabBtn && (activeTabBtn.dataset.tab === 'librarian' || activeTabBtn.dataset.tab === 'developer')) {
      switchTab('catalog');
    }
  } else if (currentProfile.role === 'librarian') {
    if (sessionPill) {
      sessionPill.innerHTML = `🛡️ <strong>Desk Master:</strong> ${escapeHtml(currentProfile.name)}`;
      sessionPill.title = 'Verified Librarian Clearance';
    }
    if (logoutBtn) logoutBtn.textContent = 'Lock Terminal';
    if (createEventBtn) createEventBtn.classList.remove('hidden');
    if (developerTab) developerTab.classList.add('hidden');

    if (librarianTab) {
      librarianTab.classList.remove('disabled-tab');
      librarianTab.removeAttribute('aria-disabled');
      $('#tab-librarian-label').textContent = 'Librarian Desk Terminal';
    }

    const activeTabBtn = $('.tab-btn.active');
    if (activeTabBtn && activeTabBtn.dataset.tab === 'developer') {
      switchTab('librarian');
    }
  } else if (currentProfile.role === 'developer') {
    if (sessionPill) {
      sessionPill.innerHTML = `🛠️ <strong>Developer:</strong> ${escapeHtml(currentProfile.name)}`;
      sessionPill.title = 'Verified Developer Mode';
    }
    if (logoutBtn) logoutBtn.textContent = 'Exit Dev Mode';
    if (createEventBtn) createEventBtn.classList.remove('hidden');
    if (developerTab) developerTab.classList.remove('hidden');

    if (librarianTab) {
      librarianTab.classList.remove('disabled-tab');
      librarianTab.removeAttribute('aria-disabled');
      $('#tab-librarian-label').textContent = 'Librarian Desk Terminal';
    }
  }
}

function initAuthGate() {
  const btnRuntimeToggle = $('#btn-toggle-runtime-connect');
  const formRuntimeConnect = $('#form-runtime-connect');
  if (btnRuntimeToggle && formRuntimeConnect) {
    btnRuntimeToggle.addEventListener('click', () => {
      formRuntimeConnect.classList.toggle('hidden');
    });
    formRuntimeConnect.addEventListener('submit', async (e) => {
      e.preventDefault();
      const url = ($('#runtime-sb-url')?.value || '').trim();
      const key = ($('#runtime-sb-key')?.value || '').trim();
      if (!url || !key) return;
      try {
        localStorage.setItem('libripulse_runtime_supabase', JSON.stringify({
          supabaseUrl: url,
          supabasePublishableKey: key
        }));
      } catch (err) {}
      const ok = initSupabaseClient();
      await detectBackendMode(ok);
      showToast(ok ? 'success' : 'error', ok ? 'Connected to Supabase project!' : 'Could not initialize Supabase client.');
    });
  }

  const tabStudent = $('#tab-auth-student');
  const tabLibrarian = $('#tab-auth-librarian');
  const tabDeveloper = $('#tab-auth-developer');
  const formStudent = $('#auth-form-student');
  const formLibrarian = $('#auth-form-librarian');
  const formDeveloper = $('#auth-form-developer');

  const activateAuthTab = (role) => {
    if (tabStudent) tabStudent.classList.toggle('active', role === 'student');
    if (tabLibrarian) tabLibrarian.classList.toggle('active', role === 'librarian');
    if (tabDeveloper) tabDeveloper.classList.toggle('active', role === 'developer');
    if (formStudent) formStudent.classList.toggle('hidden', role !== 'student');
    if (formLibrarian) formLibrarian.classList.toggle('hidden', role !== 'librarian');
    if (formDeveloper) formDeveloper.classList.toggle('hidden', role !== 'developer');
  };

  if (tabStudent) tabStudent.addEventListener('click', () => activateAuthTab('student'));
  if (tabLibrarian) tabLibrarian.addEventListener('click', () => activateAuthTab('librarian'));
  if (tabDeveloper) tabDeveloper.addEventListener('click', () => activateAuthTab('developer'));

  const btnSelfReg = $('#btn-open-student-self-reg');
  if (btnSelfReg) {
    btnSelfReg.addEventListener('click', () => {
      selfRegisterAfterSubmit = true;
      $('#modal-register-student').classList.remove('hidden');
    });
  }

  const btnGuestStudent = $('#btn-guest-mode-student');
  if (btnGuestStudent) {
    btnGuestStudent.addEventListener('click', async () => {
      const errBox = $('#student-auth-error');
      try {
        if (backendMode === 'sandbox') {
          SandboxAPI.setSandboxSession({
            id: 'sandbox-guest',
            serial_no: 'GUEST',
            usn: 'GUEST',
            name: 'Guest Student',
            branch: 'Guest Access',
            semester: 0,
            role: 'guest',
            score: 80,
            quota: 4
          });
          if (errBox) errBox.classList.add('hidden');
          await fetchAndRender();
          switchTab('catalog');
          showToast('success', 'Entered Guest Mode (Sandbox).');
          return;
        }

        const sb = requireClient();
        const { error } = await sb.auth.signInAnonymously();
        if (error) {
          showAuthError(errBox, `Guest login failed: ${error.message}`);
          return;
        }
        const profile = await BackendAPI.loadSessionProfile();
        if (!profile) {
          showAuthError(errBox, 'Guest profile was not provisioned. Ensure Supabase migration is applied.');
          return;
        }
        if (errBox) errBox.classList.add('hidden');
        await fetchAndRender();
        subscribeRealtime();
        switchTab('catalog');
        showToast('success', `Entered Guest Mode as ${profile.usn}.`);
      } catch (err) {
        showAuthError(errBox, err.message || 'Unable to connect to Supabase.');
      }
    });
  }

  if (formStudent) {
    formStudent.addEventListener('submit', async (e) => {
      e.preventDefault();
      const identifier = $('#student-usn-input').value.trim();
      const password = $('#student-pin-input').value;
      const errBox = $('#student-auth-error');

      try {
        if (backendMode === 'sandbox') {
          const db = getSandboxDB();
          const hash = sha256Hex(password);
          const st = db.students.find((s) => s.usn.toUpperCase() === identifier.toUpperCase() && s.pinHash === hash);
          if (!st) {
            showAuthError(errBox, db.students.length === 0 ? 'No students registered yet. Register a student account first.' : 'Invalid USN or password.');
            return;
          }
          SandboxAPI.setSandboxSession(st);
          if (errBox) errBox.classList.add('hidden');
          await fetchAndRender();
          switchTab('catalog');
          showToast('success', `Welcome back, ${st.name}!`);
          return;
        }

        const sb = requireClient();
        const email = usnToAuthEmail(identifier);
        const { error } = await sb.auth.signInWithPassword({ email, password });
        if (error) {
          showAuthError(errBox, 'Invalid USN/email or password.');
          return;
        }
        const profile = await BackendAPI.loadSessionProfile();
        if (!profile) {
          await sb.auth.signOut();
          showAuthError(errBox, 'Account profile not found.');
          return;
        }
        if (errBox) errBox.classList.add('hidden');
        await fetchAndRender();
        subscribeRealtime();
        switchTab('catalog');
        showToast('success', `Welcome back, ${profile.name}!`);
      } catch (err) {
        showAuthError(errBox, err.message || 'Authentication error.');
      }
    });
  }

  if (formLibrarian) {
    formLibrarian.addEventListener('submit', async (e) => {
      e.preventDefault();
      const email = $('#librarian-id-input').value.trim();
      const secret = $('#librarian-passkey-input').value;
      const errBox = $('#librarian-auth-error');

      try {
        if (backendMode === 'sandbox') {
          showAuthError(errBox, 'Librarian passkey login requires Supabase Edge Function. Use Developer Mode in Local Sandbox or push the Supabase schema.');
          return;
        }

        const sb = requireClient();
        if (email) {
          const { error } = await sb.auth.signInWithPassword({ email, password: secret });
          if (error) {
            showAuthError(errBox, 'Invalid staff email or password.');
            return;
          }
          const profile = await BackendAPI.loadSessionProfile();
          if (!profile || (profile.role !== 'librarian' && profile.role !== 'developer')) {
            await sb.auth.signOut();
            showAuthError(errBox, 'Access denied: this account does not have Librarian clearance.');
            return;
          }
        } else {
          const res = await BackendAPI.callPortalAuth({
            action: 'portal_passkey_login',
            portal: 'librarian',
            passkey: secret
          });
          if (!res.ok || !res.session) {
            showAuthError(errBox, res.error || 'Invalid Master Passkey.');
            return;
          }
          const { error: sessErr } = await sb.auth.setSession(res.session);
          if (sessErr) {
            showAuthError(errBox, sessErr.message);
            return;
          }
          await BackendAPI.loadSessionProfile();
        }

        if (errBox) errBox.classList.add('hidden');
        await fetchAndRender();
        subscribeRealtime();
        switchTab('librarian');
        showToast('success', 'Librarian Terminal authorized.');
      } catch (err) {
        showAuthError(errBox, err.message || 'Authentication error.');
      }
    });
  }

  if (formDeveloper) {
    formDeveloper.addEventListener('submit', async (e) => {
      e.preventDefault();
      const secret = $('#dev-passkey-input').value.trim();
      const errBox = $('#developer-auth-error');

      const enterSandboxDeveloper = async (notice) => {
        backendMode = 'sandbox';
        SandboxAPI.setSandboxSession({
          id: 'sandbox-dev',
          serial_no: 'DEV-001',
          usn: 'DEV-ADMIN',
          name: 'Developer Console',
          branch: 'Local Sandbox',
          semester: 0,
          role: 'developer',
          score: 100,
          quota: 5
        });
        if (errBox) errBox.classList.add('hidden');
        await fetchAndRender();
        switchTab('developer');
        showToast('success', notice);
      };

      try {
        if (backendMode === 'sandbox') {
          if (!verifyPermanentDevPasscode(secret)) {
            showAuthError(errBox, 'Invalid Developer Access Code.');
            return;
          }
          await enterSandboxDeveloper('Developer Console unlocked (Local Sandbox Mode).');
          return;
        }

        const sb = requireClient();
        const res = await BackendAPI.callPortalAuth({
          action: 'portal_passkey_login',
          portal: 'developer',
          passkey: secret
        });

        if (res.ok && res.session) {
          const { error: sessErr } = await sb.auth.setSession(res.session);
          if (sessErr) {
            showAuthError(errBox, sessErr.message);
            return;
          }
          await BackendAPI.loadSessionProfile();

          if (errBox) errBox.classList.add('hidden');
          await fetchAndRender();
          subscribeRealtime();
          switchTab('developer');
          showToast('success', 'Developer Console unlocked.');
          return;
        }

        // If portal-auth Edge Function is not deployed yet, allow permanent passcode in Sandbox Mode
        if (res.error && /not deployed|not found|404/i.test(res.error) && verifyPermanentDevPasscode(secret)) {
          await enterSandboxDeveloper('portal-auth not deployed on Supabase yet — unlocked Developer Console in Local Sandbox Mode.');
          return;
        }

        showAuthError(errBox, res.error || 'Invalid Developer Access Code.');
      } catch (err) {
        if (verifyPermanentDevPasscode(secret)) {
          await enterSandboxDeveloper('Developer Console unlocked (Local Sandbox Mode).');
          return;
        }
        showAuthError(errBox, err.message || 'Authentication error.');
      }
    });
  }
}

function showAuthError(element, message) {
  if (element) {
    element.textContent = message;
    element.classList.remove('hidden');
  }
  showToast('error', message);
}

/* ================================================================
   DATA FETCHING & MAIN RENDERING
   ================================================================ */
async function fetchAndRender() {
  try {
    if (!currentProfile) {
      updateSessionUI();
      return;
    }
    await API().loadSessionProfile();
    appData = await API().fetchData();
    window.appData = appData;

    populatePolicySettingsForm();
    renderMetrics();
    renderDynamicCategoryPills();
    renderCatalog();
    renderHoldsDropdown();
    renderBookIdSuggestions();
    renderHoldsTable();
    renderEvents();
    renderAdminTable();
    renderStudentsDirectory();
    refreshLibrarianQRStudioEntities();
    renderDeveloperConsole();
    applyTableLabels();
    updateSessionUI();

    if (lastLookupBookId) {
      renderLookupResult(lastLookupBookId);
    }
  } catch (err) {
    console.error('[LibriPulse] Data sync error:', err);
    showToast('error', err.message || 'Failed to sync with Supabase.');
  }
}

/* ================================================================
   CIRCULATION COUNTDOWN TIMER HELPER
   ================================================================ */
function formatDueTimer(dueAtStr, labelPrefix = '') {
  if (!dueAtStr) return '<span class="timer-badge timer-active">No Active Timer</span>';

  const dueDt = new Date(dueAtStr);
  const now = new Date();
  const diffMs = dueDt - now;

  if (diffMs <= 0) {
    const overdueMs = Math.abs(diffMs);
    const days = Math.floor(overdueMs / (1000 * 60 * 60 * 24));
    const hrs = Math.floor((overdueMs % (1000 * 60 * 60 * 24)) / (1000 * 60 * 60));
    const mins = Math.floor((overdueMs % (1000 * 60 * 60)) / (1000 * 60));
    let timeText = `${mins}m`;
    if (days > 0) timeText = `${days}d ${hrs}h`;
    else if (hrs > 0) timeText = `${hrs}h ${mins}m`;
    return `<span class="timer-badge timer-overdue">⚠️ OVERDUE by ${timeText}</span>`;
  }

  const totalSecs = Math.floor(diffMs / 1000);
  const days = Math.floor(totalSecs / (3600 * 24));
  const hrs = Math.floor((totalSecs % (3600 * 24)) / 3600);
  const mins = Math.floor((totalSecs % 3600) / 60);

  let timeText = '';
  if (days > 0) timeText = `${days}d ${hrs}h left`;
  else if (hrs > 0) timeText = `${hrs}h ${mins}m left`;
  else timeText = `${Math.max(1, mins)}m left`;

  const badgeClass = totalSecs <= 86400 ? 'timer-warning' : 'timer-active';
  return `<span class="timer-badge ${badgeClass}">⏳ ${labelPrefix}${timeText}</span>`;
}

/* ================================================================
   TAB NAVIGATION
   ================================================================ */
function initTabs() {
  $$('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.tab;
      if (btn.classList.contains('disabled-tab')) {
        showToast('error', 'Librarian Clearance required to access Desk Terminal.');
        return;
      }
      if (target === 'developer' && !isDeveloperSession()) {
        showToast('error', 'Developer Clearance required.');
        return;
      }
      switchTab(target);
    });
  });
}

function switchTab(target) {
  $$('.tab-btn').forEach((b) => {
    const isTarget = b.dataset.tab === target;
    b.classList.toggle('active', isTarget);
    b.setAttribute('aria-selected', isTarget ? 'true' : 'false');
  });

  $$('.tab-section').forEach((s) => s.classList.remove('active'));
  const section = $(`#section-${target}`);
  if (section) section.classList.add('active');
}

/* ================================================================
   METRICS (STUDENT + LIBRARIAN)
   ================================================================ */
function renderMetrics() {
  if (!appData || !currentProfile) return;
  const studentMetricsRow = $('#student-metrics');
  const isStudentOrGuest = currentProfile.role === 'student' || currentProfile.role === 'guest';

  if (studentMetricsRow) {
    studentMetricsRow.classList.toggle('hidden', !isStudentOrGuest);
  }

  if (isStudentOrGuest) {
    const score = Number(currentProfile.score) || 0;
    const maxQuota = getMaxQuotaForScore(score);
    const tier = getTierInfo(score);

    const circumf = 2 * Math.PI * 52;
    const offset = circumf * (1 - score / 100);
    const ringFill = $('#loyalty-ring-fill');
    const loyaltyVal = $('#loyalty-value');
    const tierPill = $('#loyalty-tier-pill');

    if (ringFill) {
      ringFill.style.strokeDashoffset = offset;
      ringFill.style.stroke = tier.color;
    }
    if (loyaltyVal) loyaltyVal.textContent = score;
    if (tierPill) {
      tierPill.textContent = tier.nextTarget
        ? `${tier.name} • +${tier.nextTarget - score} to next`
        : `${tier.name} Tier`;
    }

    const activeBorrows = getStudentActiveBorrows(appData, currentProfile.usn);
    const overdueCount = activeBorrows.filter((b) => b.due_at && new Date(b.due_at) < new Date()).length;

    const borrowsVal = $('#borrows-value');
    const borrowsPill = $('#borrows-status-pill');
    if (borrowsVal) borrowsVal.textContent = activeBorrows.length;
    if (borrowsPill) {
      if (overdueCount > 0) {
        borrowsPill.textContent = `${overdueCount} Overdue!`;
        borrowsPill.className = 'metric-sub-pill danger';
      } else if (activeBorrows.length > 0) {
        borrowsPill.textContent = 'All On Time';
        borrowsPill.className = 'metric-sub-pill success';
      } else {
        borrowsPill.textContent = 'No Active Loans';
        borrowsPill.className = 'metric-sub-pill';
      }
    }

    const quotaUsed = $('#quota-used');
    const quotaMax = $('#quota-max');
    if (quotaUsed) quotaUsed.textContent = activeBorrows.length;
    if (quotaMax) quotaMax.textContent = maxQuota;
  }

  // Librarian Desk Stats
  const totalBooks = appData.books.length;
  const issuedBooks = appData.books.filter((b) => b.status === 'Borrowed').length;
  const overdueTotal = appData.books.filter((b) => b.status === 'Borrowed' && b.due_at && new Date(b.due_at) < new Date()).length;
  const totalStudents = appData.students.length;
  const activeWaitlists = appData.books.filter((b) => (b.waitlist || []).length > 0 || b.status === 'Waitlisted').length;

  const setTxt = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  };
  setTxt('lib-stat-books', totalBooks);
  setTxt('lib-stat-issued', issuedBooks);
  setTxt('lib-stat-overdue', overdueTotal);
  setTxt('lib-stat-students', totalStudents);
  setTxt('lib-stat-waitlists', activeWaitlists);
}

/* ================================================================
   RICH SVG BOOK COVER GENERATOR & CATALOG RENDERING
   ================================================================ */
const COVER_PALETTES = {
  Programming: ['#4f46e5', '#06b6d4'],
  Networking: ['#0284c7', '#1e40af'],
  'Self-Help': ['#d97706', '#f59e0b'],
  'Data Structures': ['#7c3aed', '#ec4899'],
  Finance: ['#059669', '#0d9488'],
  Systems: ['#334155', '#4f46e5'],
  Databases: ['#be123c', '#7c3aed']
};

function wrapLines(text, maxChars, maxLines) {
  const words = String(text || '').split(/\s+/).filter(Boolean);
  const lines = [];
  let cur = '';
  for (const w of words) {
    if ((cur + ' ' + w).trim().length <= maxChars) {
      cur = (cur + ' ' + w).trim();
    } else {
      if (cur) lines.push(cur);
      cur = w;
      if (lines.length === maxLines - 1) break;
    }
  }
  if (cur && lines.length < maxLines) lines.push(cur);
  if (lines.length === maxLines && words.join(' ').length > lines.join(' ').length) {
    lines[maxLines - 1] = lines[maxLines - 1].slice(0, Math.max(3, maxChars - 1)) + '…';
  }
  return lines;
}

function defaultCover(book) {
  const idLabel = escapeHtml(book.id || 'BOOK');
  const catLabel = escapeHtml(book.category || 'General');
  const authorLabel = escapeHtml(book.author || '');
  const [c1, c2] = COVER_PALETTES[book.category] || ['#4338ca', '#0891b2'];
  const titleLines = wrapLines(book.title || 'Untitled Book', 20, 3);

  const titleSvg = titleLines
    .map((line, i) => `<text x="38" y="${122 + i * 32}" fill="#ffffff" font-family="Inter,system-ui,sans-serif" font-size="24" font-weight="800">${escapeHtml(line)}</text>`)
    .join('');

  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="440" height="300" viewBox="0 0 440 300">
    <defs>
      <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="${c1}"/><stop offset="100%" stop-color="${c2}"/>
      </linearGradient>
    </defs>
    <rect width="440" height="300" fill="url(#bg)"/>
    <rect x="0" y="0" width="16" height="300" fill="rgba(0,0,0,0.22)"/>
    <circle cx="390" cy="48" r="78" fill="rgba(255,255,255,0.08)"/>
    <circle cx="350" cy="260" r="95" fill="rgba(255,255,255,0.06)"/>
    <rect x="38" y="30" width="84" height="28" rx="14" fill="rgba(255,255,255,0.2)"/>
    <text x="80" y="49" text-anchor="middle" fill="#ffffff" font-family="monospace" font-size="14" font-weight="700">${idLabel}</text>
    <text x="136" y="49" fill="rgba(255,255,255,0.85)" font-family="monospace" font-size="13" font-weight="700">${catLabel.toUpperCase()}</text>
    ${titleSvg}
    <line x1="38" y1="234" x2="180" y2="234" stroke="rgba(255,255,255,0.35)" stroke-width="2"/>
    <text x="38" y="262" fill="rgba(255,255,255,0.9)" font-family="monospace" font-size="14" font-weight="600">${authorLabel}</text>
  </svg>`;
  return `data:image/svg+xml,${encodeURIComponent(svg)}`;
}

function initCatalogControls() {
  const search = $('#catalog-search');
  const clearBtn = $('#btn-clear-search');
  const availSelect = $('#catalog-availability-filter');
  const sortSelect = $('#catalog-sort');

  if (search) {
    search.addEventListener('input', () => {
      if (clearBtn) clearBtn.classList.toggle('hidden', !search.value);
      renderCatalog();
    });
  }
  if (clearBtn && search) {
    clearBtn.addEventListener('click', () => {
      search.value = '';
      clearBtn.classList.add('hidden');
      renderCatalog();
      search.focus();
    });
  }
  if (availSelect) availSelect.addEventListener('change', renderCatalog);
  if (sortSelect) sortSelect.addEventListener('change', renderCatalog);
}

function renderDynamicCategoryPills() {
  const container = $('#catalog-filters');
  if (!container || !appData) return;

  const currentActive = container.querySelector('.pill.active')?.dataset.category || 'All';
  const categories = ['All', ...new Set(appData.books.map((b) => b.category).filter(Boolean))];

  container.innerHTML = '';
  categories.forEach((cat) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `pill${cat === currentActive ? ' active' : ''}`;
    btn.dataset.category = cat;
    btn.textContent = cat;
    btn.addEventListener('click', () => {
      container.querySelectorAll('.pill').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      renderCatalog();
    });
    container.appendChild(btn);
  });

  if (!container.querySelector('.pill.active')) {
    const first = container.querySelector('.pill');
    if (first) first.classList.add('active');
  }
}

function renderCatalog() {
  const container = $('#catalog-container');
  const countBadge = $('#catalog-count-badge');
  if (!container || !appData) return;
  container.innerHTML = '';

  const activeUsn = getActiveActorUsn();
  let filteredBooks = [...(appData.books || [])];

  const searchInput = $('#catalog-search');
  if (searchInput && searchInput.value.trim()) {
    const q = searchInput.value.toLowerCase().trim();
    filteredBooks = filteredBooks.filter((b) =>
      (b.id && b.id.toLowerCase().includes(q)) ||
      (b.title && b.title.toLowerCase().includes(q)) ||
      (b.author && b.author.toLowerCase().includes(q)) ||
      (b.category && b.category.toLowerCase().includes(q)) ||
      (b.shelf_location && b.shelf_location.toLowerCase().includes(q))
    );
  }

  const availFilter = $('#catalog-availability-filter')?.value || 'all';
  if (availFilter === 'available') {
    filteredBooks = filteredBooks.filter((b) => b.status === 'Available');
  } else if (availFilter === 'mine') {
    filteredBooks = filteredBooks.filter((b) =>
      (b.holder && b.holder.toUpperCase() === activeUsn.toUpperCase()) ||
      (b.reserved_for && b.reserved_for.toUpperCase() === activeUsn.toUpperCase()) ||
      (b.waitlist || []).some((u) => u.toUpperCase() === activeUsn.toUpperCase())
    );
  }

  const activePill = document.querySelector('#catalog-filters .pill.active');
  if (activePill) {
    const cat = activePill.dataset.category;
    if (cat && cat !== 'All') {
      filteredBooks = filteredBooks.filter((b) => b.category === cat);
    }
  }

  const sortMode = $('#catalog-sort')?.value || 'default';
  if (sortMode === 'available-first') {
    filteredBooks.sort((a, b) => (a.status === 'Available' ? -1 : 1) - (b.status === 'Available' ? -1 : 1));
  } else if (sortMode === 'title-asc') {
    filteredBooks.sort((a, b) => a.title.localeCompare(b.title));
  } else if (sortMode === 'id-asc') {
    filteredBooks.sort((a, b) => a.id.localeCompare(b.id));
  }

  if (countBadge) {
    countBadge.textContent = `${filteredBooks.length} of ${appData.books.length} Books`;
  }

  if (filteredBooks.length === 0) {
    const emptySub = appData.books.length === 0
      ? (isLibrarianSession()
          ? 'Your library inventory is empty. Add books from the Librarian Desk Terminal.'
          : 'No books have been added to the library yet.')
      : 'Try clearing your search query or switching filters.';
    container.innerHTML = `
      <div class="empty-state-box" style="grid-column: 1 / -1;">
        <span class="empty-state-icon">📚</span>
        <div class="empty-state-title">No Books Found</div>
        <div class="empty-state-subtitle">${emptySub}</div>
      </div>
    `;
    return;
  }

  filteredBooks.forEach((book) => {
    const typeClass = book.type === 'Non-Academic' ? 'non-academic' : 'academic';
    let statusClass = 'available';
    if (book.status === 'Borrowed') statusClass = 'checked-out';
    else if (book.status === 'Waitlisted') statusClass = 'waitlisted';

    const wlList = book.waitlist || [];
    const wlPos = wlList.findIndex((u) => u.toUpperCase() === activeUsn.toUpperCase());
    const isHolder = book.holder && book.holder.toUpperCase() === activeUsn.toUpperCase();
    const isReservedForMe = book.status === 'Waitlisted' && book.reserved_for && book.reserved_for.toUpperCase() === activeUsn.toUpperCase();
    const eid = escapeHtml(book.id);

    let actionHTML = '';
    if (isLibrarianSession()) {
      actionHTML = book.status === 'Available' || isReservedForMe
        ? `<button class="btn btn-sm btn-primary" data-action="admin-issue" data-book-id="${eid}">Issue</button>`
        : `<button class="btn btn-sm btn-secondary" data-action="return" data-book-id="${eid}">Return</button>`;
    } else if (book.status === 'Available' || isReservedForMe) {
      actionHTML = `<button class="btn btn-sm btn-primary" data-action="borrow" data-book-id="${eid}">${isReservedForMe ? 'Claim Hold' : 'Borrow'}</button>`;
    } else if (isHolder) {
      actionHTML = `<button class="btn btn-sm btn-secondary" data-action="return" data-book-id="${eid}">Return</button>`;
    } else if (wlPos >= 0) {
      actionHTML = `<button class="btn btn-sm btn-secondary" data-action="leave-waitlist" data-book-id="${eid}" title="Click to leave waitlist">WL #${wlPos + 1} ✕</button>`;
    } else {
      actionHTML = `<button class="btn btn-sm btn-secondary" data-action="waitlist" data-book-id="${eid}">Waitlist</button>`;
    }

    const coverSrc = isSafeCoverUrl(book.cover) ? book.cover : defaultCover(book);

    let timerLine = '';
    if (book.status === 'Borrowed' && book.due_at) {
      timerLine = `<div class="book-card-timer">${formatDueTimer(book.due_at)}</div>`;
    } else if (book.status === 'Waitlisted' && book.hold_expires_at) {
      timerLine = `<div class="book-card-timer">${formatDueTimer(book.hold_expires_at, 'Hold: ')}</div>`;
    }

    const card = document.createElement('div');
    card.className = 'book-card';
    card.innerHTML = `
      <div class="book-cover-wrap" data-action="book-detail" data-book-id="${eid}" role="button" tabindex="0" title="View book details &amp; barcode">
        <img class="book-card-cover" src="${coverSrc}" alt="Cover of ${escapeHtml(book.title)}" loading="lazy" />
      </div>
      <div class="book-card-body">
        <div class="book-card-tags">
          <span class="book-card-type ${typeClass}">${escapeHtml(book.category)}</span>
          <span class="book-id-chip">${eid}</span>
        </div>
        <h3 class="book-card-title" data-action="book-detail" data-book-id="${eid}">${escapeHtml(book.title)}</h3>
        <p class="book-card-author">${escapeHtml(book.author)}</p>
        <span class="book-card-shelf">📍 ${escapeHtml(book.shelf_location || 'General Stacks')}</span>
        ${timerLine}
      </div>
      <div class="book-card-footer">
        <span class="status-badge ${statusClass}">${escapeHtml(book.status)}</span>
        <div class="book-card-actions">
          <button class="btn btn-sm btn-icon-only" data-action="book-qr" data-book-id="${eid}" title="Generate Verification QR" aria-label="Generate QR for ${escapeHtml(book.title)}">QR</button>
          ${actionHTML}
        </div>
      </div>
    `;
    container.appendChild(card);
  });
}

/* ================================================================
   HOLDS TABLE & ACTIVE CIRCULATION TIMERS
   ================================================================ */
function initHoldsFilters() {
  const bar = $('#holds-filter-bar');
  if (!bar) return;
  bar.querySelectorAll('.pill').forEach((pill) => {
    pill.addEventListener('click', () => {
      bar.querySelectorAll('.pill').forEach((p) => p.classList.remove('active'));
      pill.classList.add('active');
      activeHoldsFilter = pill.dataset.holdsFilter || 'all';
      renderHoldsTable();
    });
  });
}

function renderHoldsDropdown() {
  const select = $('#hold-book-select');
  if (!select || !appData) return;

  const prev = select.value;
  select.innerHTML = '<option value="" disabled selected>-- Choose a book --</option>';

  appData.books.forEach((book) => {
    const opt = document.createElement('option');
    opt.value = book.id;
    opt.textContent = `${book.id} — ${book.title} (${book.status})`;
    select.appendChild(opt);
  });

  if (prev && appData.books.some((b) => b.id === prev)) {
    select.value = prev;
  }
}

function renderBookIdSuggestions() {
  const list = $('#book-id-suggestions');
  if (!list || !appData) return;
  list.innerHTML = appData.books
    .map((b) => `<option value="${escapeHtml(b.id)}">${escapeHtml(b.title)} (${escapeHtml(b.status)})</option>`)
    .join('');
}

function renderHoldsTable() {
  const tbody = $('#holds-table-body');
  if (!tbody || !appData) return;
  tbody.innerHTML = '';

  const activeUsn = getActiveActorUsn();
  let books = [...(appData.books || [])];

  if (activeHoldsFilter === 'mine') {
    books = books.filter((b) =>
      (b.holder && b.holder.toUpperCase() === activeUsn.toUpperCase()) ||
      (b.reserved_for && b.reserved_for.toUpperCase() === activeUsn.toUpperCase()) ||
      (b.waitlist || []).some((u) => u.toUpperCase() === activeUsn.toUpperCase())
    );
  } else if (activeHoldsFilter === 'borrowed') {
    books = books.filter((b) => b.status === 'Borrowed');
  } else if (activeHoldsFilter === 'overdue') {
    books = books.filter((b) => b.status === 'Borrowed' && b.due_at && new Date(b.due_at) < new Date());
  } else if (activeHoldsFilter === 'waitlisted') {
    books = books.filter((b) => b.status === 'Waitlisted' || (b.waitlist && b.waitlist.length > 0));
  }

  if (books.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="7">
          <div class="empty-state-box">
            <span class="empty-state-icon">📭</span>
            <div class="empty-state-title">No Matching Circulation Records</div>
            <div class="empty-state-subtitle">No holds, loans, or waitlist queues match this filter.</div>
          </div>
        </td>
      </tr>
    `;
    return;
  }

  books.forEach((book) => {
    const wlList = book.waitlist || [];
    const wlPos = wlList.findIndex((u) => u.toUpperCase() === activeUsn.toUpperCase());
    const isHolder = book.holder && book.holder.toUpperCase() === activeUsn.toUpperCase();
    const isReservedForMe = book.status === 'Waitlisted' && book.reserved_for && book.reserved_for.toUpperCase() === activeUsn.toUpperCase();
    const eid = escapeHtml(book.id);

    let statusCls = 'available';
    if (book.status === 'Borrowed') statusCls = 'checked-out';
    else if (book.status === 'Waitlisted') statusCls = 'waitlisted';

    let wlText = '—';
    if (wlPos >= 0) wlText = `#${wlPos + 1} of ${wlList.length}`;
    else if (wlList.length > 0) wlText = `${wlList.length} in queue`;

    let actionHTML = '';
    if (isHolder || (isLibrarianSession() && book.status === 'Borrowed')) {
      actionHTML = `<button class="btn btn-sm btn-secondary" data-action="return" data-book-id="${eid}">Return</button>`;
    } else if (book.status === 'Available' || isReservedForMe) {
      actionHTML = isLibrarianSession()
        ? `<button class="btn btn-sm btn-primary" data-action="admin-issue" data-book-id="${eid}">Issue</button>`
        : `<button class="btn btn-sm btn-primary" data-action="borrow" data-book-id="${eid}">${isReservedForMe ? 'Claim Hold' : 'Borrow'}</button>`;
    } else if (wlPos >= 0) {
      actionHTML = `<button class="btn btn-sm btn-secondary" data-action="leave-waitlist" data-book-id="${eid}">Leave WL</button>`;
    } else {
      actionHTML = `<button class="btn btn-sm btn-secondary" data-action="waitlist" data-book-id="${eid}">Waitlist</button>`;
    }

    let timerBadgeHTML = '—';
    if (book.status === 'Borrowed') timerBadgeHTML = formatDueTimer(book.due_at);
    else if (book.status === 'Waitlisted' && book.hold_expires_at) {
      timerBadgeHTML = formatDueTimer(book.hold_expires_at, 'Hold: ');
    }

    const holderDisplay = book.holder || (book.reserved_for ? `Hold: ${book.reserved_for}` : '—');

    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><strong>${eid}</strong></td>
      <td>${escapeHtml(book.title)}</td>
      <td><span class="status-badge ${statusCls}">${escapeHtml(book.status)}</span></td>
      <td>${escapeHtml(holderDisplay)}</td>
      <td>${timerBadgeHTML}</td>
      <td>${escapeHtml(wlText)}</td>
      <td>
        <div style="display:flex; gap:6px; flex-wrap:wrap; justify-content:flex-end;">
          ${actionHTML}
          <button class="btn btn-sm btn-secondary" data-action="book-qr" data-book-id="${eid}">QR</button>
        </div>
      </td>
    `;
    tbody.appendChild(tr);
  });
  applyTableLabels();
}

/* ================================================================
   REAL QR CODE GENERATOR & MODAL
   ================================================================ */
function generateQRForBook(bookId) {
  const book = appData && appData.books.find((b) => b.id === bookId);
  if (!book) {
    showScanStatus('error', 'Selected book not found.');
    return;
  }

  const activeUsn = getActiveActorUsn();
  const isHolder = book.holder && book.holder.toUpperCase() === activeUsn.toUpperCase();
  const actionType = isHolder ? 'RETURN' : 'ISSUE';

  const payload = JSON.stringify({
    action: 'MUTUAL_VERIFY_HOLD',
    mode: actionType,
    book_id: book.id,
    usn: activeUsn,
    ts: Date.now()
  });

  showQRModal(payload, book, actionType, activeUsn);
  showScanStatus('success', `Verification QR generated for "${book.title}".`);
}

function initScanButton() {
  const btn = $('#btn-scan-qr');
  if (!btn) return;

  btn.addEventListener('click', () => {
    const select = $('#hold-book-select');
    const bookId = select ? select.value : '';
    if (!bookId) {
      showScanStatus('error', 'Select a book from dropdown first.');
      return;
    }
    generateQRForBook(bookId);
  });
}

function showQRModal(payload, book, actionType, usn) {
  const modal = $('#qr-modal');
  const target = $('#qr-code-target');
  const label = $('#qr-data-label');
  const info = $('#qr-modal-info');
  const meta = $('#qr-summary-meta');
  if (!modal || !target) return;

  currentQrRawPayload = payload;
  currentQrBookId = book.id;

  target.innerHTML = '';
  const canvas = document.createElement('canvas');
  canvas.id = 'qr-rendered-canvas';
  canvas.className = 'qr-canvas';

  if (window.LibriQR) {
    window.LibriQR.renderCanvas(canvas, payload, { size: 220, quiet: 4, fg: '#111a2e', bg: '#ffffff' });
  }
  currentQrCanvas = canvas;
  target.appendChild(canvas);

  if (meta) {
    meta.innerHTML = `
      <span><strong>Book:</strong> ${escapeHtml(book.id)} — ${escapeHtml(book.title)}</span>
      <span><strong>Student:</strong> ${escapeHtml(usn)}</span>
      <span><strong>Intent:</strong> ${escapeHtml(actionType === 'RETURN' ? 'Book Return Handshake' : 'Borrow / Hold Handshake')}</span>
    `;
  }

  if (label) label.textContent = payload;
  if (info) info.textContent = `Present this live QR code at the librarian desk for instant ${actionType.toLowerCase()} verification.`;

  modal.classList.remove('hidden');
}

/* ================================================================
   REAL CAMERA SCANNER & BARCODE/QR PARSER
   ================================================================ */
function parseScannedToken(rawText) {
  const trimmed = String(rawText || '').trim();
  if (!trimmed) return { type: 'empty' };

  if (trimmed.startsWith('{')) {
    try {
      const obj = JSON.parse(trimmed);
      if (obj.action === 'MUTUAL_VERIFY_HOLD' && obj.book_id) {
        return { type: 'hold-qr', data: obj };
      }
      if (obj.action === 'LIBRIPULSE_CARD' && obj.usn) {
        return { type: 'student-card', data: obj };
      }
    } catch (e) {}
  }

  const urlMatch = trimmed.match(/[?&]book=([A-Za-z0-9_-]+)/i);
  if (urlMatch) {
    return { type: 'book-id', bookId: urlMatch[1].toUpperCase() };
  }

  if (appData && appData.students && appData.students.some((s) => s.usn.toUpperCase() === trimmed.toUpperCase())) {
    return { type: 'student-usn', usn: trimmed.toUpperCase() };
  }

  return { type: 'book-id', bookId: trimmed.toUpperCase() };
}

function initCameraScanTriggers() {
  const btnCam = $('#btn-dummy-camera');
  const btnUploadDirect = $('#btn-upload-qr-direct');
  const fileInputDirect = $('#direct-qr-upload-input');
  const statusText = $('#camera-scan-status-text');

  if (btnCam) {
    btnCam.addEventListener('click', () => {
      if (!window.LibriScanner) return;
      if (statusText) statusText.textContent = 'Camera active — scanning…';

      window.LibriScanner.open({
        mode: 'lookup',
        onScan: (rawValue, format) => {
          const parsed = parseScannedToken(rawValue);
          const manualInput = $('#manual-barcode-input');
          let lookupId = rawValue;

          if (parsed.type === 'hold-qr') lookupId = parsed.data.book_id;
          else if (parsed.type === 'book-id') lookupId = parsed.bookId;

          if (manualInput) manualInput.value = lookupId;
          if (statusText) statusText.textContent = `✅ Decoded (${format || 'code'}): ${lookupId}`;
          showBarcodeToast(`Decoded: ${lookupId}`);
          performBarcodeLookup(lookupId);
        }
      });
    });
  }

  if (btnUploadDirect && fileInputDirect) {
    btnUploadDirect.addEventListener('click', () => fileInputDirect.click());
    fileInputDirect.addEventListener('change', async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      fileInputDirect.value = '';
      const decoded = await decodeImageFileQuick(file);
      if (decoded) {
        const parsed = parseScannedToken(decoded);
        const lookupId = parsed.type === 'hold-qr' ? parsed.data.book_id : (parsed.bookId || decoded);
        const manualInput = $('#manual-barcode-input');
        if (manualInput) manualInput.value = lookupId;
        if (statusText) statusText.textContent = `✅ Decoded from image: ${lookupId}`;
        showBarcodeToast(`Decoded from image: ${lookupId}`);
        performBarcodeLookup(lookupId);
      } else {
        showToast('error', 'No readable QR code or barcode detected in that image.');
      }
    });
  }
}

async function decodeImageFileQuick(file) {
  return new Promise((resolve) => {
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = async () => {
      try {
        if ('BarcodeDetector' in window) {
          const det = new window.BarcodeDetector();
          const hits = await det.detect(img);
          if (hits && hits.length > 0) {
            URL.revokeObjectURL(url);
            resolve(hits[0].rawValue);
            return;
          }
        }
        if (typeof window.jsQR !== 'function') {
          await new Promise((r) => {
            const s = document.createElement('script');
            s.src = 'https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.min.js';
            s.onload = r;
            s.onerror = r;
            document.head.appendChild(s);
          });
        }
        if (typeof window.jsQR === 'function') {
          const c = document.createElement('canvas');
          c.width = img.naturalWidth;
          c.height = img.naturalHeight;
          const ctx = c.getContext('2d');
          ctx.drawImage(img, 0, 0);
          const data = ctx.getImageData(0, 0, c.width, c.height);
          const code = window.jsQR(data.data, c.width, c.height);
          URL.revokeObjectURL(url);
          resolve(code ? code.data : null);
          return;
        }
      } catch (e) {}
      URL.revokeObjectURL(url);
      resolve(null);
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      resolve(null);
    };
    img.src = url;
  });
}

/* ================================================================
   MANUAL BARCODE LOOKUP & HOLD
   ================================================================ */
function initBarcodeLookup() {
  const btn = $('#btn-lookup-hold');
  const input = $('#manual-barcode-input');
  if (input) {
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        performBarcodeLookup();
      }
    });
  }
  if (btn) {
    btn.addEventListener('click', () => performBarcodeLookup());
  }
}

function performBarcodeLookup(overrideSerial) {
  const input = $('#manual-barcode-input');
  const raw = (overrideSerial !== undefined ? overrideSerial : (input ? input.value : '')).trim();
  if (!raw) {
    showScanStatus('error', 'Please enter a Book Serial Number / Barcode or QR Token.');
    return;
  }

  const parsed = parseScannedToken(raw);
  const serial = parsed.type === 'hold-qr' ? parsed.data.book_id.toUpperCase() : (parsed.bookId || raw.toUpperCase());

  if (!appData || !appData.books) {
    showScanStatus('error', 'Library data not loaded yet.');
    return;
  }

  const book = appData.books.find(
    (b) => b.id.toUpperCase() === serial || b.id.toUpperCase().replace(/-/g, '') === serial.replace(/-/g, '')
  );

  if (!book) {
    lastLookupBookId = null;
    const resultCard = $('#barcode-lookup-result');
    if (resultCard) {
      resultCard.classList.remove('hidden');
      resultCard.innerHTML = `
        <div class="lookup-title" style="color:var(--danger-dark);">❌ Book Not Found</div>
        <div class="lookup-detail">No book matches serial "<strong>${escapeHtml(serial)}</strong>" in the library database.</div>
        <div class="lookup-detail">Available IDs: ${appData.books.map((b) => escapeHtml(b.id)).join(', ') || 'None yet'}</div>
      `;
    }
    return;
  }

  lastLookupBookId = book.id;
  renderLookupResult(book.id);
}

function renderLookupResult(bookId) {
  const resultCard = $('#barcode-lookup-result');
  if (!resultCard || !appData) return;
  const book = appData.books.find((b) => b.id === bookId);
  if (!book) {
    resultCard.classList.add('hidden');
    return;
  }

  const activeUsn = getActiveActorUsn();
  const isHolder = book.holder && book.holder.toUpperCase() === activeUsn.toUpperCase();
  const isReservedForMe = book.status === 'Waitlisted' && book.reserved_for && book.reserved_for.toUpperCase() === activeUsn.toUpperCase();
  const wlPos = (book.waitlist || []).findIndex((u) => u.toUpperCase() === activeUsn.toUpperCase());
  const eid = escapeHtml(book.id);

  let statusColor = 'var(--green-ink)';
  let statusBg = 'var(--green-soft)';
  if (book.status === 'Borrowed') {
    statusColor = 'var(--orange-ink)';
    statusBg = 'var(--orange-soft)';
  } else if (book.status === 'Waitlisted') {
    statusColor = 'var(--blue-ink)';
    statusBg = 'var(--blue-soft)';
  }

  let actionsHTML = '';
  if (isLibrarianSession()) {
    actionsHTML = book.status === 'Borrowed'
      ? `<button class="btn btn-sm btn-secondary" data-action="return" data-book-id="${eid}">↩️ Process Return</button>`
      : `<button class="btn btn-sm btn-primary" data-action="admin-issue" data-book-id="${eid}">📚 Issue to Student</button>`;
  } else if (book.status === 'Available' || isReservedForMe) {
    actionsHTML = `<button class="btn btn-sm btn-primary" data-action="borrow" data-book-id="${eid}">📚 ${isReservedForMe ? 'Claim Hold & Borrow' : 'Checkout / Borrow'}</button>`;
  } else if (isHolder) {
    actionsHTML = `<button class="btn btn-sm btn-secondary" data-action="return" data-book-id="${eid}">↩️ Return Book</button>`;
  } else if (wlPos >= 0) {
    actionsHTML = `<button class="btn btn-sm btn-secondary" data-action="leave-waitlist" data-book-id="${eid}">Leave Waitlist (#${wlPos + 1})</button>`;
  } else {
    actionsHTML = `<button class="btn btn-sm btn-secondary" data-action="waitlist" data-book-id="${eid}">📋 Join Waitlist</button>`;
  }

  const timerHTML = book.status === 'Borrowed'
    ? formatDueTimer(book.due_at)
    : (book.status === 'Waitlisted' && book.hold_expires_at ? formatDueTimer(book.hold_expires_at, 'Hold: ') : '');

  resultCard.classList.remove('hidden');
  resultCard.innerHTML = `
    <div class="lookup-title">📖 ${escapeHtml(book.title)}</div>
    <div class="lookup-detail"><strong>ID:</strong> ${eid} &nbsp;|&nbsp; <strong>Author:</strong> ${escapeHtml(book.author)}</div>
    <div class="lookup-detail"><strong>Type:</strong> ${escapeHtml(book.type || 'Academic')} &nbsp;|&nbsp; <strong>Category:</strong> ${escapeHtml(book.category)} &nbsp;|&nbsp; <strong>Shelf:</strong> 📍 ${escapeHtml(book.shelf_location || 'General Stacks')}</div>
    <div class="lookup-detail">
      <strong>Status:</strong>
      <span style="background:${statusBg};color:${statusColor};padding:2px 9px;border-radius:999px;border:1px solid currentColor;
        font-weight:700;font-size:0.7rem;letter-spacing:0.6px;text-transform:uppercase;">${escapeHtml(book.status)}</span>
      ${book.holder ? `&nbsp; <strong>Held by:</strong> ${escapeHtml(book.holder)}` : ''}
      ${book.reserved_for ? `&nbsp; <strong>Reserved for:</strong> ${escapeHtml(book.reserved_for)}` : ''}
    </div>
    ${timerHTML ? `<div class="lookup-detail">${timerHTML}</div>` : ''}
    ${(book.waitlist || []).length > 0 ? `<div class="lookup-detail"><strong>Waitlist:</strong> ${book.waitlist.length} in queue (${book.waitlist.map(escapeHtml).join(', ')})</div>` : ''}
    <div class="lookup-actions">
      ${actionsHTML}
      <button class="btn btn-sm btn-secondary" data-action="book-qr" data-book-id="${eid}">📱 Generate Hold QR</button>
      <button class="btn btn-sm btn-secondary" data-action="book-detail" data-book-id="${eid}">ℹ️ Details</button>
    </div>
  `;
}

/* ================================================================
   MUTUAL QR DESK VERIFICATION (LIBRARIAN)
   ================================================================ */
function initDeskVerification() {
  const scanBtn = $('#btn-librarian-scan-qr');
  const verifyBtn = $('#btn-desk-verify-payload');
  const input = $('#desk-qr-payload-input');

  if (scanBtn) {
    scanBtn.addEventListener('click', () => {
      if (!window.LibriScanner) return;
      window.LibriScanner.open({
        mode: 'librarian-verify',
        onScan: (raw) => {
          if (input) input.value = raw;
          verifyDeskQRToken(raw);
        }
      });
    });
  }

  if (verifyBtn && input) {
    verifyBtn.addEventListener('click', () => verifyDeskQRToken(input.value));
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        verifyDeskQRToken(input.value);
      }
    });
  }
}

function verifyDeskQRToken(raw) {
  const resultEl = $('#desk-verify-result');
  if (!resultEl || !appData) return;

  const parsed = parseScannedToken(raw);
  if (parsed.type === 'empty') {
    showToast('error', 'Scan a Student QR or paste a verification token first.');
    return;
  }

  if (parsed.type === 'student-card' || parsed.type === 'student-usn') {
    const usn = parsed.type === 'student-card' ? parsed.data.usn : parsed.usn;
    const st = appData.students.find((s) => s.usn.toUpperCase() === usn.toUpperCase());
    if (!st) {
      resultEl.classList.remove('hidden');
      resultEl.innerHTML = `<div class="lookup-title" style="color:var(--danger-dark);">❌ Unknown Student USN: ${escapeHtml(usn)}</div>`;
      return;
    }
    const activeBorrows = getStudentActiveBorrows(appData, st.usn);
    const maxQuota = getMaxQuotaForScore(st.score);
    resultEl.classList.remove('hidden');
    resultEl.innerHTML = `
      <div class="lookup-title">🪪 Verified Student Card — ${escapeHtml(st.name)}</div>
      <div class="lookup-detail"><strong>USN:</strong> ${escapeHtml(st.usn)} &nbsp;|&nbsp; <strong>Card:</strong> ${escapeHtml(st.serial_no)} &nbsp;|&nbsp; <strong>Score:</strong> ${st.score}/100 &nbsp;|&nbsp; <strong>Quota:</strong> ${activeBorrows.length}/${maxQuota}</div>
      <div class="lookup-actions">
        <button class="btn btn-sm btn-primary" data-action="student-profile" data-usn="${escapeHtml(st.usn)}">🔍 Open Student Profile</button>
      </div>
    `;
    showToast('success', `Verified student card: ${st.name}`);
    return;
  }

  const bookId = parsed.type === 'hold-qr' ? parsed.data.book_id : parsed.bookId;
  const studentUsn = parsed.type === 'hold-qr' ? parsed.data.usn : null;
  const book = appData.books.find((b) => b.id.toUpperCase() === (bookId || '').toUpperCase());

  if (!book) {
    resultEl.classList.remove('hidden');
    resultEl.innerHTML = `<div class="lookup-title" style="color:var(--danger-dark);">❌ Unrecognized Book ID in QR (${escapeHtml(bookId)})</div>`;
    return;
  }

  const student = studentUsn
    ? appData.students.find((s) => s.usn.toUpperCase() === studentUsn.toUpperCase())
    : null;

  const isHolder = book.status === 'Borrowed' && (!studentUsn || (book.holder || '').toUpperCase() === studentUsn.toUpperCase());
  const activeCount = student ? getStudentActiveBorrows(appData, student.usn).length : 0;
  const maxQuota = student ? getMaxQuotaForScore(student.score) : 0;
  const eid = escapeHtml(book.id);

  let actionBtn = '';
  if (isHolder) {
    actionBtn = `<button class="btn btn-sm btn-primary" data-action="desk-return" data-book-id="${eid}">✓ Confirm Book Return</button>`;
  } else if ((book.status === 'Available' || (book.status === 'Waitlisted' && student && book.reserved_for === student.usn)) && student) {
    actionBtn = `<button class="btn btn-sm btn-primary" data-action="desk-issue" data-book-id="${eid}" data-usn="${escapeHtml(student.usn)}">✓ Approve &amp; Issue Book</button>`;
  } else if (book.status === 'Available') {
    actionBtn = `<button class="btn btn-sm btn-primary" data-action="admin-issue" data-book-id="${eid}">Select Student &amp; Issue</button>`;
  } else {
    actionBtn = `<span class="status-badge checked-out">Currently held by ${escapeHtml(book.holder || 'another user')}</span>`;
  }

  resultEl.classList.remove('hidden');
  resultEl.innerHTML = `
    <div class="lookup-title">✅ Mutual QR Token Verified</div>
    <div class="lookup-detail"><strong>Book:</strong> ${eid} — ${escapeHtml(book.title)} &nbsp;|&nbsp; <strong>Status:</strong> ${escapeHtml(book.status)}</div>
    ${student ? `<div class="lookup-detail"><strong>Student:</strong> ${escapeHtml(student.name)} (${escapeHtml(student.usn)}) &nbsp;|&nbsp; <strong>Score:</strong> ${student.score}/100 &nbsp;|&nbsp; <strong>Quota:</strong> ${activeCount}/${maxQuota}</div>` : ''}
    ${book.status === 'Borrowed' ? `<div class="lookup-detail">${formatDueTimer(book.due_at)}</div>` : ''}
    <div class="lookup-actions">
      ${actionBtn}
      ${student ? `<button class="btn btn-sm btn-secondary" data-action="student-profile" data-usn="${escapeHtml(student.usn)}">Inspect Student</button>` : ''}
    </div>
  `;
  showToast('success', `QR verified for ${book.id}`);
}

async function deskExecuteIssue(bookId, usn) {
  const res = await API().issueBook(bookId, usn);
  showScanStatus(res.ok ? 'success' : 'error', res.ok ? res.message : res.error);
  await fetchAndRender();
  if (res.ok) $('#desk-verify-result')?.classList.add('hidden');
}

async function deskExecuteReturn(bookId) {
  const res = await API().returnBook(bookId);
  showScanStatus(res.ok ? 'success' : 'error', res.ok ? res.message : res.error);
  await fetchAndRender();
  if (res.ok) $('#desk-verify-result')?.classList.add('hidden');
}

/* ================================================================
   COMMUNITY EVENTS (INTERACTIVE RSVP + CREATION)
   ================================================================ */
function renderEvents() {
  const container = $('#events-container');
  if (!container || !appData) return;
  container.innerHTML = '';

  const activeUsn = getActiveActorUsn();
  const isLib = isLibrarianSession();

  if (!appData.events || appData.events.length === 0) {
    container.innerHTML = `
      <div class="empty-state-box" style="grid-column: 1 / -1;">
        <span class="empty-state-icon">🗓️</span>
        <div class="empty-state-title">No Upcoming Campus Events</div>
        <div class="empty-state-subtitle">Check back soon for new reading circles and workshops.</div>
      </div>
    `;
    return;
  }

  appData.events.forEach((evt) => {
    const participants = evt.participants || [];
    const joined = participants.some((p) => p.toUpperCase() === activeUsn.toUpperCase());
    const cap = evt.capacity || 30;
    const isFull = participants.length >= cap;
    const eEvtId = escapeHtml(evt.id);

    let actionHTML = '';
    if (isLib) {
      actionHTML = `<button class="btn btn-sm btn-danger" data-action="event-delete" data-event-id="${eEvtId}">🗑️ Delete</button>`;
    } else if (joined) {
      actionHTML = `<button class="btn btn-sm btn-secondary rsvp-joined" data-action="event-rsvp" data-event-id="${eEvtId}">✓ Registered (Leave)</button>`;
    } else if (isFull) {
      actionHTML = `<span class="status-badge checked-out">Full (${participants.length}/${cap})</span>`;
    } else {
      actionHTML = `<button class="btn btn-sm btn-primary" data-action="event-rsvp" data-event-id="${eEvtId}">🎟️ RSVP / Join</button>`;
    }

    const card = document.createElement('div');
    card.className = 'event-card';
    card.innerHTML = `
      <div class="event-card-top">
        <span class="event-card-tag">${escapeHtml(evt.tag || 'Campus Reading Event')}</span>
        <span class="event-seats-pill">${participants.length} / ${cap} Joined</span>
      </div>
      <h3 class="event-card-title">${escapeHtml(evt.title)}</h3>
      <p class="event-card-desc">${escapeHtml(evt.description)}</p>
      <div class="event-card-meta">
        <span class="event-meta-item"><strong>Date:</strong> ${escapeHtml(evt.date)}</span>
        <span class="event-meta-item"><strong>Time:</strong> ${escapeHtml(evt.time || 'TBA')}</span>
        <span class="event-meta-item"><strong>Venue:</strong> ${escapeHtml(evt.venue || 'Library Lobby')}</span>
      </div>
      <div class="event-card-footer">
        <div class="event-attendees-preview">
          ${participants.length > 0
            ? participants.slice(0, 3).map((p) => `<span class="attendee-chip">${escapeHtml(p)}</span>`).join('') +
              (participants.length > 3 ? `<span class="attendee-chip">+${participants.length - 3}</span>` : '')
            : '<span class="event-empty-rsvp">Be the first to RSVP</span>'}
        </div>
        ${actionHTML}
      </div>
    `;
    container.appendChild(card);
  });
}

async function handleToggleEventRsvp(eventId) {
  const res = await API().toggleEventRsvp(eventId);
  showToast(res.ok ? 'success' : 'error', res.ok ? res.message : res.error);
  await fetchAndRender();
}

function handleDeleteEvent(eventId) {
  const evt = appData.events.find((e) => e.id === eventId);
  openConfirmModal({
    title: 'Delete Campus Event',
    message: `Remove "${evt ? evt.title : eventId}" from the events schedule?`,
    confirmText: 'Delete Event',
    onConfirm: async () => {
      const res = await API().deleteEvent(eventId);
      showToast(res.ok ? 'success' : 'error', res.ok ? res.message : res.error);
      await fetchAndRender();
    }
  });
}

function initEventCreation() {
  const openBtn = $('#btn-open-create-event');
  const form = $('#form-create-event');
  if (openBtn) {
    openBtn.addEventListener('click', () => {
      const dateInp = $('#evt-date');
      if (dateInp && !dateInp.value) {
        dateInp.value = new Date(Date.now() + 7 * 86400 * 1000).toISOString().slice(0, 10);
      }
      $('#modal-create-event').classList.remove('hidden');
    });
  }
  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const res = await API().createEvent({
        title: $('#evt-title').value,
        tag: $('#evt-tag').value,
        date: $('#evt-date').value,
        time: $('#evt-time').value,
        venue: $('#evt-venue').value,
        capacity: $('#evt-capacity').value,
        description: $('#evt-desc').value
      });
      if (res.ok) {
        showToast('success', res.message);
        form.reset();
        $('#modal-create-event').classList.add('hidden');
        await fetchAndRender();
      } else {
        showToast('error', res.error || 'Could not create event.');
      }
    });
  }
}

/* ================================================================
   LIBRARIAN TERMINAL & INVENTORY CRUD
   ================================================================ */
function populatePolicySettingsForm() {
  if (!appData || !appData.settings) return;
  const days = Number.isFinite(Number(appData.settings.default_loan_days)) ? appData.settings.default_loan_days : 14;
  const hours = Number.isFinite(Number(appData.settings.default_loan_hours)) ? appData.settings.default_loan_hours : 0;
  const grace = Number.isFinite(Number(appData.settings.grace_period_hours)) ? appData.settings.grace_period_hours : 24;

  $('#setting-loan-days').value = days;
  $('#setting-loan-hours').value = hours;
  $('#setting-grace-hours').value = grace;
}

function initAdminTools() {
  const policyForm = $('#form-policy-settings');
  if (policyForm) {
    policyForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const data = await API().updateSettings({
        default_loan_days: $('#setting-loan-days').value,
        default_loan_hours: $('#setting-loan-hours').value,
        grace_period_hours: $('#setting-grace-hours').value
      });
      showScanStatus(data.ok ? 'success' : 'error', data.ok ? data.message : data.error);
      if (data.ok) await fetchAndRender();
    });
  }

  const addBookForm = $('#form-add-book');
  if (addBookForm) {
    addBookForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const data = await API().addBook({
        id: $('#add-book-id').value.trim().toUpperCase(),
        title: $('#add-book-title').value.trim(),
        author: $('#add-book-author').value.trim(),
        type: $('#add-book-type').value,
        subject: $('#add-book-subject').value.trim() || 'General',
        shelf_location: $('#add-book-shelf')?.value.trim() || 'General Stacks'
      });

      if (data.ok) {
        showScanStatus('success', data.message);
        addBookForm.reset();
        await fetchAndRender();
      } else {
        showScanStatus('error', data.error || 'Failed to add book.');
      }
    });
  }

  const editBookForm = $('#form-edit-book');
  if (editBookForm) {
    editBookForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const data = await API().updateBook({
        id: $('#edit-book-id-hidden').value,
        title: $('#edit-book-title').value.trim(),
        author: $('#edit-book-author').value.trim(),
        type: $('#edit-book-type').value,
        subject: $('#edit-book-subject').value.trim(),
        shelf_location: $('#edit-book-shelf')?.value.trim()
      });
      if (data.ok) {
        showScanStatus('success', data.message);
        $('#modal-edit-book').classList.add('hidden');
        await fetchAndRender();
      } else {
        showScanStatus('error', data.error || 'Update failed.');
      }
    });
  }

  const issueForm = $('#form-issue-book');
  if (issueForm) {
    issueForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const bookId = $('#issue-book-id-hidden').value;
      const usn = $('#issue-student-select').value;
      const res = await API().issueBook(bookId, usn);
      if (res.ok) {
        showScanStatus('success', res.message);
        $('#modal-issue-book').classList.add('hidden');
        await fetchAndRender();
      } else {
        showScanStatus('error', res.error || 'Issue failed.');
      }
    });
  }
}

function renderAdminTable() {
  const tbody = $('#admin-table-body');
  if (!tbody || !appData) return;
  tbody.innerHTML = '';

  if (!appData.books || appData.books.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="9">
          <div class="empty-state-box">
            <span class="empty-state-icon">📦</span>
            <div class="empty-state-title">No Books Found in Inventory</div>
            <div class="empty-state-subtitle">Use "+ Add Book to System" above to create and manage catalog items.</div>
          </div>
        </td>
      </tr>
    `;
    return;
  }

  appData.books.forEach((book) => {
    let statusCls = 'available';
    if (book.status === 'Borrowed') statusCls = 'checked-out';
    else if (book.status === 'Waitlisted') statusCls = 'waitlisted';

    const waitlist = book.waitlist || [];
    const wlQueue = waitlist.length > 0 ? waitlist.map(escapeHtml).join(', ') : 'Empty';
    const eid = escapeHtml(book.id);

    let timerOrHolder = '—';
    if (book.status === 'Borrowed') {
      timerOrHolder = `<div><strong>${escapeHtml(book.holder)}</strong></div><div>${formatDueTimer(book.due_at)}</div>`;
    } else if (book.status === 'Waitlisted' && book.reserved_for) {
      timerOrHolder = `<div><strong>Hold: ${escapeHtml(book.reserved_for)}</strong></div><div>${formatDueTimer(book.hold_expires_at, 'Expires: ')}</div>`;
    }

    let actionHTML = '';
    if (book.status === 'Available') {
      actionHTML = `<button class="btn btn-sm btn-primary" data-action="admin-issue" data-book-id="${eid}">Issue</button>`;
    } else if (book.status === 'Waitlisted') {
      actionHTML = `
        <button class="btn btn-sm btn-primary" data-action="admin-issue" data-book-id="${eid}">Issue</button>
        <button class="btn btn-sm btn-secondary" data-action="release-hold" data-book-id="${eid}">Release Hold</button>
      `;
    } else {
      actionHTML = `<button class="btn btn-sm btn-secondary" data-action="return" data-book-id="${eid}">Return</button>`;
    }

    const typeCls = book.type === 'Non-Academic' ? 'non-academic' : 'academic';

    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><strong>${eid}</strong></td>
      <td>${escapeHtml(book.title)}</td>
      <td>${escapeHtml(book.author)}</td>
      <td><span class="book-card-type ${typeCls}">${escapeHtml(book.category)}</span></td>
      <td><span class="shelf-pill">📍 ${escapeHtml(book.shelf_location || 'General Stacks')}</span></td>
      <td><span class="status-badge ${statusCls}">${escapeHtml(book.status)}</span></td>
      <td>${timerOrHolder}</td>
      <td><small>${wlQueue}</small></td>
      <td>
        <div style="display:flex; gap:6px; flex-wrap:wrap;">
          ${actionHTML}
          <button class="btn btn-sm btn-secondary" data-action="lib-book-qr" data-book-id="${eid}" title="Generate &amp; download QR label">QR</button>
          <button class="btn btn-sm btn-secondary" data-action="edit-book" data-book-id="${eid}">Edit</button>
          <button class="btn btn-sm btn-danger btn-remove-book" data-action="delete-book" data-book-id="${eid}" title="Remove book from inventory">🗑️ Remove</button>
        </div>
      </td>
    `;
    tbody.appendChild(tr);
  });
  applyTableLabels();
}

function openEditBookModal(bookId) {
  const book = appData && appData.books.find((b) => b.id === bookId);
  if (!book) return;

  $('#edit-book-id-hidden').value = book.id;
  $('#edit-book-title').value = book.title;
  $('#edit-book-author').value = book.author;
  $('#edit-book-type').value = book.type === 'Non-Academic' ? 'Non-Academic' : 'Academic';
  $('#edit-book-subject').value = book.category || '';
  const shelfInput = $('#edit-book-shelf');
  if (shelfInput) shelfInput.value = book.shelf_location || '';

  $('#modal-edit-book').classList.remove('hidden');
}

function handleAdminIssue(bookId) {
  const book = appData && appData.books.find((b) => b.id === bookId);
  if (!book) return;

  if (!appData.students || appData.students.length === 0) {
    showToast('error', 'No students registered yet.');
    return;
  }

  $('#issue-book-id-hidden').value = book.id;
  const preview = $('#issue-book-preview');
  if (preview) {
    preview.innerHTML = `
      <div class="lookup-title">📖 ${escapeHtml(book.title)}</div>
      <div class="lookup-detail"><strong>Book ID:</strong> ${escapeHtml(book.id)} &nbsp;|&nbsp; <strong>Shelf:</strong> ${escapeHtml(book.shelf_location || 'General Stacks')}</div>
      ${book.reserved_for ? `<div class="lookup-detail"><strong>Priority Hold For:</strong> ${escapeHtml(book.reserved_for)}</div>` : ''}
    `;
  }

  const select = $('#issue-student-select');
  if (select) {
    select.innerHTML = '';
    appData.students.forEach((st) => {
      const borrows = getStudentActiveBorrows(appData, st.usn).length;
      const maxQ = getMaxQuotaForScore(st.score);
      const opt = document.createElement('option');
      opt.value = st.usn;
      opt.textContent = `${st.usn} — ${st.name} (Quota ${borrows}/${maxQ}, Score ${st.score})`;
      if (book.reserved_for && st.usn.toUpperCase() === book.reserved_for.toUpperCase()) {
        opt.selected = true;
      }
      select.appendChild(opt);
    });
  }

  const days = Number.isFinite(Number(appData.settings.default_loan_days)) ? Number(appData.settings.default_loan_days) : 14;
  const hours = Number.isFinite(Number(appData.settings.default_loan_hours)) ? Number(appData.settings.default_loan_hours) : 0;
  const dueDate = new Date(Date.now() + (days * 24 + hours) * 3600 * 1000);
  const dueEl = $('#issue-due-preview');
  if (dueEl) {
    dueEl.value = `${dueDate.toLocaleString()} (${days}d ${hours}h loan)`;
  }

  $('#modal-issue-book').classList.remove('hidden');
}

async function handleReleaseHold(bookId) {
  const res = await API().releaseHold(bookId);
  showToast(res.ok ? 'info' : 'error', res.ok ? res.message : res.error);
  await fetchAndRender();
}

function handleDeleteBook(bookId) {
  const book = appData && appData.books && appData.books.find((b) => b.id === bookId);
  const bookTitle = book ? book.title : bookId;

  let confirmMsg = `Permanently remove "${bookTitle}" (${bookId}) from the library inventory?`;
  if (book && book.status === 'Borrowed') {
    confirmMsg = `ACTIVE LOAN WARNING: "${bookTitle}" (${bookId}) is currently checked out by ${book.holder}. Deleting it will immediately clear the active loan and waitlist. Proceed?`;
  }

  openConfirmModal({
    title: 'Remove Book From Inventory',
    message: confirmMsg,
    confirmText: 'Remove Book',
    onConfirm: async () => {
      const data = await API().deleteBook(bookId);
      if (data.ok) {
        showScanStatus('success', `"${bookTitle}" (${bookId}) was removed from inventory.`);
        await fetchAndRender();
      } else {
        showScanStatus('error', data.error || 'Delete failed.');
      }
    }
  });
}

/* ================================================================
   REGISTERED STUDENTS DIRECTORY, REGISTRATION & PROFILE AUDIT
   ================================================================ */
function initStudentRegistration() {
  const openBtn = $('#btn-open-register-student');
  const form = $('#form-register-student');
  if (openBtn) {
    openBtn.addEventListener('click', () => {
      selfRegisterAfterSubmit = false;
      $('#modal-register-student').classList.remove('hidden');
    });
  }
  if (form) {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const usn = $('#reg-student-usn').value.trim().toUpperCase();
      const name = $('#reg-student-name').value.trim();
      const customEmail = ($('#reg-student-email')?.value || '').trim().toLowerCase();
      const branch = $('#reg-student-branch').value.trim();
      const semester = parseInt($('#reg-student-sem').value, 10) || 5;
      const password = $('#reg-student-pin').value;

      if (password.length < 6) {
        showToast('error', 'Password / PIN must be at least 6 characters.');
        return;
      }

      try {
        if (backendMode === 'sandbox') {
          const res = SandboxAPI.registerStudentSandbox({ usn, name, branch, semester, pin: password });
          if (!res.ok) {
            showToast('error', res.error);
            return;
          }
          form.reset();
          $('#reg-student-branch').value = 'Computer Science & Engineering';
          $('#reg-student-sem').value = '5';
          $('#modal-register-student').classList.add('hidden');
          if (!currentProfile) {
            SandboxAPI.setSandboxSession(res.profile);
            await fetchAndRender();
            switchTab('catalog');
            showToast('success', `Account created & signed in as ${usn}!`);
          } else {
            showToast('success', res.message);
            await fetchAndRender();
          }
          return;
        }

        const sb = requireClient();
        if (currentProfile && isLibrarianSession()) {
          // Staff registering a student via portal-auth Edge Function (preserves staff session)
          const res = await BackendAPI.callPortalAuth({
            action: 'staff_register_student',
            usn,
            name,
            email: customEmail,
            branch,
            semester,
            pin: password
          });
          if (!res.ok) {
            showToast('error', res.error || 'Failed to register student.');
            return;
          }
          showToast('success', res.message || `Registered ${name} (${usn}).`);
          form.reset();
          $('#reg-student-branch').value = 'Computer Science & Engineering';
          $('#reg-student-sem').value = '5';
          $('#modal-register-student').classList.add('hidden');
          await fetchAndRender();
          return;
        }

        // Student self-registration via Supabase Auth signUp
        const email = customEmail || usnToAuthEmail(usn);
        const { data, error } = await sb.auth.signUp({
          email,
          password,
          options: {
            data: { usn, name, branch, semester }
          }
        });

        if (error) {
          showToast('error', error.message);
          return;
        }

        form.reset();
        $('#reg-student-branch').value = 'Computer Science & Engineering';
        $('#reg-student-sem').value = '5';
        $('#modal-register-student').classList.add('hidden');

        if (data.session) {
          await BackendAPI.loadSessionProfile();
          await fetchAndRender();
          subscribeRealtime();
          switchTab('catalog');
          showToast('success', `Account created & signed in as ${usn}!`);
        } else {
          showToast('info', 'Account created! Check your email to confirm (or disable email confirmation in Supabase Auth settings for USN-only signups).');
        }
      } catch (err) {
        showToast('error', err.message || 'Registration failed.');
      }
    });
  }
}

function renderStudentsDirectory() {
  const tbody = $('#students-directory-table-body');
  if (!tbody || !appData || !appData.students) return;
  tbody.innerHTML = '';

  if (appData.students.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="8">
          <div class="empty-state-box">
            <span class="empty-state-icon">🎓</span>
            <div class="empty-state-title">No Registered Students Yet</div>
            <div class="empty-state-subtitle">Students appear here once registered via Supabase Auth.</div>
          </div>
        </td>
      </tr>
    `;
    return;
  }

  appData.students.forEach((st) => {
    const activeBorrows = getStudentActiveBorrows(appData, st.usn);
    const maxQuota = getMaxQuotaForScore(st.score);
    const eUsn = escapeHtml(st.usn);

    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><span class="profile-card-badge">${escapeHtml(st.serial_no || 'LIB-001')}</span></td>
      <td><strong>${eUsn}</strong></td>
      <td>${escapeHtml(st.name)}</td>
      <td>${escapeHtml(st.branch || 'Computer Science')} (Sem ${escapeHtml(st.semester || '5')})</td>
      <td><strong>${st.score}</strong>/100</td>
      <td>${activeBorrows.length} / ${maxQuota} Books</td>
      <td>${activeBorrows.length} Active</td>
      <td>
        <div style="display:flex; gap:6px; flex-wrap:wrap; justify-content:flex-end;">
          <button class="btn btn-sm btn-secondary" data-action="lib-student-qr" data-usn="${eUsn}" title="Generate student QR">QR</button>
          <button class="btn btn-sm btn-primary" data-action="student-profile" data-usn="${eUsn}">
            🔍 Review Profile
          </button>
        </div>
      </td>
    `;
    tbody.appendChild(tr);
  });
  applyTableLabels();
}

function openStudentProfileModal(usn) {
  activeProfileUsn = usn;
  renderProfileModalContent(usn);
  $('#modal-student-profile').classList.remove('hidden');
}

function renderProfileModalContent(usn) {
  if (!appData || !appData.students) return;
  const st = appData.students.find((s) => s.usn.toUpperCase() === usn.toUpperCase());
  if (!st) return;

  const maxQuota = getMaxQuotaForScore(st.score);
  const tier = getTierInfo(st.score);

  $('#profile-serial-no').textContent = st.serial_no || 'LIB-001';
  $('#profile-name').textContent = st.name;
  $('#profile-usn-branch').textContent = `USN: ${st.usn} | ${st.branch || 'Computer Science'} (Semester ${st.semester || 5})`;
  $('#profile-score-val').textContent = `${st.score}/100`;
  $('#profile-quota-val').textContent = `${maxQuota} Books`;
  $('#profile-quota-sub').textContent = `${tier.name} Tier • Auto-calculated from score`;

  const adjustGroup = $('#profile-score-adjust-group');
  if (adjustGroup) adjustGroup.classList.toggle('hidden', !isLibrarianSession());

  const activeBorrowsContainer = $('#profile-active-borrows-container');
  const heldBooks = getStudentActiveBorrows(appData, st.usn);

  if (heldBooks.length === 0) {
    activeBorrowsContainer.innerHTML = `
      <div class="empty-state-box" style="margin: 4px 0; padding: 18px 12px;">
        <span class="empty-state-icon" style="font-size: 1.5rem;">📖</span>
        <div class="empty-state-title" style="font-size: 0.8rem;">No Active Borrows Found</div>
        <div class="empty-state-subtitle" style="font-size: 0.72rem;">Student currently has zero loaned books against their account.</div>
      </div>
    `;
  } else {
    activeBorrowsContainer.innerHTML = heldBooks.map((b) => `
      <div class="profile-active-borrow-row">
        <div><strong>${escapeHtml(b.id)}</strong> — ${escapeHtml(b.title)}</div>
        <div>${formatDueTimer(b.due_at)}</div>
      </div>
    `).join('');
  }

  const historyTbody = $('#profile-history-table-body');
  if (historyTbody) {
    historyTbody.innerHTML = '';
    const historyList = st.history || [];

    if (historyList.length === 0) {
      historyTbody.innerHTML = `
        <tr>
          <td colspan="5">
            <div class="empty-state-box" style="margin: 4px 0; padding: 18px 12px;">
              <span class="empty-state-icon" style="font-size: 1.5rem;">📜</span>
              <div class="empty-state-title" style="font-size: 0.8rem;">No Borrowing History Found</div>
              <div class="empty-state-subtitle" style="font-size: 0.72rem;">No borrowing or return transactions recorded yet for this student.</div>
            </div>
          </td>
        </tr>
      `;
    } else {
      historyList.forEach((item) => {
        const statusClass = item.status === 'Overdue' ? 'status-overdue' : 'status-on-time';
        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td><strong>${escapeHtml(item.book_id)}</strong></td>
          <td>${escapeHtml(item.title)}</td>
          <td><small>${item.borrowed_at ? escapeHtml(item.borrowed_at.replace('T', ' ').substring(0, 16)) : '—'}</small></td>
          <td><small>${item.returned_at ? escapeHtml(item.returned_at.replace('T', ' ').substring(0, 16)) : '—'}</small></td>
          <td><span class="audit-status-badge ${statusClass}">${escapeHtml(item.status)}</span></td>
        `;
        historyTbody.appendChild(tr);
      });
    }
  }
  applyTableLabels();
}

async function handleAdjustScore(delta) {
  if (!activeProfileUsn) return;
  const data = await API().adjustStudentScore(activeProfileUsn, delta);
  if (data.ok) {
    showScanStatus('success', data.message);
    await fetchAndRender();
    renderProfileModalContent(activeProfileUsn);
  } else {
    showScanStatus('error', data.error || 'Failed to adjust score.');
  }
}

/* ================================================================
   BOOK DETAIL MODAL & STUDENT DIGITAL LIBRARY CARD
   ================================================================ */
function openBookDetailModal(bookId) {
  const book = appData && appData.books.find((b) => b.id === bookId);
  if (!book) return;

  const body = $('#book-detail-body');
  const footer = $('#book-detail-footer');
  const titleEl = $('#detail-modal-title');
  if (!body || !footer) return;

  if (titleEl) titleEl.textContent = `${book.id} — Book Details`;
  const activeUsn = getActiveActorUsn();
  const isHolder = book.holder && book.holder.toUpperCase() === activeUsn.toUpperCase();
  const isReservedForMe = book.status === 'Waitlisted' && book.reserved_for && book.reserved_for.toUpperCase() === activeUsn.toUpperCase();
  const wlPos = (book.waitlist || []).findIndex((u) => u.toUpperCase() === activeUsn.toUpperCase());
  const eid = escapeHtml(book.id);

  const coverSrc = isSafeCoverUrl(book.cover) ? book.cover : defaultCover(book);
  const barcodeSvg = window.LibriQR ? window.LibriQR.renderBarcodeSVG(book.id) : '';

  body.innerHTML = `
    <div class="book-detail-hero">
      <img src="${coverSrc}" alt="${escapeHtml(book.title)}" class="book-detail-cover" />
      <div class="book-detail-info">
        <span class="book-card-type ${book.type === 'Non-Academic' ? 'non-academic' : 'academic'}">${escapeHtml(book.type || 'Academic')} &bull; ${escapeHtml(book.category)}</span>
        <h2 class="book-detail-title">${escapeHtml(book.title)}</h2>
        <p class="book-detail-author">by ${escapeHtml(book.author)}</p>
        <div class="book-detail-meta-list">
          <div><strong>Shelf Rack:</strong> 📍 ${escapeHtml(book.shelf_location || 'General Stacks')}</div>
          ${book.isbn ? `<div><strong>ISBN:</strong> ${escapeHtml(book.isbn)}</div>` : ''}
          <div><strong>Status:</strong> ${escapeHtml(book.status)}${book.holder ? ` (${escapeHtml(book.holder)})` : ''}</div>
          ${book.status === 'Borrowed' ? `<div>${formatDueTimer(book.due_at)}</div>` : ''}
          ${book.status === 'Waitlisted' && book.hold_expires_at ? `<div>${formatDueTimer(book.hold_expires_at, 'Hold: ')}</div>` : ''}
          <div><strong>Waitlist Queue:</strong> ${(book.waitlist || []).length > 0 ? book.waitlist.map(escapeHtml).join(', ') : 'None'}</div>
        </div>
      </div>
    </div>
    <div class="barcode-box">${barcodeSvg}</div>
  `;

  let primaryBtn = '';
  if (isLibrarianSession()) {
    primaryBtn = book.status === 'Borrowed'
      ? `<button class="btn btn-secondary btn-sm" data-action="return" data-book-id="${eid}">↩️ Return Book</button>`
      : `<button class="btn btn-primary btn-sm" data-action="admin-issue" data-book-id="${eid}">📚 Issue Book</button>`;
  } else if (book.status === 'Available' || isReservedForMe) {
    primaryBtn = `<button class="btn btn-primary btn-sm" data-action="borrow" data-book-id="${eid}">📚 ${isReservedForMe ? 'Claim Hold' : 'Borrow Book'}</button>`;
  } else if (isHolder) {
    primaryBtn = `<button class="btn btn-secondary btn-sm" data-action="return" data-book-id="${eid}">↩️ Return Book</button>`;
  } else if (wlPos >= 0) {
    primaryBtn = `<button class="btn btn-secondary btn-sm" data-action="leave-waitlist" data-book-id="${eid}">Leave Waitlist (#${wlPos + 1})</button>`;
  } else {
    primaryBtn = `<button class="btn btn-secondary btn-sm" data-action="waitlist" data-book-id="${eid}">📋 Join Waitlist</button>`;
  }

  footer.innerHTML = `
    <button class="btn btn-secondary btn-sm" data-action="book-qr" data-book-id="${eid}">📱 Verification QR</button>
    ${primaryBtn}
    <button class="btn btn-secondary btn-sm" data-action="close-detail-modal">Close</button>
  `;

  $('#modal-book-detail').classList.remove('hidden');
}

function initMyCardTriggers() {
  const pillBtn = $('#btn-open-my-card');
  const metricBtn = $('#btn-metric-my-card');
  const openHandler = () => {
    if (isDeveloperSession()) {
      switchTab('developer');
      return;
    }
    if (isLibrarianSession()) {
      switchTab('librarian');
      return;
    }
    openMyDigitalCardModal();
  };
  if (pillBtn) pillBtn.addEventListener('click', openHandler);
  if (metricBtn) metricBtn.addEventListener('click', openMyDigitalCardModal);
}

function openMyDigitalCardModal() {
  if (!appData || !currentProfile) return;
  const st = (appData.students && appData.students.find((s) => s.id === currentProfile.id)) || {
    ...currentProfile,
    history: []
  };
  const body = $('#my-card-body');
  if (!st || !body) return;

  const tier = getTierInfo(st.score);
  const maxQuota = getMaxQuotaForScore(st.score);
  const activeBorrows = getStudentActiveBorrows(appData, st.usn);
  const cardPayload = JSON.stringify({ action: 'LIBRIPULSE_CARD', usn: st.usn, serial: st.serial_no });
  const qrUrl = window.LibriQR ? window.LibriQR.toDataURL(cardPayload, { size: 150, quiet: 3 }) : '';
  const barcodeSvg = window.LibriQR ? window.LibriQR.renderBarcodeSVG(st.serial_no || 'LIB-001', { height: 36 }) : '';

  const historyRows = (st.history || []).length > 0
    ? st.history.map((h) => `
      <tr>
        <td><strong>${escapeHtml(h.book_id)}</strong></td>
        <td>${escapeHtml(h.title)}</td>
        <td><small>${h.returned_at ? escapeHtml(h.returned_at.replace('T', ' ').substring(0, 16)) : '—'}</small></td>
        <td><span class="audit-status-badge ${h.status === 'Overdue' ? 'status-overdue' : 'status-on-time'}">${escapeHtml(h.status)}</span></td>
      </tr>
    `).join('')
    : `<tr><td colspan="4" style="text-align:center;color:var(--ink-muted);">No returned books recorded yet.</td></tr>`;

  body.innerHTML = `
    <div class="digital-id-card">
      <div class="digital-id-left">
        <div class="digital-id-header">
          <span class="profile-card-badge">${escapeHtml(st.serial_no)}</span>
          <span class="tier-badge">${escapeHtml(tier.name)} Tier</span>
        </div>
        <h2 class="digital-id-name">${escapeHtml(st.name)}</h2>
        <p class="digital-id-meta">${escapeHtml(st.usn)} &bull; ${escapeHtml(st.branch)} (Sem ${escapeHtml(st.semester)})</p>
        <div class="loyalty-progress-wrap">
          <div class="loyalty-progress-top">
            <span>Loyalty Score: <strong>${st.score}/100</strong></span>
            <span>Quota: <strong>${activeBorrows.length} / ${maxQuota} Books</strong></span>
          </div>
          <div class="loyalty-progress-track">
            <div class="loyalty-progress-fill" style="width:${st.score}%;background:${tier.color};"></div>
          </div>
          <small class="stat-box-sub">${tier.nextTarget ? `${tier.nextTarget - st.score} pts to unlock ${maxQuota + 1} book quota` : 'Maximum 5-book Platinum quota unlocked!'}</small>
        </div>
        <div class="barcode-box" style="margin-top:12px;">${barcodeSvg}</div>
      </div>
      <div class="digital-id-qr">
        ${qrUrl ? `<img src="${qrUrl}" alt="Student ID QR" width="144" height="144" />` : ''}
        <small>Desk Scan ID</small>
      </div>
    </div>

    <div class="profile-section-block" style="margin-top:16px;">
      <h4 class="profile-block-title">My Active Loans (${activeBorrows.length})</h4>
      ${activeBorrows.length === 0
        ? '<p class="stat-box-sub">No books currently checked out.</p>'
        : activeBorrows.map((b) => `
          <div class="profile-active-borrow-row">
            <div><strong>${escapeHtml(b.id)}</strong> — ${escapeHtml(b.title)}</div>
            <div>${formatDueTimer(b.due_at)}</div>
          </div>
        `).join('')}
    </div>

    <div class="profile-section-block" style="margin-top:16px;">
      <h4 class="profile-block-title">My Punctuality Audit History</h4>
      <div class="table-wrapper">
        <table class="data-table">
          <thead>
            <tr><th>Book ID</th><th>Title</th><th>Returned</th><th>Verdict</th></tr>
          </thead>
          <tbody>${historyRows}</tbody>
        </table>
      </div>
    </div>
  `;

  applyTableLabels();
  $('#modal-my-card').classList.remove('hidden');
}

/* ================================================================
   SYSTEM MAINTENANCE (EXPORT / RESET)
   ================================================================ */
function initMaintenanceTools() {
  const resetBtn = $('#btn-reset-db');
  const exportBtn = $('#btn-export-db');

  if (resetBtn) {
    resetBtn.addEventListener('click', () => {
      openConfirmModal({
        title: 'Wipe Catalog & Events',
        message: 'Clear all books, waitlists, borrow history, and events in Supabase and reset policy settings?',
        confirmText: 'Wipe Catalog & Events',
        onConfirm: async () => {
          const data = await API().resetCatalog();
          if (data.ok) {
            lastLookupBookId = null;
            $('#barcode-lookup-result')?.classList.add('hidden');
            $('#desk-verify-result')?.classList.add('hidden');
            showScanStatus('success', data.message);
            await fetchAndRender();
          } else {
            showScanStatus('error', data.error || 'Reset failed.');
          }
        }
      });
    });
  }

  if (exportBtn) {
    exportBtn.addEventListener('click', () => {
      if (!appData) return;
      const blob = new Blob([JSON.stringify(appData, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `libripulse-snapshot-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast('success', 'Exported database JSON snapshot.');
    });
  }
}

/* ================================================================
   MODAL DISMISS, COPY/DOWNLOAD QR, CONFIRM DIALOG
   ================================================================ */
function openConfirmModal({ title, message, confirmText = 'Confirm', onConfirm }) {
  const modal = $('#modal-confirm');
  if (!modal) return;
  $('#confirm-modal-title').textContent = title || 'Confirm Action';
  $('#confirm-modal-message').textContent = message || 'Are you sure?';
  $('#btn-confirm-ok').textContent = confirmText;
  pendingConfirmHandler = onConfirm;
  modal.classList.remove('hidden');
}

function initModalDismiss() {
  const modalIds = [
    'qr-modal',
    'modal-student-profile',
    'modal-edit-book',
    'modal-issue-book',
    'modal-book-detail',
    'modal-my-card',
    'modal-register-student',
    'modal-create-event',
    'modal-confirm'
  ];

  const closeAll = () => {
    modalIds.forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.classList.add('hidden');
    });
    activeProfileUsn = null;
    pendingConfirmHandler = null;
  };

  const closeTriggers = [
    '#btn-modal-close', '#btn-modal-dismiss',
    '#btn-profile-modal-close', '#btn-profile-modal-dismiss',
    '#btn-edit-modal-close', '#btn-edit-modal-dismiss',
    '#btn-issue-modal-close', '#btn-issue-modal-dismiss',
    '#btn-detail-modal-close',
    '#btn-my-card-close', '#btn-my-card-dismiss',
    '#btn-register-student-close', '#btn-register-student-dismiss',
    '#btn-create-event-close', '#btn-create-event-dismiss',
    '#btn-confirm-close', '#btn-confirm-cancel'
  ];

  closeTriggers.forEach((sel) => {
    const el = $(sel);
    if (el) el.addEventListener('click', closeAll);
  });

  modalIds.forEach((id) => {
    const overlay = document.getElementById(id);
    if (overlay) {
      overlay.addEventListener('click', (e) => {
        if (e.target === overlay) closeAll();
      });
    }
  });

  const confirmOk = $('#btn-confirm-ok');
  if (confirmOk) {
    confirmOk.addEventListener('click', async () => {
      const fn = pendingConfirmHandler;
      closeAll();
      if (typeof fn === 'function') await fn();
    });
  }

  const penaltyBtn = $('#btn-score-penalty');
  const rewardBtn = $('#btn-score-reward');
  if (penaltyBtn) penaltyBtn.addEventListener('click', () => handleAdjustScore(-5));
  if (rewardBtn) rewardBtn.addEventListener('click', () => handleAdjustScore(10));

  const copyBtn = $('#btn-qr-copy');
  if (copyBtn) {
    copyBtn.addEventListener('click', async () => {
      if (!currentQrRawPayload) return;
      try {
        await navigator.clipboard.writeText(currentQrRawPayload);
        showToast('success', 'Verification token copied to clipboard.');
      } catch (e) {
        showToast('info', 'Copy manually from Raw Verification Token below.');
      }
    });
  }

  const downloadBtn = $('#btn-qr-download');
  if (downloadBtn) {
    downloadBtn.addEventListener('click', () => {
      if (!currentQrCanvas) return;
      const a = document.createElement('a');
      a.href = currentQrCanvas.toDataURL('image/png');
      a.download = `libripulse-qr-${currentQrBookId || 'hold'}.png`;
      a.click();
      showToast('success', 'QR code PNG downloaded.');
    });
  }

  const downloadSvgBtn = $('#btn-qr-download-svg');
  if (downloadSvgBtn) {
    downloadSvgBtn.addEventListener('click', () => {
      if (!currentQrRawPayload || !window.LibriQR) return;
      const svgStr = window.LibriQR.toSVG(currentQrRawPayload, { size: 320, quiet: 4 });
      const blob = new Blob([svgStr], { type: 'image/svg+xml' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `libripulse-qr-${currentQrBookId || 'hold'}.svg`;
      a.click();
      URL.revokeObjectURL(url);
      showToast('success', 'QR code SVG downloaded.');
    });
  }

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (window.LibriScanner && window.LibriScanner.isOpen()) {
        window.LibriScanner.close();
      } else {
        closeAll();
      }
    }
  });
}

/* ================================================================
   API ACTION HANDLERS
   ================================================================ */
async function handleBorrow(bookId) {
  const data = await API().borrowBook(bookId);
  showScanStatus(data.ok ? 'success' : 'error', data.ok ? data.message : (data.error || 'Borrow request failed.'));
  $('#modal-book-detail')?.classList.add('hidden');
  await fetchAndRender();
}

async function handleReturn(bookId) {
  const data = await API().returnBook(bookId);
  showScanStatus(data.ok ? 'success' : 'error', data.ok ? data.message : (data.error || 'Return request failed.'));
  $('#modal-book-detail')?.classList.add('hidden');
  await fetchAndRender();
}

async function handleWaitlist(bookId) {
  const data = await API().waitlistBook(bookId);
  showScanStatus(data.ok ? 'success' : 'error', data.ok ? data.message : (data.error || 'Waitlist request failed.'));
  $('#modal-book-detail')?.classList.add('hidden');
  await fetchAndRender();
}

async function handleLeaveWaitlist(bookId) {
  const data = await API().leaveWaitlist(bookId);
  showScanStatus(data.ok ? 'info' : 'error', data.ok ? data.message : (data.error || 'Could not leave waitlist.'));
  $('#modal-book-detail')?.classList.add('hidden');
  await fetchAndRender();
}

/* ================================================================
   LIBRARIAN QR CODE GENERATOR & DOWNLOAD STUDIO
   ================================================================ */
function initLibrarianQRStudio() {
  const sourceType = $('#lib-qr-source-type');
  const entitySelect = $('#lib-qr-entity-select');
  const payloadInput = $('#lib-qr-payload-input');
  const captionInput = $('#lib-qr-caption-input');
  const subcaptionInput = $('#lib-qr-subcaption-input');
  const sizeSelect = $('#lib-qr-size-select');
  const colorSelect = $('#lib-qr-color-select');
  const btnGen = $('#btn-lib-qr-generate');
  const btnPng = $('#btn-lib-qr-download-png');
  const btnSvg = $('#btn-lib-qr-download-svg');
  const btnCopy = $('#btn-lib-qr-copy');

  if (!sourceType) return;

  sourceType.addEventListener('change', () => {
    refreshLibrarianQRStudioEntities(true);
  });

  if (entitySelect) {
    entitySelect.addEventListener('change', () => {
      syncStudioFieldsFromEntity();
      renderLibrarianQRPreview();
    });
  }

  [payloadInput, captionInput, subcaptionInput].forEach((inp) => {
    if (inp) inp.addEventListener('input', () => renderLibrarianQRPreview(true));
  });

  [sizeSelect, colorSelect].forEach((sel) => {
    if (sel) sel.addEventListener('change', () => renderLibrarianQRPreview(true));
  });

  if (btnGen) {
    btnGen.addEventListener('click', () => {
      if (!renderLibrarianQRPreview(false)) {
        showToast('error', 'Enter a QR payload or select a book/student first.');
      }
    });
  }

  if (btnPng) {
    btnPng.addEventListener('click', () => {
      const payload = (payloadInput?.value || '').trim();
      if (!payload) {
        showToast('error', 'Generate a QR code first before downloading.');
        return;
      }
      renderLibrarianQRPreview(false);
      const canvas = $('#lib-qr-preview-canvas');
      if (!canvas) return;
      const slug = (captionInput?.value || payload).replace(/[^a-zA-Z0-9_-]+/g, '-').slice(0, 32) || 'qr';
      const a = document.createElement('a');
      a.href = canvas.toDataURL('image/png');
      a.download = `libripulse-${slug}.png`;
      a.click();
      showToast('success', 'Downloaded QR label PNG.');
    });
  }

  if (btnSvg) {
    btnSvg.addEventListener('click', () => {
      const payload = (payloadInput?.value || '').trim();
      if (!payload || !window.LibriQR) {
        showToast('error', 'Generate a QR code first before downloading.');
        return;
      }
      const size = parseInt(sizeSelect?.value, 10) || 340;
      const fg = colorSelect?.value || '#111a2e';
      try {
        const svgStr = window.LibriQR.toSVG(payload, { size, quiet: 4, fg });
        const blob = new Blob([svgStr], { type: 'image/svg+xml' });
        const url = URL.createObjectURL(blob);
        const slug = (captionInput?.value || payload).replace(/[^a-zA-Z0-9_-]+/g, '-').slice(0, 32) || 'qr';
        const a = document.createElement('a');
        a.href = url;
        a.download = `libripulse-${slug}.svg`;
        a.click();
        URL.revokeObjectURL(url);
        showToast('success', 'Downloaded QR vector SVG.');
      } catch (err) {
        showToast('error', err.message || 'Payload exceeds max QR length.');
      }
    });
  }

  if (btnCopy) {
    btnCopy.addEventListener('click', async () => {
      const payload = (payloadInput?.value || '').trim();
      if (!payload) {
        showToast('error', 'Nothing to copy yet.');
        return;
      }
      try {
        await navigator.clipboard.writeText(payload);
        showToast('success', 'QR payload copied to clipboard.');
      } catch (e) {
        showToast('info', 'Copy payload directly from the input field.');
      }
    });
  }
}

function refreshLibrarianQRStudioEntities(autoPopulate = false) {
  const sourceType = $('#lib-qr-source-type')?.value || 'custom';
  const wrap = $('#lib-qr-entity-wrap');
  const label = $('#lib-qr-entity-label');
  const select = $('#lib-qr-entity-select');
  if (!wrap || !select) return;

  if (sourceType === 'custom') {
    wrap.classList.add('hidden');
    return;
  }

  wrap.classList.remove('hidden');
  select.innerHTML = '';

  if (sourceType === 'book') {
    if (label) label.textContent = 'SELECT CATALOG BOOK';
    const books = (appData && appData.books) ? appData.books : [];
    if (books.length === 0) {
      select.innerHTML = '<option value="">-- No books in catalog yet --</option>';
    } else {
      books.forEach((b) => {
        const opt = document.createElement('option');
        opt.value = b.id;
        opt.textContent = `${b.id} — ${b.title}`;
        select.appendChild(opt);
      });
    }
  } else if (sourceType === 'student') {
    if (label) label.textContent = 'SELECT REGISTERED STUDENT';
    const students = (appData && appData.students) ? appData.students : [];
    if (students.length === 0) {
      select.innerHTML = '<option value="">-- No students registered yet --</option>';
    } else {
      students.forEach((s) => {
        const opt = document.createElement('option');
        opt.value = s.usn;
        opt.textContent = `${s.usn} — ${s.name} (${s.serial_no})`;
        select.appendChild(opt);
      });
    }
  }

  if (autoPopulate) {
    syncStudioFieldsFromEntity();
    renderLibrarianQRPreview(true);
  }
}

function syncStudioFieldsFromEntity() {
  const sourceType = $('#lib-qr-source-type')?.value || 'custom';
  const val = $('#lib-qr-entity-select')?.value || '';
  const payloadInput = $('#lib-qr-payload-input');
  const captionInput = $('#lib-qr-caption-input');
  const subcaptionInput = $('#lib-qr-subcaption-input');

  if (!val || !appData) return;

  if (sourceType === 'book') {
    const book = appData.books.find((b) => b.id === val);
    if (!book) return;
    if (payloadInput) payloadInput.value = book.id;
    if (captionInput) captionInput.value = `${book.id} • ${book.title}`;
    if (subcaptionInput) subcaptionInput.value = `${book.author} | ${book.shelf_location || 'Stacks'}`;
  } else if (sourceType === 'student') {
    const st = appData.students.find((s) => s.usn === val);
    if (!st) return;
    if (payloadInput) {
      payloadInput.value = JSON.stringify({ action: 'LIBRIPULSE_CARD', usn: st.usn, serial: st.serial_no });
    }
    if (captionInput) captionInput.value = `${st.serial_no} • ${st.name}`;
    if (subcaptionInput) subcaptionInput.value = `USN: ${st.usn} | ${st.branch}`;
  }
}

function renderLibrarianQRPreview(silent = false) {
  const payload = ($('#lib-qr-payload-input')?.value || '').trim();
  const caption = ($('#lib-qr-caption-input')?.value || '').trim();
  const subcaption = ($('#lib-qr-subcaption-input')?.value || '').trim();
  const size = parseInt($('#lib-qr-size-select')?.value, 10) || 340;
  const fg = $('#lib-qr-color-select')?.value || '#111a2e';

  const canvas = $('#lib-qr-preview-canvas');
  const placeholder = $('#lib-qr-empty-placeholder');
  const metaBadge = $('#lib-qr-meta-badge');
  if (!canvas || !placeholder) return false;

  if (!payload) {
    canvas.classList.add('hidden');
    placeholder.classList.remove('hidden');
    if (metaBadge) metaBadge.classList.add('hidden');
    return false;
  }

  try {
    if (window.LibriQR) {
      window.LibriQR.renderLabelCanvas(canvas, payload, {
        size,
        quiet: 4,
        fg,
        bg: '#ffffff',
        caption,
        subcaption
      });
    }
    canvas.classList.remove('hidden');
    placeholder.classList.add('hidden');
    if (metaBadge) {
      metaBadge.textContent = `${size}px PNG / Vector SVG ready`;
      metaBadge.classList.remove('hidden');
    }
    return true;
  } catch (err) {
    if (!silent) showToast('error', err.message || 'Could not encode QR payload.');
    return false;
  }
}

function openLibrarianQRForBook(bookId) {
  const sourceType = $('#lib-qr-source-type');
  const entitySelect = $('#lib-qr-entity-select');
  if (sourceType) sourceType.value = 'book';
  refreshLibrarianQRStudioEntities(false);
  if (entitySelect) entitySelect.value = bookId;
  syncStudioFieldsFromEntity();
  renderLibrarianQRPreview(false);
  const studio = $('#librarian-qr-studio');
  if (studio) studio.scrollIntoView({ behavior: 'smooth', block: 'center' });
  showToast('success', `QR label ready for ${bookId} — click Download PNG or SVG.`);
}

function openLibrarianQRForStudent(usn) {
  const sourceType = $('#lib-qr-source-type');
  const entitySelect = $('#lib-qr-entity-select');
  if (sourceType) sourceType.value = 'student';
  refreshLibrarianQRStudioEntities(false);
  if (entitySelect) entitySelect.value = usn;
  syncStudioFieldsFromEntity();
  renderLibrarianQRPreview(false);
  const studio = $('#librarian-qr-studio');
  if (studio) studio.scrollIntoView({ behavior: 'smooth', block: 'center' });
  showToast('success', `Student ID QR ready for ${usn} — click Download PNG or SVG.`);
}

/* ================================================================
   DEVELOPER CONSOLE (SERVER-VERIFIED)
   ================================================================ */
function initDeveloperConsole() {
  const bindClick = (id, fn) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('click', fn);
  };

  bindClick('btn-dev-switch-catalog', () => switchTab('catalog'));
  bindClick('btn-dev-switch-holds', () => switchTab('holds'));
  bindClick('btn-dev-switch-events', () => switchTab('community'));
  bindClick('btn-dev-switch-desk', () => switchTab('librarian'));

  bindClick('btn-dev-add-test-book', async () => {
    const count = (appData && appData.books ? appData.books.length : 0) + 1;
    const id = `BK${String(count).padStart(3, '0')}`;
    const cats = ['Programming', 'Systems', 'Networking', 'Databases', 'Finance'];
    const cat = cats[(count - 1) % cats.length];
    const res = await API().addBook({
      id,
      title: `Sample Book ${count}`,
      author: `Author ${count}`,
      type: 'Academic',
      subject: cat,
      shelf_location: `Rack A${((count - 1) % 4) + 1} — Shelf ${((count - 1) % 3) + 1}`
    });
    showToast(res.ok ? 'success' : 'error', res.ok ? res.message : res.error);
    await fetchAndRender();
  });

  bindClick('btn-dev-force-overdue', async () => {
    const res = await API().devForceOverdue();
    showToast(res.ok ? 'warning' : 'error', res.ok ? res.message : res.error);
    await fetchAndRender();
  });

  bindClick('btn-dev-wipe-raw', () => {
    openConfirmModal({
      title: 'Wipe Catalog & Events',
      message: 'Erase all books, waitlists, borrow history, and events?',
      confirmText: 'Wipe Catalog & Events',
      onConfirm: async () => {
        const res = await API().resetCatalog();
        showToast(res.ok ? 'success' : 'error', res.ok ? res.message : res.error);
        await fetchAndRender();
      }
    });
  });

  bindClick('btn-dev-refresh-json', () => {
    renderDeveloperConsole();
    showToast('info', 'Refreshed live database snapshot.');
  });

  bindClick('btn-dev-copy-json', async () => {
    const editor = $('#dev-raw-json-editor');
    if (!editor) return;
    try {
      await navigator.clipboard.writeText(editor.value);
      showToast('success', 'Database JSON copied.');
    } catch (e) {
      showToast('info', 'Copy directly from the JSON inspector.');
    }
  });
}

function renderDeveloperConsole() {
  if (!isDeveloperSession()) return;
  const jsonText = JSON.stringify(appData || {}, null, 2);
  const bytes = new Blob([jsonText]).size;

  const setTxt = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  };

  setTxt('dev-stat-storage', bytes >= 1024 ? `${(bytes / 1024).toFixed(1)} KB` : `${bytes} B`);
  setTxt('dev-stat-barcode', 'BarcodeDetector' in window ? 'Native' : 'jsQR');
  setTxt('dev-stat-camera', (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) ? 'Ready' : 'N/A');
  setTxt('dev-stat-role', 'DEV');

  const editor = $('#dev-raw-json-editor');
  if (editor) editor.value = jsonText;
}

/* ================================================================
   PASSWORD SHOW / HIDE TOGGLE
   ================================================================ */
function initPasswordToggles() {
  document.querySelectorAll('.btn-toggle-password').forEach((btn) => {
    btn.addEventListener('click', () => {
      const targetId = btn.getAttribute('data-target');
      const input = document.getElementById(targetId);
      if (!input) return;

      const isPassword = input.type === 'password';
      input.type = isPassword ? 'text' : 'password';

      const labelSpan = btn.querySelector('.toggle-label');
      const eyeSpan = btn.querySelector('.eye-icon');
      if (labelSpan) labelSpan.textContent = isPassword ? 'Hide' : 'Show';
      if (eyeSpan) eyeSpan.textContent = isPassword ? '🙈' : '👁️';
    });
  });
}
