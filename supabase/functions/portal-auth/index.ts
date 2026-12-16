// LibriPulse — Hardened Supabase Edge Function for Staff/Dev Portal Auth & Student Provisioning
// Secrets MUST be set via `supabase secrets set` (never committed in code).
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

const failedAttempts = new Map<string, { count: number; resetAt: number }>();

function getCorsHeaders(req: Request): Record<string, string> {
  const allowedOrigin = Deno.env.get('ALLOWED_ORIGIN') || '*';
  const reqOrigin = req.headers.get('origin') || '';
  const origin = allowedOrigin === '*' ? '*' : (reqOrigin === allowedOrigin ? reqOrigin : allowedOrigin);
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Content-Type': 'application/json'
  };
}

function timingSafeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  const len = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < len; i++) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

function checkRateLimit(key: string): boolean {
  const now = Date.now();
  const entry = failedAttempts.get(key);
  if (!entry || entry.resetAt <= now) return true;
  return entry.count < 5;
}

function recordFailure(key: string): void {
  const now = Date.now();
  const entry = failedAttempts.get(key);
  if (!entry || entry.resetAt <= now) {
    failedAttempts.set(key, { count: 1, resetAt: now + 60_000 });
  } else {
    entry.count += 1;
  }
}

function clearFailures(key: string): void {
  failedAttempts.delete(key);
}

Deno.serve(async (req: Request) => {
  const cors = getCorsHeaders(req);
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: cors });
  }
  if (req.method !== 'POST') {
    return new Response(JSON.stringify({ ok: false, error: 'Method not allowed.' }), { status: 405, headers: cors });
  }

  const supabaseUrl = Deno.env.get('SUPABASE_URL') ?? '';
  const anonKey = Deno.env.get('SUPABASE_ANON_KEY') ?? '';
  const serviceKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
  if (!supabaseUrl || !anonKey || !serviceKey) {
    return new Response(JSON.stringify({ ok: false, error: 'Server configuration incomplete.' }), { status: 500, headers: cors });
  }

  const adminClient = createClient(supabaseUrl, serviceKey, {
    auth: { autoRefreshToken: false, persistSession: false }
  });
  const publicClient = createClient(supabaseUrl, anonKey, {
    auth: { autoRefreshToken: false, persistSession: false }
  });

  let body: Record<string, unknown>;
  try {
    body = await req.json();
  } catch {
    return new Response(JSON.stringify({ ok: false, error: 'Invalid JSON payload.' }), { status: 400, headers: cors });
  }

  const action = String(body.action || '');
  const clientIp = req.headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'unknown';

  // --------------------------------------------------------------------------
  // 1. Server-side Passkey Authentication (Librarian / Developer)
  // --------------------------------------------------------------------------
  if (action === 'portal_passkey_login') {
    const portal = String(body.portal || '');
    const passkey = String(body.passkey || '');
    const rlKey = `${clientIp}:${portal}`;

    if (!checkRateLimit(rlKey)) {
      return new Response(
        JSON.stringify({ ok: false, error: 'Too many failed attempts. Try again in 60 seconds.' }),
        { status: 429, headers: cors }
      );
    }

    if (portal !== 'librarian' && portal !== 'developer') {
      return new Response(JSON.stringify({ ok: false, error: 'Invalid portal.' }), { status: 400, headers: cors });
    }

    const expectedSecret = portal === 'developer'
      ? (Deno.env.get('DEVELOPER_PASSKEY') ?? '')
      : (Deno.env.get('LIBRARIAN_PASSKEY') ?? '');

    if (!expectedSecret || !timingSafeEqual(passkey, expectedSecret)) {
      recordFailure(rlKey);
      return new Response(JSON.stringify({ ok: false, error: 'Invalid credentials.' }), { status: 401, headers: cors });
    }

    clearFailures(rlKey);

    const targetUsn = portal === 'developer' ? 'DEV-ADMIN' : 'STAFF-DESK';
    const targetEmail = portal === 'developer'
      ? (Deno.env.get('DEVELOPER_AUTH_EMAIL') || 'developer@staff.libripulse.app')
      : (Deno.env.get('LIBRARIAN_AUTH_EMAIL') || 'librarian@staff.libripulse.app');

    // Look up existing staff/developer auth user by profile USN first, then listUsers fallback
    let userId: string | null = null;
    let userEmail = targetEmail;
    const { data: existingProf } = await adminClient
      .from('profiles')
      .select('id')
      .eq('usn', targetUsn)
      .maybeSingle();

    if (existingProf?.id) {
      const { data: uData } = await adminClient.auth.admin.getUserById(existingProf.id);
      if (uData?.user) {
        userId = uData.user.id;
        userEmail = uData.user.email || targetEmail;
      }
    }

    if (!userId) {
      const { data: listData } = await adminClient.auth.admin.listUsers({ page: 1, perPage: 200 });
      const found = listData?.users?.find((u) => u.email?.toLowerCase() === targetEmail.toLowerCase());
      if (found) {
        userId = found.id;
        userEmail = found.email || targetEmail;
      }
    }

    if (!userId) {
      const randomSecret = crypto.randomUUID() + crypto.randomUUID();
      const { data: created, error: createErr } = await adminClient.auth.admin.createUser({
        email: targetEmail,
        password: randomSecret,
        email_confirm: true,
        user_metadata: {
          usn: targetUsn,
          name: portal === 'developer' ? 'Developer Console' : 'Librarian Terminal',
          branch: 'Central Library',
          semester: 0
        }
      });
      if (createErr || !created.user) {
        return new Response(JSON.stringify({ ok: false, error: 'Failed to provision portal session.' }), { status: 500, headers: cors });
      }
      userId = created.user.id;
    }

    // Enforce verified role in public.profiles via service_role
    await adminClient
      .from('profiles')
      .update({
        role: portal,
        usn: targetUsn,
        name: portal === 'developer' ? 'Developer Console' : 'Librarian Terminal'
      })
      .eq('id', userId);

    // Mint a real one-time OTP link and exchange it for a valid Supabase JWT session
    const { data: linkData, error: linkErr } = await adminClient.auth.admin.generateLink({
      type: 'magiclink',
      email: userEmail
    });

    const tokenHash = linkData?.properties?.hashed_token;
    if (linkErr || !tokenHash) {
      return new Response(JSON.stringify({ ok: false, error: 'Could not generate session.' }), { status: 500, headers: cors });
    }

    const { data: otpData, error: otpErr } = await publicClient.auth.verifyOtp({
      type: 'magiclink',
      token_hash: tokenHash
    });

    if (otpErr || !otpData.session) {
      return new Response(JSON.stringify({ ok: false, error: 'Session verification failed.' }), { status: 500, headers: cors });
    }

    return new Response(
      JSON.stringify({
        ok: true,
        session: {
          access_token: otpData.session.access_token,
          refresh_token: otpData.session.refresh_token
        }
      }),
      { status: 200, headers: cors }
    );
  }

  // --------------------------------------------------------------------------
  // 2. Staff-initiated Student Registration (preserves librarian's browser session)
  // --------------------------------------------------------------------------
  if (action === 'staff_register_student') {
    const authHeader = req.headers.get('authorization') || '';
    const jwt = authHeader.replace(/^Bearer\s+/i, '').trim();
    if (!jwt) {
      return new Response(JSON.stringify({ ok: false, error: 'Authorization required.' }), { status: 401, headers: cors });
    }

    const { data: callerData, error: callerErr } = await adminClient.auth.getUser(jwt);
    if (callerErr || !callerData.user) {
      return new Response(JSON.stringify({ ok: false, error: 'Invalid session token.' }), { status: 401, headers: cors });
    }

    const { data: callerProfile } = await adminClient
      .from('profiles')
      .select('role')
      .eq('id', callerData.user.id)
      .single();

    if (!callerProfile || (callerProfile.role !== 'librarian' && callerProfile.role !== 'developer')) {
      return new Response(JSON.stringify({ ok: false, error: 'Librarian or Developer clearance required.' }), { status: 403, headers: cors });
    }

    const usn = String(body.usn || '').trim().toUpperCase();
    const name = String(body.name || '').trim();
    const branch = String(body.branch || 'Computer Science & Engineering').trim();
    const semester = Math.max(1, Math.min(8, parseInt(String(body.semester || '5'), 10) || 5));
    const password = String(body.pin || '');
    const customEmail = String(body.email || '').trim().toLowerCase();

    if (!usn || !name) {
      return new Response(JSON.stringify({ ok: false, error: 'USN and Name are required.' }), { status: 400, headers: cors });
    }
    if (password.length < 6) {
      return new Response(JSON.stringify({ ok: false, error: 'Student PIN/Password must be at least 6 characters.' }), { status: 400, headers: cors });
    }

    const safeLocal = usn.replace(/[^a-zA-Z0-9._-]/g, '').toLowerCase();
    const email = customEmail || `${safeLocal}@students.libripulse.app`;

    const { data: created, error: createErr } = await adminClient.auth.admin.createUser({
      email,
      password,
      email_confirm: true,
      user_metadata: { usn, name, branch, semester }
    });

    if (createErr || !created.user) {
      return new Response(JSON.stringify({ ok: false, error: createErr?.message || 'Registration failed.' }), { status: 400, headers: cors });
    }

    return new Response(
      JSON.stringify({ ok: true, message: `Registered ${name} (${usn}).` }),
      { status: 200, headers: cors }
    );
  }

  return new Response(JSON.stringify({ ok: false, error: 'Unsupported action.' }), { status: 400, headers: cors });
});
