# LibriPulse — Supabase Backend & Security Setup Guide

All secrets, passkeys, database passwords, and `service_role` keys are excluded from version control (`.gitignore` ignores `.env` and `supabase-config.js`). All authorization, circulation state transitions, loyalty scoring, and quota checks are enforced server-side in PostgreSQL via Row-Level Security (RLS) and `SECURITY DEFINER` RPCs.

---

## 1. Local & GitHub Pages Configuration

- **Local testing**: [supabase-config.js](file:///c:/Users/HP/Desktop/IDT/LIBRIPULSE-main/supabase-config.js) is already created locally and gitignored with your Project URL and Publishable Key. Never place your Postgres password or `service_role` key in `supabase-config.js`.
- **GitHub Pages (`github.io`)**: Add these two **Repository Secrets** in GitHub → *Settings → Secrets and variables → Actions*:
  - `SUPABASE_URL` = `<your-supabase-project-url>`
  - `SUPABASE_PUBLISHABLE_KEY` = `<your-supabase-publishable-key>`

The included workflow [.github/workflows/deploy-pages.yml](file:///c:/Users/HP/Desktop/IDT/LIBRIPULSE-main/.github/workflows/deploy-pages.yml) generates `supabase-config.js` at deploy time without storing keys in git.

---

## 2. Apply Database Schema, RLS & RPCs

> **Note:** Until you apply the SQL schema below, the app automatically runs in **Local Sandbox Mode** (using `localStorage` and your gitignored `supabase-config.js`) so you can test Developer Mode, Guest Mode, and all QR/camera features right away.

**Option A — Supabase Dashboard (No CLI needed):**
1. Open **Supabase Dashboard → SQL Editor → New Query**.
2. Paste the full contents of [202612160001_init_libripulse.sql](file:///c:/Users/HP/Desktop/IDT/LIBRIPULSE-main/supabase/migrations/202612160001_init_libripulse.sql) and click **Run**.

**Option B — Supabase CLI:**
```bash
supabase login
supabase link --project-ref <your-project-ref>
supabase db push
```

### Required Supabase Auth Settings
In **Supabase Dashboard → Authentication → Providers / Settings**:
1. Enable **Anonymous Sign-Ins** (for Student Guest Mode).
2. Under **Email Provider**, if students register with **USN + Password** without a real email address, turn **Confirm email** **OFF** (or require students to enter a real email during registration).

---

## 3. Deploy the `portal-auth` Edge Function (Staff / Developer Passkey Auth)

Passkeys (`LIBRARIAN_PASSKEY`, `DEVELOPER_PASSKEY`) live **only** inside Supabase Edge Function Secrets:

**Option A — Supabase Dashboard (No CLI needed):**
1. Open **Supabase Dashboard → Edge Functions → Deploy a new function → Via Editor**.
2. Name the function `portal-auth` and paste [supabase/functions/portal-auth/index.ts](file:///c:/Users/HP/Desktop/IDT/LIBRIPULSE-main/supabase/functions/portal-auth/index.ts).
3. Under **Edge Function Secrets**, add:
   - `DEVELOPER_PASSKEY` = `<your-developer-passcode>`
   - `LIBRARIAN_PASSKEY` = your chosen librarian passkey
   - `ALLOWED_ORIGIN` = `*` (or your `github.io` URL)

**Option B — Supabase CLI:**
```bash
supabase secrets set \
  LIBRARIAN_PASSKEY="YOUR_STRONG_LIBRARIAN_PASSKEY" \
  DEVELOPER_PASSKEY="YOUR_DEVELOPER_ACCESS_CODE" \
  LIBRARIAN_AUTH_EMAIL="librarian@vcet.edu.in" \
  DEVELOPER_AUTH_EMAIL="developer@vcet.edu.in" \
  ALLOWED_ORIGIN="https://your-username.github.io"

supabase functions deploy portal-auth --no-verify-jwt
```

### Direct Email/Password Staff Accounts (Optional Alternative)
If you prefer email+password login for staff/developers without passkeys:
1. Create the user in **Supabase Dashboard → Authentication → Users**.
2. Promote their role once in SQL Editor:
   ```sql
   UPDATE public.profiles SET role = 'librarian' WHERE usn = '...';
   -- or role = 'developer'
   ```
