-- ============================================================================
-- LibriPulse — Production Supabase PostgreSQL Schema, RLS Policies & RPCs
-- Zero-trust backend: all role checks, quotas, timers, and loyalty scoring
-- are enforced server-side in PostgreSQL.
-- ============================================================================

CREATE SEQUENCE IF NOT EXISTS public.library_card_seq START 1;

-- ----------------------------------------------------------------------------
-- 1. TABLES
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS public.library_settings (
  id int PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  default_loan_days int NOT NULL DEFAULT 14 CHECK (default_loan_days BETWEEN 0 AND 30),
  default_loan_hours int NOT NULL DEFAULT 0 CHECK (default_loan_hours BETWEEN 0 AND 23),
  grace_period_hours int NOT NULL DEFAULT 24 CHECK (grace_period_hours BETWEEN 1 AND 72),
  updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO public.library_settings (id, default_loan_days, default_loan_hours, grace_period_hours)
VALUES (1, 14, 0, 24)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS public.profiles (
  id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  serial_no text NOT NULL UNIQUE,
  usn text NOT NULL UNIQUE,
  name text NOT NULL,
  branch text NOT NULL DEFAULT 'Computer Science & Engineering',
  semester int NOT NULL DEFAULT 5 CHECK (semester BETWEEN 0 AND 12),
  role text NOT NULL DEFAULT 'student' CHECK (role IN ('student', 'guest', 'librarian', 'developer')),
  score int NOT NULL DEFAULT 80 CHECK (score BETWEEN 0 AND 100),
  quota int NOT NULL DEFAULT 4 CHECK (quota BETWEEN 2 AND 5),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.books (
  id text PRIMARY KEY,
  title text NOT NULL,
  author text NOT NULL,
  type text NOT NULL DEFAULT 'Academic' CHECK (type IN ('Academic', 'Non-Academic')),
  category text NOT NULL DEFAULT 'General',
  shelf_location text NOT NULL DEFAULT 'General Stacks',
  isbn text NOT NULL DEFAULT '',
  cover text,
  status text NOT NULL DEFAULT 'Available' CHECK (status IN ('Available', 'Borrowed', 'Waitlisted')),
  holder_id uuid REFERENCES public.profiles(id) ON DELETE SET NULL,
  holder_usn text,
  borrowed_at timestamptz,
  due_at timestamptz,
  reserved_for_id uuid REFERENCES public.profiles(id) ON DELETE SET NULL,
  reserved_for_usn text,
  hold_expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.waitlists (
  id bigserial PRIMARY KEY,
  book_id text NOT NULL REFERENCES public.books(id) ON DELETE CASCADE,
  student_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  student_usn text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (book_id, student_id)
);

CREATE TABLE IF NOT EXISTS public.borrow_history (
  id bigserial PRIMARY KEY,
  student_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  student_usn text NOT NULL,
  book_id text NOT NULL,
  title text NOT NULL,
  borrowed_at timestamptz,
  returned_at timestamptz NOT NULL DEFAULT now(),
  status text NOT NULL CHECK (status IN ('On Time', 'Overdue'))
);

CREATE TABLE IF NOT EXISTS public.events (
  id text PRIMARY KEY,
  tag text NOT NULL DEFAULT 'Campus Reading Event',
  title text NOT NULL,
  date date NOT NULL,
  time text NOT NULL DEFAULT 'TBA',
  venue text NOT NULL DEFAULT 'Library Lobby',
  capacity int NOT NULL DEFAULT 30 CHECK (capacity BETWEEN 1 AND 500),
  description text NOT NULL DEFAULT '',
  created_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.event_participants (
  id bigserial PRIMARY KEY,
  event_id text NOT NULL REFERENCES public.events(id) ON DELETE CASCADE,
  student_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  student_usn text NOT NULL,
  joined_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (event_id, student_id)
);

-- ----------------------------------------------------------------------------
-- 2. HELPER FUNCTIONS & TRIGGERS
-- ----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.get_max_quota(p_score int)
RETURNS int
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT CASE
    WHEN COALESCE(p_score, 0) >= 90 THEN 5
    WHEN COALESCE(p_score, 0) >= 75 THEN 4
    WHEN COALESCE(p_score, 0) >= 50 THEN 3
    ELSE 2
  END;
$$;

CREATE OR REPLACE FUNCTION public.current_user_role()
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT role FROM public.profiles WHERE id = auth.uid();
$$;

CREATE OR REPLACE FUNCTION public.is_staff()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT COALESCE(public.current_user_role() IN ('librarian', 'developer'), false);
$$;

CREATE OR REPLACE FUNCTION public.is_developer()
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT COALESCE(public.current_user_role() = 'developer', false);
$$;

-- Hardened auth.users trigger: ALWAYS assigns 'student' or 'guest', ignoring any client-supplied role!
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_seq bigint;
  v_serial text;
  v_usn text;
  v_name text;
  v_branch text;
  v_sem int;
  v_role text;
BEGIN
  IF COALESCE(NEW.is_anonymous, false) THEN
    v_role := 'guest';
    v_usn := 'GUEST-' || upper(substr(replace(NEW.id::text, '-', ''), 1, 6));
    v_serial := 'GST-' || upper(substr(replace(NEW.id::text, '-', ''), 1, 6));
    v_name := 'Guest Student';
    v_branch := 'Guest Access';
    v_sem := 0;
  ELSE
    v_role := 'student';
    v_seq := nextval('public.library_card_seq');
    v_serial := 'LIB-' || lpad(v_seq::text, 3, '0');
    v_usn := upper(trim(COALESCE(NULLIF(NEW.raw_user_meta_data->>'usn', ''), 'STU-' || lpad(v_seq::text, 3, '0'))));
    v_name := trim(COALESCE(NULLIF(NEW.raw_user_meta_data->>'name', ''), split_part(COALESCE(NEW.email, v_usn), '@', 1)));
    v_branch := trim(COALESCE(NULLIF(NEW.raw_user_meta_data->>'branch', ''), 'Computer Science & Engineering'));
    BEGIN
      v_sem := GREATEST(1, LEAST(8, COALESCE((NEW.raw_user_meta_data->>'semester')::int, 5)));
    EXCEPTION WHEN OTHERS THEN
      v_sem := 5;
    END;
  END IF;

  INSERT INTO public.profiles (id, serial_no, usn, name, branch, semester, role, score, quota)
  VALUES (NEW.id, v_serial, v_usn, v_name, v_branch, v_sem, v_role, 80, 4)
  ON CONFLICT (id) DO NOTHING;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();

-- Prevent client-side privilege escalation on profiles
CREATE OR REPLACE FUNCTION public.guard_profile_columns()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
  IF current_setting('app.internal_rpc', true) = '1' OR auth.uid() IS NULL THEN
    RETURN NEW;
  END IF;

  IF NEW.role IS DISTINCT FROM OLD.role THEN
    RAISE EXCEPTION 'Role changes are restricted to server administration.';
  END IF;

  IF NOT public.is_staff() THEN
    IF NEW.score IS DISTINCT FROM OLD.score
       OR NEW.quota IS DISTINCT FROM OLD.quota
       OR NEW.usn IS DISTINCT FROM OLD.usn
       OR NEW.serial_no IS DISTINCT FROM OLD.serial_no THEN
      RAISE EXCEPTION 'Unauthorized modification of protected profile fields.';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_guard_profile_columns ON public.profiles;
CREATE TRIGGER trg_guard_profile_columns
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.guard_profile_columns();

-- ----------------------------------------------------------------------------
-- 3. ROW LEVEL SECURITY (RLS)
-- ----------------------------------------------------------------------------

ALTER TABLE public.library_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.books ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.waitlists ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.borrow_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.event_participants ENABLE ROW LEVEL SECURITY;

-- library_settings
DROP POLICY IF EXISTS settings_select_auth ON public.library_settings;
CREATE POLICY settings_select_auth ON public.library_settings
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS settings_update_staff ON public.library_settings;
CREATE POLICY settings_update_staff ON public.library_settings
  FOR UPDATE TO authenticated USING (public.is_staff()) WITH CHECK (public.is_staff());

-- profiles
DROP POLICY IF EXISTS profiles_select_self_or_staff ON public.profiles;
CREATE POLICY profiles_select_self_or_staff ON public.profiles
  FOR SELECT TO authenticated USING (id = auth.uid() OR public.is_staff());

-- books
DROP POLICY IF EXISTS books_select_auth ON public.books;
CREATE POLICY books_select_auth ON public.books
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS books_insert_staff ON public.books;
CREATE POLICY books_insert_staff ON public.books
  FOR INSERT TO authenticated WITH CHECK (public.is_staff());

DROP POLICY IF EXISTS books_update_staff ON public.books;
CREATE POLICY books_update_staff ON public.books
  FOR UPDATE TO authenticated USING (public.is_staff()) WITH CHECK (public.is_staff());

DROP POLICY IF EXISTS books_delete_staff ON public.books;
CREATE POLICY books_delete_staff ON public.books
  FOR DELETE TO authenticated USING (public.is_staff());

-- waitlists
DROP POLICY IF EXISTS waitlists_select_auth ON public.waitlists;
CREATE POLICY waitlists_select_auth ON public.waitlists
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS waitlists_delete_self_or_staff ON public.waitlists;
CREATE POLICY waitlists_delete_self_or_staff ON public.waitlists
  FOR DELETE TO authenticated USING (student_id = auth.uid() OR public.is_staff());

-- borrow_history
DROP POLICY IF EXISTS history_select_self_or_staff ON public.borrow_history;
CREATE POLICY history_select_self_or_staff ON public.borrow_history
  FOR SELECT TO authenticated USING (student_id = auth.uid() OR public.is_staff());

-- events
DROP POLICY IF EXISTS events_select_auth ON public.events;
CREATE POLICY events_select_auth ON public.events
  FOR SELECT TO authenticated USING (true);

DROP POLICY IF EXISTS events_insert_staff ON public.events;
CREATE POLICY events_insert_staff ON public.events
  FOR INSERT TO authenticated WITH CHECK (public.is_staff());

DROP POLICY IF EXISTS events_update_staff ON public.events;
CREATE POLICY events_update_staff ON public.events
  FOR UPDATE TO authenticated USING (public.is_staff()) WITH CHECK (public.is_staff());

DROP POLICY IF EXISTS events_delete_staff ON public.events;
CREATE POLICY events_delete_staff ON public.events
  FOR DELETE TO authenticated USING (public.is_staff());

-- event_participants
DROP POLICY IF EXISTS event_participants_select_auth ON public.event_participants;
CREATE POLICY event_participants_select_auth ON public.event_participants
  FOR SELECT TO authenticated USING (true);

-- ----------------------------------------------------------------------------
-- 4. ATOMIC SECURITY DEFINER RPCs
-- ----------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION public.rpc_reconcile_expired_holds()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_book RECORD;
  v_grace int;
  v_next RECORD;
BEGIN
  IF auth.uid() IS NULL THEN
    RAISE EXCEPTION 'Authentication required';
  END IF;

  SELECT grace_period_hours INTO v_grace FROM public.library_settings WHERE id = 1;
  v_grace := COALESCE(v_grace, 24);

  FOR v_book IN
    SELECT * FROM public.books
    WHERE status = 'Waitlisted' AND hold_expires_at IS NOT NULL AND hold_expires_at <= now()
    FOR UPDATE
  LOOP
    IF v_book.reserved_for_id IS NOT NULL THEN
      DELETE FROM public.waitlists WHERE book_id = v_book.id AND student_id = v_book.reserved_for_id;
    END IF;

    SELECT w.student_id, w.student_usn INTO v_next
    FROM public.waitlists w
    WHERE w.book_id = v_book.id
    ORDER BY w.created_at ASC, w.id ASC
    LIMIT 1;

    IF FOUND THEN
      UPDATE public.books
      SET status = 'Waitlisted',
          reserved_for_id = v_next.student_id,
          reserved_for_usn = v_next.student_usn,
          hold_expires_at = now() + make_interval(hours => v_grace)
      WHERE id = v_book.id;
    ELSE
      UPDATE public.books
      SET status = 'Available',
          reserved_for_id = NULL,
          reserved_for_usn = NULL,
          hold_expires_at = NULL
      WHERE id = v_book.id;
    END IF;
  END LOOP;
END;
$$;

CREATE OR REPLACE FUNCTION public._issue_book_internal(p_book_id text, p_target_profile_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_book RECORD;
  v_student RECORD;
  v_settings RECORD;
  v_active_count int;
  v_max_quota int;
  v_due timestamptz;
BEGIN
  PERFORM public.rpc_reconcile_expired_holds();

  SELECT * INTO v_book FROM public.books WHERE upper(id) = upper(trim(p_book_id)) FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Book not found.');
  END IF;

  SELECT * INTO v_student FROM public.profiles WHERE id = p_target_profile_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Student profile not found.');
  END IF;

  IF v_book.status = 'Borrowed' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Book is already borrowed by ' || COALESCE(v_book.holder_usn, 'another user') || '.');
  END IF;

  IF v_book.status = 'Waitlisted' AND v_book.reserved_for_id IS NOT NULL AND v_book.reserved_for_id <> v_student.id THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Book is currently on priority hold for ' || COALESCE(v_book.reserved_for_usn, 'another student') || '.');
  END IF;

  v_max_quota := public.get_max_quota(v_student.score);
  SELECT count(*) INTO v_active_count FROM public.books WHERE status = 'Borrowed' AND holder_id = v_student.id;
  IF v_active_count >= v_max_quota THEN
    RETURN jsonb_build_object('ok', false, 'error', format('Borrow quota reached (%s/%s books). Return a book first.', v_active_count, v_max_quota));
  END IF;

  SELECT * INTO v_settings FROM public.library_settings WHERE id = 1;
  v_due := now()
    + make_interval(days => COALESCE(v_settings.default_loan_days, 14), hours => COALESCE(v_settings.default_loan_hours, 0));
  IF v_due <= now() THEN
    v_due := now() + interval '24 hours';
  END IF;

  UPDATE public.books
  SET status = 'Borrowed',
      holder_id = v_student.id,
      holder_usn = v_student.usn,
      borrowed_at = now(),
      due_at = v_due,
      reserved_for_id = NULL,
      reserved_for_usn = NULL,
      hold_expires_at = NULL
  WHERE id = v_book.id;

  DELETE FROM public.waitlists WHERE book_id = v_book.id AND student_id = v_student.id;

  PERFORM set_config('app.internal_rpc', '1', true);
  UPDATE public.profiles SET quota = v_max_quota WHERE id = v_student.id;

  RETURN jsonb_build_object('ok', true, 'message', format('Issued "%s" to %s (%s).', v_book.title, v_student.name, v_student.usn));
END;
$$;

CREATE OR REPLACE FUNCTION public.rpc_borrow_book(p_book_id text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
  IF auth.uid() IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Authentication required.');
  END IF;
  RETURN public._issue_book_internal(p_book_id, auth.uid());
END;
$$;

CREATE OR REPLACE FUNCTION public.rpc_issue_book(p_book_id text, p_student_usn text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_target_id uuid;
BEGIN
  IF NOT public.is_staff() THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Librarian or Developer clearance required.');
  END IF;
  SELECT id INTO v_target_id FROM public.profiles WHERE upper(usn) = upper(trim(p_student_usn));
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Student "' || p_student_usn || '" not found.');
  END IF;
  RETURN public._issue_book_internal(p_book_id, v_target_id);
END;
$$;

CREATE OR REPLACE FUNCTION public.rpc_return_book(p_book_id text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_book RECORD;
  v_student RECORD;
  v_is_overdue boolean;
  v_punctuality text;
  v_delta int;
  v_new_score int;
  v_new_quota int;
  v_grace int;
  v_next RECORD;
  v_hold_notice text := '';
BEGIN
  IF auth.uid() IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Authentication required.');
  END IF;

  SELECT * INTO v_book FROM public.books WHERE upper(id) = upper(trim(p_book_id)) FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Book not found.');
  END IF;

  IF v_book.status <> 'Borrowed' OR v_book.holder_id IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'This book is not currently checked out.');
  END IF;

  IF NOT public.is_staff() AND v_book.holder_id <> auth.uid() THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Book is checked out to another user.');
  END IF;

  v_is_overdue := (v_book.due_at IS NOT NULL AND now() > v_book.due_at);
  v_punctuality := CASE WHEN v_is_overdue THEN 'Overdue' ELSE 'On Time' END;
  v_delta := CASE WHEN v_is_overdue THEN -5 ELSE 10 END;

  SELECT * INTO v_student FROM public.profiles WHERE id = v_book.holder_id FOR UPDATE;
  IF FOUND THEN
    v_new_score := GREATEST(0, LEAST(100, v_student.score + v_delta));
    v_new_quota := public.get_max_quota(v_new_score);

    INSERT INTO public.borrow_history (student_id, student_usn, book_id, title, borrowed_at, returned_at, status)
    VALUES (v_student.id, v_student.usn, v_book.id, v_book.title, v_book.borrowed_at, now(), v_punctuality);

    PERFORM set_config('app.internal_rpc', '1', true);
    UPDATE public.profiles SET score = v_new_score, quota = v_new_quota WHERE id = v_student.id;
  END IF;

  SELECT grace_period_hours INTO v_grace FROM public.library_settings WHERE id = 1;
  v_grace := COALESCE(v_grace, 24);

  SELECT w.student_id, w.student_usn INTO v_next
  FROM public.waitlists w
  WHERE w.book_id = v_book.id
  ORDER BY w.created_at ASC, w.id ASC
  LIMIT 1;

  IF FOUND THEN
    UPDATE public.books
    SET status = 'Waitlisted',
        holder_id = NULL,
        holder_usn = NULL,
        borrowed_at = NULL,
        due_at = NULL,
        reserved_for_id = v_next.student_id,
        reserved_for_usn = v_next.student_usn,
        hold_expires_at = now() + make_interval(hours => v_grace)
    WHERE id = v_book.id;
    v_hold_notice := format(' Priority hold activated for %s (%sh grace).', v_next.student_usn, v_grace);
  ELSE
    UPDATE public.books
    SET status = 'Available',
        holder_id = NULL,
        holder_usn = NULL,
        borrowed_at = NULL,
        due_at = NULL,
        reserved_for_id = NULL,
        reserved_for_usn = NULL,
        hold_expires_at = NULL
    WHERE id = v_book.id;
  END IF;

  RETURN jsonb_build_object(
    'ok', true,
    'message', format('Returned "%s". %s%s',
      v_book.title,
      CASE WHEN v_is_overdue THEN 'Overdue return (-5 loyalty pts).' ELSE 'On-time return (+10 loyalty pts)!' END,
      v_hold_notice)
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.rpc_join_waitlist(p_book_id text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_book RECORD;
  v_profile RECORD;
  v_pos int;
BEGIN
  IF auth.uid() IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Authentication required.');
  END IF;
  SELECT * INTO v_book FROM public.books WHERE upper(id) = upper(trim(p_book_id)) FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Book not found.');
  END IF;
  SELECT * INTO v_profile FROM public.profiles WHERE id = auth.uid();
  IF v_book.holder_id = auth.uid() THEN
    RETURN jsonb_build_object('ok', false, 'error', 'You already hold this book.');
  END IF;

  INSERT INTO public.waitlists (book_id, student_id, student_usn)
  VALUES (v_book.id, auth.uid(), v_profile.usn)
  ON CONFLICT (book_id, student_id) DO NOTHING;

  SELECT count(*) INTO v_pos FROM public.waitlists WHERE book_id = v_book.id;
  RETURN jsonb_build_object('ok', true, 'message', format('Added to waitlist (#%s) for "%s".', v_pos, v_book.title));
END;
$$;

CREATE OR REPLACE FUNCTION public.rpc_leave_waitlist(p_book_id text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_book RECORD;
  v_grace int;
  v_next RECORD;
BEGIN
  IF auth.uid() IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Authentication required.');
  END IF;
  SELECT * INTO v_book FROM public.books WHERE upper(id) = upper(trim(p_book_id)) FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Book not found.');
  END IF;

  DELETE FROM public.waitlists WHERE book_id = v_book.id AND student_id = auth.uid();

  IF v_book.status = 'Waitlisted' AND v_book.reserved_for_id = auth.uid() THEN
    SELECT grace_period_hours INTO v_grace FROM public.library_settings WHERE id = 1;
    v_grace := COALESCE(v_grace, 24);
    SELECT student_id, student_usn INTO v_next
    FROM public.waitlists WHERE book_id = v_book.id ORDER BY created_at ASC, id ASC LIMIT 1;

    IF FOUND THEN
      UPDATE public.books
      SET reserved_for_id = v_next.student_id,
          reserved_for_usn = v_next.student_usn,
          hold_expires_at = now() + make_interval(hours => v_grace)
      WHERE id = v_book.id;
    ELSE
      UPDATE public.books
      SET status = 'Available', reserved_for_id = NULL, reserved_for_usn = NULL, hold_expires_at = NULL
      WHERE id = v_book.id;
    END IF;
  END IF;

  RETURN jsonb_build_object('ok', true, 'message', format('Removed from waitlist for "%s".', v_book.title));
END;
$$;

CREATE OR REPLACE FUNCTION public.rpc_release_hold(p_book_id text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_book RECORD;
  v_grace int;
  v_next RECORD;
BEGIN
  IF NOT public.is_staff() THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Staff clearance required.');
  END IF;
  SELECT * INTO v_book FROM public.books WHERE upper(id) = upper(trim(p_book_id)) FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Book not found.');
  END IF;

  IF v_book.reserved_for_id IS NOT NULL THEN
    DELETE FROM public.waitlists WHERE book_id = v_book.id AND student_id = v_book.reserved_for_id;
  END IF;

  SELECT grace_period_hours INTO v_grace FROM public.library_settings WHERE id = 1;
  v_grace := COALESCE(v_grace, 24);

  SELECT student_id, student_usn INTO v_next
  FROM public.waitlists WHERE book_id = v_book.id ORDER BY created_at ASC, id ASC LIMIT 1;

  IF FOUND THEN
    UPDATE public.books
    SET status = 'Waitlisted',
        reserved_for_id = v_next.student_id,
        reserved_for_usn = v_next.student_usn,
        hold_expires_at = now() + make_interval(hours => v_grace)
    WHERE id = v_book.id;
  ELSE
    UPDATE public.books
    SET status = 'Available', reserved_for_id = NULL, reserved_for_usn = NULL, hold_expires_at = NULL
    WHERE id = v_book.id;
  END IF;

  RETURN jsonb_build_object('ok', true, 'message', 'Hold released.');
END;
$$;

CREATE OR REPLACE FUNCTION public.rpc_adjust_student_score(p_student_usn text, p_delta int)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_student RECORD;
  v_new_score int;
  v_new_quota int;
BEGIN
  IF NOT public.is_staff() THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Staff clearance required.');
  END IF;
  SELECT * INTO v_student FROM public.profiles WHERE upper(usn) = upper(trim(p_student_usn)) FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Student not found.');
  END IF;

  v_new_score := GREATEST(0, LEAST(100, v_student.score + p_delta));
  v_new_quota := public.get_max_quota(v_new_score);

  PERFORM set_config('app.internal_rpc', '1', true);
  UPDATE public.profiles SET score = v_new_score, quota = v_new_quota WHERE id = v_student.id;

  RETURN jsonb_build_object('ok', true, 'message', format('Score updated to %s/100 (Quota: %s books).', v_new_score, v_new_quota));
END;
$$;

CREATE OR REPLACE FUNCTION public.rpc_update_settings(p_days int, p_hours int, p_grace int)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
  IF NOT public.is_staff() THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Staff clearance required.');
  END IF;
  IF p_days < 0 OR p_days > 30 OR p_hours < 0 OR p_hours > 23 OR p_grace < 1 OR p_grace > 72 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Settings values out of valid bounds.');
  END IF;
  IF p_days = 0 AND p_hours = 0 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Loan duration must be at least 1 hour or 1 day.');
  END IF;

  UPDATE public.library_settings
  SET default_loan_days = p_days,
      default_loan_hours = p_hours,
      grace_period_hours = p_grace,
      updated_at = now()
  WHERE id = 1;

  RETURN jsonb_build_object('ok', true, 'message', format('Policy updated: %sd %sh loan, %sh grace hold.', p_days, p_hours, p_grace));
END;
$$;

CREATE OR REPLACE FUNCTION public.rpc_toggle_event_rsvp(p_event_id text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_evt RECORD;
  v_profile RECORD;
  v_count int;
  v_exists boolean;
BEGIN
  IF auth.uid() IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Authentication required.');
  END IF;
  SELECT * INTO v_evt FROM public.events WHERE id = p_event_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Event not found.');
  END IF;
  SELECT * INTO v_profile FROM public.profiles WHERE id = auth.uid();

  SELECT EXISTS(
    SELECT 1 FROM public.event_participants WHERE event_id = p_event_id AND student_id = auth.uid()
  ) INTO v_exists;

  IF v_exists THEN
    DELETE FROM public.event_participants WHERE event_id = p_event_id AND student_id = auth.uid();
    RETURN jsonb_build_object('ok', true, 'joined', false, 'message', format('Cancelled RSVP for "%s".', v_evt.title));
  END IF;

  SELECT count(*) INTO v_count FROM public.event_participants WHERE event_id = p_event_id;
  IF v_count >= v_evt.capacity THEN
    RETURN jsonb_build_object('ok', false, 'error', 'This event has reached full seat capacity.');
  END IF;

  INSERT INTO public.event_participants (event_id, student_id, student_usn)
  VALUES (p_event_id, auth.uid(), v_profile.usn);

  RETURN jsonb_build_object('ok', true, 'joined', true, 'message', format('RSVP confirmed for "%s"!', v_evt.title));
END;
$$;

CREATE OR REPLACE FUNCTION public.rpc_librarian_reset_catalog()
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
  IF NOT public.is_staff() THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Staff clearance required.');
  END IF;
  DELETE FROM public.waitlists;
  DELETE FROM public.borrow_history;
  DELETE FROM public.event_participants;
  DELETE FROM public.events;
  DELETE FROM public.books;
  UPDATE public.library_settings
  SET default_loan_days = 14, default_loan_hours = 0, grace_period_hours = 24, updated_at = now()
  WHERE id = 1;
  RETURN jsonb_build_object('ok', true, 'message', 'Library catalog, holds, history, and events reset to raw empty state.');
END;
$$;

CREATE OR REPLACE FUNCTION public.rpc_dev_force_overdue()
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_updated int;
BEGIN
  IF NOT public.is_developer() THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Developer clearance required.');
  END IF;
  UPDATE public.books
  SET due_at = now() - interval '2 hours'
  WHERE status = 'Borrowed';
  GET DIAGNOSTICS v_updated = ROW_COUNT;
  RETURN jsonb_build_object('ok', true, 'count', v_updated, 'message', format('Marked %s active loan(s) overdue (-2h).', v_updated));
END;
$$;

-- Restrict direct public execution and grant only to authenticated
REVOKE ALL ON FUNCTION public._issue_book_internal(text, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rpc_reconcile_expired_holds() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rpc_borrow_book(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rpc_issue_book(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rpc_return_book(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rpc_join_waitlist(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rpc_leave_waitlist(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rpc_release_hold(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rpc_adjust_student_score(text, int) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rpc_update_settings(int, int, int) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rpc_toggle_event_rsvp(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rpc_librarian_reset_catalog() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.rpc_dev_force_overdue() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.rpc_reconcile_expired_holds() TO authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_borrow_book(text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_issue_book(text, text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_return_book(text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_join_waitlist(text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_leave_waitlist(text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_release_hold(text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_adjust_student_score(text, int) TO authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_update_settings(int, int, int) TO authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_toggle_event_rsvp(text) TO authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_librarian_reset_catalog() TO authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_dev_force_overdue() TO authenticated;

-- ----------------------------------------------------------------------------
-- 5. REALTIME PUBLICATION
-- ----------------------------------------------------------------------------
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_publication WHERE pubname = 'supabase_realtime') THEN
    ALTER PUBLICATION supabase_realtime ADD TABLE public.books;
    ALTER PUBLICATION supabase_realtime ADD TABLE public.waitlists;
    ALTER PUBLICATION supabase_realtime ADD TABLE public.events;
    ALTER PUBLICATION supabase_realtime ADD TABLE public.event_participants;
    ALTER PUBLICATION supabase_realtime ADD TABLE public.library_settings;
    ALTER PUBLICATION supabase_realtime ADD TABLE public.profiles;
  END IF;
EXCEPTION WHEN duplicate_object THEN
  NULL;
END $$;
