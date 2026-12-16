-- #####################################################################
-- ONLINE CONCERNS: save sex for the resident.
-- A concern lives ONLY in concern_reports (concerns.php).  It never creates a
-- health report: health_reports (health-reports.php) holds visits recorded by staff.
-- Run from this line to the end of the file (safe to run again).
-- #####################################################################
SET ROLE agap_owner;
SET search_path = agapbayan, public;

-- Earlier versions copied every concern into health_reports.  That link is gone.
-- (If you already have such copies, see the optional clean-up at the bottom of this block.)
DROP FUNCTION IF EXISTS fn_concern_to_report(bigint);

CREATE OR REPLACE FUNCTION trg_concern_reports_ai() RETURNS trigger
LANGUAGE plpgsql SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_sex text := current_setting('agapbayan.sex', true);   -- set by guest.php
BEGIN
  IF v_sex IN ('M', 'F') THEN
    UPDATE residents SET sex = v_sex WHERE resident_id = NEW.resident_id AND sex IS NULL;
  END IF;
  -- civil status applies to a resident registered by this submission (never overwrites saved records)
  IF current_setting('agapbayan.civil', true) IN ('Single', 'Married', 'Widowed', 'Separated') THEN
    UPDATE residents SET civil_status = current_setting('agapbayan.civil', true)
    WHERE  resident_id = NEW.resident_id AND registered_via = 'portal' AND created_at = now();
  END IF;
  RETURN NULL;
END $$;

DROP TRIGGER IF EXISTS trg_concern_reports_ai ON concern_reports;
CREATE TRIGGER trg_concern_reports_ai
  AFTER INSERT ON concern_reports
  FOR EACH ROW EXECUTE FUNCTION trg_concern_reports_ai();

REVOKE ALL ON FUNCTION trg_concern_reports_ai() FROM PUBLIC;

CREATE OR REPLACE FUNCTION fn_submit_concern(
  p_last_name text, p_first_name text, p_middle_initial text, p_birth_date date, p_contact_no text,
  p_category text, p_purok_id integer, p_address_line text, p_description text, p_resident_id bigint DEFAULT NULL)
RETURNS TABLE (out_concern_id bigint, out_reference_no text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
DECLARE
  v_id      bigint;
  v_last    text := btrim(coalesce(p_last_name, ''));
  v_first   text := btrim(coalesce(p_first_name, ''));
  v_mid     text := fn_clean_middle(p_middle_initial);
  v_contact text := btrim(coalesce(p_contact_no, ''));
  v_addr    text := nullif(btrim(coalesce(p_address_line, '')), '');
  v_name    text;
BEGIN
  IF v_last = '' OR v_first = '' THEN
    RAISE EXCEPTION 'First and last name are required' USING ERRCODE = '22023';
  END IF;
  IF v_contact !~ '^[0-9+() -]{7,20}$' THEN
    RAISE EXCEPTION 'A valid contact number is required' USING ERRCODE = '22023';
  END IF;
  IF p_purok_id IS NULL AND char_length(coalesce(v_addr, '')) < 5 THEN
    RAISE EXCEPTION 'Provide your purok or an exact address / landmark' USING ERRCODE = '22023';
  END IF;
  v_name := concat_ws(' ', v_first, CASE WHEN v_mid IS NOT NULL THEN v_mid || '.' END, v_last);

  IF (SELECT count(*) FROM concern_reports c
      WHERE  lower(c.reporter_name) = lower(v_name)
        AND  c.reporter_birth_date  = p_birth_date
        AND  c.created_at > now() - interval '1 day') >= 5 THEN
    RAISE EXCEPTION 'Too many concerns submitted today' USING ERRCODE = '54000';
  END IF;

  INSERT INTO concern_reports (reporter_name, reporter_last_name, reporter_first_name, reporter_middle_name,
                               reporter_birth_date, contact_no, category, purok_id, address_line,
                               resident_id, description)
  VALUES (v_name, v_last, v_first, v_mid,
          p_birth_date, v_contact, p_category, p_purok_id, v_addr, p_resident_id, btrim(p_description))
  RETURNING concern_id INTO v_id;

  -- a concern is tracked by its own CR- number (health reports use REP- numbers)
  RETURN QUERY SELECT v_id, 'CR-' || lpad(v_id::text, 6, '0');
END $$;

-- Guests identify a record by reference number + last and first name (no birthday).
--   CR-000123 : a CONCERN the guest sent (concern_reports only)
--   #123/REP-123 : a HEALTH REPORT recorded by staff for that resident (health_reports only)
-- The two are separate records; a concern never has a health report behind it.
DROP FUNCTION IF EXISTS fn_track_concern(text, date);
CREATE OR REPLACE FUNCTION fn_track_concern(p_reference_no text, p_last_name text, p_first_name text)
RETURNS TABLE (reference_no text, category text, purok_name text, status text,
               public_note text, created_at timestamptz, updated_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  -- 1) a concern (CR-)
  SELECT ('CR-' || lpad(c.concern_id::text, 6, '0'))::text, c.category::text, p.purok_name::text,
         c.status::text, c.public_note::text, c.created_at, c.updated_at
  FROM   concern_reports c
  LEFT   JOIN puroks p ON p.purok_id = c.purok_id
  WHERE  c.concern_id = CASE WHEN upper(btrim(p_reference_no)) ~ '^CR-[0-9]{1,12}$'
                             THEN substring(upper(btrim(p_reference_no)) from 4)::bigint END
    AND  lower(btrim(c.reporter_last_name))  = lower(btrim(p_last_name))
    AND  lower(btrim(c.reporter_first_name)) = lower(btrim(p_first_name))
  UNION ALL
  -- 2) a health report recorded by staff (# / REP-)
  SELECT ('#' || h.report_id)::text, s.service_name::text, hp.purok_name::text,
         CASE h.status WHEN 'Pending' THEN 'Received' WHEN 'In Progress' THEN 'Under Review'
                       WHEN 'Completed' THEN 'Resolved' WHEN 'Referred' THEN 'Resolved'
                       WHEN 'Cancelled' THEN 'Closed' ELSE h.status::text END,
         NULL::text, h.created_at, h.updated_at
  FROM   health_reports h
  JOIN   residents r       ON r.resident_id = h.resident_id
  JOIN   health_services s ON s.service_id = h.service_id
  LEFT   JOIN puroks hp    ON hp.purok_id = h.purok_id
  WHERE  h.report_id = CASE WHEN btrim(p_reference_no) ~ '^#?[0-9]{1,12}$'
                            THEN ltrim(btrim(p_reference_no), '#')::bigint END
    AND  lower(btrim(r.last_name))  = lower(btrim(p_last_name))
    AND  lower(btrim(r.first_name)) = lower(btrim(p_first_name))
$$;
GRANT EXECUTE ON FUNCTION fn_track_concern(text, text, text) TO agap_guest;

-- A verified resident's own CONCERNS (concern_reports only; never health_reports)
CREATE OR REPLACE FUNCTION fn_my_concerns(p_resident_id bigint)
RETURNS TABLE (reference_no text, category text, purok_name text, description text,
               status text, public_note text, created_at timestamptz, updated_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT ('CR-' || lpad(c.concern_id::text, 6, '0'))::text, c.category::text, p.purok_name::text,
         c.description, c.status::text, c.public_note::text, c.created_at, c.updated_at
  FROM   residents r
  JOIN   concern_reports c
         ON  c.resident_id = r.resident_id
         OR (c.reporter_birth_date = r.birth_date
             AND lower(c.reporter_name) IN (
                   lower(r.first_name || ' ' || r.last_name),
                   lower(r.first_name || ' ' || COALESCE(r.middle_name || ' ', '') || r.last_name)))
  LEFT   JOIN puroks p ON p.purok_id = c.purok_id
  WHERE  r.resident_id = p_resident_id AND r.is_active
  ORDER  BY c.created_at DESC, c.concern_id DESC
  LIMIT  50
$$;

-- Concerns sent before this change
UPDATE concern_reports
SET    resident_id = fn_resolve_resident(reporter_last_name, reporter_first_name, reporter_middle_name,
                                         reporter_birth_date, contact_no, purok_id, address_line)
WHERE  resident_id IS NULL AND reporter_last_name IS NOT NULL AND reporter_first_name IS NOT NULL;

RESET ROLE;


-- #####################################################################
-- RESIDENT EDITING: load one resident for the Edit form
-- Run from this line to the end of the file (safe to run again).
-- #####################################################################
SET ROLE agap_owner;
SET search_path = agapbayan, public;

CREATE OR REPLACE FUNCTION fn_get_resident(p_resident_id bigint)
RETURNS TABLE (resident_id bigint, purok_id integer, first_name text, middle_name text, last_name text,
               sex text, birth_date date, civil_status text, contact_no text, address_line text, is_pwd boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT r.resident_id, r.purok_id, r.first_name::text, r.middle_name::text, r.last_name::text,
         r.sex::text, r.birth_date, r.civil_status::text, r.contact_no::text, r.address_line::text, r.is_pwd
  FROM   residents r
  WHERE  r.resident_id = p_resident_id AND r.is_active
$$;

REVOKE ALL ON FUNCTION fn_get_resident(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_get_resident(bigint) TO agap_health_worker, agap_admin;

RESET ROLE;


-- #####################################################################
-- STAFF LIST + CONCERNS REVIEW PAGE
--   * fn_list_users(): staff list for the Admin Console (never returns password hashes)
--   * fn_list_concerns(): now also returns purok_id, the linked health report id and its status
--   * fn_list_puroks(): readable by staff (concerns.php purok dropdown)
-- Run from this line to the end of the file (safe to run again).
-- #####################################################################
SET ROLE agap_owner;
SET search_path = agapbayan, public;

CREATE OR REPLACE FUNCTION fn_list_users()
RETURNS TABLE (user_id integer, username text, full_name text, email text, role text, is_active boolean,
               locked_until timestamptz, last_login_at timestamptz, created_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT u.user_id, u.username::text, u.full_name::text, u.email::text, u.role::text, u.is_active,
         u.locked_until, u.last_login_at, u.created_at
  FROM   users u
  ORDER  BY u.is_active DESC, u.role, lower(u.full_name)
$$;
REVOKE ALL ON FUNCTION fn_list_users() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_list_users() TO agap_admin;

DROP FUNCTION IF EXISTS fn_list_concerns(text, integer, integer);
CREATE OR REPLACE FUNCTION fn_list_concerns(
  p_status text DEFAULT NULL, p_limit integer DEFAULT 50, p_offset integer DEFAULT 0)
RETURNS TABLE (concern_id bigint, reference_no text, reporter_name text, reporter_birth_date date,
               contact_no text, category text, purok_id integer, purok_name text, description text, status text,
               public_note text, created_at timestamptz, updated_at timestamptz, reporter_address text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = agapbayan, public, pg_temp
AS $$
  SELECT c.concern_id, ('CR-' || lpad(c.concern_id::text, 6, '0'))::text, c.reporter_name::text,
         c.reporter_birth_date, c.contact_no::text, c.category::text, c.purok_id, p.purok_name::text,
         c.description, c.status::text, c.public_note::text, c.created_at, c.updated_at,
         c.address_line::text
  FROM   concern_reports c
  LEFT   JOIN puroks p ON p.purok_id = c.purok_id
  WHERE  p_status IS NULL OR c.status = p_status
  ORDER  BY c.created_at DESC, c.concern_id DESC
  LIMIT  LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200)
  OFFSET GREATEST(COALESCE(p_offset, 0), 0)
$$;
REVOKE ALL ON FUNCTION fn_list_concerns(text, integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fn_list_concerns(text, integer, integer) TO agap_health_worker, agap_admin;

GRANT EXECUTE ON FUNCTION fn_list_puroks() TO agap_health_worker, agap_admin;

RESET ROLE;


-- #####################################################################
-- CONCERNS vs HEALTH REPORTS: separate them for databases built earlier
--   concern_reports  = what a resident SENDS (public "Report a Concern") -> concerns.php
--   health_reports   = a visit/case RECORDED BY STAFF                    -> health-reports.php
-- Run from this line to the end of the file (safe to run again).
-- #####################################################################
SET ROLE agap_owner;
SET search_path = agapbayan, public;

-- OPTIONAL clean-up (off by default): health reports that older versions copied from concerns.
-- They are recognisable by remarks starting "Submitted online". Only ones nobody has started
-- working on (status Pending) are removed; review the SELECT first, then remove the /* and */.
--
-- SELECT report_id, resident_id, chief_complaint, remarks, created_at
--   FROM health_reports WHERE remarks LIKE 'Submitted online%' AND status = 'Pending' ORDER BY report_id;
--
-- /*
-- DELETE FROM health_reports
--  WHERE remarks LIKE 'Submitted online%' AND status = 'Pending';
-- */

-- The concern -> report link is no longer used.
DROP INDEX IF EXISTS idx_cr_report;
ALTER TABLE concern_reports DROP COLUMN IF EXISTS report_id;

RESET ROLE;
