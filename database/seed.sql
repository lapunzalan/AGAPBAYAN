-- AGAPBAYAN  |  seed.sql  |  Large-scale synthetic data (generate_series)
-- Normally invoked automatically by database.sql when -v load_seed=1 is passed
-- (which runs BEFORE indexes and triggers so 1M rows load fast without row-by-row auditing).
-- If running standalone on an existing schema: psql -U postgres -d agapbayan -f seed.sql-- Idempotent: each block seeds only when its target table is empty.
-- Expected runtime: ~1-3 minutes on a modest XAMPP-class machine.
--
-- Volumes:  7 puroks | 5 users | 12 services | 25,000 residents
--           1,000,000 health_reports | 30 inventory items
--           ~300,000 inventory_transactions | 12 announcements
-- All data is SYNTHETIC. Names/addresses are fictional placeholders.
-- =====================================================================
\set ON_ERROR_STOP on
SET ROLE agap_owner;
SET search_path = agapbayan, public;
SELECT setseed(0.2026);                 -- reproducible randomness
\timing on

-- ---------------------------------------------------------------------
-- 1. Puroks (placeholder names: replace with the barangay's real puroks)
-- ---------------------------------------------------------------------
INSERT INTO puroks (purok_name, description, household_count) VALUES
  ('Purok 1', 'Poblacion side / near barangay hall', 180),
  ('Purok 2', 'Along the national road',             210),
  ('Purok 3', 'Near the elementary school',          165),
  ('Purok 4', 'Upper sitio',                         140),
  ('Purok 5', 'Near the chapel',                     195),
  ('Purok 6', 'Farm-to-market road',                 120),
  ('Purok 7', 'Riverside',                           105)
ON CONFLICT (purok_name) DO NOTHING;

-- ---------------------------------------------------------------------
-- 2. Staff users.  DEFAULT SEED PASSWORD = 'ChangeMe!2026'  (CHANGE IT!)
--    bcrypt via pgcrypto; PHP password_verify() accepts these hashes.
-- ---------------------------------------------------------------------
INSERT INTO users (username, password_hash, full_name, email, role) VALUES
  ('admin',      crypt('ChangeMe!2026', gen_salt('bf', 10)), 'Barangay Administrator', 'admin@example.invalid',  'admin'),
  ('bhw_maria',  crypt('ChangeMe!2026', gen_salt('bf', 10)), 'Maria Dela Cruz',        'maria@example.invalid',  'health_worker'),
  ('bhw_jose',   crypt('ChangeMe!2026', gen_salt('bf', 10)), 'Jose Reyes',             'jose@example.invalid',   'health_worker'),
  ('bhw_ana',    crypt('ChangeMe!2026', gen_salt('bf', 10)), 'Ana Villanueva',         'ana@example.invalid',    'health_worker'),
  ('bhw_ramon',  crypt('ChangeMe!2026', gen_salt('bf', 10)), 'Ramon Magsino',          'ramon@example.invalid',  'health_worker')
ON CONFLICT (lower(username)) DO NOTHING;

-- ---------------------------------------------------------------------
-- 3. Health services
-- ---------------------------------------------------------------------
INSERT INTO health_services (service_code, service_name, category, description) VALUES
  ('CONSULT',  'General Consultation',        'Consultation',  'Walk-in medical consultation'),
  ('BPCHECK',  'Blood Pressure Monitoring',   'Screening',     'BP check and hypertension follow-up'),
  ('IMMUN',    'Child Immunization',          'Immunization',  'EPI vaccines for children'),
  ('PRENATAL', 'Prenatal Checkup',            'Maternal Care', 'Antenatal visits'),
  ('POSTNATAL','Postnatal Checkup',           'Maternal Care', 'Postpartum visits'),
  ('FAMPLAN',  'Family Planning Counseling',  'Maternal Care', 'Counseling and supplies'),
  ('NUTRI',    'Nutrition Monitoring',        'Nutrition',     'Weighing and OPT for under-fives'),
  ('DENTAL',   'Dental Check',                'Dental',        'Basic dental screening'),
  ('DIABETES', 'Diabetes Screening',          'Screening',     'Blood sugar monitoring'),
  ('WOUND',    'Wound Care',                  'Consultation',  'Minor wound dressing'),
  ('REFER',    'Referral to RHU/Hospital',    'Referral',      'Referral for advanced care'),
  ('HOMEVISIT','Home Visit',                  'Consultation',  'BHW home visitation')
ON CONFLICT (service_code) DO NOTHING;

-- ---------------------------------------------------------------------
-- 4. Residents: 25,000 (skipped if residents already exist)
--    Every resident gets a middle initial and a contact number.
-- ---------------------------------------------------------------------
WITH cfg AS (
  SELECT
    ARRAY['Maria','Ana','Rosa','Luz','Gloria','Elena','Teresita','Carmen','Josefina','Liza','Jenny','Angelica',
          'Mary Grace','Cristina','Marites','Lorna','Rowena','Shiela','Joy','Cherry','Marilou','Aileen','Bea','Nina']::text[] AS fem,
    ARRAY['Jose','Juan','Pedro','Ramon','Antonio','Roberto','Ricardo','Eduardo','Mark','John','Carlo','Jayson',
          'Rodel','Rey','Noel','Dennis','Arnel','Allan','Jun','Michael','Christian','Joel','Ben','Rico']::text[] AS male,
    ARRAY['Dela Cruz','Reyes','Santos','Garcia','Magsino','Villanueva','Mendoza','Bautista','Aquino','Ramos','Castillo',
          'Flores','Gonzales','Lopez','Perez','Navarro','Macalintal','Dimaano','Atienza','Layog','Landicho','Maranan',
          'Panganiban','Malabanan','Comia','Hernandez','Pasia','Manalo']::text[] AS lastn,
    ARRAY['Sunflower St.','Rizal St.','Mabini St.','Bonifacio St.','Mango Ave.','Narra St.','Acacia Rd.','Riverside Rd.']::text[] AS streets
),
pk AS (
  SELECT array_agg(purok_id ORDER BY purok_id) AS ids FROM puroks
),
base AS MATERIALIZED (
  SELECT g,
         (random() < 0.51)                         AS is_f,
         random() AS r_fn, random() AS r_mn, random() AS r_ln, random() AS r_pk,
         random() AS r_civ, random() AS r_pwd, random() AS r_st,
         (30 + floor(power(random(), 1.4) * 32850))::int AS age_days,
         floor(random() * 1000000000)::bigint      AS phone
  FROM generate_series(1, 25000) AS g
)
INSERT INTO residents (purok_id, first_name, middle_name, last_name, sex, birth_date,
                       civil_status, contact_no, address_line, is_pwd)
SELECT
  pk.ids[1 + floor(b.r_pk * cardinality(pk.ids))::int],
  CASE WHEN b.is_f THEN cfg.fem[1  + floor(b.r_fn * cardinality(cfg.fem))::int]
                   ELSE cfg.male[1 + floor(b.r_fn * cardinality(cfg.male))::int] END,
  left(cfg.lastn[1 + floor(b.r_mn * cardinality(cfg.lastn))::int], 1),   -- middle INITIAL (one letter)
  cfg.lastn[1 + floor(b.r_ln * cardinality(cfg.lastn))::int],
  CASE WHEN b.is_f THEN 'F' ELSE 'M' END,
  current_date - b.age_days,
  CASE WHEN b.age_days < 6570 THEN 'Single'
       WHEN b.r_civ < 0.35 THEN 'Single'
       WHEN b.r_civ < 0.80 THEN 'Married'
       WHEN b.r_civ < 0.90 THEN 'Widowed'
       ELSE 'Separated' END,
  '09' || lpad(b.phone::text, 9, '0'),   -- every resident has a contact number (required by the portal)
  ((b.g % 300) + 1)::text || ' ' || cfg.streets[1 + floor(b.r_st * cardinality(cfg.streets))::int]
      || ', Brgy. San Francisco, Santo Tomas, Batangas',
  (b.r_pwd < 0.02)
FROM base b CROSS JOIN cfg CROSS JOIN pk
WHERE NOT EXISTS (SELECT 1 FROM residents);

-- ---------------------------------------------------------------------
-- 5. Inventory items (stock starts at 0; recomputed in step 8)
--    Two items are deliberately EXPIRED to exercise validation/reporting.
-- ---------------------------------------------------------------------
INSERT INTO inventory_items (sku, item_name, category, unit, reorder_level, expiry_date) VALUES
  ('MED-001','Paracetamol 500mg tablet',      'Medicine',       'tablet', 500, current_date + 540),
  ('MED-002','Amoxicillin 500mg capsule',     'Medicine',       'capsule',300, current_date + 420),
  ('MED-003','Cotrimoxazole 400/80mg tablet', 'Medicine',       'tablet', 200, current_date + 365),
  ('MED-004','Losartan 50mg tablet',          'Medicine',       'tablet', 400, current_date + 600),
  ('MED-005','Amlodipine 5mg tablet',         'Medicine',       'tablet', 400, current_date + 600),
  ('MED-006','Metformin 500mg tablet',        'Medicine',       'tablet', 300, current_date + 500),
  ('MED-007','Cetirizine 10mg tablet',        'Medicine',       'tablet', 200, current_date + 450),
  ('MED-008','Salbutamol nebule',             'Medicine',       'nebule', 100, current_date + 300),
  ('MED-009','Oral Rehydration Salts',        'Medicine',       'sachet', 300, current_date + 700),
  ('MED-010','Ibuprofen 200mg tablet',        'Medicine',       'tablet', 300, current_date - 20),   -- EXPIRED
  ('MED-011','Mefenamic acid 500mg capsule',  'Medicine',       'capsule',300, current_date + 380),
  ('MED-012','Ferrous sulfate + folic acid',  'Medicine',       'tablet', 400, current_date + 480),
  ('MED-013','Vitamin A 200,000 IU capsule',  'Medicine',       'capsule',150, current_date + 260),
  ('MED-014','Multivitamins drops',           'Medicine',       'bottle',  80, current_date + 330),
  ('MED-015','Mebendazole 500mg tablet',      'Medicine',       'tablet', 100, current_date - 45),   -- EXPIRED
  ('VAC-001','BCG vaccine',                   'Vaccine',        'vial',    20, current_date + 120),
  ('VAC-002','Pentavalent vaccine',           'Vaccine',        'vial',    30, current_date + 150),
  ('VAC-003','Oral polio vaccine',            'Vaccine',        'vial',    25, current_date + 140),
  ('VAC-004','MMR vaccine',                   'Vaccine',        'vial',    25, current_date + 180),
  ('VAC-005','Tetanus toxoid',                'Vaccine',        'vial',    30, current_date + 200),
  ('SUP-001','Disposable syringe 3mL',        'Medical Supply', 'piece',  500, current_date + 900),
  ('SUP-002','Alcohol 70% 500mL',             'Hygiene',        'bottle', 100, current_date + 700),
  ('SUP-003','Surgical gloves (box of 100)',  'Medical Supply', 'box',     50, current_date + 800),
  ('SUP-004','Gauze pad 4x4',                 'Medical Supply', 'pack',   150, current_date + 800),
  ('SUP-005','Face mask (box of 50)',         'Medical Supply', 'box',     60, current_date + 650),
  ('SUP-006','Cotton balls 100g',             'Medical Supply', 'pack',   100, NULL),
  ('SUP-007','Povidone-iodine 120mL',         'Medicine',       'bottle',  80, current_date + 500),
  ('EQP-001','Digital thermometer',           'Equipment',      'piece',   10, NULL),
  ('EQP-002','BP apparatus (digital)',        'Equipment',      'piece',    5, NULL),
  ('EQP-003','Pulse oximeter',                'Equipment',      'piece',    5, NULL)
ON CONFLICT (sku) DO NOTHING;

-- ---------------------------------------------------------------------
-- 6. HEALTH_REPORTS: 1,000,000 rows via generate_series()
--    * resident / service / staff chosen randomly from REAL parent rows
--      (guaranteed valid foreign keys)
--    * purok_id copied from the chosen resident (consistent snapshot)
--    * visit dates spread over the last 3 years; only the most recent
--      14 days contain Pending / In Progress rows (realistic work queue)
--    * every CHECK constraint is satisfied by construction
-- ---------------------------------------------------------------------
DROP TABLE IF EXISTS tmp_res;
CREATE TEMP TABLE tmp_res AS
  SELECT row_number() OVER (ORDER BY resident_id)::int AS rn, resident_id, purok_id
  FROM   residents WHERE is_active;
CREATE UNIQUE INDEX ON tmp_res (rn);
ANALYZE tmp_res;

WITH cfg AS (
  SELECT
    ARRAY['Fever','Cough and colds','Headache','Hypertension follow-up','Prenatal checkup','Child immunization',
          'Diarrhea','Skin rash','Dizziness','Body pain','Dental concern','Diabetes monitoring',
          'Wound dressing','Family planning counseling']::text[] AS complaints,
    ARRAY['Viral fever','Acute respiratory infection','Tension headache','Essential hypertension','Normal pregnancy',
          'Immunization given','Acute gastroenteritis','Dermatitis','Vertigo','Myalgia','Dental caries',
          'Type 2 diabetes mellitus','Minor wound','Counseling completed']::text[] AS diagnoses,
    ARRAY['Walk-in','Scheduled','Home Visit','Outreach']::text[] AS vtypes
),
ids AS (
  SELECT (SELECT array_agg(service_id ORDER BY service_id) FROM health_services WHERE is_active) AS svc_ids,
         (SELECT array_agg(user_id    ORDER BY user_id)    FROM users           WHERE is_active) AS usr_ids,
         (SELECT count(*)::int FROM tmp_res)                                                     AS n_res
),
gen AS MATERIALIZED (
  SELECT g,
         1 + floor(random() * ids.n_res)::int                                  AS rn,
         ids.svc_ids[1 + floor(random() * cardinality(ids.svc_ids))::int]      AS service_id,
         ids.usr_ids[1 + floor(random() * cardinality(ids.usr_ids))::int]      AS user_id,
         1 + floor(random() * cardinality(cfg.complaints))::int                AS cidx,
         floor(random() * 1095)::int                                           AS days_ago,
         random() AS r_status, random() AS r_vt, random() AS r_temp,
         random() AS r_sys,    random() AS r_dia, random() AS r_time, random() AS r_vit
  FROM generate_series(1, 1000000) AS g CROSS JOIN ids CROSS JOIN cfg
),
gen2 AS MATERIALIZED (
  SELECT gen.*,
         CASE
           WHEN days_ago <= 14 AND r_status >= 0.70 AND r_status < 0.90
                THEN CASE WHEN r_status < 0.82 THEN 'Pending' ELSE 'In Progress' END
           WHEN r_status >= 0.96 THEN 'Cancelled'
           WHEN r_status >= 0.90 THEN 'Referred'
           ELSE 'Completed'
         END AS status,
         LEAST(now(), ((current_date - days_ago) + time '07:00' + r_time * interval '10 hours')::timestamptz) AS created_ts
  FROM gen
)
INSERT INTO health_reports
       (resident_id, purok_id, service_id, recorded_by, visit_date, visit_type, chief_complaint, diagnosis,
        temperature_c, bp_systolic, bp_diastolic, status, remarks, completed_at, created_at, updated_at)
SELECT t.resident_id,
       t.purok_id,
       q.service_id,
       q.user_id,
       current_date - q.days_ago,
       cfg.vtypes[1 + floor(q.r_vt * cardinality(cfg.vtypes))::int],
       cfg.complaints[q.cidx],
       CASE WHEN q.status IN ('Completed','Referred') THEN cfg.diagnoses[q.cidx] END,
       CASE WHEN q.r_vit < 0.85 THEN round((36.0 + q.r_temp * 3.0)::numeric, 1) END,
       CASE WHEN q.r_vit < 0.60 THEN (100 + floor(q.r_sys * 60))::smallint END,   -- 100..159
       CASE WHEN q.r_vit < 0.60 THEN (60  + floor(q.r_dia * 35))::smallint END,   -- 60..94  (always < systolic)
       q.status,
       CASE q.status WHEN 'Referred'  THEN 'Referred to Rural Health Unit / hospital'
                     WHEN 'Cancelled' THEN 'Patient did not return' END,
       CASE WHEN q.status = 'Completed' THEN LEAST(now(), q.created_ts + interval '30 minutes') END,
       q.created_ts,
       CASE WHEN q.status = 'Completed' THEN LEAST(now(), q.created_ts + interval '30 minutes') ELSE q.created_ts END
FROM gen2 q
JOIN tmp_res t ON t.rn = q.rn
CROSS JOIN cfg
WHERE NOT EXISTS (SELECT 1 FROM health_reports);

DROP TABLE IF EXISTS tmp_res;

-- ---------------------------------------------------------------------
-- 7 + 8. INVENTORY_TRANSACTIONS (~300,000) + stock-take adjustments +
--        stock reconciliation. Triggers are not installed yet, so
--        current_stock is computed here from the ledger.
-- ---------------------------------------------------------------------
DO $$
DECLARE
  v_max_report bigint;
  v_admin      integer;
BEGIN
  IF EXISTS (SELECT 1 FROM inventory_transactions) THEN
    RAISE NOTICE 'inventory_transactions already seeded - skipping';
    RETURN;
  END IF;

  SELECT max(report_id) INTO v_max_report FROM health_reports;
  SELECT min(user_id)   INTO v_admin      FROM users WHERE role = 'admin';

  WITH ids AS (
    SELECT (SELECT array_agg(item_id  ORDER BY item_id)  FROM inventory_items WHERE is_active) AS item_ids,
           (SELECT array_agg(user_id  ORDER BY user_id)  FROM users           WHERE is_active) AS usr_ids,
           (SELECT array_agg(purok_id ORDER BY purok_id) FROM puroks)                          AS purok_ids
  ),
  gen AS MATERIALIZED (
    SELECT ids.item_ids [1 + floor(random() * cardinality(ids.item_ids))::int]  AS item_id,
           ids.usr_ids  [1 + floor(random() * cardinality(ids.usr_ids))::int]   AS user_id,
           ids.purok_ids[1 + floor(random() * cardinality(ids.purok_ids))::int] AS purok_id,
           random() AS r_type, random() AS r_qty, random() AS r_time, random() AS r_link,
           floor(random() * 1095)::int                                          AS days_ago,
           1 + floor(random() * COALESCE(v_max_report, 1))::bigint              AS rx
    FROM generate_series(1, 300000) AS g CROSS JOIN ids
  ),
  typed AS MATERIALIZED (
    SELECT gen.*,
           CASE WHEN r_type < 0.04 THEN 'IN'
                WHEN r_type < 0.93 THEN 'OUT'
                WHEN r_type < 0.98 THEN 'RETURN'
                ELSE 'DISPOSE' END AS txn_type
    FROM gen
  )
  INSERT INTO inventory_transactions
         (item_id, txn_type, quantity, txn_date, performed_by, report_id, purok_id, remarks, created_at, updated_at)
  SELECT typed.item_id,
         typed.txn_type,
         CASE typed.txn_type WHEN 'IN'      THEN 200 + floor(typed.r_qty * 600)::int
                             WHEN 'OUT'     THEN   1 + floor(typed.r_qty * 30)::int
                             WHEN 'RETURN'  THEN   1 + floor(typed.r_qty * 5)::int
                             ELSE                  1 + floor(typed.r_qty * 10)::int END,
         LEAST(now(), ((current_date - typed.days_ago) + time '07:00' + typed.r_time * interval '10 hours')::timestamptz),
         typed.user_id,
         CASE WHEN typed.txn_type = 'OUT' AND typed.r_link < 0.40
              THEN (SELECT h.report_id FROM health_reports h WHERE h.report_id >= typed.rx ORDER BY h.report_id LIMIT 1)
         END,
         CASE WHEN typed.txn_type = 'OUT' THEN typed.purok_id END,
         CASE typed.txn_type WHEN 'IN'      THEN 'Delivery from RHU'
                             WHEN 'OUT'     THEN 'Dispensed'
                             WHEN 'RETURN'  THEN 'Returned unused'
                             ELSE                'Disposed (damaged)' END,
         LEAST(now(), ((current_date - typed.days_ago) + time '07:00' + typed.r_time * interval '10 hours')::timestamptz),
         LEAST(now(), ((current_date - typed.days_ago) + time '07:00' + typed.r_time * interval '10 hours')::timestamptz)
  FROM typed;

  -- Stock-take adjustment: bring each item to a realistic level.
  -- Every 6th item is pushed BELOW its reorder level (low-stock demo data).
  INSERT INTO inventory_transactions
         (item_id, txn_type, quantity, txn_date, performed_by, remarks)
  SELECT s.item_id, 'DISPOSE',
         s.net - CASE WHEN s.item_id % 6 = 0 THEN floor(i.reorder_level * 0.4)::int
                      ELSE (i.reorder_level * (2 + floor(random() * 6)))::int END,
         now() - interval '1 day',
         v_admin,
         'Stock-take adjustment (seed)'
  FROM (SELECT item_id,
               sum(CASE WHEN txn_type IN ('IN','RETURN') THEN quantity ELSE -quantity END)::int AS net
        FROM inventory_transactions GROUP BY item_id) s
  JOIN inventory_items i ON i.item_id = s.item_id
  WHERE s.net > CASE WHEN s.item_id % 6 = 0 THEN floor(i.reorder_level * 0.4)::int
                     ELSE i.reorder_level * 8 END;

  -- Reconcile current_stock with the ledger (single source of truth).
  UPDATE inventory_items i
  SET    current_stock = GREATEST(0, s.net), updated_at = now()
  FROM  (SELECT item_id,
                sum(CASE WHEN txn_type IN ('IN','RETURN') THEN quantity ELSE -quantity END)::int AS net
         FROM inventory_transactions GROUP BY item_id) s
  WHERE i.item_id = s.item_id;
END $$;

-- ---------------------------------------------------------------------
-- 9. Announcements
-- ---------------------------------------------------------------------
INSERT INTO announcements (title, body, category, is_published, publish_at, expires_at, created_by)
SELECT v.title, v.body, v.category, v.is_published, v.publish_at, v.expires_at, u.uid
FROM (VALUES
  ('Free Anti-Rabies Vaccination',   'Bring your pets to the barangay hall this Saturday, 8AM.',            'Event',        true,  now() - interval '5 days',  now() + interval '9 days'),
  ('Dengue Prevention Reminder',     'Clean stagnant water around your home. Report fever cases to BHW.',  'Health Alert', true,  now() - interval '12 days', NULL),
  ('Child Immunization Schedule',    'Every Wednesday morning at the barangay health station.',            'Schedule',     true,  now() - interval '30 days', NULL),
  ('Prenatal Checkup Day',           'Every 2nd Tuesday of the month. Please bring your health record.',   'Schedule',     true,  now() - interval '20 days', NULL),
  ('Medical Mission',                'Free consultation and medicines from partner doctors.',              'Event',        true,  now() - interval '2 days',  now() + interval '20 days'),
  ('Typhoon Preparedness',           'Evacuation centers are the barangay hall and elementary school.',    'Emergency',    true,  now() - interval '1 day',   now() + interval '14 days'),
  ('Blood Pressure Screening',       'Free BP and blood sugar checks every Friday.',                       'General',      true,  now() - interval '40 days', NULL),
  ('Vitamin A Supplementation',      'For children 6-59 months old.',                                       'Schedule',     true,  now() - interval '60 days', now() - interval '30 days'),
  ('Oral Health Month',              'Free dental screening for school-age children.',                     'Event',        true,  now() - interval '90 days', now() - interval '60 days'),
  ('Health Station Holiday Hours',   'Draft: holiday schedule of the health station.',                      'General',      false, NULL,                       NULL),
  ('COVID-19 Booster Drive (Draft)', 'Draft announcement awaiting approval.',                               'Health Alert', false, NULL,                       NULL),
  ('Barangay Assembly',              'Quarterly assembly with health updates.',                             'General',      true,  now() - interval '7 days',  now() + interval '7 days')
) AS v(title, body, category, is_published, publish_at, expires_at)
CROSS JOIN (SELECT min(user_id) AS uid FROM users WHERE role = 'admin') u
WHERE NOT EXISTS (SELECT 1 FROM announcements);

-- ---------------------------------------------------------------------
-- 10. Refresh planner statistics + verification
-- ---------------------------------------------------------------------
ANALYZE puroks, users, health_services, residents, health_reports, inventory_items, inventory_transactions, announcements, audit_log;

SELECT 'puroks' AS table_name, count(*) AS row_count FROM puroks
UNION ALL SELECT 'users', count(*) FROM users
UNION ALL SELECT 'health_services', count(*) FROM health_services
UNION ALL SELECT 'residents', count(*) FROM residents
UNION ALL SELECT 'health_reports', count(*) FROM health_reports
UNION ALL SELECT 'inventory_items', count(*) FROM inventory_items
UNION ALL SELECT 'inventory_transactions', count(*) FROM inventory_transactions
UNION ALL SELECT 'announcements', count(*) FROM announcements;

SELECT status, count(*) AS rows, round(100.0 * count(*) / sum(count(*)) OVER (), 2) AS pct
FROM health_reports GROUP BY status ORDER BY rows DESC;

-- Orphan checks (all must return 0)
SELECT count(*) AS orphan_reports
FROM health_reports h LEFT JOIN residents r ON r.resident_id = h.resident_id WHERE r.resident_id IS NULL;

SELECT count(*) AS stock_mismatch
FROM inventory_items i
JOIN (SELECT item_id, sum(CASE WHEN txn_type IN ('IN','RETURN') THEN quantity ELSE -quantity END) AS net
      FROM inventory_transactions GROUP BY item_id) s USING (item_id)
WHERE i.current_stock <> s.net;

\timing off
RESET ROLE;