-- =====================================================================
-- AGAPBAYAN  |  04_indexes.sql  |  Indexes + EXPLAIN (ANALYZE, BUFFERS) proof
-- RUN AS : psql -U postgres -d agapbayan -f 04_indexes.sql
-- Idempotent (IF NOT EXISTS). Plain CREATE INDEX is used (fast, brief write
-- lock). On a LIVE system with traffic, switch to CREATE INDEX CONCURRENTLY
-- (cannot run inside a transaction block).
-- Primary keys and UNIQUE constraints are already indexed by 02_schema.sql.
-- =====================================================================
\set ON_ERROR_STOP on
SET ROLE agap_owner;
SET search_path = agapbayan, public;
\timing on
SET maintenance_work_mem = '256MB';      -- speeds up index builds (session only)

-- =====================================================================
-- A. health_reports  (1,000,000+ rows)
-- =====================================================================
-- A1. Patient history: WHERE resident_id = ? ORDER BY visit_date DESC LIMIT n
--     (also supports the resident FK for fast joins and ON DELETE checks)
CREATE INDEX IF NOT EXISTS idx_hr_resident_visit
  ON health_reports (resident_id, visit_date DESC);

-- A2. Purok reports/dashboards. INCLUDE(status) enables index-only scans for
--     per-purok status counts without touching the heap.
CREATE INDEX IF NOT EXISTS idx_hr_purok_visit_status
  ON health_reports (purok_id, visit_date DESC) INCLUDE (status);

-- A3. Service utilisation reports and the service FK
CREATE INDEX IF NOT EXISTS idx_hr_service_visit
  ON health_reports (service_id, visit_date DESC);

-- A4. Status + recency listing (e.g. "all Referred this month")
CREATE INDEX IF NOT EXISTS idx_hr_status_visit
  ON health_reports (status, visit_date DESC);

-- A5. PARTIAL index: the live work queue is <1% of rows, so this index is tiny
--     and extremely fast for "show Pending / In Progress reports".
CREATE INDEX IF NOT EXISTS idx_hr_open_queue
  ON health_reports (visit_date DESC, report_id DESC)
  WHERE status IN ('Pending','In Progress');

-- A6. Date-range reports across all puroks (monthly dashboard)
CREATE INDEX IF NOT EXISTS idx_hr_visit_date
  ON health_reports (visit_date);

-- A7. FK support: staff activity lookups, safe user deletion checks
CREATE INDEX IF NOT EXISTS idx_hr_recorded_by
  ON health_reports (recorded_by, visit_date DESC);

-- A8. Text search (ILIKE '%fever%') via trigram GIN. The expression is the
--     SAME one used by fn_search_health_reports() in 05_functions.sql.
CREATE INDEX IF NOT EXISTS idx_hr_text_trgm
  ON health_reports
  USING gin ((coalesce(chief_complaint, '') || ' ' || coalesce(diagnosis, '')) gin_trgm_ops);

-- =====================================================================
-- B. residents
-- =====================================================================
CREATE INDEX IF NOT EXISTS idx_res_purok_active
  ON residents (purok_id) WHERE is_active;

CREATE INDEX IF NOT EXISTS idx_res_name_sort
  ON residents (last_name, first_name);

-- Name search: expression index matched by fn_search_residents()
CREATE INDEX IF NOT EXISTS idx_res_fullname_trgm
  ON residents USING gin ((lower(first_name || ' ' || last_name)) gin_trgm_ops);

-- Resident portal identity lookup
CREATE INDEX IF NOT EXISTS idx_res_identity_lookup
  ON residents (lower(last_name), lower(first_name), birth_date);

-- =====================================================================
-- C. inventory_items / inventory_transactions
-- =====================================================================
-- Low-stock partial index (predicate must match the query's predicate)
CREATE INDEX IF NOT EXISTS idx_items_low_stock
  ON inventory_items (current_stock) WHERE is_active AND current_stock <= reorder_level;

CREATE INDEX IF NOT EXISTS idx_items_expiry
  ON inventory_items (expiry_date) WHERE expiry_date IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_txn_item_date
  ON inventory_transactions (item_id, txn_date DESC);

CREATE INDEX IF NOT EXISTS idx_txn_type_date
  ON inventory_transactions (txn_type, txn_date DESC);

CREATE INDEX IF NOT EXISTS idx_txn_report
  ON inventory_transactions (report_id) WHERE report_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_txn_performed_by
  ON inventory_transactions (performed_by);

CREATE INDEX IF NOT EXISTS idx_txn_purok
  ON inventory_transactions (purok_id) WHERE purok_id IS NOT NULL;

-- =====================================================================
-- D. announcements, audit_log
-- =====================================================================
CREATE INDEX IF NOT EXISTS idx_ann_live
  ON announcements (publish_at DESC) WHERE is_published;

CREATE INDEX IF NOT EXISTS idx_ann_created_by
  ON announcements (created_by);

CREATE INDEX IF NOT EXISTS idx_audit_table_record
  ON audit_log (table_name, record_id, changed_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_changed_at
  ON audit_log (changed_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_new_data_gin
  ON audit_log USING gin (new_data jsonb_path_ops);

-- =====================================================================
-- E. Refresh statistics so the planner uses the new indexes
-- =====================================================================
ANALYZE puroks, users, health_services, residents, health_reports, inventory_items, inventory_transactions, announcements, audit_log;

-- Index sizes (report these in your documentation)
SELECT c.relname AS index_name, pg_size_pretty(pg_relation_size(c.oid)) AS size
FROM   pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE  n.nspname = 'agapbayan' AND c.relkind = 'i' AND c.relname LIKE 'idx\_%'
ORDER  BY pg_relation_size(c.oid) DESC;

-- =====================================================================
-- F. EXPLAIN (ANALYZE, BUFFERS) -- run each and compare.
--    Look for: Index Scan / Index Only Scan / Bitmap Index Scan (good)
--    versus Parallel Seq Scan on health_reports (what you get without them).
-- =====================================================================

-- Q1. Resident history (expect: Index Scan using idx_hr_resident_visit,
--     ~20 buffers, sub-millisecond; no sort node)
EXPLAIN (ANALYZE, BUFFERS)
SELECT report_id, visit_date, chief_complaint, status
FROM   health_reports
WHERE  resident_id = 1234
ORDER  BY visit_date DESC
LIMIT  20;

-- Q2. Open work queue (expect: Index Scan using idx_hr_open_queue, partial index)
EXPLAIN (ANALYZE, BUFFERS)
SELECT report_id, resident_id, visit_date, status
FROM   health_reports
WHERE  status IN ('Pending','In Progress')
ORDER  BY visit_date DESC, report_id DESC
LIMIT  50;

-- Q3. Purok status breakdown, last 12 months
--     (expect: Index Only Scan / Bitmap scan on idx_hr_purok_visit_status)
EXPLAIN (ANALYZE, BUFFERS)
SELECT status, count(*)
FROM   health_reports
WHERE  purok_id = 3
  AND  visit_date >= current_date - interval '12 months'
GROUP  BY status;

-- Q4. Free-text search for a SELECTIVE term (expect: Bitmap Index Scan on idx_hr_text_trgm).
--     Note: for very common terms ('fever' ~7% of rows) with LIMIT, PostgreSQL correctly
--     prefers a sequential scan that stops after 50 hits; trigram indexes shine on rare terms.
EXPLAIN (ANALYZE, BUFFERS)
SELECT report_id, chief_complaint, diagnosis
FROM   health_reports
WHERE  (coalesce(chief_complaint,'') || ' ' || coalesce(diagnosis,'')) ILIKE '%dengue%'
LIMIT  50;

-- Q5. Multi-table join with date filter
EXPLAIN (ANALYZE, BUFFERS)
SELECT p.purok_name, s.service_name, count(*) AS visits
FROM   health_reports h
JOIN   puroks p          ON p.purok_id   = h.purok_id
JOIN   health_services s ON s.service_id = h.service_id
WHERE  h.visit_date BETWEEN current_date - 30 AND current_date
GROUP  BY p.purok_name, s.service_name
ORDER  BY visits DESC
LIMIT  10;

-- Q6. Resident name search (expect: Bitmap Index Scan on idx_res_fullname_trgm)
EXPLAIN (ANALYZE, BUFFERS)
SELECT resident_id, first_name, last_name
FROM   residents
WHERE  lower(first_name || ' ' || last_name) LIKE '%jose dimaano%'
LIMIT  50;

-- Q7. Item ledger (expect: Index Scan using idx_txn_item_date)
EXPLAIN (ANALYZE, BUFFERS)
SELECT txn_id, txn_type, quantity, txn_date
FROM   inventory_transactions
WHERE  item_id = 5
ORDER  BY txn_date DESC
LIMIT  100;

-- Q8. Low-stock check. The table has only 30 rows, so a Seq Scan is the correct plan today;
--     idx_items_low_stock matters once the catalogue grows to thousands of items.
EXPLAIN (ANALYZE, BUFFERS)
SELECT item_id, item_name, current_stock, reorder_level
FROM   inventory_items
WHERE  is_active AND current_stock <= reorder_level;

-- =====================================================================
-- G. BEFORE / AFTER DEMONSTRATION (safe: DDL is rolled back)
--    Drops an index inside a transaction, shows the slower plan, then ROLLBACK
--    restores it. Takes a brief ACCESS EXCLUSIVE lock: run off-hours.
-- =====================================================================
BEGIN;
  DROP INDEX idx_hr_resident_visit;
  -- BEFORE: expect Parallel Seq Scan over 1M rows, thousands of buffers
  EXPLAIN (ANALYZE, BUFFERS)
  SELECT report_id, visit_date, chief_complaint, status
  FROM   health_reports WHERE resident_id = 1234 ORDER BY visit_date DESC LIMIT 20;
ROLLBACK;

BEGIN;
  DROP INDEX idx_hr_open_queue;
  DROP INDEX idx_hr_status_visit;
  -- BEFORE: no index covers status -> sequential scan + top-N sort
  EXPLAIN (ANALYZE, BUFFERS)
  SELECT report_id, resident_id, visit_date, status
  FROM   health_reports WHERE status IN ('Pending','In Progress')
  ORDER  BY visit_date DESC, report_id DESC LIMIT 50;
ROLLBACK;

\timing off
RESET ROLE;
