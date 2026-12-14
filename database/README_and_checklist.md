# AGAPBAYAN PostgreSQL Database Kit

Barangay San Francisco, Santo Tomas, Batangas · PostgreSQL 14+ (tested on 16.16)

## Run order (fresh server)

```powershell
cd path\to\agapbayan_db
psql -U postgres -f 01_roles.sql                  # roles + database + schema (uses \connect, run with psql)
psql -U postgres -d agapbayan -f 02_schema.sql
psql -U postgres -d agapbayan -f 03_seed_1m.sql   # ~1M rows, 1-3 min
psql -U postgres -d agapbayan -f 04_indexes.sql   # indexes + EXPLAIN (ANALYZE, BUFFERS)
psql -U postgres -d agapbayan -f 05_functions.sql
psql -U postgres -d agapbayan -f 06_procedures.sql
psql -U postgres -d agapbayan -f 07_triggers.sql  # includes a rolled-back live demo
# then follow 08_ha_failover_guide.md
```

All scripts are idempotent (safe to re-run). Verified end-to-end on a clean PostgreSQL 16: 1,000,000
`health_reports`, 0 orphan rows, 0 stock mismatches, all trigger/permission demos behave as described.

**Before production:** replace every `CHANGE_ME_*` password in `01_roles.sql` and change the seed staff
password (`ChangeMe!2026`) for `admin` and `bhw_*` accounts.

## Roles → who connects as what

| DB role | PHP purpose | Can do |
|---|---|---|
| `agap_auth` | `login.php` | `fn_auth_get_user`, `sp_record_login` only |
| `agap_resident_auth` | resident portal | `fn_resident_login_lookup`, `fn_public_announcements` |
| `agap_guest` | `guest.php`, `index.php` | public announcements, services list, purok summary |
| `agap_health_worker` | reports, inventory, community | search/read functions + create/update procedures |
| `agap_admin` | `admin.php` | everything incl. deletes and audit trail |
| `replicator` | standby server | replication only |
| `agap_owner` | (NOLOGIN) | owns all objects; SECURITY DEFINER routines run as this role |

No app role has table privileges. All access goes through functions/procedures.

## Rubric Verification Checklist

> You didn't include the rubric's point weights, so I mapped the **7 criteria to the 7 numbered SQL scripts**
> (01–07). Script 08 supports the replication role in criterion 1 and the HA requirement.
> Fill in your instructor's actual points in the last column.

| # | Criterion | Script | Evidence in the script | Points |
|---|---|---|---|---|
| 1 | Roles & security (least privilege) | `01_roles.sql` (+ grants in 05/06/07) | 5 app roles + `replicator` (REPLICATION) + NOLOGIN owner; `REVOKE ... FROM PUBLIC` on database/schema/tables/functions; per-role `GRANT EXECUTE`; timeouts; placeholder passwords flagged; denial tests pass | __ |
| 2 | Schema & constraints | `02_schema.sql` | 9 normalized tables, PK/FK (RESTRICT / SET NULL), ~50 CHECK constraints, defaults, timestamps, identity columns, unique indexes | __ |
| 3 | 1M+ rows via `generate_series()` | `03_seed_1m.sql` | 1,000,000 `health_reports` + 300,030 `inventory_transactions`, FKs sampled from real parents, varied status/date/quantity, orphan check = 0 | __ |
| 4 | Indexes & query optimization | `04_indexes.sql` | B-tree composite, partial (`idx_hr_open_queue`, `idx_items_low_stock`), covering `INCLUDE`, expression + GIN trigram, jsonb GIN; 8 `EXPLAIN (ANALYZE, BUFFERS)` queries + drop-index before/after demo (rolled back) | __ |
| 5 | Functions for retrieval/reporting | `05_functions.sql` | 17 `RETURNS TABLE`/scalar functions: search, filters, dashboard, purok summary, monthly stats, inventory stock check, audit trail | __ |
| 6 | Procedures for create/update/delete | `06_procedures.sql` | 22 `CALL`able procedures, `RAISE EXCEPTION` validation, `EXCEPTION` handling, role checks, all-or-nothing behaviour, INOUT ids | __ |
| 7 | Triggers for automation | `07_triggers.sql` | audit log on 8 tables, append-only audit, stock auto-update + negative/expired protection, status workflow + `completed_at`, `updated_at`, low-stock `NOTIFY`; live demo shows before/after values | __ |
| + | HA / failover | `08_ha_failover_guide.md` | `postgresql.conf`, `pg_hba.conf`, `pg_basebackup -R`, `standby.signal`, slots, monitoring SQL, crash simulation, promotion, PHP target switch, recovery via `pg_rewind` | __ |

## Placeholder names to match against the PHP codebase

I only had the file *list* of your repo (not the PHP source), so the routine names below are my choices.
`api.php`, `health-reports.php`, `inventory.php`, `community.php`, `admin.php`, `login.php`, `guest.php`
probably contain inline SQL today; either rename the routines to match, or change the PHP to call these.

**Functions** (`SELECT * FROM fn_...(...)`)
`fn_auth_get_user`, `fn_resident_login_lookup`, `fn_search_residents`, `fn_search_health_reports`,
`fn_count_health_reports`, `fn_get_health_report`, `fn_dashboard_summary`, `fn_purok_summary`,
`fn_monthly_report_stats`, `fn_service_utilization`, `fn_inventory_stock_check`, `fn_is_stock_sufficient`,
`fn_inventory_item_history`, `fn_list_services`, `fn_public_announcements`, `fn_list_announcements_admin`,
`fn_audit_trail`

**Procedures** (`CALL sp_...(...)`)
`sp_record_login`, `sp_create_user`, `sp_create_resident`, `sp_deactivate_resident`,
`sp_create_health_report`, `sp_update_health_report`, `sp_delete_health_report`,
`sp_create_service`, `sp_update_service`, `sp_delete_service`,
`sp_create_announcement`, `sp_update_announcement`, `sp_delete_announcement`,
`sp_create_inventory_item`, `sp_update_inventory_item`, `sp_delete_inventory_item`,
`sp_create_inventory_txn`, `sp_update_inventory_txn`, `sp_delete_inventory_txn`

### PHP integration notes
* Connect with a **different DB role per purpose** (see table above) using the credentials in
  `C:\xampp\agapbayan-private\database_credentials.php`.
* Pass `NULL` for INOUT params with a type: `CALL sp_create_health_report(..., NULL::bigint)`; the new id comes
  back as a one-row result (`$stmt->fetch()['p_report_id']`).
* Always pass `p_actor` = the logged-in user's `user_id` from the session; it drives role checks and the audit trail.
* Direct `SELECT ... FROM health_reports` from PHP will now fail with *permission denied*. That is intentional;
  switch those queries to the functions.
* Seed passwords are bcrypt (`$2a$10$...`); PHP `password_verify()` accepts them. New users: use
  `password_hash()` and `sp_create_user`.
