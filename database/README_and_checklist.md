# AGAPBAYAN

Barangay health information and resource management system for Barangay San
Francisco, Santo Tomas, Batangas.

## Requirements

- PHP 8.1+ with PDO PostgreSQL enabled
- PostgreSQL
- Apache (XAMPP is recommended for local PHP hosting)
- Internet access for the configured Chart.js, font, and icon CDNs

## PostgreSQL setup

1. Place the project under `C:\xampp\htdocs\` and configure Apache.
2. Create the database objects by running `database.sql` once as a PostgreSQL
   superuser (idempotent, safe to re-run):

       psql -U postgres -f database.sql                 # structure only
       psql -U postgres -v load_seed=1 -f database.sql  # + demo data (needs seed.sql)

   Replace every `CHANGE_ME_*` password in Part 1 before production. Existing
   databases created from an older `database.sql` should also run
   `001_staff_profile_password.sql` (adds `sp_update_staff_profile`,
   `sp_change_staff_password` and a unique index on staff email).
3. Store connection details outside the web root in
   `C:\xampp\agapbayan-private\database_credentials.php` (three folders above
   `includes/`), or point the `AGAP_DB_CONFIG` environment variable at another
   path. The file must return an array with a callable `connect` entry that
   builds a PDO connection for a given PostgreSQL login role (`agap_auth`,
   `agap_admin`, `agap_health_worker`, `agap_guest`, `agap_resident_auth`).
4. Open the project at `http://localhost/AGAPBAYAN-PostgreSQL-test/`.

`database.sql` is the PostgreSQL script. Do not import any legacy MySQL `database/schema.sql` into PostgreSQL.

## Features

- PostgreSQL-backed staff login with role-specific database connections
- Staff dashboard, health reports, and inventory
- Health service and announcement management
- Admin-only staff account management
- Guest services, announcements, purok summary, and a read-only resident
  record check (the public pages perform no writes)

## Operational notes

- Demonstration records are not a substitute for approved public-health data.
- Restrict resident and health-related records to authorized personnel.
- Change any sample/default credentials before deployment; do not use demo
  credentials in production.
- Apply appropriate privacy safeguards, backups, and access controls and
  comply with the Data Privacy Act of 2012 and applicable DOH/LGU requirements.
- This system does not diagnose, prescribe, or replace professional medical
  advice.