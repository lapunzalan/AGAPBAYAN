# AGAPBAYAN – Streaming Replication & Failover Runbook

Two PostgreSQL servers, one writable **primary** and one read-only **hot standby** that continuously
replays the primary's WAL. If the primary dies, you **promote** the standby and point PHP at it.

> **Assumptions** (edit to match your machines)
> | Item | Value |
> |---|---|
> | PostgreSQL | 16 (same *major* version on both servers) |
> | OS | Windows + XAMPP (Apache/PHP) on the web server; PostgreSQL on Windows (Linux paths shown in notes) |
> | Primary | `192.168.1.10` |
> | Standby | `192.168.1.11` |
> | Data dir | `C:\Program Files\PostgreSQL\16\data` (Linux: `/var/lib/postgresql/16/main`) |
> | Service | `postgresql-x64-16` |
> | Replication role | `replicator` (created by `01_roles.sql`) |
> | Replication slot | `standby1_slot` |

Run commands in an **Administrator** PowerShell/CMD. On Linux, replace `net stop/start` with
`systemctl stop/start postgresql` and use the Linux paths.

---

## 1. Prepare the primary (`192.168.1.10`)

### 1.1 `postgresql.conf`

```conf
listen_addresses        = '*'          # or the primary's LAN IP
wal_level               = replica      # default since PG10; needed for streaming
max_wal_senders         = 10
max_replication_slots   = 10
wal_keep_size           = '1GB'        # safety buffer if the standby is briefly offline
hot_standby             = on           # lets the standby serve read-only queries
wal_log_hints           = on           # REQUIRED for pg_rewind (see §9) – needs restart
# archive_mode          = on           # optional: WAL archiving for point-in-time recovery
# archive_command       = 'copy "%p" "D:\\wal_archive\\%f"'

# Optional – synchronous replication (zero data loss, slower commits). See §10.
# synchronous_standby_names = 'FIRST 1 (standby1)'
```

### 1.2 `pg_hba.conf`

Add **before** any broader rules. Use `scram-sha-256` (never `trust`).

```conf
# TYPE  DATABASE     USER                ADDRESS              METHOD
host    replication  replicator          192.168.1.11/32      scram-sha-256
host    agapbayan    agap_auth           192.168.1.0/24       scram-sha-256
host    agapbayan    agap_resident_auth  192.168.1.0/24       scram-sha-256
host    agapbayan    agap_admin          192.168.1.0/24       scram-sha-256
host    agapbayan    agap_health_worker  192.168.1.0/24       scram-sha-256
host    agapbayan    agap_guest          192.168.1.0/24       scram-sha-256
```

Because `pg_hba.conf` is copied to the standby by `pg_basebackup`, the standby will accept the same
app connections after promotion. Add the **web server's IP** (`/32`) instead of the whole `/24` if you can.

Open TCP **5432** in Windows Defender Firewall between the two servers and from the web server.

### 1.3 Restart and set the replicator password

```powershell
net stop  postgresql-x64-16
net start postgresql-x64-16
```
```sql
-- psql -U postgres  (replace the placeholder from 01_roles.sql)
ALTER ROLE replicator PASSWORD 'a-long-random-password';
SELECT pg_create_physical_replication_slot('standby1_slot');   -- standby will not lose WAL
```

---

## 2. Build the standby (`192.168.1.11`)

Install the **same PostgreSQL major version**. Then:

```powershell
net stop postgresql-x64-16

# Empty the standby's data directory (back up first if it contains anything you need!)
Remove-Item -Recurse -Force "C:\Program Files\PostgreSQL\16\data\*"
```

Save the replicator password so `pg_basebackup` and the walreceiver can log in unattended.
Create `%APPDATA%\postgresql\pgpass.conf` **for the Windows account that runs the PostgreSQL service**
(usually `NT AUTHORITY\NetworkService`; or put `PGPASSWORD` in the command shell for the one-off backup):

```
192.168.1.10:5432:replication:replicator:a-long-random-password
```

Take the base backup (run as the service account, or run then fix ownership/ACLs):

```powershell
& "C:\Program Files\PostgreSQL\16\bin\pg_basebackup.exe" `
    -h 192.168.1.10 -p 5432 -U replicator `
    -D "C:\Program Files\PostgreSQL\16\data" `
    -Fp -Xs -P -R -S standby1_slot
```

| Flag | Meaning |
|---|---|
| `-Fp` | plain files (a ready-to-run data directory) |
| `-Xs` | stream WAL during the backup so it is consistent |
| `-P`  | show progress |
| `-R`  | **writes `standby.signal` and `primary_conninfo`** for you |
| `-S standby1_slot` | use the replication slot created in §1.3 |

### 2.1 What `-R` created (verify, or create by hand)

`standby.signal` – an empty file in the data directory. Its presence makes the server start as a standby.

`postgresql.auto.conf` should contain:

```conf
primary_conninfo = 'host=192.168.1.10 port=5432 user=replicator application_name=standby1'
primary_slot_name = 'standby1_slot'
```

Manual equivalent:
```powershell
New-Item "C:\Program Files\PostgreSQL\16\data\standby.signal" -ItemType File
```

Optionally add to the standby's `postgresql.conf`:
```conf
hot_standby = on
hot_standby_feedback = on     # avoids query conflicts with vacuum on the primary
```

### 2.2 Start the standby
```powershell
net start postgresql-x64-16
```
Check the server log (`...\data\log\`) for: `started streaming WAL from primary at ...`.

---

## 3. Monitor replication

**On the primary**
```sql
-- Is the standby connected, and how far behind is it?
SELECT application_name, client_addr, state, sync_state,
       pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) AS replay_lag_bytes,
       write_lag, flush_lag, replay_lag
FROM   pg_stat_replication;
-- state should be 'streaming'

-- Is the slot active, and how much WAL is it holding?
SELECT slot_name, active, restart_lsn,
       pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)) AS retained_wal
FROM   pg_replication_slots;
```

**On the standby**
```sql
SELECT pg_is_in_recovery();                        -- true = still a standby
SELECT status, received_lsn, latest_end_time FROM pg_stat_wal_receiver;
SELECT pg_last_wal_receive_lsn() AS received,
       pg_last_wal_replay_lsn()  AS replayed,
       now() - pg_last_xact_replay_timestamp() AS replay_delay;
```

> ⚠ **Watch `retained_wal`.** A slot for a standby that is *down* makes the primary keep WAL forever and
> can fill the disk. Alert on it, or drop the slot if the standby is gone for good:
> `SELECT pg_drop_replication_slot('standby1_slot');`

---

## 4. Prove replication works

**On the primary**
```sql
SELECT count(*) FROM agapbayan.health_reports;      -- 1,000,000+
CALL agapbayan.sp_create_announcement(1, 'Replication test', 'Written on the primary', 'General', true);
```

**On the standby** (within a second or so)
```sql
SELECT count(*) FROM agapbayan.health_reports;      -- same count: the 1M rows were copied
SELECT title FROM agapbayan.announcements WHERE title = 'Replication test';   -- row is present
```

The standby is read-only; writes must fail:
```sql
CALL agapbayan.sp_create_announcement(1, 'x', 'y');
-- ERROR: cannot execute INSERT in a read-only transaction
```

---

## 5. Simulate a primary failure

1. Start a continuous write/read check from the web server (or just keep `login.php` open).
2. **Kill the primary abruptly** (simulates a crash/power loss):
   ```powershell
   # on 192.168.1.10
   & "C:\Program Files\PostgreSQL\16\bin\pg_ctl.exe" stop -D "C:\Program Files\PostgreSQL\16\data" -m immediate
   # or: Stop-Service postgresql-x64-16 -Force      (or pull the network cable / power off the VM)
   ```
3. Observe: PHP pages that use the database now fail (`could not connect to server` / timeouts).
   On the standby the log shows `could not receive data from WAL stream` and it keeps retrying; it is
   still read-only and still holds all data that had been replicated.

---

## 6. Promote the standby

On `192.168.1.11`:

```powershell
# Option A – command line
& "C:\Program Files\PostgreSQL\16\bin\pg_ctl.exe" promote -D "C:\Program Files\PostgreSQL\16\data"
```
```sql
-- Option B – from SQL (PG12+)
SELECT pg_promote(wait => true, wait_seconds => 60);
```

Verify:
```sql
SELECT pg_is_in_recovery();                         -- false  → now a normal, writable primary
SELECT timeline_id FROM pg_control_checkpoint();    -- increased by 1 (new timeline)
CALL agapbayan.sp_create_announcement(1, 'Post-failover write', 'Standby is the new primary', 'General', true);
```

Promotion removes `standby.signal`, ends recovery, and starts a **new timeline**. The slot
`standby1_slot` does not exist on the new primary; create new slots when you add a new standby (§9).

---

## 7. Point the application at the new primary

`C:\xampp\agapbayan-private\database_credentials.php` is outside the web root, so edit it there.
I have not seen your file's current structure — adapt the keys below to what your code already reads.

### Option A – manual switch (simple, explicit)
```php
<?php
// C:\xampp\agapbayan-private\database_credentials.php
return [
    'host'   => '192.168.1.11',     // <-- was 192.168.1.10 ; the promoted standby
    'port'   => 5432,
    'dbname' => 'agapbayan',
    'roles'  => [
        'auth'          => ['user' => 'agap_auth',          'pass' => '...'],
        'resident_auth' => ['user' => 'agap_resident_auth', 'pass' => '...'],
        'admin'         => ['user' => 'agap_admin',         'pass' => '...'],
        'health_worker' => ['user' => 'agap_health_worker', 'pass' => '...'],
        'guest'         => ['user' => 'agap_guest',         'pass' => '...'],
    ],
];
```
No Apache restart is needed: PHP reads the file on each request (unless you use persistent connections;
then restart Apache: `C:\xampp\apache\bin\httpd.exe -k restart`).

### Option B – automatic target selection (libpq multi-host)
`pdo_pgsql` hands the DSN to libpq, which supports several hosts and picks the one that accepts writes:
```php
$dsn = 'pgsql:host=192.168.1.10,192.168.1.11;port=5432,5432;dbname=agapbayan;'
     . 'target_session_attrs=read-write;connect_timeout=3';
$pdo = new PDO($dsn, $user, $pass, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
```
While the old primary is down it skips it and connects to the standby; once the standby is promoted it
reports `read-write`, so **no config edit is needed after failover**. Keep the old primary **off or
fenced** (§9) so the app can never reach two writable nodes. (Use `target_session_attrs=prefer-standby`
on a separate read-only connection if you want reports served from the standby; needs libpq 14+.)

Smoke test after the switch: log in through `login.php`, open `health-reports.php`, create a report.

---

## 8. What happens during failover (behaviour & recovery)

| Topic | Behaviour |
|---|---|
| **Detection** | Manual. PostgreSQL itself does **not** auto-failover. Someone (or a tool such as Patroni, repmgr, pg_auto_failover) must decide to promote. |
| **RTO (downtime)** | Seconds for the promote itself + however long detection and the config switch take (minutes with this manual runbook; near-zero with libpq multi-host + a quick promote). |
| **RPO (data loss)** | With default **asynchronous** replication, transactions committed on the primary but not yet streamed to the standby are **lost** (normally ≤ a fraction of a second on a LAN). `replay_lag_bytes` just before the crash tells you the exposure. With synchronous replication (§10) RPO = 0. |
| **In-flight work** | Open transactions and un-committed PHP requests are aborted on the dead primary; users see an error and must retry. Procedures are all-or-nothing, so there are no half-written reports or half-applied stock changes. |
| **Sequences / identity** | Replicated; after promote, new `report_id` values continue (a small gap may appear, which is harmless). |
| **Audit log** | Replicated like any table; entries for lost transactions are lost with them. |
| **Old primary** | Has **diverged** (it may contain transactions the standby never saw). It must **never** be started as writable again (split-brain). Rebuild it as a standby (§9). |
| **Timelines** | Promotion starts timeline N+1. A node on an older timeline cannot just follow the new primary until it is rewound/rebuilt. |

---

## 9. Recover: bring the old primary back as the new standby

Do this only after the new primary is serving traffic. The old node must be **stopped**.

### Option 1 – `pg_rewind` (fast; keeps most files)
Requires `wal_log_hints = on` (set in §1.1) or data checksums.

```powershell
# On the OLD primary (192.168.1.10), PostgreSQL stopped. If it was shut down uncleanly,
# start it once in single-user/standalone mode (or start+stop cleanly) so it can complete crash recovery first.
& "C:\Program Files\PostgreSQL\16\bin\pg_rewind.exe" `
    --target-pgdata="C:\Program Files\PostgreSQL\16\data" `
    --source-server="host=192.168.1.11 port=5432 user=replicator dbname=postgres" `
    --progress
```
> `pg_rewind` connects as a normal role (not just `REPLICATION`); a superuser, or a role granted
> `EXECUTE` on the required catalog functions, is needed for `--source-server`. Use a dedicated admin account for this one-off.

### Option 2 – full re-clone (always safe)
Repeat §2 with the **new** primary as the source:
```powershell
# On the NEW primary, create a slot for the rebuilt node:
#   SELECT pg_create_physical_replication_slot('standby2_slot');
Remove-Item -Recurse -Force "C:\Program Files\PostgreSQL\16\data\*"
& "...\pg_basebackup.exe" -h 192.168.1.11 -U replicator -D "...\data" -Fp -Xs -P -R -S standby2_slot
```

Either way, ensure the rebuilt node has `standby.signal` and `primary_conninfo` pointing at `192.168.1.11`,
then `net start postgresql-x64-16` and re-run the monitoring queries in §3 (now on the new primary).

**Optional switch-back** (planned, during a quiet window): stop writes → wait until the old node has
fully caught up (`replay_lag_bytes = 0`) → `pg_promote()` it → turn the other node back into a standby.

---

## 10. Hardening & options

* **Synchronous replication (RPO = 0):** on the primary set
  `synchronous_standby_names = 'FIRST 1 (standby1)'` and `synchronous_commit = on`
  (`standby1` = the `application_name` in `primary_conninfo`). Trade-off: if the standby is down,
  commits **block** until you clear the setting. Consider `remote_write` as a middle ground.
* **Backups are not replication.** A `DROP`/bad `DELETE` replicates instantly. Keep scheduled
  `pg_dump -Fc agapbayan` or `pg_basebackup` + WAL archiving, and test restores.
* **Automatic failover:** use Patroni / repmgr / pg_auto_failover (Linux-friendly) with a witness node
  to avoid split-brain.
* **Fencing:** after a failover, make sure the old primary cannot accept writes (stop the service, block
  port 5432 at the firewall) until it is rebuilt.
* **Credentials:** replace every `CHANGE_ME_*` password; keep `database_credentials.php` outside the web
  root and readable only by the Apache account.
* **Monitoring:** alert on `state <> 'streaming'`, `replay_lag > 30s`, retained-WAL size, and disk free.

## Quick command cheat-sheet

| Task | Command |
|---|---|
| Is this node a standby? | `SELECT pg_is_in_recovery();` |
| Replication status (primary) | `SELECT * FROM pg_stat_replication;` |
| Lag in bytes | `SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) FROM pg_stat_replication;` |
| Promote | `pg_ctl promote -D <data>` or `SELECT pg_promote();` |
| Rebuild standby | `pg_basebackup -h <primary> -U replicator -D <data> -Fp -Xs -P -R -S <slot>` |
| Rewind old primary | `pg_rewind --target-pgdata=<data> --source-server="host=<new> user=... dbname=postgres"` |
