use rusqlite::{Connection, functions::FunctionFlags};

pub fn configure(db: &Connection, agent: &str) -> rusqlite::Result<()> {
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;")?;
    let agent = agent.to_owned();
    db.create_scalar_function(
        "gateway_agent",
        0,
        FunctionFlags::SQLITE_DETERMINISTIC,
        move |_| Ok(agent.clone()),
    )
}

mod migrations;

type Migration = fn(&Connection) -> rusqlite::Result<()>;

pub fn migrate(db: &Connection) -> rusqlite::Result<()> {
    run_migrations(db, migrations::ALL)
}

fn run_migrations(db: &Connection, migrations: &[Migration]) -> rusqlite::Result<()> {
    loop {
        // Read the version after acquiring the write lock so two starters
        // cannot both decide to apply the same migration.
        let tx =
            rusqlite::Transaction::new_unchecked(db, rusqlite::TransactionBehavior::Immediate)?;
        let version: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
        let Some(index) = usize::try_from(version)
            .ok()
            .filter(|index| *index <= migrations.len())
        else {
            crate::diagnostics::event("database", "migration", "unsupported_schema_version");
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_SCHEMA),
                Some(format!("unsupported database schema version {version}")),
            ));
        };
        let Some(migration) = migrations.get(index) else {
            return tx.commit();
        };

        let next = version + 1;
        migration(&tx)
            .and_then(|()| tx.pragma_update(None, "user_version", next))
            .and_then(|()| tx.commit())
            .inspect_err(|_| {
                crate::diagnostics::event(
                    "database",
                    "migration",
                    &format!("migration_{next:03}_failed"),
                );
            })?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbered_migrations_resume_after_failure_and_reject_newer_versions() {
        let db = Connection::open_in_memory().unwrap();
        let create: Migration = |db| db.execute_batch("CREATE TABLE fixture(value INTEGER)");
        let fail: Migration =
            |db| db.execute_batch("INSERT INTO fixture VALUES (1); INSERT INTO missing VALUES (2)");
        let append: Migration = |db| db.execute_batch("INSERT INTO fixture VALUES (2)");
        let version = || {
            db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                .unwrap()
        };
        let values = || {
            db.query_row("SELECT sum(value) FROM fixture", [], |row| {
                row.get::<_, Option<i64>>(0)
            })
            .unwrap()
        };

        assert!(run_migrations(&db, &[create, fail]).is_err());
        assert_eq!(version(), 1);
        assert_eq!(values(), None);

        run_migrations(&db, &[create, append]).unwrap();
        run_migrations(&db, &[create, append]).unwrap();
        assert_eq!(version(), 2);
        assert_eq!(values(), Some(2));

        assert!(run_migrations(&db, &[create]).is_err());
        assert_eq!(version(), 2);
        assert_eq!(values(), Some(2));
    }

    #[test]
    fn migrates_stored_mcp_bearer_to_a_shared_account() {
        let db = Connection::open_in_memory().unwrap();
        configure(&db, "primary").unwrap();
        run_migrations(&db, &migrations::ALL[..2]).unwrap();
        db.execute_batch(
            "INSERT INTO integration_bearer_credentials VALUES
             ('fixture','https://example.test','issuer','subject','team','sender','fixture-token');",
        )
        .unwrap();
        migrate(&db).unwrap();
        migrate(&db).unwrap();

        let endpoint = "https://example.test";
        let accounts = crate::auth::eligible_accounts(&db, "fixture", endpoint, "primary").unwrap();
        assert_eq!(accounts.len(), 1);
        assert!(matches!(
            crate::auth::account_secret(&db, "fixture", endpoint, "primary", &accounts[0].0).unwrap(),
            Some(crate::auth::AccountSecret::Bearer { token }) if token == "fixture-token"
        ));
        assert!(
            db.prepare("SELECT * FROM integration_bearer_credentials")
                .is_err()
        );
    }

    #[test]
    fn adopts_the_previous_unversioned_agent_schema() {
        let db = Connection::open_in_memory().unwrap();
        configure(&db, "primary").unwrap();
        run_migrations(&db, &migrations::ALL[..1]).unwrap();
        db.execute_batch(
            "INSERT INTO updates(agent_id,channel,thread,request,state)
                          VALUES ('primary','C','1','fixture','queued');
                          PRAGMA user_version=0;",
        )
        .unwrap();
        migrate(&db).unwrap();
        assert_eq!(
            db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                .unwrap(),
            migrations::ALL.len() as i64
        );
        assert_eq!(
            db.query_row("SELECT request FROM updates", [], |row| row
                .get::<_, String>(0))
                .unwrap(),
            "fixture"
        );
    }

    #[test]
    fn legacy_rows_keep_their_owner_and_worker_recovery_is_isolated() {
        let db = Connection::open_in_memory().unwrap();
        migrations::legacy_schema(&db).unwrap();
        db.execute_batch(
            "INSERT INTO settings VALUES ('sandbox','{}'), ('model','legacy-model');
             INSERT INTO inbox(id,channel,thread,text) VALUES ('event','C','1','legacy');
             INSERT INTO inbox_senders VALUES ('event','U');
             INSERT INTO inbox_shared VALUES ('event',1);
             INSERT INTO updates(channel,thread,request,state) VALUES ('C','1','legacy','running');
             INSERT INTO codex_threads VALUES ('C','1','native','catalog');
             INSERT INTO working_sessions VALUES ('C','1',1);
             INSERT INTO outbox(channel,thread,text,state) VALUES ('C','1','legacy','sending');
             INSERT INTO config_approvals(outbox_id,channel,thread,previous,proposed,status)
                VALUES (1,'C','1','old','new','pushing');
             INSERT INTO github_commands(channel,thread,action) VALUES ('C','1','connect');
             INSERT INTO github_username_requests(channel,thread) VALUES ('C','1');",
        )
        .unwrap();

        configure(&db, "primary").unwrap();
        migrate(&db).unwrap();
        migrate(&db).unwrap();
        for table in [
            "agent_settings",
            "inbox",
            "inbox_senders",
            "inbox_shared",
            "updates",
            "codex_threads",
            "working_sessions",
            "outbox",
            "github_commands",
            "github_username_requests",
        ] {
            assert_eq!(
                db.query_row(&format!("SELECT agent_id FROM {table}"), [], |row| {
                    row.get::<_, String>(0)
                })
                .unwrap(),
                "primary",
            );
        }
        assert_eq!(
            db.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            0,
        );

        configure(&db, "secondary").unwrap();
        crate::turns::enqueue(&db, "C", "1", "new", Some("U"), None).unwrap();
        crate::recover(&db).unwrap();
        let primary = db
            .query_row(
                "SELECT u.state,o.state,a.status FROM updates u
             JOIN outbox o ON u.agent_id=o.agent_id
             JOIN config_approvals a ON a.outbox_id=o.id
             WHERE u.agent_id='primary'",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            primary,
            ("running".into(), "sending".into(), "pushing".into())
        );
    }
}
