//! Resolve gateway-managed credentials for integration transports.
pub fn init(db: &rusqlite::Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS integration_bearer_credentials (
            provider TEXT NOT NULL, endpoint TEXT NOT NULL,
            issuer TEXT NOT NULL, subject TEXT NOT NULL,
            slack_team TEXT NOT NULL, slack_id TEXT NOT NULL,
            token TEXT NOT NULL,
            PRIMARY KEY (provider, endpoint, issuer, subject, slack_team, slack_id)
        );",
    )
}

pub fn linked_slack_id(
    db: &rusqlite::Connection,
    issuer: &str,
    subject: &str,
    team: &str,
) -> rusqlite::Result<Option<String>> {
    use rusqlite::OptionalExtension;
    db.query_row(
        "SELECT slack_id FROM settings_people
         WHERE issuer=?1 AND google_subject=?2 AND slack_team=?3 AND slack_id IS NOT NULL",
        [issuer, subject, team],
        |row| row.get(0),
    )
    .optional()
}

pub struct LinkedIdentity<'a> {
    pub issuer: &'a str,
    pub subject: &'a str,
    pub team: &'a str,
    pub slack_id: &'a str,
}

pub fn save_linked_bearer(
    db: &rusqlite::Connection,
    provider: &str,
    endpoint: &str,
    owner: LinkedIdentity<'_>,
    token: &str,
) -> rusqlite::Result<bool> {
    let count = db.execute(
        "INSERT INTO integration_bearer_credentials
         SELECT ?1, ?2, issuer, google_subject, slack_team, slack_id, ?7
         FROM settings_people
         WHERE issuer=?3 AND google_subject=?4 AND slack_team=?5 AND slack_id=?6
         ON CONFLICT DO UPDATE SET token=excluded.token",
        rusqlite::params![
            provider,
            endpoint,
            owner.issuer,
            owner.subject,
            owner.team,
            owner.slack_id,
            token
        ],
    )?;
    Ok(count == 1)
}

pub fn linked_bearer(
    db: &rusqlite::Connection,
    provider: &str,
    endpoint: &str,
    issuer: &str,
    team: &str,
    sender: &str,
) -> rusqlite::Result<Option<String>> {
    use rusqlite::OptionalExtension;
    db.query_row(
        "SELECT c.token FROM integration_bearer_credentials c
         JOIN settings_people p ON p.issuer=c.issuer AND p.google_subject=c.subject
            AND p.slack_team=c.slack_team AND p.slack_id=c.slack_id
         WHERE c.provider=?1 AND c.endpoint=?2 AND c.issuer=?3 AND c.slack_team=?4 AND c.slack_id=?5",
        [provider, endpoint, issuer, team, sender],
        |row| row.get(0),
    ).optional()
}

pub fn token_for_sender(
    db: &rusqlite::Connection,
    connection: &str,
    endpoint: &str,
    sender: &str,
) -> rusqlite::Result<Option<String>> {
    let (Some(issuer), Ok(team)) = (
        crate::settings::configured_issuer(db),
        std::env::var("SLACK_TEAM_ID"),
    ) else {
        return Ok(None);
    };
    linked_bearer(db, connection, endpoint, &issuer, &team, sender)
}
