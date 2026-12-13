//! Resolve gateway-managed credentials for integration transports.
use crate::Db;

pub enum BearerSource<'a> {
    GitHubOAuth { expected_login: Option<&'a str> },
}

pub fn bearer_token(db: &Db, source: BearerSource<'_>) -> Option<String> {
    match source {
        BearerSource::GitHubOAuth { expected_login } => {
            crate::github::access_token(db, expected_login)
        }
    }
}
