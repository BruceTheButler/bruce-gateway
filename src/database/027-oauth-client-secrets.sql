CREATE TABLE oauth_client_secrets (
    service TEXT NOT NULL,
    client_id TEXT NOT NULL,
    authorization_url TEXT NOT NULL,
    token_url TEXT NOT NULL,
    secret TEXT NOT NULL,
    PRIMARY KEY (service, client_id, authorization_url, token_url)
);
INSERT OR REPLACE INTO oauth_client_secrets
SELECT service, secret ->> '$.profile.client_id', secret ->> '$.profile.authorization_url',
       secret ->> '$.profile.token_url', secret ->> '$.client_secret'
FROM integration_accounts
WHERE secret ->> '$.kind' = 'oauth' AND secret ->> '$.client_secret' IS NOT NULL
ORDER BY rowid;
UPDATE integration_accounts SET secret = json_remove(secret, '$.client_secret')
WHERE secret ->> '$.kind' = 'oauth';
