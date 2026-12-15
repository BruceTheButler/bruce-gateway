INSERT INTO integration_accounts (provider, endpoint, account, secret, all_agents)
SELECT provider, endpoint, 'migrated-' || lower(hex(randomblob(8))),
       json_object('kind', 'bearer', 'token', token), 1
FROM (
    SELECT DISTINCT provider, endpoint, token
    FROM integration_bearer_credentials
    WHERE provider NOT LIKE 'http:%'
);

INSERT INTO integration_accounts (provider, endpoint, account, secret, all_agents)
SELECT provider, endpoint, json_array(issuer, subject, slack_team, slack_id),
       json_object('kind', 'bearer', 'token', token), 0
FROM integration_bearer_credentials
WHERE provider LIKE 'http:%';

DROP TABLE integration_bearer_credentials;
