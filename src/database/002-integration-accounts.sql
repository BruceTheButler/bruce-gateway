CREATE TABLE integration_accounts (
    provider TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    account TEXT NOT NULL,
    secret TEXT NOT NULL,
    all_agents INTEGER NOT NULL CHECK(all_agents IN (0,1)),
    PRIMARY KEY(provider,endpoint,account)
);
CREATE TABLE integration_account_grants (
    provider TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    account TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    PRIMARY KEY(provider,endpoint,account,agent_id),
    FOREIGN KEY(provider,endpoint,account) REFERENCES integration_accounts(provider,endpoint,account)
        ON DELETE CASCADE
);
CREATE TABLE integration_account_defaults (
    provider TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    account TEXT NOT NULL,
    PRIMARY KEY(provider,endpoint,agent_id),
    FOREIGN KEY(provider,endpoint,account) REFERENCES integration_accounts(provider,endpoint,account)
        ON DELETE CASCADE
);
