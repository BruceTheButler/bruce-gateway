UPDATE agent_settings
SET value = (
    SELECT json_group_object(key, json(json_remove(entry.value, '$.linked_token')))
    FROM json_each(agent_settings.value) AS entry
)
WHERE key = 'mcp_servers'
  AND EXISTS (
      SELECT 1 FROM json_each(agent_settings.value) AS entry
      WHERE json_type(entry.value, '$.linked_token') IS NOT NULL
  );

UPDATE agent_settings
SET value = (
    SELECT json_group_object(key, json(entry.value))
    FROM json_each(agent_settings.value) AS entry
    WHERE json_extract(entry.value, '$.authentication.kind') IS NOT 'linked_bearer'
)
WHERE key = 'http_connections'
  AND EXISTS (
      SELECT 1 FROM json_each(agent_settings.value) AS entry
      WHERE json_extract(entry.value, '$.authentication.kind') = 'linked_bearer'
  );
