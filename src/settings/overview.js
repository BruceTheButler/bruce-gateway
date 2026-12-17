const connectorKeys = new Set(['mcp_servers', 'http_connections', 'git_repositories']);
const status = document.querySelector('#overview-status');
const number = new Intl.NumberFormat();

function element(tag, content, className) {
  const node = document.createElement(tag);
  if (content !== undefined) node.textContent = content;
  if (className) node.className = className;
  return node;
}

function renderValue(value) {
  if (Array.isArray(value)) {
    if (!value.length) return element('span', 'None');
    const list = element('ul', undefined, 'overview-list');
    for (const item of value) {
      const row = element('li');
      row.append(renderValue(item));
      list.append(row);
    }
    return list;
  }
  if (value === null) return element('span', 'Unset');
  if (typeof value === 'boolean') return element('span', value ? 'Yes' : 'No');
  if (typeof value !== 'object') return element('span', value);
  const entries = Object.entries(value).filter(([, item]) => item !== null);
  if (!entries.length) return element('span', 'None');
  const list = element('dl', undefined, 'overview-values');
  for (const [key, item] of entries) {
    const description = element('dd');
    description.append(renderValue(item));
    list.append(element('dt', key.replaceAll('_', ' ')), description);
  }
  return list;
}

function settingsDetails(label, settings) {
  const details = element('details');
  details.append(element('summary', label));
  for (const setting of settings) {
    const detail = element('div', undefined, 'overview-setting');
    detail.append(
      element('h3', setting.label),
      element('p', setting.source, 'hint'),
      renderValue(setting.value),
    );
    details.append(detail);
  }
  return details;
}

function agentCard(agent, total) {
  const card = element('article', undefined, 'card overview-agent');
  const activity = element('details');
  activity.append(element('summary', 'Activity by state'), renderValue(agent.activity));
  const credentials = element('details');
  credentials.append(element('summary', 'Credential account grants'), renderValue(agent.credential_accounts));
  const share = element('meter');
  share.max = Math.max(total, 1);
  share.value = agent.updates;
  share.setAttribute('aria-label', `${agent.name}’s share of recorded updates`);
  card.append(
    element('h3', agent.name),
    element('p', agent.primary ? `${agent.id} · Primary gateway` : agent.id, 'hint'),
    element('strong', `${number.format(agent.updates)} recorded updates`),
    share,
    element('p', `${agent.automations.enabled} of ${agent.automations.total} automations enabled`),
    activity,
    credentials,
    settingsDetails('Agent configuration', agent.settings.filter(setting => !connectorKeys.has(setting.key))),
  );
  return card;
}

async function loadOverview() {
  try {
    const response = await fetch('/settings/api/overview');
    if (response.status === 403) {
      status.textContent = 'The system overview is available to gateway administrators.';
      return;
    }
    if (!response.ok) throw new Error();
    const data = await response.json();
    const total = data.agents.reduce((sum, agent) => sum + agent.updates, 0);
    const agents = element('div', undefined, 'overview-agents');
    agents.append(...data.agents.map(agent => agentCard(agent, total)));
    document.querySelector('#agents').replaceChildren(
      element('h2', 'Agents and usage'),
      element('p', 'Counts cover all retained gateway updates, including scheduled activity and follow-ups.', 'hint'),
      agents,
    );

    const connectors = element('div', undefined, 'card overview-gateway');
    for (const agent of data.agents) {
      const registrations = agent.settings.filter(setting => connectorKeys.has(setting.key));
      const count = registrations.reduce((sum, setting) =>
        sum + (typeof setting.value === 'object' && setting.value ? Object.keys(setting.value).length : 0), 0);
      connectors.append(settingsDetails(`${agent.name} · ${count} registrations`, registrations));
    }
    document.querySelector('#connectors').replaceChildren(
      element('h2', 'Connectors'),
      element('p', 'MCP, authenticated HTTP and Git registrations by agent.', 'hint'),
      connectors,
    );

    const gateway = element('div', undefined, 'card overview-gateway');
    gateway.append(settingsDetails('Global settings and credential services', data.settings));
    document.querySelector('#configuration').replaceChildren(
      element('h2', 'Gateway configuration'),
      gateway,
    );
    document.querySelector('#overview-nav').hidden = false;
    status.textContent = `${data.agents.length} configured agents · ${number.format(total)} recorded updates · Gateway v${data.version}`;
  } catch {
    status.textContent = 'The gateway overview could not be loaded. Reload the page to try again.';
  }
}

loadOverview();
