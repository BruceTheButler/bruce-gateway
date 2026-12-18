const content = document.querySelector('#overview-content');
const status = document.querySelector('#overview-status');
const path = window.location.pathname;
const page = path === '/' || path === '/settings' ? 'overview' : path.split('/').at(-1);
const number = new Intl.NumberFormat();
const date = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const titles = {
  answered: 'Answered', failed: 'Failed', queued: 'Queued', running: 'Running',
  allow: 'Allow', reject: 'Block', require_approval: 'Ask for approval',
};
const label = key => titles[key] ?? (key[0].toUpperCase() + key.slice(1).replaceAll('_', ' '));
const when = value => value && !Number.isNaN(Date.parse(value)) ? date.format(new Date(value)) : '—';

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function link(text, href) {
  const node = element('a', text);
  node.href = href;
  return node;
}

function fields(rows) {
  const node = element('dl', undefined, 'gateway-fields');
  for (const [key, value] of rows) {
    if (value == null || value === '') continue;
    const item = element('div');
    const description = element('dd');
    description.append(value);
    item.append(element('dt', key), description);
    node.append(item);
  }
  return node;
}

function list(items) {
  const node = element('ul', undefined, 'gateway-list');
  for (const item of items) {
    const row = element('li');
    row.append(item);
    node.append(row);
  }
  return node;
}

function title(text, badge, active) {
  const node = element('div', undefined, 'gateway-title');
  node.append(element('h2', text));
  if (badge) node.append(element('span', badge, active ? 'state linked' : 'state'));
  return node;
}

function card() {
  return element('article', undefined, 'card gateway-card');
}

function tile(name, icon, description, href) {
  const node = link('', href);
  node.className = 'card settings-tile';
  const image = element('img', undefined, 'settings-icon');
  image.src = '/settings/icons/' + icon + '.webp';
  image.width = image.height = 68;
  image.alt = '';
  node.append(image, element('h2', name), element('p', description));
  return node;
}

function activity(states) {
  const entries = Object.entries(states).sort((a, b) => b[1] - a[1]);
  const total = entries.reduce((sum, [_, count]) => sum + count, 0);
  if (!total) return element('p', 'No recorded activity', 'hint');
  const colors = ['#17616b', '#aa542e', '#546da1', '#7b5784', '#937628', '#586d54', '#72675f'];
  const chart = element('div', undefined, 'gateway-chart');
  const canvas = element('canvas');
  canvas.width = canvas.height = 480;
  canvas.setAttribute('aria-hidden', 'true');
  const context = canvas.getContext('2d');
  const figure = element('div', undefined, 'chart-figure');
  const caption = element('div', undefined, 'chart-total');
  caption.append(element('strong', number.format(total)), element('span', total === 1 ? 'request' : 'requests'));
  figure.append(canvas, caption);
  const legend = element('ul', undefined, 'chart-legend');
  let angle = -Math.PI / 2;
  for (const [index, [state, count]] of entries.entries()) {
    const end = angle + 2 * Math.PI * count / total;
    if (context) {
      context.beginPath();
      context.moveTo(240, 240);
      context.arc(240, 240, 232, angle, end);
      context.fillStyle = colors[index % colors.length];
      context.fill();
    }
    angle = end;
    const row = element('li');
    row.append(element('span', undefined, 'chart-swatch swatch-' + index % colors.length),
      element('span', label(state) + ' ' + number.format(count)));
    legend.append(row);
  }
  chart.append(figure, legend);
  return chart;
}

function overview(data) {
  const nav = element('nav', undefined, 'settings-grid gateway-tiles');
  nav.setAttribute('aria-label', 'Explore the gateway');
  nav.append(
    tile('Agents', 'agents', 'Roster, models, sandbox mounts and Slack access.', '/settings/agents'),
    tile('Automations', 'automations', 'Schedules, prompts and recent run status.', '/settings/automations'),
    tile('Connectors', 'connectors', 'MCP servers, HTTP connections and Git repositories.', '/settings/connectors'),
    tile('Integration credentials', 'credentials', 'Manage saved credentials and agent grants.', '/settings/connections'),
    tile('Identity links', 'identities', 'Link Google and Slack accounts.', '/settings/identities'),
  );
  if (data.admin) nav.append(tile('Gateway configuration', 'configuration', 'Gateway-wide settings.', '/settings/configuration'));
  const visible = data.agents.filter(agent => agent.access);
  const section = element('section', undefined, 'gateway-section');
  section.append(element('h2', 'Agent activity'), element('p', 'Requests by status, across the history the gateway still holds.', 'hint'));
  const grid = element('div', undefined, 'gateway-grid');
  for (const agent of visible) {
    const node = card();
    node.append(element('h3', agent.name), activity(agent.activity));
    grid.append(node);
  }
  if (visible.length) {
    section.append(grid);
  } else {
    const message = element('p', data.linked ? 'Your Slack account has no agent access.' : 'Link your Slack identity to see activity for the agents you can use.', 'hint');
    if (!data.linked) message.append(' ', link('Identity links', '/settings/identities'));
    section.append(message);
  }
  content.append(section, nav);
}

function mounts(items) {
  if (!items?.length) return 'No additional mounts';
  return list(items.map(mount => {
    const item = element('div', undefined, 'mount');
    item.append(element('code', mount.target),
      element('span', 'From ' + mount.source),
      element('span', mount.read_only ? 'Read only' : 'Read and write'));
    return item;
  }));
}

function agents(data) {
  const grid = element('div', undefined, 'gateway-stack');
  for (const agent of data.agents) {
    const node = card();
    node.append(title(agent.name, agent.access ? 'You have access' : 'No conversation access', agent.access));
    if (agent.id !== agent.name) node.append(element('p', agent.id, 'hint'));
    const settings = agent.settings;
    const sandbox = settings.sandbox ?? {};
    const image = element('div', undefined, 'sandbox-image');
    image.append(element('code', sandbox.image || data.deployment_sandbox_image));
    if (!sandbox.image) image.append(element('small', 'Inherited from deployment'));
    const people = (agent.people ?? []).map(person => {
      const member = link(person.name || person.id, 'https://app.slack.com/team/' + encodeURIComponent(person.id));
      const row = element('span');
      row.append(member);
      if (person.owner) row.append(' · Default member');
      return row;
    });
    node.append(fields([
      ['Model', settings.model],
      ['Browser desktop', settings.browser_desktop?.enabled ? settings.browser_desktop.image || 'Enabled' : 'Disabled'],
      ['Sandbox image', image],
      ['Sandbox network', sandbox.network || 'None'],
      ['Additional mounts', mounts(sandbox.mounts)],
      ['Slack access', people.length ? list(people) : 'No members listed'],
      ['Additional blocked Slack methods', settings.slack_denied_methods?.length ? list(settings.slack_denied_methods) : 'None'],
    ]));
    grid.append(node);
  }
  content.append(grid);
}

function schedule(value) {
  if (!value) return 'Schedule unavailable';
  if (value.kind === 'once') return 'Once · ' + when(value.at);
  const [minute, hour, day, month, weekday] = value.expression.split(/\s+/);
  if (/^\d+$/.test(minute) && /^\d+$/.test(hour) && day === '*' && month === '*') {
    const time = hour.padStart(2, '0') + ':' + minute.padStart(2, '0');
    const days = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];
    if (weekday === '*') return 'Daily at ' + time + ' · ' + value.timezone;
    if (/^[0-7]$/.test(weekday)) return 'Every ' + days[Number(weekday)] + ' at ' + time + ' · ' + value.timezone;
  }
  return 'Cron ' + value.expression + ' · ' + value.timezone;
}

function agentGroups(data, render) {
  for (const agent of data.agents) {
    const group = element('section', undefined, 'gateway-section');
    group.append(element('h2', agent.name), render(agent));
    content.append(group);
  }
}

function automations(data) {
  if (data.agents.length) {
    agentGroups(data, automationCards);
  } else if (data.linked) {
    status.textContent = 'Your linked Slack account has no agent access.';
  } else {
    status.append('Link your Slack identity to see your agents’ automations. ', link('Identity links', '/settings/identities'));
  }
}

function automationCards(agent) {
  if (!agent.jobs.length) return element('p', 'No automations scheduled.', 'hint');
  const stack = element('div', undefined, 'gateway-stack');
  for (const job of agent.jobs) {
    const node = card();
    const definition = job.definition;
    const state = job.enabled ? 'Enabled' : (definition?.schedule?.kind === 'once' && job.last_turn ? 'Finished' : 'Paused');
    node.append(
      title(definition?.name || 'Automation #' + job.id, state, job.enabled),
      element('p', schedule(definition?.schedule), 'gateway-schedule'),
      fields([
        ['Next run', job.next_run_at ? when(job.next_run_at) : null],
        ['Last run status', job.last_state ? label(job.last_state) : null],
        ['Delivery', definition && (definition.delivery?.kind === 'new_message' ? 'New Slack message · ' + definition.delivery.channel : 'Original conversation thread')],
        ['Delivery status', job.delivery_state ? label(job.delivery_state) : null],
        ['Schedule issue', job.schedule_error],
      ]),
    );
    const script = definition?.script;
    if (script || definition?.prompt) {
      const details = element('details', undefined, 'gateway-details');
      details.append(element('summary', script ? 'JavaScript' : 'Prompt'),
        element(script ? 'pre' : 'p', script || definition.prompt, 'gateway-prompt'));
      node.append(details);
    }
    stack.append(node);
  }
  return stack;
}

const connectorTypes = [
  ['mcp_servers', 'MCP servers'],
  ['http_connections', 'Authenticated HTTP'],
  ['git_repositories', 'Git repositories'],
];

function connectorFields(key, entry, agentId) {
  const service = entry.credential_service;
  const credential = service
    ? link(service, '/settings/accounts/' + encodeURIComponent(service) + (agentId ? '?' + new URLSearchParams({ agent: agentId }) : ''))
    : null;
  const common = [
    ['Credential service', credential],
    ['Timeout', entry.timeout_seconds == null ? null : entry.timeout_seconds + ' seconds'],
  ];
  if (key === 'mcp_servers') {
    const policies = Object.entries(entry.tool_policies ?? {});
    for (const tool of entry.allow_tools ?? []) policies.push([tool, 'allow']);
    return [
      ['Transport', entry.transport],
      ['Executable', entry.executable],
      ...common,
      ['Default tool policy', label(entry.default_tool_policy)],
      ['Tool overrides', policies.length ? list(policies.map(([tool, policy]) =>
        tool + ' · ' + label(policy))) : 'None'],
    ];
  }
  if (key === 'http_connections') {
    return [...common, ['Allowed routes', entry.allowed_routes], ['WebSocket', entry.websocket ? 'Enabled' : 'Disabled']];
  }
  return [...common, ['Branch', entry.branch], ['Push approval', entry.require_push_approval ? 'Required' : 'Disabled']];
}

function connectorCards(agent) {
  const wrapper = element('div');
  for (const [key, name] of connectorTypes) {
    const entries = Object.entries(agent.settings[key] ?? {});
    if (!entries.length) continue;
    wrapper.append(element('h3', name, 'connector-heading'));
    const grid = element('div', undefined, 'gateway-grid');
    for (const [registration, entry] of entries) {
      const node = card();
      node.append(title(registration),
        fields(connectorFields(key, entry, agent.id)));
      grid.append(node);
    }
    wrapper.append(grid);
  }
  return wrapper.childElementCount ? wrapper : element('p', 'No connectors registered.', 'hint');
}

function configuration(data) {
  const settings = data.settings;
  const node = card();
  node.append(fields([
    ['Settings website', settings.web_settings?.enabled ? 'Enabled' : 'Disabled'],
    ['Deployment instructions', settings.additional_instructions],
    ['Agents that can manage credentials', settings.credential_admin_agents?.length ? list(settings.credential_admin_agents) : 'None'],
  ]), link('View integration credentials', '/settings/connections'));
  content.append(node);
}

async function load() {
  const navLink = [...document.querySelectorAll('.settings-nav a')].find(node => node.pathname === path);
  navLink?.setAttribute('aria-current', 'page');
  try {
    const response = await fetch('/settings/api/' + page);
    if (response.status === 403) {
      status.textContent = 'This page requires gateway administrator access.';
      return;
    }
    if (response.status === 401) {
      status.textContent = 'Your sign-in has expired. Reload to sign in again.';
      return;
    }
    if (!response.ok) throw new Error();
    const data = await response.json();
    status.textContent = page === 'overview' ? data.agents.length + ' configured agents · Gateway v' + data.version : '';
    switch (page) {
      case 'overview': overview(data); break;
      case 'agents': agents(data); break;
      case 'automations': automations(data); break;
      case 'connectors':
        if (data.shared_connectors) {
          const group = element('section', undefined, 'gateway-section');
          group.append(element('h2', 'Shared connectors'), connectorCards({ settings: data.shared_connectors }));
          content.append(group);
        }
        if (data.agents.length) agentGroups(data, connectorCards);
        else status.textContent = 'No agents are configured yet.';
        break;
      case 'configuration': configuration(data); break;
    }
  } catch {
    status.textContent = 'This page could not be loaded. Reload to try again.';
  }
}

load();
