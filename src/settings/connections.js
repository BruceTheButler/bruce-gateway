const notice = document.getElementById('notice');

function link(label, href) {
  const element = document.createElement('a');
  element.textContent = label;
  element.href = href;
  return element;
}

async function load() {
  const response = await fetch('/settings/api/connections');
  if (!response.ok) throw new Error('Could not load integration credentials. Reload the page to try again.');
  const data = await response.json();
  document.getElementById('account').textContent = data.email;
  if (data.slack_agents?.length) showSlackSetup(data.slack_agents);
  data.connections.sort((a, b) => a.name.localeCompare(b.name));
  for (const connection of data.connections) {
    const card = document.createElement('section');
    card.className = 'card';
    const heading = document.createElement('h2');
    const params = new URLSearchParams();
    if (connection.agent) params.set('agent', connection.agent);
    const path = "/settings/accounts/" + encodeURIComponent(connection.name);
    const variants = data.connections.filter(item => item.name === connection.name && item.agent);
    const name = variants.length > 1 && connection.agent
      ? connection.name + ' (' + connection.agent + ')' : connection.name;
    heading.append(link(name, path + (params.size ? '?' + params : '')));
    card.append(heading);
    if (connection.accounts?.length) {
      const list = document.createElement('ul');
      for (const account of connection.accounts) {
        const row = document.createElement('li');
        params.set('account', account.account);
        row.append(link(account.label ?? account.account, path + '?' + params));
        const access = document.createElement('span');
        access.textContent = account.all_agents ? 'All enabled agents' : account.agents.join(', ') || 'No agent access';
        row.append(access);
        list.append(row);
      }
      card.append(list);
    } else {
      const state = document.createElement('p');
      state.className = 'hint';
      state.textContent = 'No saved credentials';
      card.append(state);
    }
    document.getElementById('connections').append(card);
  }
  notice.hidden = data.connections.length > 0 || data.slack_agents?.length > 0;
  notice.textContent = 'No integrations with credentials available.';
}

async function slackRequest(path, method = 'GET', body) {
  const response = await fetch(path, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const value = await response.json();
  if (!response.ok) throw new Error(value.error || 'Slack setup request failed');
  return value;
}

function showSlackSetup(agents) {
  const card = document.createElement('section');
  card.className = 'card';
  card.innerHTML = `
    <h2>Slack</h2>
    <label>Agent <select class="slack-agent"></select></label>
    <button type="button" class="slack-manifest">Copy manifest</button>
    <form class="slack-connect">
      <label>Slack app token <input name="app_token" type="password" required autocomplete="off"></label>
      <label>Slack bot token <input name="bot_token" type="password" required autocomplete="off"></label>
      <button>Connect</button>
    </form>
    <button type="button" class="slack-disconnect" hidden>Disconnect Slack</button>
    <p class="slack-status" role="status"></p>
    <form class="slack-members" hidden>
      <label>Find Slack members <input type="search"></label>
      <div class="slack-member-list"></div>
      <button>Save allowed members</button>
    </form>`;
  document.getElementById('connections').append(card);
  const agent = card.querySelector('.slack-agent');
  const connect = card.querySelector('.slack-connect');
  const disconnect = card.querySelector('.slack-disconnect');
  const status = card.querySelector('.slack-status');
  const memberForm = card.querySelector('.slack-members');
  const search = memberForm.querySelector('input');
  const list = card.querySelector('.slack-member-list');
  for (const item of agents) agent.add(new Option(item.name, item.id));
  const path = () => '/settings/api/slack/' + encodeURIComponent(agent.value);
  const report = error => { status.textContent = error.message; };
  let current;
  let selected = new Set();
  let version = 0;

  function renderMembers() {
    list.replaceChildren();
    const query = search.value.trim().toLowerCase();
    for (const member of current.members) {
      const name = member.real_name || member.name || member.id;
      if (!name.toLowerCase().includes(query)) continue;
      const row = document.createElement('label');
      const checkbox = document.createElement('input');
      checkbox.type = 'checkbox';
      checkbox.checked = selected.has(member.id);
      checkbox.addEventListener('change', () => checkbox.checked
        ? selected.add(member.id) : selected.delete(member.id));
      row.append(checkbox, document.createTextNode(' ' + name));
      list.append(row);
    }
  }

  async function refresh() {
    const request = ++version;
    const endpoint = path();
    memberForm.hidden = true;
    disconnect.hidden = true;
    status.textContent = 'Checking Slack connection…';
    const state = await slackRequest(endpoint);
    if (request !== version) return;
    status.textContent = state.configured ? 'Connected workspace ' + state.workspace : 'Slack is disconnected';
    disconnect.hidden = !state.configured;
    if (state.configured) {
      const members = await slackRequest(endpoint + '/members');
      if (request !== version) return;
      current = members;
      selected = new Set(current.selected);
      search.value = '';
      renderMembers();
      memberForm.hidden = false;
    }
  }

  agent.addEventListener('change', () => {
    connect.reset();
    refresh().catch(report);
  });
  search.addEventListener('input', renderMembers);
  card.querySelector('.slack-manifest').addEventListener('click', async () => {
    try {
      const manifest = await slackRequest(path() + '/manifest');
      await navigator.clipboard.writeText(JSON.stringify(manifest, null, 2));
      status.textContent = 'Slack manifest copied';
    } catch (error) { report(error); }
  });
  connect.addEventListener('submit', async event => {
    event.preventDefault();
    const endpoint = path();
    const body = Object.fromEntries(new FormData(connect));
    try {
      status.textContent = 'Validating Slack tokens…';
      await slackRequest(endpoint, 'POST', body);
      connect.reset();
      await refresh();
    } catch (error) { report(error); }
  });
  disconnect.addEventListener('click', async () => {
    try {
      await slackRequest(path(), 'DELETE');
      await refresh();
    } catch (error) { report(error); }
  });
  memberForm.addEventListener('submit', async event => {
    event.preventDefault();
    try {
      await slackRequest(path() + '/members', 'PUT', {
        workspace: current.workspace,
        members: [...selected],
      });
      status.textContent = 'Allowed Slack members saved';
    } catch (error) { report(error); }
  });
  refresh().catch(report);
}

load().catch(error => { notice.textContent = error.message; });
