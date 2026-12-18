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
  const slackSettings = document.getElementById('slack-settings');
  if (slackSettings) {
    const agents = data.slack_agents ?? [];
    notice.hidden = agents.length > 0;
    notice.textContent = 'Slack settings are unavailable for this account.';
    if (agents.length) showSlackSetup(agents, slackSettings);
    return;
  }
  if (data.slack_agents?.length) {
    const card = document.createElement('section');
    card.className = 'card';
    const heading = document.createElement('h2');
    heading.append(link('Slack', '/settings/connections/slack'));
    card.append(heading);
    document.getElementById('connections').append(card);
  }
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

function showSlackSetup(agents, container) {
  const card = document.createElement('section');
  card.className = 'card';
  card.innerHTML = `
    <label>Agent <select class="slack-agent"></select></label>
    <button type="button" class="slack-manifest">Copy manifest</button>
    <div class="account-actions slack-credential-actions" hidden>
      <button type="button" class="secondary slack-change-bot">Change bot token</button>
      <button type="button" class="secondary slack-change-both">Change both tokens</button>
    </div>
    <form class="slack-connect" hidden>
      <label>Slack app token <input name="app_token" type="password" required autocomplete="off"></label>
      <label>Slack bot token <input name="bot_token" type="password" required autocomplete="off"></label>
      <div class="account-actions">
        <button type="submit">Connect</button>
        <button type="button" class="secondary slack-cancel" hidden>Cancel</button>
      </div>
    </form>
    <button type="button" class="slack-disconnect" hidden>Disconnect Slack</button>
    <p class="slack-status" role="status"></p>
    <form class="slack-members" hidden>
      <h2>Allowed members</h2>
      <p class="slack-empty">No members on this list.</p>
      <ul class="slack-member-list"></ul>
      <label>Add a Slack member <input type="search" autocomplete="off"></label>
      <p class="slack-search-status" role="status"></p>
      <ul class="slack-search-results"></ul>
      <button>Save allowed members</button>
    </form>`;
  container.append(card);
  const agent = card.querySelector('.slack-agent');
  const connect = card.querySelector('.slack-connect');
  const appToken = connect.elements.namedItem('app_token');
  const connectButton = connect.querySelector('[type="submit"]');
  const credentialActions = card.querySelector('.slack-credential-actions');
  const changeBot = card.querySelector('.slack-change-bot');
  const changeBoth = card.querySelector('.slack-change-both');
  const cancel = card.querySelector('.slack-cancel');
  let editButton;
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

  const empty = memberForm.querySelector('.slack-empty');
  const results = memberForm.querySelector('.slack-search-results');
  const searchStatus = memberForm.querySelector('.slack-search-status');
  const memberName = member => member.real_name || member.name || member.id;

  function memberRow(name, action, activate) {
    const row = document.createElement('li');
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = action;
    button.setAttribute('aria-label', action + ' ' + name);
    button.addEventListener('click', activate);
    row.append(document.createTextNode(name + ' '), button);
    return row;
  }

  function renderAllowed() {
    list.replaceChildren();
    empty.hidden = selected.size > 0;
    for (const id of selected) {
      const member = current.members.find(member => member.id === id);
      list.append(memberRow(member ? memberName(member) : id, 'Remove', () => {
        selected.delete(id);
        renderAllowed();
        renderSearch();
        search.focus();
      }));
    }
  }

  function renderSearch() {
    results.replaceChildren();
    const query = search.value.trim().replace(/^<@([^>]+)>$/, '$1').toLowerCase();
    searchStatus.textContent = '';
    if (!query) return;
    const matches = current.members.filter(member =>
      !selected.has(member.id) && [member.id, member.name, member.real_name]
        .some(value => value.toLowerCase().includes(query)));
    if (!matches.length) searchStatus.textContent = 'No matching members to add.';
    for (const member of matches) {
      results.append(memberRow(memberName(member), 'Add', () => {
        selected.add(member.id);
        search.value = '';
        renderAllowed();
        renderSearch();
        search.focus();
      }));
    }
  }

  function editCredentials(button) {
    editButton = button;
    connect.reset();
    const botOnly = button === changeBot;
    appToken.closest('label').hidden = botOnly;
    appToken.disabled = botOnly;
    cancel.hidden = !button;
    connectButton.textContent = button ? 'Save credential' : 'Connect';
    credentialActions.hidden = true;
    connect.hidden = false;
    (botOnly ? connect.elements.namedItem('bot_token') : appToken).focus();
  }

  changeBot.addEventListener('click', () => editCredentials(changeBot));
  changeBoth.addEventListener('click', () => editCredentials(changeBoth));
  cancel.addEventListener('click', () => {
    connect.reset();
    connect.hidden = true;
    credentialActions.hidden = false;
    editButton.focus();
  });

  async function refresh() {
    const request = ++version;
    const endpoint = path();
    connect.hidden = true;
    credentialActions.hidden = true;
    memberForm.hidden = true;
    disconnect.hidden = true;
    status.textContent = 'Checking Slack connection…';
    const state = await slackRequest(endpoint);
    if (request !== version) return;
    status.textContent = state.configured ? 'Connected workspace ' + state.workspace : 'Slack is disconnected';
    disconnect.hidden = !state.configured;
    credentialActions.hidden = !state.configured;
    if (!state.configured) editCredentials();
    if (state.configured) {
      const members = await slackRequest(endpoint + '/members');
      if (request !== version) return;
      current = members;
      selected = new Set(current.selected);
      search.value = '';
      renderAllowed();
      renderSearch();
      memberForm.hidden = false;
    }
  }

  agent.addEventListener('change', () => {
    connect.reset();
    refresh().catch(report);
  });
  search.addEventListener('input', renderSearch);
  search.addEventListener('keydown', event => {
    if (event.key === 'Enter') event.preventDefault();
  });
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
    if (connectButton.disabled) return;
    const body = Object.fromEntries(new FormData(connect));
    connectButton.disabled = true;
    cancel.disabled = true;
    agent.disabled = true;
    disconnect.disabled = true;
    try {
      status.textContent = 'Validating Slack tokens…';
      await slackRequest(endpoint, 'POST', body);
      connect.reset();
      await refresh();
    } catch (error) { report(error); }
    finally {
      connectButton.disabled = false;
      cancel.disabled = false;
      agent.disabled = false;
      disconnect.disabled = false;
    }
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
