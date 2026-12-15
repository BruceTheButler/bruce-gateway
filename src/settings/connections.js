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
  data.connections.sort((a, b) => a.name.localeCompare(b.name));
  for (const connection of data.connections) {
    const card = document.createElement('section');
    card.className = 'card';
    const heading = document.createElement('h2');
    const params = new URLSearchParams();
    if (connection.agent) params.set('agent', connection.agent);
    const path = connection.personal
      ? '/settings/connections/' + encodeURIComponent(connection.personal)
      : '/settings/accounts/' + encodeURIComponent(connection.name);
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
      state.textContent = connection.personal ? 'Personal connection' : 'No saved credentials';
      card.append(state);
    }
    document.getElementById('connections').append(card);
  }
  notice.hidden = data.connections.length > 0;
  notice.textContent = 'No integrations with credentials available.';
}

load().catch(error => { notice.textContent = error.message; });
