const connector = decodeURIComponent(location.pathname.split('/').pop());
const url = '/settings/api/accounts/' + encodeURIComponent(connector) + location.search;
const node = id => document.getElementById(id);
const form = node('account-form');
const saved = node('saved');
const notice = node('notice');
let model;
node('heading').textContent = connector + ' accounts';

function choices(container) {
  return [...node(container).querySelectorAll('input:checked')].map(input => input.value);
}
function list(container, agents) {
  node(container).replaceChildren(...agents.map(agent => {
    const label = document.createElement('label');
    label.className = 'account-choice';
    const input = Object.assign(document.createElement('input'), {type: 'checkbox', value: agent});
    label.append(input, ' ' + agent);
    return label;
  }));
}
function refreshScope() {
  const all = node('all').checked;
  node('grants').hidden = all;
  const eligible = all ? model.agents : choices('grants');
  for (const input of node('defaults').querySelectorAll('input')) {
    input.disabled = !eligible.includes(input.value);
    if (input.disabled) input.checked = false;
  }
}
function selectAccount() {
  const account = model.accounts.find(item => item.account === saved.value);
  node('label').value = account?.account ?? '';
  node('label').readOnly = Boolean(account);
  node('all').checked = account?.all_agents ?? false;
  node('username').value = '';
  node('secret').value = '';
  node('secret').required = !account;
  node('username').required = !account && model.kind === 'password';
  for (const [container, selected] of [['grants', account?.agents], ['defaults', account?.defaults]]) {
    for (const input of node(container).querySelectorAll('input')) input.checked = Boolean(selected?.includes(input.value));
  }
  refreshScope();
}
async function request(options) {
  const response = await fetch(url,options);
  const result = await response.json();
  if (!response.ok) {
    const message = {
      account_admin_required:'A Settings administrator must manage shared credentials.',
      invalid_account:'Check the account label, credential, and selected agents.',
      connection_setup_unavailable:'This connection is unavailable in Settings.',
    };
    throw new Error(message[result.error] ?? 'Account setup failed. Try again shortly.');
  }
  return result;
}
async function load(selection = '') {
  model = await request();
  node('operator').textContent = model.email;
  saved.replaceChildren(new Option('New account',''), ...model.accounts.map(item => new Option(item.account,item.account)));
  saved.value = selection;
  list('grants',model.agents);
  list('defaults',model.agents);
  const password = model.kind === 'password';
  node('username-label').hidden = !password;
  node('username').required = password;
  node('secret-label').textContent = password ? 'Password' : 'Access token';
  selectAccount();
  node('accounts').hidden = false;
}
saved.addEventListener('change',selectAccount);
node('all').addEventListener('change',refreshScope);
node('grants').addEventListener('change',refreshScope);
form.addEventListener('submit', async event => {
  event.preventDefault();
  const button = form.querySelector('button');
  button.disabled = true;
  const account = node('label').value;
  const secret = !node('secret').value ? null : model.kind === 'password'
    ? {kind:'password',username:node('username').value,password:node('secret').value}
    : {kind:'bearer',token:node('secret').value.trim()};
  try {
    await request({method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
      access:{account,all_agents:node('all').checked,agents:choices('grants'),defaults:choices('defaults')},secret
    })});
    node('secret').value = '';
    await load(account);
    notice.textContent = 'Account saved.';
  } catch(error) { notice.textContent = error.message; }
  finally { button.disabled = false; }
});
load().then(() => { notice.textContent = ''; }).catch(error => { notice.textContent = error.message; });
