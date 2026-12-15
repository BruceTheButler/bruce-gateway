const connector = decodeURIComponent(location.pathname.split('/').pop());
const url = '/settings/api/accounts/' + encodeURIComponent(connector) + location.search;
const node = id => document.getElementById(id);
const form = node('account-form');
const saved = node('saved');
const notice = node('notice');
const context = new URLSearchParams(location.search);
const oauthUrl = '/settings/api/accounts/' + encodeURIComponent(connector) + '/oauth' + location.search;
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
  node('label').value = account?.label ?? account?.account ?? '';
  node('credential-status').hidden = !account;
  node('credential-saved').textContent = 'Credential saved';
  node('http-account-id').hidden = !(account && connector.startsWith('http-account:'));
  node('http-account-id').textContent = account ? 'Account ID: ' + account.account : '';
  node('credential-fields').hidden = Boolean(account);
  node('change-credential').textContent = 'Change credential';
  node('delete-account').hidden = !account;
  node('all').checked = account?.all_agents ?? false;
  node('username').value = '';
  node('secret').value = '';
  node('secret').disabled = model.kind === 'cookies';
  node('secret').parentElement.hidden = model.kind === 'cookies';
  node('secret').required = !account && model.kind !== 'cookies';
  node('cookies').value = '';
  node('cookies').required = !account && model.kind === 'cookies';
  const oauth = model.kind === 'oauth';
  if (oauth) node('secret').required = false;
  node('save-account').hidden = oauth && !account;
  node('connect-oauth').hidden = !oauth;
  node('connect-oauth').textContent = account ? 'Reconnect' : 'Authorise account';
  if (oauth) {
    node('credential-fields').hidden = Boolean(account);
    node('credential-saved').textContent = 'OAuth grant saved';
    node('change-credential').textContent = 'Change OAuth client secret';
  }
  node('username').required = !account && model.kind === 'password';
  for (const [container, selected] of [['grants', account?.agents ?? (oauth ? [model.agent] : [])], ['defaults', account?.defaults]]) {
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
      account_missing: 'This credential was removed. Reload the page to see the current list.',
      invalid_account:'Check the account label, credential, and selected agents.',
      connection_setup_unavailable:'This connection is unavailable in Settings.',
    };
    throw new Error(message[result.error] ?? 'Account setup failed. Try again shortly.');
  }
  return result;
}
async function load(selection) {
  model = await request();
  node('operator').textContent = model.email;
  saved.replaceChildren(new Option('New account',''), ...model.accounts.map(item => new Option(item.label ?? item.account,item.account)));
  saved.value = selection ?? model.accounts[0]?.account ?? '';
  list('grants',model.agents);
  list('defaults',model.agents);
  const password = model.kind === 'password';
  node('username-label').hidden = !password;
  node('username').required = password;
  node('secret-label').textContent = {password: 'Password', oauth: 'OAuth client secret', header: 'Complete header value'}[model.kind] ?? 'Access token';
  node('secret').maxLength = ['header', 'oauth'].includes(model.kind) ? 8192 : 2048;
  node('cookie-label').hidden = model.kind !== 'cookies';
  selectAccount();
  node('accounts').hidden = false;
}
saved.addEventListener('change',selectAccount);
node('all').addEventListener('change',refreshScope);
node('grants').addEventListener('change',refreshScope);
function access() {
  return {account:saved.value,label:node('label').value,all_agents:node('all').checked,agents:choices('grants'),defaults:choices('defaults')};
}
async function connectOAuth() {
  if (!form.reportValidity()) return;
  const button = node('connect-oauth');
  button.disabled = true;
  try {
    const response = await fetch(oauthUrl, {
      method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({access:access(),client_secret:node('secret').value.trim()})
    });
    const result = await response.json();
    if (!response.ok) {
      throw new Error(result.error === 'oauth_client_secret_required'
        ? 'Enter the OAuth client secret to authorise this account.'
        : 'Could not start sign-in. Check the account settings and try again.');
    }
    node('secret').value = '';
    location.assign(result.authorization_url);
  } catch(error) { notice.textContent = error.message; }
  finally { button.disabled = false; }
}
node('connect-oauth').addEventListener('click', connectOAuth);
form.addEventListener('submit', async event => {
  event.preventDefault();
  if (model.kind === 'oauth' && !saved.value) return connectOAuth();
  const button = node('save-account');
  button.disabled = true;
  const value = node(model.kind === 'cookies' ? 'cookies' : 'secret').value;
  const secret = value && model.kind !== 'oauth' ? {
    password: {kind:'password',username:node('username').value,password:value},
    bearer: {kind:'bearer',token:value.trim()},
    header: {kind:'header',value:value.trim()},
    cookies: {kind:'cookies',value},
  }[model.kind] : null;
  try {
    const result = await request({method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
      access:access(),secret
    })});
    node('secret').value = '';
    node('cookies').value = '';
    await load(result.account);
    notice.textContent = 'Account saved.';
  } catch(error) { notice.textContent = error.message; }
  finally { button.disabled = false; }
});
node('change-credential').addEventListener('click', () => {
  const fields = node('credential-fields');
  fields.hidden = !fields.hidden;
  if (fields.hidden) {
    node('secret').value = '';
    node('username').value = '';
    node('cookies').value = '';
  } else {
    node({password:'username',cookies:'cookies'}[model.kind] ?? 'secret').focus();
  }
});
node('delete-account').addEventListener('click', async () => {
  const account = model.accounts.find(item => item.account === saved.value);
  if (!account || !confirm('Delete the credential for ' + (account.label ?? account.account) + '?')) return;
  const button = node('delete-account');
  button.disabled = true;
  try {
    await request({method:'DELETE',headers:{'Content-Type':'application/json'},body:JSON.stringify({account:account.account})});
    await load();
    notice.textContent = 'Credential deleted.';
  } catch (error) {
    notice.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
load(context.get('account') ?? undefined).then(() => {
  notice.textContent = ({
    authorized:'Account authorised. Try a read-only tool to verify the connection.',
    denied:'Sign-in was cancelled or refused.',
    failed:'Could not complete sign-in. Check the client registration and try again.'
  })[context.get('oauth')] ?? '';
  if (context.has('oauth')) {
    const clean = new URL(location.href);
    clean.searchParams.delete('oauth');
    history.replaceState(null, '', clean);
  }
}).catch(error => { notice.textContent = error.message; });
