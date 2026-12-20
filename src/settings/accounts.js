const connector = decodeURIComponent(location.pathname.split('/').pop());
const url = '/settings/api/accounts/' + encodeURIComponent(connector) + location.search;
const node = id => document.getElementById(id);
const form = node('account-form');
const saved = node('saved');
const notice = node('notice');
const context = new URLSearchParams(location.search);
const oauthUrl = '/settings/api/accounts/' + encodeURIComponent(connector) + '/oauth' + location.search;
let model;
let adapterAttempt;
const adapterForm = node('adapter-form');
const setupUrl = '/settings/api/accounts/' + encodeURIComponent(connector) + '/setup' + location.search;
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
function selectAccount() {
  const account = model.accounts.find(item => item.account === saved.value);
  node('label').value = account?.label ?? account?.account ?? '';
  node('credential-status').hidden = !account;
  node('credential-saved').textContent = 'Credential saved';
  node('http-account-id').hidden = !account;
  node('http-account-id').textContent = account ? 'Account ID: ' + account.account : '';
  node('credential-fields').hidden = Boolean(account);
  node('change-credential').hidden = false;
  node('change-credential').textContent = 'Change credential';
  node('delete-account').hidden = !account;
  node('all').checked = account?.all_agents ?? false;
  node('username').value = '';
  node('secret').value = '';
  const separate = ['cookies', 'ssh_key'].includes(model.kind);
  node('secret').disabled = separate;
  node('secret').parentElement.hidden = separate;
  node('secret').required = !account && !separate;
  node('ssh-key').value = '';
  node('authorized-key-label').hidden = true;
  node('authorized-key').value = '';
  node('cookies').value = '';
  node('cookies').required = !account && model.kind === 'cookies' && !model.interactive_setup;
  node('connect-adapter').hidden = !model.interactive_setup;
  node('connect-adapter').textContent = account ? 'Reconnect' : 'Connect account';
  const oauth = model.kind === 'oauth';
  if (oauth) node('secret').required = false;
  node('save-account').hidden = oauth && !account;
  node('connect-oauth').hidden = !oauth;
  node('connect-oauth').textContent = account ? 'Reconnect' : 'Authorise account';
  if (oauth) {
    node('credential-fields').hidden = true;
    node('credential-saved').textContent = 'OAuth grant saved';
    node('change-credential').hidden = true;
  }
  node('username').required = !account && model.kind === 'password';
  const selected = account?.agents ?? (oauth ? [model.agent] : []);
  for (const input of node('grants').querySelectorAll('input')) {
    input.checked = selected.includes(input.value);
  }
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
  node('oauth-client-form').hidden = model.kind !== 'oauth';
  node('operator').textContent = model.email;
  saved.replaceChildren(new Option('New account',''), ...model.accounts.map(item => new Option(item.label ?? item.account,item.account)));
  saved.value = selection ?? model.accounts[0]?.account ?? '';
  list('grants',model.agents);
  const password = model.kind === 'password';
  node('username-label').hidden = !password;
  node('username').required = password;
  node('secret-label').textContent = {password: 'Password', oauth: 'OAuth client secret', header: 'Complete header value'}[model.kind] ?? 'Access token';
  node('secret').maxLength = ['header', 'oauth'].includes(model.kind) ? 8192 : 2048;
  node('cookie-label').hidden = model.kind !== 'cookies';
  node('ssh-key-label').hidden = model.kind !== 'ssh_key';
  selectAccount();
  node('accounts').hidden = false;
}
saved.addEventListener('change',selectAccount);
function access() {
  return {account:saved.value,label:node('label').value,all_agents:node('all').checked,agents:choices('grants')};
}
async function connectOAuth() {
  if (!form.reportValidity()) return;
  const button = node('connect-oauth');
  button.disabled = true;
  try {
    const response = await fetch(oauthUrl, {
      method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({access:access()})
    });
    const result = await response.json();
    if (!response.ok) {
      if (result.error === 'oauth_client_secret_required') {
        node('oauth-client-secret').focus();
        throw new Error('Save the shared OAuth client secret before authorising an account.');
      }
      throw new Error('Could not start sign-in. Check the account settings and try again.');
    }
    node('secret').value = '';
    location.assign(result.authorization_url);
  } catch(error) { notice.textContent = error.message; }
  finally { button.disabled = false; }
}
function closeAdapter() {
  adapterAttempt = undefined;
  node('adapter-fields').replaceChildren();
  adapterForm.hidden = true;
  form.hidden = false;
}

async function setupAccount(payload) {
  const response = await fetch(setupUrl, {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload),
  });
  if (!response.ok) throw new Error('Could not complete sign-in. Start again to retry.');
  return response.json();
}

async function advanceAdapter(payload) {
  const result = await setupAccount(payload);
  if (result.status === 'complete') {
    closeAdapter();
    await load(result.account);
    notice.textContent = 'Account connected.';
    return;
  }
  adapterAttempt = result.attempt;
  node('adapter-fields').replaceChildren(...result.fields.map(field => {
    const label = document.createElement('label');
    const input = Object.assign(document.createElement('input'), {
      type: field.masked ? 'password' : 'text', required: true, maxLength: 2048,
    });
    input.dataset.field = field.name;
    label.append(document.createTextNode(field.label), input);
    return label;
  }));
  form.hidden = true;
  adapterForm.hidden = false;
  node('adapter-fields').querySelector('input').focus();
}

node('connect-adapter').addEventListener('click', async event => {
  if (!form.reportValidity()) return;
  const button = event.currentTarget;
  button.disabled = true;
  try { await advanceAdapter({action: 'start', access: access()}); }
  catch (error) { closeAdapter(); notice.textContent = error.message; }
  finally { button.disabled = false; }
});

adapterForm.addEventListener('submit', async event => {
  event.preventDefault();
  const buttons = [node('continue-adapter'), node('cancel-adapter')];
  buttons.forEach(button => button.disabled = true);
  try {
    const inputs = node('adapter-fields').querySelectorAll('input');
    const fields = Object.fromEntries([...inputs].map(input => [input.dataset.field, input.value]));
    node('adapter-fields').replaceChildren();
    await advanceAdapter({action: 'continue', attempt: adapterAttempt, fields});
  } catch (error) { closeAdapter(); notice.textContent = error.message; }
  finally { buttons.forEach(button => button.disabled = false); }
});

node('cancel-adapter').addEventListener('click', async () => {
  const attempt = adapterAttempt;
  closeAdapter();
  try { await setupAccount({action: 'cancel', attempt}); }
  catch (error) { notice.textContent = error.message; }
});

node('oauth-client-form').addEventListener('submit', async event => {
  event.preventDefault();
  const input = node('oauth-client-secret');
  const button = event.currentTarget.querySelector('button');
  button.disabled = true;
  try {
    const response = await fetch(oauthUrl, {
      method:'PUT', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({client_secret:input.value.trim()})
    });
    if (!response.ok) throw new Error('Could not save the shared OAuth client secret.');
    input.value = '';
    notice.textContent = 'Shared OAuth client secret saved.';
  } catch (error) { notice.textContent = error.message; }
  finally { button.disabled = false; }
});
node('connect-oauth').addEventListener('click', connectOAuth);
form.addEventListener('submit', async event => {
  event.preventDefault();
  if (model.kind === 'oauth' && !saved.value) return connectOAuth();
  const button = node('save-account');
  button.disabled = true;
  const value = node({cookies:'cookies',ssh_key:'ssh-key'}[model.kind] ?? 'secret').value;
  const secret = value && model.kind !== 'oauth' ? {
    password: {kind:'password',username:node('username').value,password:value},
    bearer: {kind:'bearer',token:value.trim()},
    ssh_key: {kind:'ssh_key',private_key:value.trim()},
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
    if (result.authorized_key) {
      node('authorized-key').value = result.authorized_key;
      node('authorized-key-label').hidden = false;
    }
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
    node({password:'username',cookies:'cookies',ssh_key:'ssh-key'}[model.kind] ?? 'secret').focus();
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
    authorized:'Account authorised.',
    denied:'Sign-in was cancelled or refused.',
    failed:'Could not complete sign-in. Check the client registration and try again.'
  })[context.get('oauth')] ?? '';
  if (context.has('oauth')) {
    const clean = new URL(location.href);
    clean.searchParams.delete('oauth');
    history.replaceState(null, '', clean);
  }
}).catch(error => { notice.textContent = error.message; });
