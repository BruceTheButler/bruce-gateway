const connector = decodeURIComponent(location.pathname.split('/').pop());
const endpoint = '/settings/api/connections/' + encodeURIComponent(connector);
document.getElementById('heading').textContent = 'Connect ' + connector.replace(/^http:/, '');
const notice = document.getElementById('notice');
const token = document.getElementById('token');
const form = document.getElementById('token-form');
const errors = {
  verified_slack_link_required: 'Ask a Settings administrator to link your Google and Slack accounts first.',
  connection_setup_unavailable: 'Connection setup is unavailable.',
  invalid_access_assertion: 'Reload the page to sign in again.',
  invalid_token: 'Enter an access token without spaces.',
};

async function request(options) {
  const response = await fetch(endpoint, options);
  const data = await response.json();
  if (!response.ok) throw new Error(errors[data.error] || 'Connection setup failed. Try again shortly.');
  return data;
}

const actions = document.getElementById('credential-actions');
function showStatus(connected, message) {
  actions.hidden = !connected;
  form.hidden = connected;
  notice.textContent = message;
}

request().then(data => {
  document.getElementById('account').textContent = data.email;
  showStatus(data.connected, data.connected ? 'Access token saved.' : 'No saved access token.');
  document.getElementById('credential').hidden = false;
}).catch(error => { notice.textContent = error.message; });

document.getElementById('change-token').addEventListener('click', () => {
  form.hidden = !form.hidden;
  if (form.hidden) form.reset();
  else token.focus();
});

document.getElementById('delete-token').addEventListener('click', async event => {
  if (!confirm('Delete this saved access token?')) return;
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await request({method: 'DELETE'});
    form.reset();
    showStatus(false, 'Credential deleted.');
  } catch (error) {
    notice.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

form.addEventListener('submit', async event => {
  event.preventDefault();
  const button = form.querySelector('button');
  button.disabled = true;
  notice.textContent = 'Saving the access token…';
  try {
    await request({
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({token: token.value}),
    });
    form.reset();
    showStatus(true, 'Access token saved.');
  } catch (error) {
    notice.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
