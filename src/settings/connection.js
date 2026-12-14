const connector = decodeURIComponent(location.pathname.split('/').pop());
const endpoint = '/settings/api/connections/' + encodeURIComponent(connector);
document.getElementById('heading').textContent = 'Connect ' + connector;
const notice = document.getElementById('notice');
const token = document.getElementById('token');
const form = document.getElementById('token-form');
const errors = {
  verified_slack_link_required: 'Ask a Settings administrator to link your Google and Slack accounts first.',
  connection_setup_unavailable: 'Connection setup is unavailable.',
  invalid_access_assertion: 'Reload the page to sign in again.',
  invalid_token: 'Enter a valid access token.',
  connection_token_rejected: 'The integration rejected this token. Check its permissions.',
  connection_configuration_changed: 'Integration configuration changed. Reload the page and try again.',
};

async function request(options) {
  const response = await fetch(endpoint, options);
  const data = await response.json();
  if (!response.ok) throw new Error(errors[data.error] || 'Connection setup failed. Try again shortly.');
  return data;
}

request().then(data => {
  document.getElementById('account').textContent = data.email;
  notice.textContent = data.connected ? 'A credential is saved. You can replace it below.' : '';
  document.getElementById('credential').hidden = false;
}).catch(error => { notice.textContent = error.message; });

form.addEventListener('submit', async event => {
  event.preventDefault();
  const button = form.querySelector('button');
  button.disabled = true;
  notice.textContent = 'Checking the access token…';
  try {
    await request({
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({token: token.value}),
    });
    form.reset();
    notice.textContent = 'Credential saved.';
  } catch (error) {
    notice.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
