const endpoint = '/settings/api/connections/grafana';
const notice = document.getElementById('notice');
const token = document.getElementById('token');
const form = document.getElementById('token-form');
const errors = {
  verified_slack_link_required: 'Ask a Settings administrator to link your Google and Slack accounts first.',
  grafana_setup_unavailable: 'Grafana setup is unavailable.',
  invalid_access_assertion: 'Reload the page to sign in again.',
  invalid_token: 'Enter a valid Grafana service account token.',
  grafana_token_rejected: 'Grafana rejected this token. Check that it has permission to read data sources.',
  grafana_configuration_changed: 'Grafana configuration changed. Reload the page and try again.',
};

async function request(options) {
  const response = await fetch(endpoint, options);
  const data = await response.json();
  if (!response.ok) throw new Error(errors[data.error] || 'Grafana setup failed. Try again shortly.');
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
  notice.textContent = 'Checking the token with Grafana…';
  try {
    await request({
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({token: token.value}),
    });
    form.reset();
    notice.textContent = 'Grafana credential saved.';
  } catch (error) {
    notice.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
