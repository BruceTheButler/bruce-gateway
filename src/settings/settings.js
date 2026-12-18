const byId = id => document.getElementById(id);
const form = byId('link-form');
const submit = form.querySelector('button');
const api = '/settings/api/identities';
const slackOptions = new Map();
const errors = {
  account_already_linked: 'One of these accounts already has an identity link.',
  ambiguous_slack_username: 'More than one Slack account matches. Select the exact member from the list.',
  ambiguous_google_email: 'More than one Google identity has used this email. The link could not be saved.',
  invalid_google_email: 'Enter a valid Google email address.',
  invalid_slack_username: 'Enter a Slack username or select a member from the list.',
  unknown_slack_member: 'That member ID is unavailable in this Slack workspace.',
  slack_users_read_scope_missing: 'Slack directory access needs the users:read scope.',
  slack_directory_unavailable: 'The Slack directory is unavailable. Try refreshing the page.',
  invalid_access_assertion: 'Your session has expired. Reload the page to sign in again.'
};

function notice(message) {
  byId('notice').textContent = message;
  byId('notice').hidden = !message;
}

async function request(options) {
  const response = await fetch(api, options);
  const data = await response.json();
  if (!response.ok) throw new Error(errors[data.error] || 'Bruce could not complete the request. Try again.');
  return data;
}

function setOptions(id, values) {
  byId(id).replaceChildren(...values.map(value => {
    const option = document.createElement('option');
    option.value = value;
    return option;
  }));
}

function render(data) {
  byId('account').textContent = data.email;
  byId('create').hidden = !data.admin;
  byId('saved').hidden = false;
  byId('empty').hidden = data.links.length > 0;
  slackOptions.clear();
  for (const member of data.slack) {
    const label = [...new Set([member.display_name, member.name && '@' + member.name, member.id].filter(Boolean))].join(' · ');
    slackOptions.set(label, member.id);
  }
  setOptions('google-users', data.google);
  setOptions('slack-users', [...slackOptions.keys()].sort());
  byId('directory').hidden = !data.directory_error;
  byId('directory').textContent = errors[data.directory_error] || 'The Slack directory is unavailable. Try refreshing the page.';
  submit.disabled = Boolean(data.directory_error);
  byId('links').replaceChildren(...data.links.map(link => {
    const row = document.createElement('li');
    const accounts = document.createElement('div');
    const google = document.createElement('strong');
    const slack = document.createElement('span');
    const state = document.createElement('span');
    google.textContent = link.google;
    slack.textContent = '@' + link.slack;
    accounts.append(google, slack);
    state.className = link.google_ready && link.slack_id ? 'state linked' : 'state';
    if (link.google_ready && link.slack_id) state.textContent = 'Linked';
    else if (!link.google_ready && !link.slack_id) state.textContent = 'Awaiting Google and Slack';
    else state.textContent = link.google_ready ? 'Awaiting Slack account' : 'Awaiting Google sign-in';
    row.append(accounts, state);
    return row;
  }));
}

form.addEventListener('submit', async event => {
  event.preventDefault();
  submit.disabled = true;
  notice('Saving identity link…');
  try {
    const slack = byId('slack').value.trim();
    await request({method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({google: byId('google').value, slack: slackOptions.get(slack) || slack})});
  } catch (error) {
    notice(error.message);
    submit.disabled = false;
    return;
  }
  form.reset();
  try {
    render(await request());
    notice('Identity link saved.');
  } catch {
    notice('Identity link saved. Refresh the page to see the updated list.');
    submit.disabled = false;
  }
});

request().then(data => { render(data); notice(''); }).catch(error => notice(error.message));
