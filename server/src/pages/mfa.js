// Client for the standalone MFA pages. Plain browser JavaScript, no build step.
(function () {
  'use strict';

  const BASE = document.body.getAttribute('data-admin-path') || '';
  const VIEW = document.body.getAttribute('data-view');
  const ISSUER = document.body.getAttribute('data-issuer') || 'Strapi';
  const app = document.getElementById('app');

  const SWITCH_LABEL = {
    totp: 'Use your authenticator app',
    email: 'Email me a code instead',
    recovery: 'Use a recovery code',
  };

  const TOKEN_KEY = 'jwtToken';
  const TOKEN_COOKIE = document.body.getAttribute('data-token-cookie') || TOKEN_KEY;

  function readCookie(name) {
    let value = null;
    document.cookie.split(';').forEach(function (part) {
      const index = part.indexOf('=');
      if (index > 0 && part.slice(0, index).trim() === name) {
        try {
          value = decodeURIComponent(part.slice(index + 1).trim());
        } catch (error) {
          value = null;
        }
      }
    });
    return value;
  }

  // Strapi 5 keeps the admin token in localStorage, sessionStorage or a cookie, by release.
  const SOURCES = [
    { name: 'local', read: function () { return localStorage.getItem(TOKEN_KEY); },
      write: function (value) { localStorage.setItem(TOKEN_KEY, JSON.stringify(value)); } },
    { name: 'session', read: function () { return sessionStorage.getItem(TOKEN_KEY); },
      write: function (value) { sessionStorage.setItem(TOKEN_KEY, JSON.stringify(value)); } },
    { name: 'cookie', read: function () { return readCookie(TOKEN_COOKIE); },
      write: function (value) { document.cookie = TOKEN_COOKIE + '=' + encodeURIComponent(value) + '; Path=/'; } },
  ];

  function parse(raw) {
    try {
      return JSON.parse(raw);
    } catch (error) {
      return raw;
    }
  }

  let source = null;
  function readToken() {
    for (let i = 0; i < SOURCES.length; i += 1) {
      const raw = SOURCES[i].read();
      if (raw) {
        source = SOURCES[i];
        return parse(raw);
      }
    }
    return null;
  }

  let token = readToken();

  // Strapi 5.24+ access tokens are short-lived; the refresh cookie gets a new one.
  async function refreshToken() {
    try {
      const response = await fetch('/admin/access-token', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
        body: '{}',
      });
      if (!response.ok) return false;
      const json = await response.json();
      const next = json && json.data && json.data.token;
      if (typeof next !== 'string') return false;
      token = next;
      // Stored where the admin reads it, so it does not return with the replaced token.
      if (source) source.write(next);
      return true;
    } catch (error) {
      return false;
    }
  }

  function goLogin() {
    location.replace(BASE + '/auth/login');
  }

  // Only same-origin admin paths; the URL parser settles tricks like tabs or backslashes.
  function nextUrl() {
    const fallback = BASE + '/';
    const raw = new URLSearchParams(location.search).get('next');
    if (!raw) return fallback;
    let url;
    try {
      url = new URL(raw, location.origin);
    } catch (error) {
      return fallback;
    }
    const inAdmin = url.origin === location.origin && url.pathname.startsWith(BASE + '/');
    const isMfa = url.pathname.replace(/\/+$/, '') === BASE + '/mfa';
    return inAdmin && !isMfa ? url.pathname + url.search + url.hash : fallback;
  }

  async function api(method, path, body, retried) {
    const response = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers: Object.assign(
        { Authorization: 'Bearer ' + token, Accept: 'application/json' },
        body ? { 'Content-Type': 'application/json' } : {}
      ),
      body: body ? JSON.stringify(body) : undefined,
    });
    let json = null;
    try {
      json = await response.json();
    } catch (error) {
      json = null;
    }
    if (response.status === 401 && !retried && path !== '/admin/logout' && (await refreshToken())) {
      return api(method, path, body, true);
    }
    if (response.status === 401) {
      goLogin();
      throw new Error('Your session has ended. Sign in again.');
    }
    if (!response.ok) {
      const failure = (json && json.error) || {};
      const error = new Error(failure.message || 'Something went wrong. Try again.');
      error.status = response.status;
      error.details = failure.details || {};
      throw error;
    }
    return json ? json.data : null;
  }

  function h(tag, props) {
    const el = document.createElement(tag);
    Object.keys(props || {}).forEach(function (key) {
      const value = props[key];
      if (value === null || value === undefined || value === false) return;
      if (key.indexOf('on') === 0) el.addEventListener(key.slice(2).toLowerCase(), value);
      else if (key === 'class') el.className = value;
      else el.setAttribute(key, value === true ? '' : value);
    });
    const children = Array.prototype.slice.call(arguments, 2).flat(Infinity);
    children.forEach(function (child) {
      if (child === null || child === undefined || child === false) return;
      el.append(child.nodeType ? child : String(child));
    });
    return el;
  }

  function render() {
    app.replaceChildren.apply(app, Array.prototype.slice.call(arguments).flat().filter(Boolean));
    const first = app.querySelector('input:not([type=checkbox]), button.primary');
    if (first) first.focus();
  }

  function header(title, text) {
    return [
      h('p', { class: 'brand' }, ISSUER),
      h('h1', {}, title),
      text ? h('p', { class: 'lead' }, text) : null,
    ];
  }

  function time(iso) {
    return new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  function messageFor(error) {
    const details = error.details || {};
    if (details.code === 'MFA_INVALID_CODE') {
      const left = details.attemptsLeft;
      return 'That code is not valid.' + (left ? ' ' + left + (left === 1 ? ' try' : ' tries') + ' left.' : '');
    }
    if (details.code === 'MFA_LOCKED') return 'Too many wrong codes. Try again after ' + time(details.retryAt) + '.';
    if (details.code === 'MFA_EMAIL_THROTTLED') return 'Wait until ' + time(details.retryAt) + ' before asking for another code.';
    return error.message;
  }

  function errorLine() {
    return h('p', { class: 'error', role: 'alert' });
  }

  function codeForm(options) {
    const numeric = options.kind !== 'recovery';
    const input = h('input', {
      id: 'code',
      name: 'code',
      class: 'code',
      inputmode: numeric ? 'numeric' : 'text',
      autocomplete: numeric ? 'one-time-code' : 'off',
      autocapitalize: 'off',
      spellcheck: 'false',
      maxlength: numeric ? '6' : '11',
      placeholder: numeric ? '123456' : 'xxxxx-xxxxx',
      required: true,
    });
    const error = errorLine();
    const button = h('button', { type: 'submit', class: 'primary' }, options.submitLabel || 'Verify');
    let busy = false;

    const form = h(
      'form',
      {
        onsubmit: async function (event) {
          event.preventDefault();
          if (busy) return;
          busy = true;
          button.disabled = true;
          error.textContent = '';
          try {
            await options.onSubmit(input.value.trim());
          } catch (failure) {
            error.textContent = messageFor(failure);
            input.select();
          } finally {
            busy = false;
            button.disabled = false;
          }
        },
      },
      h('label', { for: 'code' }, options.label),
      input,
      error,
      button
    );

    if (numeric) {
      input.addEventListener('input', function () {
        input.value = input.value.replace(/\D/g, '').slice(0, 6);
        if (input.value.length === 6) form.requestSubmit();
      });
    }
    return form;
  }

  function actions() {
    return h('div', { class: 'actions' }, Array.prototype.slice.call(arguments));
  }

  function link(label, onClick) {
    return h('button', { type: 'button', class: 'link', onclick: onClick }, label);
  }

  function footer() {
    return h('footer', {}, link('Sign out', signOut));
  }

  async function signOut() {
    try {
      await api('POST', '/admin/logout');
    } catch (error) {
      // Signing out locally is enough when the server call fails.
    }
    [TOKEN_KEY, 'userInfo', 'isLoggedIn'].forEach(function (key) {
      localStorage.removeItem(key);
      sessionStorage.removeItem(key);
    });
    [BASE + '/', '/'].forEach(function (path) {
      document.cookie = TOKEN_COOKIE + '=; Path=' + path + '; Expires=Thu, 01 Jan 1970 00:00:01 GMT';
    });
    goLogin();
  }

  function finish() {
    location.replace(nextUrl());
  }

  // Sign-in challenge
  function challenge(status, method) {
    const current = method || status.methods[0];
    const others = status.methods.filter(function (m) {
      return m !== current;
    });
    const switches = others.length
      ? h('div', { class: 'alternatives' }, others.map(function (m) {
          return link(SWITCH_LABEL[m], function () {
            challenge(status, m);
          });
        }))
      : null;

    if (current === 'email') {
      return emailScreen('verify', 'Two-step verification', function (code) {
        return verify('email', code);
      }, switches, footer());
    }

    const isRecovery = current === 'recovery';
    render(
      header(
        'Two-step verification',
        isRecovery
          ? 'Enter one of your recovery codes. Each code works once.'
          : 'Open your authenticator app and enter the 6-digit code for ' + ISSUER + '.'
      ),
      codeForm({
        kind: current,
        label: isRecovery ? 'Recovery code' : 'Authentication code',
        onSubmit: function (code) {
          return verify(current, code);
        },
      }),
      switches,
      footer()
    );
  }

  function emailScreen(purpose, title, onSubmit, switches, bottom) {
    const note = h('p', { class: 'lead' }, 'We will email you a 6-digit code.');
    const error = errorLine();
    const form = codeForm({ kind: 'email', label: 'Email code', onSubmit: onSubmit });
    form.hidden = true;

    async function send() {
      error.textContent = '';
      try {
        const sent = await api('POST', '/mfa/email/send', { purpose: purpose });
        note.textContent = 'We sent a code to ' + sent.sentTo + '. It expires at ' + time(sent.expiresAt) + '.';
        form.hidden = false;
        sendButton.textContent = 'Send a new code';
        sendButton.className = 'secondary';
        form.querySelector('input').focus();
      } catch (failure) {
        error.textContent = messageFor(failure);
      }
    }

    const sendButton = h('button', { type: 'button', class: 'primary', onclick: send }, 'Send code');
    render(header(title), note, error, form, actions(sendButton), switches, bottom);
  }

  function needsStepUp(failure) {
    return Boolean(failure && failure.details && failure.details.code === 'MFA_STEP_UP');
  }

  // Changing factors needs a fresh code, so a stolen session cannot swap them.
  function stepUp(methods, retry, cancel, method) {
    const current = method || methods[0];
    const others = methods.filter(function (m) {
      return m !== current;
    });
    const switches = others.length
      ? h('div', { class: 'alternatives' }, others.map(function (m) {
          return link(SWITCH_LABEL[m], function () {
            stepUp(methods, retry, cancel, m);
          });
        }))
      : null;
    const submit = async function (code) {
      await api('POST', '/mfa/step-up', { method: current, code: code });
      retry();
    };

    if (current === 'email') return emailScreen('confirm', 'Confirm it is you', submit, switches, actions(link('Cancel', cancel)));
    const isRecovery = current === 'recovery';
    render(
      header(
        'Confirm it is you',
        isRecovery
          ? 'Enter one of your recovery codes to continue. Each code works once.'
          : 'Enter the 6-digit code from your authenticator app to continue.'
      ),
      codeForm({
        kind: current,
        label: isRecovery ? 'Recovery code' : 'Authentication code',
        submitLabel: 'Confirm',
        onSubmit: submit,
      }),
      switches,
      actions(link('Cancel', cancel))
    );
  }

  async function verify(method, code) {
    const result = await api('POST', '/mfa/verify', { method: method, code: code });
    if (method !== 'recovery') return finish();

    const left = result.recoveryCodesLeft;
    render(
      header(
        'You are signed in',
        'You used a recovery code. You have ' + left + ' left.' +
          (left <= 3 ? ' Create new codes soon so you do not get locked out.' : '')
      ),
      actions(
        h('a', { class: 'button primary', href: BASE + '/mfa/account' }, 'Manage two-step verification'),
        link('Continue to the admin', finish)
      )
    );
  }

  // Enrolment, forced by policy or chosen from the account page
  function enrollChoice(status, after) {
    render(
      header(
        'Set up two-step verification',
        'Your administrator requires a second step when you sign in. Choose how you want to get your codes.'
      ),
      h(
        'div',
        { class: 'choices' },
        h('button', { type: 'button', class: 'choice', onclick: function () { enrollTotp(after); } },
          h('strong', {}, 'Authenticator app'),
          h('span', {}, 'Recommended. Google Authenticator, Microsoft Authenticator, 1Password and others.')),
        status.enrollMethods.indexOf('email') !== -1
          ? h('button', { type: 'button', class: 'choice', onclick: function () { enrollEmail(after); } },
              h('strong', {}, 'Email'),
              h('span', {}, 'We send a code to your account email each time you sign in.'))
          : null
      ),
      footer()
    );
  }

  async function enrollTotp(after, back) {
    let started;
    try {
      started = await api('POST', '/mfa/enroll/totp/start');
    } catch (failure) {
      if (back && needsStepUp(failure)) {
        return stepUp(failure.details.methods, function () { enrollTotp(after, back); }, back);
      }
      return render(header('Something went wrong'), h('p', { class: 'error' }, messageFor(failure)), footer());
    }
    const qr = h('div', { class: 'qr', role: 'img', 'aria-label': 'QR code for your authenticator app' });
    qr.innerHTML = started.qr;
    const key = started.secret.replace(/(.{4})/g, '$1 ').trim();

    render(
      header('Scan the QR code', 'Open your authenticator app, add an account, and scan this code.'),
      qr,
      h('details', {}, h('summary', {}, 'Cannot scan it? Enter this key instead'), h('code', { class: 'secret' }, key)),
      codeForm({
        kind: 'totp',
        label: 'Enter the 6-digit code the app shows',
        submitLabel: 'Turn on',
        onSubmit: async function (code) {
          const result = await api('POST', '/mfa/enroll/totp/confirm', { code: code });
          after(result.recoveryCodes);
        },
      }),
      back ? actions(link('Cancel', back)) : footer()
    );
  }

  async function enrollEmail(after, back) {
    let sent;
    try {
      sent = await api('POST', '/mfa/email/send', { purpose: 'enroll' });
    } catch (failure) {
      if (back && needsStepUp(failure)) {
        return stepUp(failure.details.methods, function () { enrollEmail(after, back); }, back);
      }
      return render(header('Something went wrong'), h('p', { class: 'error' }, messageFor(failure)), back ? actions(link('Back', back)) : footer());
    }
    render(
      header('Check your email', 'We sent a 6-digit code to ' + sent.sentTo + '. It expires at ' + time(sent.expiresAt) + '.'),
      codeForm({
        kind: 'email',
        label: 'Email code',
        submitLabel: 'Turn on',
        onSubmit: async function (code) {
          const result = await api('POST', '/mfa/enroll/email/confirm', { code: code });
          after(result.recoveryCodes);
        },
      }),
      back ? actions(link('Cancel', back)) : footer()
    );
  }

  function showRecoveryCodes(codes, onContinue) {
    const text = codes.join('\n');
    const confirm = h('input', { type: 'checkbox', id: 'saved' });
    const proceed = h('button', { type: 'button', class: 'primary', disabled: true, onclick: onContinue }, 'Continue');
    confirm.addEventListener('change', function () {
      proceed.disabled = !confirm.checked;
    });
    const copied = h('span', { class: 'muted', role: 'status' });

    render(
      header(
        'Save your recovery codes',
        'If you lose your phone or cannot get email, each code lets you sign in once. Store them in a password manager. You will not see them again.'
      ),
      h('ol', { class: 'codes' }, codes.map(function (code) {
        return h('li', {}, h('code', {}, code));
      })),
      actions(
        h('button', { type: 'button', class: 'secondary', onclick: function () {
          navigator.clipboard.writeText(text).then(function () { copied.textContent = 'Copied'; });
        } }, 'Copy'),
        h('button', { type: 'button', class: 'secondary', onclick: function () {
          const url = URL.createObjectURL(new Blob([ISSUER + ' recovery codes\n\n' + text + '\n'], { type: 'text/plain' }));
          const a = h('a', { href: url, download: 'recovery-codes.txt' });
          document.body.append(a);
          a.click();
          a.remove();
          URL.revokeObjectURL(url);
        } }, 'Download'),
        copied
      ),
      h('label', { class: 'check', for: 'saved' }, confirm, 'I have saved these codes somewhere safe'),
      actions(proceed)
    );
  }

  // Account page: manage your own factors
  async function account() {
    let status;
    try {
      status = await api('GET', '/mfa/status');
    } catch (failure) {
      return render(header('Something went wrong'), h('p', { class: 'error' }, messageFor(failure)));
    }
    if (status.state !== 'verified') {
      return location.replace(BASE + '/mfa?next=' + encodeURIComponent(BASE + '/mfa/account'));
    }
    const a = status.account;
    const back = actions(h('a', { class: 'button secondary', href: BASE + '/' }, 'Back to the admin'));
    if (!a || !a.canSetUp) {
      return render(
        header(
          'Two-step verification',
          status.active === false
            ? 'Two-step verification is turned off for this admin panel. A super admin can turn it on.'
            : 'Two-step verification is not turned on for your account. A super admin can turn it on for you.'
        ),
        back
      );
    }
    const error = errorLine();
    const reload = function () { account(); };
    const afterEnroll = function (codes) {
      if (codes) showRecoveryCodes(codes, reload);
      else reload();
    };

    async function run(action) {
      error.textContent = '';
      try {
        await action();
      } catch (failure) {
        if (needsStepUp(failure)) {
          return stepUp(failure.details.methods, function () { run(action); }, reload);
        }
        if (error.isConnected) error.textContent = messageFor(failure);
        else render(header('Something went wrong'), h('p', { class: 'error' }, messageFor(failure)), actions(link('Back', reload)));
      }
    }

    function remove(factor, label) {
      return function () {
        if (!window.confirm('Turn off ' + label + '?')) return;
        run(async function () {
          await api('DELETE', '/mfa/factors/' + factor);
          reload();
        });
      };
    }

    const rows = [
      row(
        'Authenticator app',
        a.totp ? 'On' : 'Off',
        a.totp
          ? [link('Replace', function () { enrollTotp(afterEnroll, reload); }), link('Turn off', remove('totp', 'the authenticator app'))]
          : [h('button', { type: 'button', class: 'secondary', onclick: function () { enrollTotp(afterEnroll, reload); } }, 'Set up')]
      ),
      a.allowEmail || a.email
        ? row(
            'Email codes',
            a.email ? 'On, sent to ' + a.emailAddress : 'Off',
            a.email
              ? [link('Turn off', remove('email', 'email codes'))]
              : [h('button', { type: 'button', class: 'secondary', onclick: function () { enrollEmail(afterEnroll, reload); } }, 'Turn on')]
          )
        : null,
      a.totp || a.email
        ? row('Recovery codes', a.recoveryCodesLeft + ' left', [
            link('Create new codes', function () {
              if (!window.confirm('Create new recovery codes? Your old codes stop working.')) return;
              run(async function () {
                const result = await api('POST', '/mfa/recovery-codes');
                showRecoveryCodes(result.recoveryCodes, reload);
              });
            }),
          ])
        : null,
    ];

    render(
      header(
        'Two-step verification',
        a.required
          ? 'Your administrator requires two-step verification for your account.'
          : 'Add a second step to your sign-in so a stolen password is not enough.'
      ),
      h('dl', { class: 'rows' }, rows),
      error,
      back
    );
  }

  function row(title, value, controls) {
    return h('div', { class: 'row' }, h('dt', {}, title), h('dd', {}, h('span', {}, value), h('span', { class: 'controls' }, controls)));
  }

  async function boot() {
    if (!token) return goLogin();
    if (VIEW === 'account') return account();

    let status;
    try {
      status = await api('GET', '/mfa/status');
    } catch (failure) {
      return render(header('Something went wrong'), h('p', { class: 'error' }, messageFor(failure)), footer());
    }

    if (status.state === 'verified') return finish();
    if (status.state === 'challenge') return challenge(status);
    if (status.enrollMethods.length > 1) return enrollChoice(status, enrolled);
    return enrollTotp(enrolled);
  }

  function enrolled(codes) {
    if (codes) showRecoveryCodes(codes, finish);
    else finish();
  }

  boot();
})();
