'use strict';
'require view';
'require dom';
'require rpc';
'require poll';
'require ui';
'require aegis.strings as strings';

/*
 * Ответы роутера добавляются только списками узлов: строку LuCI вставил бы
 * как HTML. Приглашение не хранится в странице после отправки.
 */
const callStatus = rpc.declare({ object: 'aegis', method: 'status', expect: { '': {} } });
const callInvite = rpc.declare({ object: 'aegis', method: 'invite', params: [ 'invitation' ], expect: { '': {} } });
const callResume = rpc.declare({ object: 'aegis', method: 'resume', expect: { '': {} } });
const callEnable = rpc.declare({ object: 'aegis', method: 'enable', expect: { '': {} } });
const callDisable = rpc.declare({ object: 'aegis', method: 'disable', params: [ 'allow_direct' ], expect: { '': {} } });

const REFUSALS = [ 'busy', 'invalid', 'already_started', 'no_invitation', 'too_large', 'confirm' ];
/* uhttpd отвергает запрос больше 64 КиБ; запас оставлен на обёртку JSON-RPC. */
const REQUEST_LIMIT = 60 * 1024;
const STATES = {
	protected: [ 'stateProtected', 'success' ],
	closed: [ 'stateClosed', 'warning' ],
	open: [ 'stateOpen', 'warning' ]
};
const JOBS = {
	running: [ 'jobRunning', 'notice' ],
	done: [ 'jobDone', 'success' ],
	failed: [ 'jobFailed', 'danger' ],
	interrupted: [ 'jobInterrupted', 'danger' ]
};

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function() {
		return L.resolveDefault(callStatus(), null);
	},

	render: function(status) {
		this.text = strings.pick(document.documentElement.lang);
		this.input = E('textarea', {
			'id': 'aegis-invitation', 'class': 'cbi-input-textarea', 'rows': 5,
			'style': 'width:100%', 'autocomplete': 'off', 'autocapitalize': 'off', 'spellcheck': 'false'
		}, []);
		this.state = E('div', { 'aria-live': 'polite' }, []);
		this.setup = E('div', {}, []);
		this.draw(status);
		poll.add(L.bind(this.refresh, this), 5);
		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, [ this.text.title ]),
			E('div', { 'class': 'cbi-map-descr' }, [ this.text.intro ]),
			this.state,
			this.setup
		]);
	},

	refresh: function() {
		return L.resolveDefault(callStatus(), null).then(L.bind(this.draw, this));
	},

	box: function(kind, lines) {
		return E('div', { 'class': 'alert-message ' + kind }, lines.map(line => E('p', {}, [ line ])));
	},

	draw: function(status) {
		const known = status != null && status.ok === true;
		const busy = known && status.job != null && status.job.state === 'running';
		const parts = [];

		if (!known) {
			parts.push(this.box('danger', [ this.text.unavailable ]));
		}
		else {
			/* Незнакомое состояние показывается как неподтверждённое, не как защита. */
			const entry = STATES.hasOwnProperty(status.protection) ? STATES[status.protection] : [ 'stateError', 'danger' ];
			parts.push(this.box(entry[1], [ this.text[entry[0]] ]));
			if (status.job != null && JOBS.hasOwnProperty(status.job.state)) {
				const job = JOBS[status.job.state];
				const lines = [ this.text[job[0]] ];
				if (status.job.message)
					lines.push(this.localized(status.job.message));
				parts.push(this.box(job[1], lines));
			}
			parts.push(E('details', {}, [
				E('summary', {}, [ this.text.details ]),
				E('p', {}, [ this.localized(status.reason || '—') ]),
				E('p', {}, [ this.text.version + ': ' + String(status.version || '—') ])
			]));
		}
		dom.content(this.state, parts);
		this.drawSetup(known ? status : null, busy);
	},

	/* Текст роутера приходит как «English\nРусский»; показывается строка языка страницы. */
	localized: function(value) {
		const parts = String(value).split('\n');
		if (parts.length < 2)
			return parts[0];
		const code = String(document.documentElement.lang || '').toLowerCase().split(/[-_]/)[0];
		return code === 'ru' ? parts.slice(1).join('\n') : parts[0];
	},

	button: function(label, kind, action, disabled) {
		return E('button', {
			'class': 'btn cbi-button ' + kind, 'style': 'margin-right:.5em',
			'disabled': disabled ? '' : null, 'click': ui.createHandlerFn(this, action)
		}, [ label ]);
	},

	drawSetup: function(status, busy) {
		const setup = status == null ? null : status.setup;
		/* Не перерисовываем форму, пока человек вставляет приглашение. */
		const key = [ setup, busy, status != null && status.protection, status != null && status.enabled ].join(' ');
		if (key === this.drawn)
			return;
		this.drawn = key;
		const parts = [];
		if (setup === 'none') {
			parts.push(E('h3', {}, [ this.text.inviteTitle ]));
			if (window.location.protocol !== 'https:')
				parts.push(this.box('warning', [ this.text.inviteHttp ]));
			parts.push(E('label', { 'for': 'aegis-invitation' }, [ this.text.inviteHelp ]), this.input,
				this.button(this.text.inviteSend, 'cbi-button-positive', 'handleInvite', busy));
		}
		else if (setup === 'pending') {
			parts.push(this.box('warning', [ this.text.setupPending ]),
				this.button(this.text.resume, 'cbi-button-positive', 'handleResume', busy));
		}
		else if (setup === 'ready') {
			parts.push(E('p', {}, [ this.text.setupReady ]));
			if (status.enabled !== true || status.protection !== 'protected')
				parts.push(this.button(this.text.enable, 'cbi-button-positive', 'handleEnable', busy));
			if (status.enabled !== false || status.protection !== 'open')
				parts.push(this.button(this.text.disable, 'cbi-button-negative', 'handleDisable', busy));
		}
		else if (status != null) {
			parts.push(this.box('danger', [ this.text.setupError ]));
		}
		dom.content(this.setup, parts);
	},

	finish: function(answer) {
		if (answer == null || answer.ok !== true) {
			const code = answer != null && REFUSALS.includes(answer.code) ? answer.code : 'failed';
			const lines = [ E('p', {}, [ this.text[code] ]) ];
			if (code === 'failed' && answer != null && answer.detail)
				lines.push(E('p', {}, [ String(answer.detail) ]));
			ui.addNotification(null, lines, 'danger');
		}
		return this.refresh();
	},

	handleInvite: function() {
		const invitation = this.input.value.trim();
		if (invitation === '') {
			ui.addNotification(null, [ E('p', {}, [ this.text.inviteEmpty ]) ], 'warning');
			return Promise.resolve();
		}
		if (new Blob([ JSON.stringify(invitation) ]).size > REQUEST_LIMIT)
			return this.finish({ ok: false, code: 'too_large' });
		return L.resolveDefault(callInvite(invitation), null).then(L.bind(function(answer) {
			/* Отклонённое приглашение остаётся в поле, чтобы его можно было исправить. */
			if (answer != null && answer.ok === true)
				this.input.value = '';
			return this.finish(answer);
		}, this));
	},

	handleResume: function() {
		return L.resolveDefault(callResume(), null).then(L.bind(this.finish, this));
	},

	handleEnable: function() {
		return L.resolveDefault(callEnable(), null).then(L.bind(this.finish, this));
	},

	handleDisable: function() {
		ui.showModal(this.text.disableTitle, [
			E('p', {}, [ this.text.disableText ]),
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'style': 'margin-right:.5em', 'click': ui.hideModal }, [ this.text.cancel ]),
				E('button', { 'class': 'btn cbi-button cbi-button-negative', 'click': L.bind(this.confirmDisable, this) },
					[ this.text.disableConfirm ])
			])
		]);
		return Promise.resolve();
	},

	confirmDisable: function() {
		ui.hideModal();
		return L.resolveDefault(callDisable(true), null).then(L.bind(this.finish, this));
	}
});
