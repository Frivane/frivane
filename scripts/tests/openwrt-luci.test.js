'use strict';
/* Страница LuCI на поддельном DOM: node --test scripts/tests/openwrt-luci.test.js */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '../../packaging/openwrt/luci/root/www/luci-static/resources');
const STATUS = { ok: true, protection: 'protected', reason: 'r', enabled: true, setup: 'ready', job: null, version: '0.3.51' };

class Node {
	constructor(tag, attributes, children) {
		this.tag = tag;
		this.attributes = attributes;
		this.children = children;
		this.value = '';
	}

	text() {
		return this.children.map(child => child instanceof Node ? child.text() : child).join(' ');
	}

	find(test) {
		const own = test(this) ? [ this ] : [];
		return own.concat(...this.children.filter(c => c instanceof Node).map(c => c.find(test)));
	}
}

function E(tag, attributes, children) {
	/* Строку вместо списка LuCI вставляет через innerHTML. */
	assert.ok(Array.isArray(children), `children of <${tag}> must be a list`);
	return new Node(tag, attributes, children);
}

function load(file, names, values) {
	const source = fs.readFileSync(path.join(ROOT, file), 'utf8');
	return new Function('L', 'E', 'window', 'document', ...names, source).bind(null);
}

function page({ language = 'en', protocol = 'https:', answers = {} } = {}) {
	const calls = [];
	const notes = [];
	const modals = [];
	const document = { documentElement: { lang: language } };
	const window = { location: { protocol } };
	const L = {
		bind: (fn, self, ...args) => fn.bind(self, ...args),
		resolveDefault: (value, fallback) => Promise.resolve(value).then(v => v, () => fallback)
	};
	const extend = { extend: object => object };
	const rpc = {
		declare: options => (...args) => {
			calls.push([ options.method, ...args ]);
			assert.equal(options.object, 'aegis');
			const answer = answers[options.method];
			return answer instanceof Error ? Promise.reject(answer) : Promise.resolve(answer);
		}
	};
	const dom = { content: (node, children) => { assert.ok(Array.isArray(children)); node.children = children; } };
	const poll = { add: () => {} };
	const ui = {
		createHandlerFn: (self, name) => () => self[name](),
		addNotification: (title, children, kind) => { assert.ok(Array.isArray(children)); notes.push([ kind, children.map(c => c.text()).join(' ') ]); },
		showModal: (title, children) => modals.push(new Node('modal', {}, children)),
		hideModal: () => modals.pop()
	};
	const strings = load('aegis/strings.js', [ 'baseclass' ])(L, E, window, document, extend);
	const view = load('view/aegis/main.js', [ 'view', 'dom', 'rpc', 'poll', 'ui', 'strings' ])(
		L, E, window, document, extend, dom, rpc, poll, ui, strings);
	return { view, strings, calls, notes, modals };
}

const buttons = node => node.find(n => n.tag === 'button').map(n => n.text());
const boxes = node => node.find(n => n.attributes && /alert-message/.test(n.attributes.class || '')).map(n => n.attributes.class);

test('every language has the same texts', () => {
	const { strings } = page();
	const keys = Object.keys(strings.pick('en')).sort();
	assert.deepEqual(strings.languages, [ 'en', 'ru', 'es' ]);
	for (const language of strings.languages) {
		const text = strings.pick(language);
		assert.deepEqual(Object.keys(text).sort(), keys);
		for (const key of keys)
			assert.ok(text[key].trim().length > 0, `${language}.${key}`);
	}
	assert.equal(strings.pick('ru-RU'), strings.pick('ru'));
	for (const unknown of [ 'de', '', null, undefined, 'constructor', '__proto__' ])
		assert.equal(strings.pick(unknown), strings.pick('en'));
});

test('only a confirmed state looks like protection', () => {
	for (const [ protection, kind ] of [ [ 'protected', 'success' ], [ 'closed', 'warning' ], [ 'open', 'warning' ],
		[ 'error', 'danger' ], [ 'PROTECTED', 'danger' ], [ 'toString', 'danger' ], [ undefined, 'danger' ] ]) {
		const root = page().view.render({ ...STATUS, protection });
		assert.equal(boxes(root)[0], `alert-message ${kind}`, String(protection));
	}
	for (const silent of [ null, {}, { ok: false } ]) {
		const root = page().view.render(silent);
		assert.deepEqual(boxes(root), [ 'alert-message danger' ]);
		assert.deepEqual(buttons(root), []);
	}
});

test('the buttons follow the setup and protection', () => {
	const shown = change => buttons(page().view.render({ ...STATUS, ...change }));
	assert.deepEqual(shown({}), [ 'Turn off' ]);
	assert.deepEqual(shown({ enabled: false, protection: 'open' }), [ 'Turn on' ]);
	assert.deepEqual(shown({ protection: 'closed' }), [ 'Turn on', 'Turn off' ]);
	assert.deepEqual(shown({ protection: 'error', enabled: null }), [ 'Turn on', 'Turn off' ]);
	assert.deepEqual(shown({ setup: 'none' }), [ 'Accept invitation' ]);
	assert.deepEqual(shown({ setup: 'pending' }), [ 'Continue setup' ]);
	assert.deepEqual(shown({ setup: 'error' }), []);
});

test('router text is shown as text', () => {
	const hostile = '<img src=x onerror=alert(1)>';
	const root = page().view.render({ ...STATUS, reason: hostile, version: hostile, job: { name: 'enable', state: 'failed', message: hostile } });
	/* E() выше требует списков, поэтому разметка роутера остаётся текстовым узлом. */
	assert.equal(root.find(n => n.tag === 'img').length, 0);
	assert.ok(root.text().includes(hostile));
});

test('router text shows the line of the page language', () => {
	const reason = 'Block installed; capture not enabled\nЗапрет установлен; захват не включён';
	const job = { name: 'enable', state: 'failed', message: 'Enabling was rejected\nВключение отвергнуто' };
	const shown = language => page({ language }).view.render({ ...STATUS, reason, job }).text();
	for (const language of [ 'en', 'es', 'en-us' ]) {
		assert.ok(shown(language).includes('Block installed') && shown(language).includes('Enabling was rejected'));
		assert.ok(!shown(language).includes('Запрет установлен') && !shown(language).includes('Включение отвергнуто'));
	}
	assert.ok(shown('ru').includes('Запрет установлен') && shown('ru').includes('Включение отвергнуто'));
	assert.ok(!shown('ru').includes('Block installed'));
	assert.ok(page().view.render({ ...STATUS, reason: 'one line' }).text().includes('one line'));
});

test('plain HTTP is called out before the invitation is pasted', () => {
	const shown = protocol => page({ protocol }).view.render({ ...STATUS, setup: 'none' }).text();
	assert.match(shown('http:'), /plain HTTP/);
	assert.doesNotMatch(shown('https:'), /plain HTTP/);
});

test('an accepted invitation is sent once and cleared', async () => {
	const p = page({ answers: { invite: { ok: true }, status: { ...STATUS, setup: 'pending', job: { state: 'running' } } } });
	p.view.render({ ...STATUS, setup: 'none' });
	await p.view.handleInvite();
	assert.deepEqual(p.calls, []);
	p.view.input.value = '  {"a":1}\n';
	await p.view.handleInvite();
	assert.deepEqual(p.calls, [ [ 'invite', '{"a":1}' ], [ 'status' ] ]);
	assert.equal(p.view.input.value, '');
});

test('a refused invitation stays for correction and gives the reason', async () => {
	const p = page({ answers: { invite: { ok: false, code: 'invalid', detail: 'x' }, status: { ...STATUS, setup: 'none' } } });
	p.view.render({ ...STATUS, setup: 'none' });
	p.view.input.value = 'text';
	await p.view.handleInvite();
	assert.equal(p.view.input.value, 'text');
	assert.deepEqual(p.notes, [ [ 'danger', 'This is not a valid invitation. Copy it again in full.' ] ]);
	p.view.input.value = 'x'.repeat(61 * 1024);
	await p.view.handleInvite();
	assert.equal(p.calls.filter(c => c[0] === 'invite').length, 1);
	assert.match(p.notes[1][1], /too long/);
});

test('polling does not replace the form that is being filled', () => {
	const p = page();
	p.view.render({ ...STATUS, setup: 'none' });
	const before = p.view.setup.children;
	p.view.draw({ ...STATUS, setup: 'none', reason: 'other' });
	assert.equal(p.view.setup.children, before);
	p.view.draw({ ...STATUS, setup: 'ready' });
	assert.notEqual(p.view.setup.children, before);
});

test('turning off needs a second, explicit click', async () => {
	const p = page({ answers: { disable: { ok: true }, status: STATUS } });
	p.view.render(STATUS);
	await p.view.handleDisable();
	assert.deepEqual(p.calls, []);
	assert.match(p.modals[0].text(), /real address/);
	const confirm = p.modals[0].find(n => n.tag === 'button')[1];
	await confirm.attributes.click();
	assert.deepEqual(p.calls, [ [ 'disable', true ], [ 'status' ] ]);
});

test('a running action blocks the buttons and a broken one is reported', () => {
	const shown = state => page().view.render({ ...STATUS, protection: 'closed', job: { state, message: '' } });
	const running = shown('running').find(n => n.tag === 'button');
	assert.ok(running.length === 2 && running.every(b => b.attributes.disabled === ''));
	assert.ok(shown('done').find(n => n.tag === 'button').every(b => b.attributes.disabled === null));
	assert.match(shown('interrupted').text(), /interrupted/);
});

test('a lost connection is not success', async () => {
	const p = page({ answers: { enable: new Error('timeout'), status: new Error('timeout') } });
	p.view.render({ ...STATUS, enabled: false, protection: 'open' });
	await p.view.handleEnable();
	assert.equal(p.notes[0][0], 'danger');
	assert.match(p.view.state.text(), /unknown/);
});
