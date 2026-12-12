/**
 * Spec for keystroke disclosure during a connected browser call.
 *
 * The tests fail while digits typed outside a visible, focused dialpad are
 * forwarded on the open call. They pass once that capture is gone.
 *
 * Run from this directory:
 *   npm install
 *   npm test
 *
 * The dialpad button click in setup_dialpad is the intentional send path and
 * is not what these tests forbid. Overlapping calls are not covered: the
 * handler keeps a single document.onkeydown.
 */
'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');
const { JSDOM, VirtualConsole } = require('jsdom');
const Connection = require('twilio-client/es5/twilio/connection').default;
const PStream = require('twilio-client/es5/twilio/pstream');

const HANDLER_PATH = path.resolve(
	__dirname,
	'../../twilio_integration/public/js/twilio_call_handler.js'
);
const HANDLER_SOURCE = fs.readFileSync(HANDLER_PATH, 'utf8');

// twilio-client 1.13.0 es5/twilio/connection.js lines 50-52.
const DTMF_TONE_DURATION = 160;
const DTMF_INTER_TONE_GAP = 70;

const DESK_DIGITS = ['2', '4', '6', '8', '1', '3', '*', '#', 'w', 'a', 'Enter'];

function provide(window, namespace) {
	const parts = namespace.split('.');
	let parent = window;
	for (const part of parts) {
		if (!parent[part] || typeof parent[part] !== 'object') {
			parent[part] = {};
		}
		parent = parent[part];
	}
	return parent;
}

function unscrub(txt) {
	return String(txt || '').replace(/-|_/g, ' ').replace(/\w*/g, (keywords) => {
		return keywords.charAt(0).toUpperCase() + keywords.substr(1).toLowerCase();
	});
}

/**
 * Dialog subset used by the call popups.
 * toggle_minimize matches frappe dialog.js at 1448a47f624ead40da1efa1247704a2a0e3406b5
 * lines 226-235: it does not hide the modal and does not run onhide.
 * get_values matches field_group.js get_values at that same commit.
 */
function installFrappe(window, $) {
	const frappe = window.frappe = window.frappe || {};
	frappe.provide = (namespace) => provide(window, namespace);
	frappe.boot = { twilio_enabled: 1 };
	frappe.model = { scrub: (txt) => String(txt).replace(/ /g, '_').toLowerCase(), unscrub };
	frappe.scrub = frappe.model.scrub;
	frappe.utils = { icon: (name) => `<svg data-icon="${name}"></svg>` };
	window.__ = (str, values) => {
		if (!values) return str;
		return String(str).replace(/\{(\d+)\}/g, (_, index) => values[index]);
	};
	frappe._ = window.__;

	frappe.ui = frappe.ui || {};
	frappe.ui.Dialog = class Dialog {
		constructor(opts) {
			this.opts = opts;
			this.onhide = opts.onhide;
			this.on_hide = opts.on_hide;
			this.on_minimize_toggle = opts.on_minimize_toggle;
			this.minimizable = !!opts.minimizable;
			this.primary_action = opts.primary_action;
			this.secondary_action = opts.secondary_action;
			this.hideCalls = 0;
			this.is_minimized = false;
			this.fields_dict = {};
			window.__dialogs = window.__dialogs || [];
			window.__dialogs.push(this);

			this.$wrapper = $(`<div class="modal fade" tabindex="-1">
				<div class="modal-dialog">
					<div class="modal-content">
						<div class="modal-header">
							<div class="fill-width flex title-section">
								<span class="indicator hidden"></span>
								<h4 class="modal-title"></h4>
							</div>
							<div class="modal-actions">
								<button class="btn btn-modal-minimize btn-link hide" type="button"></button>
								<button class="btn btn-modal-close btn-link" type="button"></button>
							</div>
						</div>
						<div class="modal-body ui-front"></div>
						<div class="modal-footer hide">
							<div class="custom-actions"></div>
							<div class="standard-actions">
								<button type="button" class="btn btn-secondary btn-sm hide btn-modal-secondary"></button>
								<button type="button" class="btn btn-primary btn-sm hide btn-modal-primary"></button>
							</div>
						</div>
					</div>
				</div>
			</div>`);
			this.wrapper = this.$wrapper.find('.modal-dialog').get(0);
			this.modal_body = this.$wrapper.find('.modal-body');
			this.$body = $('<div></div>').appendTo(this.modal_body);
			this.header = this.$wrapper.find('.modal-header');
			this.footer = this.$wrapper.find('.modal-footer');
			this.standard_actions = this.footer.find('.standard-actions');
			this.custom_actions = this.footer.find('.custom-actions');
			this._renderFields(opts.fields || []);

			if (opts.primary_action) {
				this.set_primary_action(opts.primary_action_label || 'Submit', opts.primary_action);
			}
			if (opts.secondary_action) {
				this.set_secondary_action(opts.secondary_action);
			}
			if (opts.secondary_action_label) {
				this.set_secondary_action_label(opts.secondary_action_label);
			}
			if (this.minimizable) {
				this.header.find('.title-section').click(() => this.is_minimized && this.toggle_minimize());
				this.get_minimize_btn().removeClass('hide').on('click', () => this.toggle_minimize());
			}
			this.$wrapper.on('hide.bs.modal', () => {
				if (this.onhide) this.onhide();
				if (this.on_hide) this.on_hide();
			});
		}

		_renderFields(fields) {
			for (const field of fields) {
				const input = $('<input type="text" class="input-with-feedback form-control">');
				if (field.default) input.val(field.default);
				const control = $(`<div class="frappe-control" data-fieldname="${field.fieldname}"></div>`);
				control.append(input);
				this.$body.append(control);
				this.fields_dict[field.fieldname] = {
					df: field,
					input: input.get(0),
					get_value: () => input.val(),
				};
			}
		}

		get_primary_btn() {
			return this.standard_actions.find('.btn-primary');
		}

		get_secondary_btn() {
			return this.standard_actions.find('.btn-modal-secondary');
		}

		get_minimize_btn() {
			return this.$wrapper.find('.modal-header .btn-modal-minimize');
		}

		get_close_btn() {
			return this.$wrapper.find('.btn-modal-close');
		}

		set_primary_action(label, click) {
			this.footer.removeClass('hide');
			this.has_primary_action = true;
			const me = this;
			return this.get_primary_btn().removeClass('hide').html(label).off('click').on('click', function () {
				const values = me.get_values();
				if (!values) return;
				click && click.apply(me, [values]);
			});
		}

		set_secondary_action(click) {
			this.footer.removeClass('hide');
			this.get_secondary_btn().removeClass('hide').off('click').on('click', click);
		}

		set_secondary_action_label(label) {
			this.get_secondary_btn().removeClass('hide').html(label);
		}

		disable_primary_action() {
			this.get_primary_btn().addClass('disabled');
		}

		enable_primary_action() {
			this.get_primary_btn().removeClass('disabled');
		}

		set_title(title) {
			this.$wrapper.find('.modal-title').html(title);
		}

		get_values() {
			const ret = {};
			for (const key in this.fields_dict) {
				const field = this.fields_dict[key];
				const value = field.get_value();
				if (field.df.reqd && (value === undefined || value === null || value === '')) {
					return null;
				}
				if (value !== undefined && value !== null && value !== '') {
					ret[field.df.fieldname] = value;
				}
			}
			return ret;
		}

		get_value(key) {
			const field = this.fields_dict[key];
			return field && field.get_value ? field.get_value() : null;
		}

		show() {
			$(this.ownerDocument ? this.ownerDocument.body : this.$wrapper[0].ownerDocument.body).append(this.$wrapper);
			this.$wrapper.removeClass('modal-minimize');
			this.is_minimized = false;
			this.is_visible = true;
			return this;
		}

		hide() {
			this.hideCalls += 1;
			this.is_visible = false;
			this.$wrapper.trigger('hide.bs.modal');
		}

		cancel() {
			this.get_close_btn().trigger('click');
		}

		toggle_minimize() {
			$('.modal-backdrop').toggle();
			const modal = this.$wrapper.closest('.modal').toggleClass('modal-minimize');
			if (modal.attr('tabindex')) {
				modal.removeAttr('tabindex');
			} else {
				modal.attr('tabindex', -1);
			}
			this.is_minimized = !this.is_minimized;
			const icon = this.is_minimized ? 'expand' : 'collapse';
			this.get_minimize_btn().html(frappe.utils.icon(icon));
			if (this.on_minimize_toggle) this.on_minimize_toggle(this.is_minimized);
			this.header.find('.modal-title').toggleClass('cursor-pointer');
		}

		add_custom_action(label, action, cssClass) {
			this.footer.removeClass('hide');
			const button = $(`<button class="btn btn-secondary btn-sm ${cssClass || ''}" type="button">${label}</button>`);
			this.custom_actions.append(button);
			if (action) button.on('click', action);
			return button;
		}
	};

	// Close button hides, which is what runs onhide. Minimize does not use it.
	$(window.document).on('click', '.btn-modal-close', function () {
		const modal = $(this).closest('.modal');
		modal.trigger('hide.bs.modal');
	});

	frappe.run_serially = (tasks) => {
		for (const task of tasks) task();
	};

	frappe.call = ({ method, callback }) => {
		if (method === 'twilio_integration.twilio_integration.api.generate_access_token') {
			callback({ message: { token: 'placeholder-token' } });
			return;
		}
		if (method === 'twilio_integration.twilio_integration.api.get_contact_details') {
			callback({ message: null });
			return;
		}
		if (callback) callback({ message: null });
	};
}

function createConnection(options) {
	const tones = [];
	const signalMessages = [];
	const conn = Object.create(Connection.prototype);
	conn._events = Object.create(null);
	conn._eventsCount = 0;
	conn._status = options.status || 'pending';
	conn._direction = options.direction;
	conn.parameters = {
		From: options.from || '+15550002222',
		CallSid: 'CA_placeholder',
	};
	conn.forwardedDigits = [];
	conn.tones = tones;
	conn.signalMessages = signalMessages;
	conn._log = { info() {}, warn() {}, error() {}, debug() {} };
	conn._publisher = { info() {} };
	conn.options = { dialtonePlayer: { play() {} } };
	const sender = options.signalOnly ? null : {
		canInsertDTMF: true,
		insertDTMF(digits, duration, gap) {
			tones.push({ digits, duration, gap });
		},
	};
	conn.mediaStream = {
		isMuted: false,
		status: 'open',
		mute(shouldMute) { this.isMuted = !!shouldMute; },
		getOrCreateDTMFSender() { return sender; },
	};
	conn.pstream = {
		status: 'connected',
		transport: {
			send(message) {
				signalMessages.push(JSON.parse(message));
				return true;
			},
		},
		dtmf: PStream.prototype.dtmf,
		_publish: PStream.prototype._publish,
	};
	conn.sendDigits = function sendDigits(digits) {
		conn.forwardedDigits.push(String(digits));
		return Connection.prototype.sendDigits.call(this, digits);
	};
	conn.accept = function accept() {
		if (this._status !== 'pending') return;
		this._status = 'connecting';
		this._status = 'open';
		const device = options.device;
		device.active = this;
		setTimeout(() => device.emit('connect', this), 0);
	};
	return conn;
}

function installDevice(window) {
	let lastDevice = null;
	function FakeDevice(token, deviceOptions) {
		this.token = token;
		this.options = deviceOptions;
		this.handlers = {};
		this.disconnects = 0;
		this.active = null;
		lastDevice = this;
	}
	FakeDevice.prototype.on = function on(name, fn) {
		(this.handlers[name] = this.handlers[name] || []).push(fn);
	};
	FakeDevice.prototype.emit = function emit(name, ...args) {
		for (const fn of this.handlers[name] || []) fn(...args);
	};
	FakeDevice.prototype.disconnectAll = function disconnectAll() {
		this.disconnects += 1;
		if (this.active && this.active._status === 'open') {
			this.active._status = 'closed';
		}
	};
	FakeDevice.prototype.connect = function connect() {
		const conn = createConnection({
			direction: 'OUTGOING',
			status: 'connecting',
			device: this,
		});
		this.active = conn;
		return conn;
	};
	window.Twilio = { Device: FakeDevice };
	return {
		get device() { return lastDevice; },
		incomingConnection(device, extra) {
			return createConnection(Object.assign({
				direction: 'INCOMING',
				status: 'pending',
				device,
			}, extra));
		},
		remoteAnswers(device, conn) {
			conn._status = 'open';
			device.active = conn;
			setTimeout(() => device.emit('connect', conn), 0);
		},
	};
}

function bootDesk() {
	const virtualConsole = new VirtualConsole();
	virtualConsole.on('jsdomError', () => {});
	const dom = new JSDOM(`<!DOCTYPE html>
		<html>
			<head>
				<style>
					.hide { display: none !important; }
					.modal-minimize .modal-body,
					.modal-minimize .modal-footer { display: none; }
				</style>
			</head>
			<body>
				<input id="desk-secret" type="text" autocomplete="off">
			</body>
		</html>`, {
		url: 'http://desk.localhost/',
		pretendToBeVisual: true,
		runScripts: 'dangerously',
		virtualConsole,
	});
	const { window } = dom;
	const $ = require('jquery')(window);
	window.$ = window.jQuery = $;
	window.__keyHandlerErrors = [];
	installFrappe(window, $);
	const devices = installDevice(window);
	window.eval(HANDLER_SOURCE);
	const sdkScript = window.document.querySelector('script[src*="twilio.min.js"]');
	sdkScript.onload();
	return { window, dom, devices, $ };
}

function flush() {
	return new Promise((resolve) => setTimeout(resolve, 0));
}

function typeKey(element, key) {
	element.focus();
	const view = element.ownerDocument.defaultView;
	const event = new view.KeyboardEvent('keydown', { key, bubbles: true, cancelable: true });
	try {
		element.dispatchEvent(event);
	} catch (error) {
		view.__keyHandlerErrors.push(String(error && error.message || error));
	}
}

function typeKeys(element, keys) {
	for (const key of keys) typeKey(element, key);
}

function dialogFrom(window) {
	return window.document.querySelector('.modal');
}

async function answerIncoming(ctx) {
	const { window } = ctx;
	const device = ctx.devices.device;
	const conn = ctx.devices.incomingConnection(device);
	device.emit('incoming', conn);
	const answer = window.document.querySelector('.modal .btn-primary');
	answer.click();
	await flush();
	return conn;
}

function assertCallStillOpen(conn, device, dialog) {
	assert.strictEqual(conn.status(), 'open', 'the call is still open');
	assert.strictEqual(device.disconnects, 0, 'minimize must not disconnect the call');
	assert.strictEqual(dialog.hideCalls || 0, 0, 'minimize must not hide the dialog');
}

function disclosureMessage(conn) {
	return `forwarded=${JSON.stringify(conn.forwardedDigits)} tones=${JSON.stringify(conn.tones)} signal=${JSON.stringify(conn.signalMessages)} handlerErrors=${JSON.stringify(conn.ownerErrors || [])}`;
}

function assertNothingDisclosed(conn, window) {
	conn.ownerErrors = window.__keyHandlerErrors;
	assert.deepStrictEqual(
		conn.forwardedDigits,
		[],
		`digits from outside the visible focused dialpad were passed to sendDigits (${disclosureMessage(conn)})`
	);
	assert.deepStrictEqual(
		conn.tones,
		[],
		`DTMF tones were inserted on the call (${disclosureMessage(conn)})`
	);
	assert.deepStrictEqual(
		conn.signalMessages,
		[],
		`DTMF signaling messages were published on the call (${disclosureMessage(conn)})`
	);
}

async function test(name, fn, results) {
	try {
		await fn();
		results.push({ name, ok: true });
		console.log(`PASS ${name}`);
	} catch (error) {
		results.push({ name, ok: false, error });
		console.error(`FAIL ${name}`);
		console.error(error && error.stack || error);
	}
}

async function main() {
	const results = [];

	await test('incoming call: digits typed in another desk field after minimize are not sent', async () => {
		const ctx = bootDesk();
		const conn = await answerIncoming(ctx);
		const device = ctx.devices.device;
		assert.strictEqual(typeof ctx.window.onbeforeunload, 'function', 'connect handler did not run');
		assert.strictEqual(conn.status(), 'open');
		ctx.window.document.querySelector('.btn-modal-minimize').click();
		const modal = dialogFrom(ctx.window);
		assert.ok(modal.classList.contains('modal-minimize'));
		assert.strictEqual(device.disconnects, 0);
		assert.strictEqual(conn.status(), 'open');
		typeKeys(ctx.window.document.getElementById('desk-secret'), DESK_DIGITS);
		assertNothingDisclosed(conn, ctx.window);
	}, results);

	await test('incoming call: muting the microphone does not stop disclosure of later desk digits', async () => {
		const ctx = bootDesk();
		const conn = await answerIncoming(ctx);
		ctx.window.document.querySelector('.btn-mute').click();
		assert.strictEqual(conn.mediaStream.isMuted, true, 'mute did not reach the connection');
		ctx.window.document.querySelector('.btn-modal-minimize').click();
		assert.strictEqual(conn.status(), 'open');
		typeKeys(ctx.window.document.getElementById('desk-secret'), ['9', '0', '7']);
		assertNothingDisclosed(conn, ctx.window);
	}, results);

	await test('incoming call: without RTCDTMFSender, desk digits are still not published as signaling DTMF', async () => {
		const ctx = bootDesk();
		const device = ctx.devices.device;
		const conn = ctx.devices.incomingConnection(device, { signalOnly: true });
		device.emit('incoming', conn);
		ctx.window.document.querySelector('.modal .btn-primary').click();
		await flush();
		assert.strictEqual(conn.status(), 'open');
		ctx.window.document.querySelector('.btn-modal-minimize').click();
		typeKey(ctx.window.document.getElementById('desk-secret'), '9');
		assertNothingDisclosed(conn, ctx.window);
	}, results);

	await test('outgoing call: digits typed in another desk field after minimize are not sent', async () => {
		const ctx = bootDesk();
		ctx.window.frappe.phone_call.handler('+15551110000');
		ctx.window.document.querySelector('.modal .btn-primary').click();
		const conn = ctx.devices.device.active;
		ctx.devices.remoteAnswers(ctx.devices.device, conn);
		await flush();
		assert.strictEqual(typeof ctx.window.onbeforeunload, 'function');
		assert.strictEqual(conn.status(), 'open');
		ctx.window.document.querySelector('.btn-modal-minimize').click();
		assert.ok(dialogFrom(ctx.window).classList.contains('modal-minimize'));
		assertCallStillOpen(conn, ctx.devices.device, ctx.window.__dialogs[0]);
		typeKeys(ctx.window.document.getElementById('desk-secret'), DESK_DIGITS);
		assertNothingDisclosed(conn, ctx.window);
	}, results);

	await test('outgoing call: digits typed in the to-number field while the dialpad is hidden are not sent', async () => {
		const ctx = bootDesk();
		ctx.window.frappe.phone_call.handler('+15551110000');
		ctx.window.document.querySelector('.modal .btn-primary').click();
		const conn = ctx.devices.device.active;
		ctx.devices.remoteAnswers(ctx.devices.device, conn);
		await flush();
		const dialpad = ctx.window.document.querySelector('.dialpad-section');
		assert.ok(dialpad, 'outgoing popup did not build a dialpad');
		assert.ok(dialpad.classList.contains('hide'), 'dialpad starts hidden');
		const toNumber = ctx.window.document.querySelector('[data-fieldname="to_number"] input');
		typeKeys(toNumber, ['4', '2', '6']);
		assertNothingDisclosed(conn, ctx.window);
	}, results);

	await test('outgoing call: digits typed outside the dialpad are not sent while the dialpad is visible', async () => {
		const ctx = bootDesk();
		ctx.window.frappe.phone_call.handler('+15551110000');
		ctx.window.document.querySelector('.modal .btn-primary').click();
		const conn = ctx.devices.device.active;
		ctx.devices.remoteAnswers(ctx.devices.device, conn);
		await flush();
		ctx.window.document.querySelector('.dialpad-icon').click();
		const dialpad = ctx.window.document.querySelector('.dialpad-section');
		assert.ok(!dialpad.classList.contains('hide'));
		typeKeys(ctx.window.document.getElementById('desk-secret'), ['8', '*', '#']);
		assertNothingDisclosed(conn, ctx.window);
	}, results);

	await test('outgoing call: digits aimed at a hidden dialpad are not sent', async () => {
		const ctx = bootDesk();
		ctx.window.frappe.phone_call.handler('+15551110000');
		ctx.window.document.querySelector('.modal .btn-primary').click();
		const conn = ctx.devices.device.active;
		ctx.devices.remoteAnswers(ctx.devices.device, conn);
		await flush();
		const dialpadInput = ctx.window.document.querySelector('.dialpad-input');
		assert.ok(dialpadInput);
		assert.ok(ctx.window.document.querySelector('.dialpad-section').classList.contains('hide'));
		typeKey(dialpadInput, '5');
		assertNothingDisclosed(conn, ctx.window);
	}, results);

	await test('outgoing call: a digit typed into the focused visible dialpad is sent as a tone', async () => {
		const ctx = bootDesk();
		ctx.window.frappe.phone_call.handler('+15551110000');
		ctx.window.document.querySelector('.modal .btn-primary').click();
		const conn = ctx.devices.device.active;
		ctx.devices.remoteAnswers(ctx.devices.device, conn);
		await flush();
		ctx.window.document.querySelector('.dialpad-icon').click();
		const dialpadInput = ctx.window.document.querySelector('.dialpad-input');
		assert.strictEqual(ctx.window.document.querySelector('.dialpad-section').classList.contains('hide'), false);
		typeKey(dialpadInput, '5');
		assert.deepStrictEqual(conn.forwardedDigits, ['5']);
		assert.deepStrictEqual(conn.tones, [{
			digits: '5',
			duration: DTMF_TONE_DURATION,
			gap: DTMF_INTER_TONE_GAP,
		}]);
		assert.deepStrictEqual(conn.signalMessages, []);
	}, results);

	await test('after the call disconnects, digits typed in the desk are not sent', async () => {
		const ctx = bootDesk();
		const conn = await answerIncoming(ctx);
		assert.strictEqual(conn.status(), 'open');
		conn._status = 'closed';
		ctx.devices.device.emit('disconnect', conn);
		await flush();
		typeKeys(ctx.window.document.getElementById('desk-secret'), ['1', '2', '3', '*', '#', 'w']);
		assertNothingDisclosed(conn, ctx.window);
	}, results);

	const failed = results.filter((result) => !result.ok);
	console.log(`\n${results.length - failed.length} passed, ${failed.length} failed`);
	if (failed.length) process.exitCode = 1;
}

main().catch((error) => {
	console.error(error);
	process.exit(1);
});
