# Recording callback mass-assignment tests.
#
# These tests exercise twilio_integration.twilio_integration.api.update_recording_info
# through the guest request path in Frappe v13 (commit 4246f8f3d8f3c901cb45ca4003028d7010c4622a,
# the version-13 commit on the day this app revision was published). The database update and
# the guest HTML sanitizer are the copies under test_support/frappe_v13, loaded from that commit.
#
# They fail while a guest can write a recording link onto every matching Call Log.

from __future__ import unicode_literals

import importlib.util
import json
import sqlite3
import sys
import types
import unittest
from pathlib import Path

SUPPORT = Path(__file__).resolve().parent / "support" / "frappe_v13"
CALLBACK_URL = (
	"https://example.com/api/method/"
	"twilio_integration.twilio_integration.api.update_recording_info"
)
# Obvious placeholder. Not a credential.
AUTH_TOKEN = "placeholder-auth-token"
ACCOUNT_SID = "AC00000000000000000000000000000000"
VALID_RECORDING = (
	"https://api.twilio.com/2010-04-01/Accounts/"
	+ ACCOUNT_SID
	+ "/Recordings/REaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)
BREAKOUT_URL = 'https://evil.example/x" onerror="window.__attr=1'
SCRIPT_URL = 'https://evil.example/x"></audio><script>window.__script=1</script><audio src="'
ORIGINAL = {
	"CA11111111111111111111111111111111": VALID_RECORDING.replace(
		"REaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "REbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	),
	"CA22222222222222222222222222222222": VALID_RECORDING.replace(
		"REaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "REcccccccccccccccccccccccccccccccc"
	),
	"CA33333333333333333333333333333333": VALID_RECORDING.replace(
		"REaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "REdddddddddddddddddddddddddddddddddd"
	),
}


def _module(name, path=None):
	mod = sys.modules.get(name)
	if mod is None:
		mod = types.ModuleType(name)
		if path is not None:
			mod.__path__ = [path]
		sys.modules[name] = mod
	parent, _, child = name.rpartition(".")
	if parent:
		setattr(sys.modules[parent], child, mod)
	return mod


def _load(module_name, filename):
	spec = importlib.util.spec_from_file_location(module_name, str(SUPPORT / filename))
	mod = importlib.util.module_from_spec(spec)
	sys.modules[module_name] = mod
	parent, _, child = module_name.rpartition(".")
	if parent:
		setattr(sys.modules[parent], child, mod)
	spec.loader.exec_module(mod)
	return mod


def _install_frappe_stub():
	if getattr(_install_frappe_stub, "done", False):
		return sys.modules["frappe"]

	frappe = _module("frappe", path=[])

	class _dict(dict):
		def __getattr__(self, key):
			ret = self.get(key)
			if not ret and key.startswith("__"):
				raise AttributeError()
			return ret

		def __setattr__(self, key, value):
			self[key] = value

		def update(self, d):
			super(_dict, self).update(d)
			return self

		def copy(self):
			return _dict(dict(self).copy())

	frappe._dict = _dict
	frappe._ = lambda msg, *args, **kwargs: msg
	frappe.ValidationError = type("ValidationError", (Exception,), {})
	frappe.session = _dict(user="Guest")
	frappe.flags = types.SimpleNamespace(in_migrate=False)
	frappe.local = types.SimpleNamespace()
	frappe.conf = types.SimpleNamespace(db_type="mariadb")
	frappe.clear_document_cache = lambda *args, **kwargs: None
	frappe.whitelist = lambda allow_guest=False, xss_safe=False, methods=None: (lambda fn: fn)
	frappe.log_error = lambda *args, **kwargs: None

	utils = _module("frappe.utils")
	utils.now = lambda: "2021-03-11 00:00:00"
	utils.getdate = lambda value: value
	utils.get_datetime = lambda value: value
	utils.cast_fieldtype = lambda *args, **kwargs: args[-1]
	utils.cint = lambda value, default=0: int(float(value)) if value not in (None, "") else default
	utils.get_url = lambda path=None: "https://example.com" + (path or "")

	_module("frappe.defaults")
	_module("frappe.model", path=[])
	_module("frappe.model.meta")
	_module("frappe.model.utils", path=[])
	link_count = _module("frappe.model.utils.link_count")
	link_count.flush_local_link_count = lambda: None
	_module("frappe.database", path=[])
	_module("frappe.contacts", path=[])
	_module("frappe.contacts.doctype", path=[])
	_module("frappe.contacts.doctype.contact", path=[])
	contact = _module("frappe.contacts.doctype.contact.contact")
	contact.get_contact_with_phone_number = lambda phone: None

	password = _module("frappe.utils.password")
	password.get_decrypted_password = lambda *args, **kwargs: AUTH_TOKEN

	pyngrok = _module("pyngrok", path=[])
	ngrok = _module("pyngrok.ngrok")
	pyngrok.ngrok = ngrok

	_load("frappe.database.database", "database.py")
	html_utils = _load("frappe.utils.html_utils", "html_utils.py")
	frappe.utils.sanitize_html = html_utils.sanitize_html
	_install_frappe_stub.done = True
	return frappe


FRAPPE = _install_frappe_stub()

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
	sys.path.insert(0, str(REPO_ROOT))

from twilio_integration.twilio_integration.api import update_recording_info
from twilio_integration.twilio_integration.twilio_handler import Twilio
from twilio.request_validator import RequestValidator


class RecordingCallbackTests(unittest.TestCase):
	def setUp(self):
		self.errors = []
		self.conn = sqlite3.connect(":memory:")
		self.conn.execute(
			'CREATE TABLE `tabCall Log` ('
			'name TEXT PRIMARY KEY, docstatus INTEGER, recording_url TEXT, '
			'modified TEXT, modified_by TEXT)'
		)
		# Two draft logs and one non-draft log. The attack filter is docstatus = 0.
		self.conn.execute(
			'INSERT INTO `tabCall Log` (name, docstatus, recording_url, modified, modified_by) '
			'VALUES (?, 0, ?, ?, ?)',
			("CA11111111111111111111111111111111", ORIGINAL["CA11111111111111111111111111111111"],
			 "2021-01-01 00:00:00", "Administrator"),
		)
		self.conn.execute(
			'INSERT INTO `tabCall Log` (name, docstatus, recording_url, modified, modified_by) '
			'VALUES (?, 0, ?, ?, ?)',
			("CA22222222222222222222222222222222", ORIGINAL["CA22222222222222222222222222222222"],
			 "2021-01-02 00:00:00", "Administrator"),
		)
		self.conn.execute(
			'INSERT INTO `tabCall Log` (name, docstatus, recording_url, modified, modified_by) '
			'VALUES (?, 1, ?, ?, ?)',
			("CA33333333333333333333333333333333", ORIGINAL["CA33333333333333333333333333333333"],
			 "2021-01-03 00:00:00", "Administrator"),
		)
		self.conn.commit()
		self.db = self._database()
		self.enabled = 0
		FRAPPE.db = self.db
		FRAPPE.session = FRAPPE._dict(user="Guest")
		FRAPPE.log_error = lambda *args, **kwargs: self.errors.append((args, kwargs))
		FRAPPE.get_doc = self._get_doc
		FRAPPE.db.commit = self.conn.commit
		self._real_get_call_info = Twilio.get_call_info

	def tearDown(self):
		Twilio.get_call_info = self._real_get_call_info
		self.conn.close()

	def _database(self):
		database_cls = FRAPPE.database.database.Database
		db = database_cls.__new__(database_cls)
		db.value_cache = {}
		conn = self.conn

		def sql(query, values=(), as_dict=0, as_list=0, formatted=0, debug=0,
			ignore_ddl=0, as_utf8=0, auto_commit=0, update=None, explain=False):
			# `for update` is a row lock in MariaDB. SQLite has no equivalent.
			# It does not change which rows the WHERE clause selects.
			statement = query.replace(" for update", "")
			if values != () and not isinstance(values, (dict, tuple, list)):
				values = (values,)
			if isinstance(values, dict):
				import re
				statement = re.sub(r"%\((\w+)\)s", r":\1", statement)
				cursor = conn.execute(statement, values)
			elif values:
				statement = statement.replace("%s", "?")
				cursor = conn.execute(statement, values)
			else:
				cursor = conn.execute(statement)
			if cursor.description is None:
				return ()
			return cursor.fetchall()

		db.sql = sql
		return db

	def _get_doc(self, doctype, name=None):
		if doctype == "Twilio Settings":
			return self._settings()
		if doctype == "Call Log":
			doc = types.SimpleNamespace(
				doctype=doctype,
				name=name,
				status=None,
				duration=None,
				flags=types.SimpleNamespace(ignore_permissions=False),
				save=lambda: None,
			)
			return doc
		raise AssertionError(doctype)

	def _settings(self):
		enabled = self.enabled

		def get_password(field):
			if field == "auth_token":
				return AUTH_TOKEN
			if field == "api_secret":
				return "placeholder-api-secret"
			raise KeyError(field)

		return types.SimpleNamespace(
			enabled=enabled,
			account_sid=ACCOUNT_SID,
			twiml_sid="AP00000000000000000000000000000000",
			api_key="SK00000000000000000000000000000000",
			get_password=get_password,
		)

	def _urls(self):
		rows = self.conn.execute('SELECT name, recording_url FROM `tabCall Log` ORDER BY name')
		return {name: url for name, url in rows}

	def _invoke(self, body, guest=True, signature=None):
		# frappe/app.py make_form_dict: a JSON body becomes form_dict, and a JSON
		# object stays a dict. frappe/handler.py then sanitizes only string values
		# for a guest before frappe.call passes the dict into the method.
		raw = json.dumps(body)
		parsed = json.loads(raw)
		form = {
			key: value[0] if isinstance(value, (list, tuple)) else value
			for key, value in parsed.items()
		}
		if guest:
			for key, value in list(form.items()):
				if isinstance(value, str):
					form[key] = FRAPPE.utils.sanitize_html(value)
		headers = {}
		if signature:
			headers["X-Twilio-Signature"] = signature
		request = types.SimpleNamespace(
			method="POST",
			url=CALLBACK_URL,
			headers=headers,
			data=raw.encode("utf-8"),
		)
		FRAPPE.request = request
		FRAPPE.local.request = request
		FRAPPE.form_dict = FRAPPE._dict(form)
		FRAPPE.local.form_dict = FRAPPE.form_dict
		FRAPPE.get_request_header = lambda key, default=None: headers.get(key, default)
		update_recording_info(**form)
		self.conn.commit()

	def _sign(self, params):
		return RequestValidator(AUTH_TOKEN).compute_signature(CALLBACK_URL, params)

	def test_guest_docstatus_filter_does_not_rewrite_every_call_log(self):
		self.enabled = 0
		self._invoke({
			"CallSid": {"docstatus": 0},
			"RecordingUrl": BREAKOUT_URL,
		})
		self.assertEqual(self._urls(), ORIGINAL, self.errors)

	def test_guest_docstatus_filter_does_not_apply_a_real_recording_url(self):
		self.enabled = 0
		self._invoke({
			"CallSid": {"docstatus": 0},
			"RecordingUrl": VALID_RECORDING,
		})
		self.assertEqual(self._urls(), ORIGINAL, self.errors)

	def test_guest_like_filter_does_not_rewrite_every_call_log(self):
		self.enabled = 0
		self._invoke({
			"CallSid": {"name": ["like", "%"]},
			"RecordingUrl": BREAKOUT_URL,
		})
		self.assertEqual(self._urls(), ORIGINAL, self.errors)

	def test_guest_named_call_does_not_store_attribute_breakout(self):
		self.enabled = 0
		self._invoke({
			"CallSid": "CA11111111111111111111111111111111",
			"RecordingUrl": BREAKOUT_URL,
		})
		self.assertEqual(self._urls(), ORIGINAL, self.errors)

	def test_guest_named_call_does_not_store_script_breakout(self):
		self.enabled = 0
		self._invoke({
			"CallSid": "CA11111111111111111111111111111111",
			"RecordingUrl": SCRIPT_URL,
		})
		self.assertEqual(self._urls(), ORIGINAL, self.errors)

	def test_lookalike_host_is_not_stored_on_a_named_call(self):
		self.enabled = 0
		self._invoke({
			"CallSid": "CA11111111111111111111111111111111",
			"RecordingUrl": "https://api.twilio.com.evil.example/2010-04-01/Accounts/"
			+ ACCOUNT_SID + "/Recordings/REaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		})
		self.assertEqual(self._urls(), ORIGINAL, self.errors)

	def test_signed_twilio_recording_url_updates_only_the_named_call_log(self):
		self.enabled = 1

		def get_call_info(twilio, call_sid):
			if not isinstance(call_sid, str):
				raise TypeError("Call SID is not a string")
			return types.SimpleNamespace(status="completed", duration="5")

		Twilio.get_call_info = get_call_info
		body = {
			"CallSid": "CA11111111111111111111111111111111",
			"RecordingUrl": VALID_RECORDING,
		}
		self._invoke(body, signature=self._sign(body))
		urls = self._urls()
		self.assertEqual(urls["CA11111111111111111111111111111111"], VALID_RECORDING, self.errors)
		self.assertEqual(
			urls["CA22222222222222222222222222222222"],
			ORIGINAL["CA22222222222222222222222222222222"],
		)
		self.assertEqual(
			urls["CA33333333333333333333333333333333"],
			ORIGINAL["CA33333333333333333333333333333333"],
		)
		self.assertEqual(self.errors, [])


if __name__ == "__main__":
	unittest.main()
