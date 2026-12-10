# -*- coding: utf-8 -*-
"""Spec for the recording-status callback.

These tests exercise the guest POST path into
``twilio_integration.twilio_integration.api.update_recording_info``.
They fail while an unsigned or non-Twilio recording URL can replace the
recording stored on a Call Log, and they pass once that write is refused.

A request may change a Call Log only when all of the following hold:

* The ``X-Twilio-Signature`` header validates, with the auth token stored on
  Twilio Settings (``get_password("auth_token")``), against the callback URL
  and the POST body. Frappe adds ``cmd`` after parsing the body; that key is
  not part of the signature Twilio sends.
* ``RecordingUrl`` is ``https`` on host ``api.twilio.com`` and its path
  contains ``/Accounts/{account_sid}/Recordings/`` for this site's account.
* The signature is the signature of the same ``CallSid`` and ``RecordingUrl``
  that are written. A signature over a different body authorizes nothing.
* Nothing is written before that decision. A rejected request leaves
  ``recording_url``, ``status``, and ``duration`` as they were, and it does
  not call ``set_value`` for ``recording_url`` at all.

``voice`` and ``twilio_incoming_call_handler`` are also guest webhooks
without a Twilio signature. They do not write ``recording_url`` and are not
covered here.
"""

from __future__ import unicode_literals

import inspect
import json
import sys
import types

import pytest
from bs4 import BeautifulSoup
from twilio.http.response import Response as TwilioResponse
from twilio.request_validator import RequestValidator
from twilio.rest import Client as RealTwilioClient
from werkzeug.test import EnvironBuilder
from werkzeug.wrappers import Request

ACCOUNT_SID = "AC00000000000000000000000000000000"
OTHER_ACCOUNT_SID = "ACFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
AUTH_TOKEN = "placeholder-auth-token"
CALL_SID = "CA00000000000000000000000000000000"
OTHER_CALL_SID = "CA11111111111111111111111111111111"
RECORDING_SID = "RE00000000000000000000000000000000"
ORIGINAL_RECORDING_SID = "RE11111111111111111111111111111111"
CALLBACK_PATH = "/api/method/twilio_integration.twilio_integration.api.update_recording_info"
CALLBACK_URL = "https://erp.example.com" + CALLBACK_PATH
METHOD_NAME = "twilio_integration.twilio_integration.api.update_recording_info"
ATTACKER_URL = "https://attacker.example/call.wav"
ORIGINAL_STATUS = "In Progress"
ORIGINAL_DURATION = 1


def _recording_url(account_sid, recording_sid):
	return (
		"https://api.twilio.com/2010-04-01/Accounts/{0}/Recordings/{1}".format(
			account_sid, recording_sid
		)
	)


ORIGINAL_URL = _recording_url(ACCOUNT_SID, ORIGINAL_RECORDING_SID)
SIGNED_TWILIO_URL = _recording_url(ACCOUNT_SID, RECORDING_SID)


def _install_frappe_stub():
	"""Install the Frappe v13 surfaces this callback actually runs through.

	The dispatcher below follows those same steps. The stub exists so the
	product module can be imported and so ``db.set_value`` / ``Document.save``
	record the writes the real methods perform without a permission check.
	"""
	frappe = types.ModuleType("frappe")

	class _dict(dict):
		# frappe/__init__.py:42-60 at 1448a47f624ead40da1efa1247704a2a0e3406b5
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

	class PermissionError(Exception):
		pass

	class CSRFTokenError(Exception):
		pass

	whitelisted = []
	guest_methods = []
	xss_safe_methods = []
	allowed_http_methods = {}

	def whitelist(allow_guest=False, xss_safe=False, methods=None):
		# frappe/__init__.py:538-570 at 1448a47f624ead40da1efa1247704a2a0e3406b5
		if not methods:
			methods = ["GET", "POST", "PUT", "DELETE"]

		def innerfn(fn):
			whitelisted.append(fn)
			allowed_http_methods[fn] = methods
			if allow_guest:
				guest_methods.append(fn)
				if xss_safe:
					xss_safe_methods.append(fn)
			return fn

		return innerfn

	def call(fn, *args, **kwargs):
		# frappe/__init__.py:1136-1164 at 1448a47f624ead40da1efa1247704a2a0e3406b5
		spec = inspect.getfullargspec(fn)
		fnargs = spec.args
		varkw = spec.varkw
		newargs = {}
		for key in kwargs:
			if (key in fnargs) or varkw:
				newargs[key] = kwargs.get(key)
		newargs.pop("ignore_permissions", None)
		newargs.pop("flags", None)
		return fn(*args, **newargs)

	def throw(msg, exc=Exception):
		raise exc(msg)

	def _(msg, lang=None, context=None):
		return msg

	def sanitize_html(html, linkify=False):
		# frappe/utils/html_utils.py:53-82 at 1448a47f624ead40da1efa1247704a2a0e3406b5
		# Plain recording URLs take the early return (no HTML element).
		if not isinstance(html, str):
			return html
		try:
			json.loads(html)
		except ValueError:
			pass
		else:
			return html
		if not bool(BeautifulSoup(html, "html.parser").find()):
			return html
		raise AssertionError("recording URL unexpectedly contained HTML: {0}".format(html))

	def get_url(path=None):
		base = "https://erp.example.com"
		if not path:
			return base
		return "/".join([base.rstrip("/"), str(path).lstrip("/")])

	def get_decrypted_password(doctype, name, fieldname, raise_exception=True):
		if doctype == "Twilio Settings" and fieldname == "auth_token":
			return AUTH_TOKEN
		if doctype == "Twilio Settings" and fieldname == "api_secret":
			return "placeholder-api-secret"
		raise KeyError(fieldname)

	def get_request_header(key, default=None):
		request = getattr(frappe.local, "request", None)
		if request is None:
			return default
		return request.headers.get(key, default)

	utils = types.ModuleType("frappe.utils")
	utils.sanitize_html = sanitize_html
	utils.get_url = get_url
	password = types.ModuleType("frappe.utils.password")
	password.get_decrypted_password = get_decrypted_password
	utils.password = password

	contacts = types.ModuleType("frappe.contacts")
	contacts_doctype = types.ModuleType("frappe.contacts.doctype")
	contacts_contact_pkg = types.ModuleType("frappe.contacts.doctype.contact")
	contacts_contact = types.ModuleType("frappe.contacts.doctype.contact.contact")

	def get_contact_with_phone_number(phone):
		return None

	contacts_contact.get_contact_with_phone_number = get_contact_with_phone_number

	pyngrok = types.ModuleType("pyngrok")
	pyngrok.ngrok = types.SimpleNamespace(get_tunnels=lambda: [], connect=lambda port: "")

	frappe.whitelist = whitelist
	frappe._dict = _dict
	frappe._ = _
	frappe.call = call
	frappe.throw = throw
	frappe.PermissionError = PermissionError
	frappe.CSRFTokenError = CSRFTokenError
	frappe.whitelisted = whitelisted
	frappe.guest_methods = guest_methods
	frappe.xss_safe_methods = xss_safe_methods
	frappe.allowed_http_methods_for_whitelisted_func = allowed_http_methods
	frappe.utils = utils
	frappe.get_request_header = get_request_header
	frappe.log_error = lambda *args, **kwargs: frappe.local.errors.append((args, kwargs))
	frappe.flags = _dict()
	frappe.conf = _dict(developer_mode=0, ignore_csrf=None)
	frappe.local = types.SimpleNamespace(
		form_dict=_dict(),
		session=_dict(data=_dict()),
		request=None,
		flags=_dict(),
		errors=[],
	)
	frappe.session = frappe.local.session
	frappe.form_dict = frappe.local.form_dict
	frappe.db = None
	frappe.get_doc = None

	sys.modules["frappe"] = frappe
	sys.modules["frappe.utils"] = utils
	sys.modules["frappe.utils.password"] = password
	sys.modules["frappe.contacts"] = contacts
	sys.modules["frappe.contacts.doctype"] = contacts_doctype
	sys.modules["frappe.contacts.doctype.contact"] = contacts_contact_pkg
	sys.modules["frappe.contacts.doctype.contact.contact"] = contacts_contact
	sys.modules["pyngrok"] = pyngrok
	return frappe


frappe = _install_frappe_stub()

from twilio_integration.twilio_integration import twilio_handler  # noqa: E402
from twilio_integration.twilio_integration.api import update_recording_info  # noqa: E402


class CallLogRow(object):
	def __init__(self, name):
		self.doctype = "Call Log"
		self.name = name
		self.flags = frappe._dict()
		self.status = ORIGINAL_STATUS
		self.duration = ORIGINAL_DURATION
		self.recording_url = ORIGINAL_URL
		self.stored = {
			"status": ORIGINAL_STATUS,
			"duration": ORIGINAL_DURATION,
			"recording_url": ORIGINAL_URL,
		}

	def save(self, *args, **kwargs):
		# Document._save checks has_permission unless flags.ignore_permissions.
		# frappe/model/document.py:188-195 and :309 at 1448a47.
		if not self.flags.ignore_permissions:
			raise frappe.PermissionError("Guest cannot write Call Log")
		self.stored["status"] = self.status
		self.stored["duration"] = self.duration
		return self


class Database(object):
	def __init__(self, rows):
		self.rows = rows
		self.transaction_writes = 0
		self.commits = 0
		self.recording_url_writes = []
		self._snapshot = {
			name: dict(row.stored) for name, row in rows.items()
		}

	def exists(self, dt, dn=None, cache=False):
		# database.py:807-816 at 1448a47. A missing row is falsy.
		if dt == "Call Log":
			return dn if dn in self.rows else None
		return None

	def set_value(self, dt, dn, field, val=None, modified=None, modified_by=None,
		update_modified=True, debug=False, for_update=True):
		# database.py:622-681 at 1448a47. No permission check.
		# get_values returns no names when the row is absent, so the UPDATE loop
		# does not run. An existing row is updated in place.
		if not dn or dt == dn:
			return
		row = self.rows.get(dn)
		if row is None:
			return
		updates = field if isinstance(field, dict) else {field: val}
		for key, value in updates.items():
			if key == "recording_url":
				self.recording_url_writes.append((dn, value))
			row.stored[key] = value
			setattr(row, key, value)
		self.transaction_writes += 1

	def commit(self):
		self.commits += 1
		self.transaction_writes = 0
		self._snapshot = {name: dict(row.stored) for name, row in self.rows.items()}

	def rollback(self):
		# Undoes writes that were not committed. The write log stays so a
		# recording_url assignment made before a later refusal is still visible.
		self.transaction_writes = 0
		for name, stored in self._snapshot.items():
			row = self.rows[name]
			row.stored = dict(stored)
			row.status = stored["status"]
			row.duration = stored["duration"]
			row.recording_url = stored["recording_url"]


class Settings(object):
	def __init__(self, enabled=1):
		self.enabled = enabled
		self.account_sid = ACCOUNT_SID
		self.twiml_sid = "AP00000000000000000000000000000000"
		self.api_key = "SK00000000000000000000000000000000"
		self.name = "Twilio Settings"

	def get_password(self, field):
		if field == "auth_token":
			return AUTH_TOKEN
		if field == "api_secret":
			return "placeholder-api-secret"
		raise KeyError(field)


class TwilioHttp(object):
	"""Stand-in for TwilioHttpClient.request.

	CallContext.fetch GETs /Accounts/{account}/Calls/{sid}.json and raises
	TwilioRestException unless the status is 2xx
	(twilio 6.44.2 base/version.py:67-86, call/__init__.py:426-440).
	The recording URL is not part of that request.
	"""

	def __init__(self, calls):
		self.calls = calls
		self.seen = []

	def request(self, method, url, params=None, data=None, headers=None, auth=None,
		timeout=None, allow_redirects=False):
		self.seen.append({
			"method": method,
			"url": url,
			"params": params,
			"data": data,
		})
		sid = url.rstrip("/").split("/")[-1]
		if sid.endswith(".json"):
			sid = sid[:-5]
		payload = self.calls.get(sid)
		if method == "GET" and payload is not None:
			return TwilioResponse(200, json.dumps(payload))
		return TwilioResponse(
			404,
			json.dumps({"message": "The requested resource was not found", "code": 20404}),
		)


class World(object):
	def __init__(self, enabled=1, twilio_calls=None, call_sids=None):
		self.rows = {
			sid: CallLogRow(sid)
			for sid in (call_sids if call_sids is not None else [CALL_SID])
		}
		self.db = Database(self.rows)
		self.settings = Settings(enabled=enabled)
		self.http = TwilioHttp(twilio_calls if twilio_calls is not None else {
			sid: {"sid": sid, "status": "completed", "duration": "15"}
			for sid in self.rows
		})
		frappe.db = self.db
		frappe.local.errors = []

		def get_doc(doctype, name=None):
			if doctype == "Twilio Settings":
				return self.settings
			if doctype == "Call Log":
				return self.rows[name]
			raise KeyError(doctype)

		frappe.get_doc = get_doc

		def client_factory(username=None, password=None, account_sid=None, http_client=None, **kwargs):
			return RealTwilioClient(
				username, password, account_sid=account_sid, http_client=self.http
			)

		twilio_handler.TwilioClient = client_factory


def _played_recording_url(stored_url):
	"""URL the Call Log form puts in the audio element.

	erpnext/telephony/doctype/call_log/call_log.js:13-24 at
	1c8ee168fb0c5bcddf81af3971ef37cbc97664d3. The ``src`` attribute is the
	stored ``recording_url``.
	"""
	if not stored_url or stored_url == "null":
		return None
	return stored_url


def _signature(params):
	return RequestValidator(AUTH_TOKEN).compute_signature(CALLBACK_URL, params)


def _guest_session():
	# sessions.py Session.start for Guest at 1448a47:195-215. No csrf_token.
	data = frappe._dict({"data": frappe._dict({})})
	data.user = "Guest"
	data.sid = "Guest"
	data.data.user = "Guest"
	data.data.session_ip = "127.0.0.1"
	return data


def _make_form_dict(request):
	# frappe/app.py:177-197 at 1448a47.
	request_data = request.get_data(as_text=True)
	if "application/json" in (request.content_type or "") and request_data:
		args = json.loads(request_data)
	else:
		args = request.form or request.args
	if not isinstance(args, dict):
		frappe.throw("Invalid request arguments")
	try:
		form_dict = frappe._dict({
			key: value[0] if isinstance(value, (list, tuple)) else value
			for key, value in args.items()
		})
	except IndexError:
		form_dict = frappe._dict(args)
	form_dict.pop("_", None)
	return form_dict


def _validate_csrf_token():
	# frappe/auth.py:67-83 at 1448a47.
	# Guest sessions have no csrf_token, so this returns before comparing.
	request = frappe.local.request
	if request and request.method in ("POST", "PUT", "DELETE"):
		if not frappe.local.session:
			return
		if (not frappe.local.session.data.csrf_token
			or frappe.local.session.data.get("device") == "mobile"
			or frappe.conf.get("ignore_csrf", None)):
			return
		csrf_token = frappe.get_request_header("X-Frappe-CSRF-Token")
		if not csrf_token and "csrf_token" in frappe.local.form_dict:
			csrf_token = frappe.local.form_dict.csrf_token
			del frappe.local.form_dict["csrf_token"]
		if frappe.local.session.data.csrf_token != csrf_token:
			frappe.local.flags.disable_traceback = True
			frappe.throw("Invalid Request", frappe.CSRFTokenError)


def _is_whitelisted(method):
	# frappe/handler.py:78-93 at 1448a47.
	if frappe.session["user"] == "Guest":
		if method not in frappe.guest_methods:
			frappe.throw("Not permitted", frappe.PermissionError)
		if method not in frappe.xss_safe_methods:
			for key, value in frappe.form_dict.items():
				if isinstance(value, str):
					frappe.form_dict[key] = frappe.utils.sanitize_html(value)
	else:
		if method not in frappe.whitelisted:
			frappe.throw("Not permitted", frappe.PermissionError)


def _is_valid_http_method(method):
	# frappe/handler.py:72-76 at 1448a47.
	if frappe.local.request.method not in frappe.allowed_http_methods_for_whitelisted_func[method]:
		frappe.throw("Not permitted", frappe.PermissionError)


def dispatch_recording_callback(post_params, signature=None, query=None):
	"""POST the recording callback the way Frappe v13 publishes a guest method.

	app.py application routes /api/ to api.handle, which sets ``cmd`` and calls
	handler.handle (api.py:56-58, app.py:66-67). handler.execute_cmd then checks
	the guest whitelist and calls the method with form_dict
	(handler.py:67-70). A successful POST commits outstanding writes
	(app.py:263-266). An exception rolls uncommitted writes back
	(app.py:94-95).
	"""
	headers = {}
	if signature is not None:
		headers["X-Twilio-Signature"] = signature
	builder = EnvironBuilder(
		base_url="https://erp.example.com",
		path=CALLBACK_PATH,
		method="POST",
		data=post_params,
		query_string=query,
		headers=headers,
	)
	request = Request(builder.get_environ())
	frappe.local.request = request
	frappe.request = request
	frappe.local.session = _guest_session()
	frappe.session = frappe.local.session
	frappe.local.form_dict = _make_form_dict(request)
	frappe.form_dict = frappe.local.form_dict
	# api.handle sets cmd from the path before handler.handle.
	frappe.local.form_dict.cmd = METHOD_NAME

	raised = None
	try:
		_validate_csrf_token()
		_is_whitelisted(update_recording_info)
		_is_valid_http_method(update_recording_info)
		result = frappe.call(update_recording_info, **frappe.form_dict)
	except Exception as exc:
		raised = exc
		result = None
		if frappe.db is not None:
			frappe.db.rollback()
	else:
		if frappe.db is not None and frappe.db.transaction_writes:
			frappe.db.commit()
	return result, raised


def _assert_unchanged(world, *sids):
	assert world.db.recording_url_writes == []
	for sid in sids:
		stored = world.rows[sid].stored
		assert stored["recording_url"] == ORIGINAL_URL
		assert stored["status"] == ORIGINAL_STATUS
		assert stored["duration"] == ORIGINAL_DURATION
		assert _played_recording_url(stored["recording_url"]) == ORIGINAL_URL


def _post(world, call_sid, recording_url, signature=None, sign=False, extra=None):
	params = {
		"CallSid": call_sid,
		"RecordingUrl": recording_url,
		"RecordingSid": RECORDING_SID,
		"RecordingStatus": "completed",
		"AccountSid": ACCOUNT_SID,
	}
	if extra:
		params.update(extra)
	if sign:
		signature = _signature(params)
	return dispatch_recording_callback(params, signature=signature)


def test_guest_method_is_registered_for_the_callback_path():
	assert update_recording_info in frappe.guest_methods
	assert update_recording_info not in frappe.xss_safe_methods


def test_unsigned_guest_callback_does_not_replace_recording():
	world = World()
	_post(world, CALL_SID, ATTACKER_URL, signature=None)
	_assert_unchanged(world, CALL_SID)
	assert _played_recording_url(world.rows[CALL_SID].stored["recording_url"]) != ATTACKER_URL


def test_invalid_signature_does_not_replace_recording():
	world = World()
	_post(world, CALL_SID, ATTACKER_URL, signature="not-a-valid-signature")
	_assert_unchanged(world, CALL_SID)


def test_signature_for_another_body_does_not_authorize_this_call():
	world = World(call_sids=[CALL_SID, OTHER_CALL_SID])
	signed = {
		"CallSid": CALL_SID,
		"RecordingUrl": SIGNED_TWILIO_URL,
		"RecordingSid": RECORDING_SID,
		"RecordingStatus": "completed",
		"AccountSid": ACCOUNT_SID,
	}
	# The header authenticates CALL_SID and the Twilio URL. The body that is
	# applied is a different call and the attacker's file.
	dispatch_recording_callback(
		{
			"CallSid": OTHER_CALL_SID,
			"RecordingUrl": ATTACKER_URL,
			"RecordingSid": RECORDING_SID,
			"RecordingStatus": "completed",
			"AccountSid": ACCOUNT_SID,
		},
		signature=_signature(signed),
	)
	_assert_unchanged(world, CALL_SID, OTHER_CALL_SID)


def test_signed_non_twilio_host_is_rejected():
	world = World()
	_post(world, CALL_SID, ATTACKER_URL, sign=True)
	_assert_unchanged(world, CALL_SID)


def test_signed_lookalike_host_is_rejected():
	world = World()
	lookalike = "https://api.twilio.com.attacker.example/2010-04-01/Accounts/{0}/Recordings/{1}".format(
		ACCOUNT_SID, RECORDING_SID
	)
	_post(world, CALL_SID, lookalike, sign=True)
	_assert_unchanged(world, CALL_SID)


def test_signed_recording_for_another_twilio_account_is_rejected():
	world = World()
	other_account_url = _recording_url(OTHER_ACCOUNT_SID, RECORDING_SID)
	_post(world, CALL_SID, other_account_url, sign=True)
	_assert_unchanged(world, CALL_SID)


def test_signed_http_twilio_url_is_rejected():
	world = World()
	insecure = "http://api.twilio.com/2010-04-01/Accounts/{0}/Recordings/{1}".format(
		ACCOUNT_SID, RECORDING_SID
	)
	_post(world, CALL_SID, insecure, sign=True)
	_assert_unchanged(world, CALL_SID)


def test_signed_twilio_recording_url_is_stored_for_that_call_only():
	world = World(call_sids=[CALL_SID, OTHER_CALL_SID])
	_post(world, CALL_SID, SIGNED_TWILIO_URL, sign=True)
	stored = world.rows[CALL_SID].stored
	assert stored["recording_url"] == SIGNED_TWILIO_URL
	assert _played_recording_url(stored["recording_url"]) == SIGNED_TWILIO_URL
	assert world.db.recording_url_writes == [(CALL_SID, SIGNED_TWILIO_URL)]
	other = world.rows[OTHER_CALL_SID].stored
	assert other["recording_url"] == ORIGINAL_URL
	assert other["status"] == ORIGINAL_STATUS
	fetch_urls = [item["url"] for item in world.http.seen]
	assert any(CALL_SID in url and url.startswith("https://api.twilio.com/") for url in fetch_urls)
	assert all(ATTACKER_URL not in (item["url"] or "") for item in world.http.seen)
	assert all((item["data"] or {}).get("RecordingUrl") is None for item in world.http.seen)


def test_unknown_twilio_call_does_not_store_recording_url():
	world = World(twilio_calls={})
	_post(world, CALL_SID, ATTACKER_URL, sign=True)
	_assert_unchanged(world, CALL_SID)


def test_disabled_twilio_does_not_store_unsigned_recording_url():
	world = World(enabled=0)
	_post(world, CALL_SID, ATTACKER_URL, signature=None)
	_assert_unchanged(world, CALL_SID)


def test_missing_call_log_is_not_created():
	world = World(call_sids=[])
	_post(world, CALL_SID, ATTACKER_URL, sign=True)
	assert CALL_SID not in world.rows
	assert world.db.recording_url_writes == []


def test_query_string_recording_url_does_not_override_the_signed_body():
	world = World()
	params = {
		"CallSid": CALL_SID,
		"RecordingUrl": SIGNED_TWILIO_URL,
		"RecordingSid": RECORDING_SID,
		"RecordingStatus": "completed",
		"AccountSid": ACCOUNT_SID,
	}
	dispatch_recording_callback(
		params,
		signature=_signature(params),
		query={"RecordingUrl": ATTACKER_URL},
	)
	assert world.rows[CALL_SID].stored["recording_url"] == SIGNED_TWILIO_URL
	assert world.db.recording_url_writes == [(CALL_SID, SIGNED_TWILIO_URL)]
