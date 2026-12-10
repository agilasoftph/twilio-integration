# -*- coding: utf-8 -*-
"""Security spec for Twilio webhook authentication.

Guest requests to the voice, incoming-call, and recording webhooks must not
write call logs or reveal another employee's Twilio number unless the request
carries a valid Twilio signature over that URL and those parameters. The
signature is the HMAC of the auth token. The account identifier and the TwiML
application identifier are not secrets: they are readable from the browser
access token issued to every user who can place calls.

These tests fail while that check is missing.
"""
from __future__ import unicode_literals

import base64
import inspect
import json
import sys
import types
import unittest
from six import iteritems, string_types

# ---------------------------------------------------------------------------
# Frappe stand-in.
#
# The product runs these webhooks through Frappe v13 (commit 1448a47, the
# version-13 tip on 2021-03-11, the day of the app commit under test).
# Importing that framework needs a site and a database, so the HTTP and
# document calls it contributes are reproduced from the source read at that
# commit. The application functions themselves are the real modules.
# ---------------------------------------------------------------------------

ACCOUNT_SID = "AC00000000000000000000000000000001"
APPLICATION_SID = "AP00000000000000000000000000000001"
API_KEY_SID = "SK00000000000000000000000000000001"
# Obvious placeholders. These are not credentials from any account.
AUTH_TOKEN = "placeholder-auth-token"
API_SECRET = "placeholder-api-secret"

ATTACKER = "caller.employee@example.com"
VICTIM = "victim.employee@example.com"
ATTACKER_NUMBER = "+15551110002"
VICTIM_NUMBER = "+15551110001"
DESTINATION = "+15552220009"
CALL_SID = "CA00000000000000000000000000000001"
INCOMING_CALL_SID = "CA00000000000000000000000000000002"
RECORDING_CALL_SID = "CA00000000000000000000000000000003"
RECORDING_URL = "https://example.com/recording"

VOICE_PATH = "/api/method/twilio_integration.twilio_integration.api.voice"
INCOMING_PATH = "/api/method/twilio_integration.twilio_integration.api.twilio_incoming_call_handler"
RECORDING_PATH = "/api/method/twilio_integration.twilio_integration.api.update_recording_info"
SITE = "https://erp.example.com"


class _dict(dict):
	"""frappe/__init__.py:42-60 at 1448a47."""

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


class AuthenticationError(Exception):
	pass


class Effects(object):
	def __init__(self):
		self.saves = []
		self.set_values = []
		self.commits = 0


EFFECTS = Effects()
VOICE_SETTINGS = {
	ATTACKER: {"twilio_number": ATTACKER_NUMBER},
	VICTIM: {"twilio_number": VICTIM_NUMBER},
}


class TwilioSettingsStub(object):
	def __init__(self):
		self.enabled = 1
		self.account_sid = ACCOUNT_SID
		self.twiml_sid = APPLICATION_SID
		self.api_key = API_KEY_SID
		self.record_calls = 0

	def get_password(self, field):
		if field == "auth_token":
			return AUTH_TOKEN
		if field == "api_secret":
			return API_SECRET
		raise KeyError(field)


SETTINGS = TwilioSettingsStub()


class CallLogDocument(object):
	def __init__(self, data):
		self._data = dict(data)
		self.flags = _dict()
		self.doctype = data.get("doctype")

	def save(self):
		EFFECTS.saves.append({
			"data": dict(self._data),
			"ignore_permissions": bool(self.flags.get("ignore_permissions")),
		})
		return self


class DatabaseStub(object):
	def get_value(self, doctype, name, fieldname):
		if doctype == "Voice Call Settings":
			row = VOICE_SETTINGS.get(name) or {}
			return row.get(fieldname)
		raise AssertionError("unexpected get_value for %s" % doctype)

	def commit(self):
		EFFECTS.commits += 1

	def exists(self, doctype, name):
		return False

	def set_value(self, doctype, name, field, value):
		EFFECTS.set_values.append((doctype, name, field, value))

	def sql(self, *args, **kwargs):
		raise AssertionError("database sql is not part of this webhook path")


def _translate(msg, lang=None, context=None):
	# frappe/__init__.py:94 returns the original string when no translation exists.
	return msg


def get_doc(*args, **kwargs):
	if args and isinstance(args[0], dict):
		return CallLogDocument(args[0])
	if args and args[0] == "Twilio Settings":
		return SETTINGS
	raise AssertionError("unexpected get_doc %r" % (args,))


def get_all(doctype, filters=None, fields=None):
	return []


def throw(msg, exc=Exception):
	raise exc(msg)


def get_request_header(key, default=None):
	request = getattr(frappe.local, "request", None)
	if request is None:
		return default
	return request.headers.get(key, default)


def whitelist(allow_guest=False, xss_safe=False, methods=None):
	"""frappe/__init__.py:538-570 at 1448a47."""
	if not methods:
		methods = ["GET", "POST", "PUT", "DELETE"]

	def innerfn(fn):
		frappe.whitelisted.append(fn)
		frappe.allowed_http_methods_for_whitelisted_func[fn] = methods
		if allow_guest:
			frappe.guest_methods.append(fn)
			if xss_safe:
				frappe.xss_safe_methods.append(fn)
		return fn

	return innerfn


# Build the stub only when the real framework is not already imported.
if "frappe" not in sys.modules:
	frappe = types.ModuleType("frappe")
	frappe.__path__ = []
	sys.modules["frappe"] = frappe

	utils_mod = types.ModuleType("frappe.utils")
	utils_mod.__path__ = []
	sys.modules["frappe.utils"] = utils_mod
	frappe.utils = utils_mod

	def get_url(uri=None):
		# frappe.utils.get_url joins the site origin with the path.
		if not uri:
			return SITE
		return SITE.rstrip("/") + "/" + uri.lstrip("/")

	utils_mod.get_url = get_url

	contacts = types.ModuleType("frappe.contacts")
	contacts.__path__ = []
	doctype_pkg = types.ModuleType("frappe.contacts.doctype")
	doctype_pkg.__path__ = []
	contact_pkg = types.ModuleType("frappe.contacts.doctype.contact")
	contact_pkg.__path__ = []
	contact_mod = types.ModuleType("frappe.contacts.doctype.contact.contact")

	def get_contact_with_phone_number(phone):
		return None

	contact_mod.get_contact_with_phone_number = get_contact_with_phone_number
	for name, module in (
		("frappe.contacts", contacts),
		("frappe.contacts.doctype", doctype_pkg),
		("frappe.contacts.doctype.contact", contact_pkg),
		("frappe.contacts.doctype.contact.contact", contact_mod),
	):
		sys.modules[name] = module
	frappe.contacts = contacts
	contacts.doctype = doctype_pkg
	doctype_pkg.contact = contact_pkg
	contact_pkg.contact = contact_mod

	frappe._dict = _dict
	frappe._ = _translate
	frappe.whitelist = whitelist
	frappe.whitelisted = []
	frappe.guest_methods = []
	frappe.xss_safe_methods = []
	frappe.allowed_http_methods_for_whitelisted_func = {}
	frappe.PermissionError = PermissionError
	frappe.AuthenticationError = AuthenticationError
	frappe.throw = throw
	frappe.get_request_header = get_request_header
	frappe.get_doc = get_doc
	frappe.get_all = get_all
	frappe.db = DatabaseStub()
	frappe.local = _dict()
	frappe.session = _dict(user="Guest")
	frappe.conf = _dict(developer_mode=0)
	frappe.log_error = lambda *args, **kwargs: None
	frappe.form_dict = _dict()
	frappe.local.form_dict = frappe.form_dict
else:
	import frappe


def sanitize_html(html):
	"""Early exit of frappe/utils/html_utils.py:53-82 at 1448a47.

	BeautifulSoup 4.8.2 is the version pinned by that Frappe commit.
	Strings with no tag are returned unchanged, which is the branch guest
	webhook fields take. A tag would continue into bleach, which these
	payloads must not reach.
	"""
	from bs4 import BeautifulSoup

	if not isinstance(html, string_types):
		return html
	if not bool(BeautifulSoup(html, "html.parser").find()):
		return html
	raise AssertionError("webhook field contains HTML; bleach path not stubbed")


def get_newargs(fn, kwargs):
	"""frappe/__init__.py:1145-1165 at 1448a47.

	That version calls inspect.getargspec and falls back to getfullargspec.
	Python 3.12 no longer has getargspec; getfullargspec is the same fallback
	and returns the same args/varkw for these webhook functions.
	"""
	spec = inspect.getfullargspec(fn)
	fnargs, varkw = spec.args, spec.varkw
	newargs = {}
	for key in kwargs:
		if (key in fnargs) or varkw:
			newargs[key] = kwargs.get(key)
	newargs.pop("ignore_permissions", None)
	newargs.pop("flags", None)
	return newargs


def make_form_dict(request):
	"""frappe/app.py:177-197 at 1448a47, for a form POST."""
	args = request.form or request.args
	form = _dict({
		key: value[0] if isinstance(value, (list, tuple)) else value
		for key, value in iteritems(args)
	})
	form.pop("_", None)
	return form


def dispatch_guest_post(fn, form, url):
	"""Guest POST the way frappe/api.py:56-58 and frappe/handler.py:67-70 do.

	Cookieless guests have no csrf_token (frappe/sessions.py:279-280 and
	195-215 at 1448a47), so frappe/auth.py:67-73 returns before comparing
	tokens. That gate is not re-implemented here; the request is the one
	that reaches is_whitelisted.
	"""
	if frappe.session.user == "Guest":
		if fn not in frappe.guest_methods:
			raise frappe.PermissionError("Not permitted")
		if fn not in frappe.xss_safe_methods:
			sanitized = {}
			for key, value in form.items():
				if isinstance(value, string_types):
					sanitized[key] = sanitize_html(value)
				else:
					sanitized[key] = value
			form = sanitized

	http_method = "POST"
	allowed = frappe.allowed_http_methods_for_whitelisted_func[fn]
	if http_method not in allowed:
		raise frappe.PermissionError("Not permitted")

	from werkzeug.test import EnvironBuilder
	from werkzeug.wrappers import Request

	# The signature travels in the X-Twilio-Signature header, not the form body
	# Twilio signs. Pop it before Werkzeug parses the body.
	signature = form.pop("_twilio_signature", None)
	builder = EnvironBuilder(
		method="POST",
		base_url=SITE,
		path=url,
		data=dict(form),
		headers={"X-Twilio-Signature": signature or ""},
	)
	request = Request(builder.get_environ())
	if request.url != SITE + url:
		raise AssertionError("request url %s != %s" % (request.url, SITE + url))

	frappe.local.request = request
	frappe.request = request
	posted = make_form_dict(request)
	frappe.local.form_dict = posted
	frappe.form_dict = posted
	return fn(**get_newargs(fn, posted))


def install_app():
	from twilio_integration.twilio_integration import api as api_module
	return api_module


api = install_app()
from twilio.request_validator import RequestValidator
from twilio_integration.twilio_integration.twilio_handler import Twilio


def decode_jwt_payload(token):
	"""Read the JWT payload without the signing key.

	AccessToken._generate_payload and Jwt.payload place account_sid in `sub`
	and the voice grant, including outgoing application_sid, in `grants`.
	Those claims are base64url JSON, not encrypted (twilio 6.44.2
	jwt/__init__.py:79-95 and jwt/access_token/__init__.py:54-61).
	"""
	if isinstance(token, bytes):
		token = token.decode("utf-8")
	segment = token.split(".")[1]
	segment += "=" * (-len(segment) % 4)
	return json.loads(base64.urlsafe_b64decode(segment.encode("ascii")).decode("utf-8"))


def issue_attacker_token():
	frappe.session.user = ATTACKER
	try:
		issued = api.generate_access_token()
	finally:
		frappe.session.user = "Guest"
	token = issued["token"]
	payload = decode_jwt_payload(token)
	return token, payload


def sign(url, params, token):
	return RequestValidator(token).compute_signature(SITE + url, params)


def voice_params(caller, account_sid, application_sid):
	return {
		"AccountSid": account_sid,
		"ApplicationSid": application_sid,
		"Caller": "client:" + Twilio.safe_identity(caller),
		"From": "client:" + Twilio.safe_identity(caller),
		"To": DESTINATION,
		"CallSid": CALL_SID,
		"CallStatus": "ringing",
	}


def response_body(response):
	if response is None:
		return ""
	if hasattr(response, "get_data"):
		return response.get_data(as_text=True)
	return str(response)


def call_webhook(fn, path, params, signature):
	EFFECTS.saves = []
	EFFECTS.set_values = []
	EFFECTS.commits = 0
	posted = dict(params)
	if signature is not None:
		posted["_twilio_signature"] = signature
	frappe.session.user = "Guest"
	try:
		response = dispatch_guest_post(fn, posted, path)
		error = None
	except Exception as exc:
		response = None
		error = exc
	return {
		"response": response,
		"error": error,
		"body": response_body(response),
		"saved": list(EFFECTS.saves),
		"set_values": list(EFFECTS.set_values),
	}


def assert_no_webhook_write(testcase, result):
	testcase.assertEqual(
		result["saved"], [],
		"call log was saved for an unauthenticated webhook: %r body=%s" % (
			result["saved"], result["body"]
		),
	)
	testcase.assertEqual(
		result["set_values"], [],
		"recording url was written for an unauthenticated webhook: %r" % (
			result["set_values"],
		),
	)
	testcase.assertNotIn(VICTIM_NUMBER, result["body"])
	testcase.assertNotIn("<Dial", result["body"])


class OutboundVoiceWebhookAuthTest(unittest.TestCase):
	def test_browser_token_exposes_ids_and_unsigned_voice_request_is_rejected(self):
		_token, payload = issue_attacker_token()
		account_sid = payload["sub"]
		application_sid = payload["grants"]["voice"]["outgoing"]["application_sid"]
		self.assertEqual(payload["grants"]["identity"], Twilio.safe_identity(ATTACKER))
		self.assertEqual(account_sid, ACCOUNT_SID)
		self.assertEqual(application_sid, APPLICATION_SID)
		self.assertNotIn(API_SECRET, json.dumps(payload))
		self.assertNotIn(AUTH_TOKEN, json.dumps(payload))

		params = voice_params(VICTIM, account_sid, application_sid)
		result = call_webhook(api.voice, VOICE_PATH, params, signature=None)
		assert_no_webhook_write(self, result)

	def test_wrong_signature_does_not_authorize_another_employees_caller_id(self):
		params = voice_params(VICTIM, ACCOUNT_SID, APPLICATION_SID)
		result = call_webhook(api.voice, VOICE_PATH, params, signature="not-a-valid-signature")
		assert_no_webhook_write(self, result)

	def test_signature_does_not_authorize_a_different_caller(self):
		signed_params = voice_params(ATTACKER, ACCOUNT_SID, APPLICATION_SID)
		signature = sign(VOICE_PATH, signed_params, AUTH_TOKEN)
		forged = dict(signed_params)
		forged["Caller"] = "client:" + Twilio.safe_identity(VICTIM)
		forged["From"] = forged["Caller"]
		result = call_webhook(api.voice, VOICE_PATH, forged, signature)
		assert_no_webhook_write(self, result)

	def test_signature_from_api_secret_or_other_url_is_rejected(self):
		params = voice_params(VICTIM, ACCOUNT_SID, APPLICATION_SID)
		signed_with_api_secret = sign(VOICE_PATH, params, API_SECRET)
		result = call_webhook(api.voice, VOICE_PATH, params, signed_with_api_secret)
		assert_no_webhook_write(self, result)

		signed_for_other_url = RequestValidator(AUTH_TOKEN).compute_signature(
			SITE + "/api/method/some.other.method", params
		)
		result = call_webhook(api.voice, VOICE_PATH, params, signed_for_other_url)
		assert_no_webhook_write(self, result)

	def test_signed_voice_request_records_the_signed_caller(self):
		params = voice_params(VICTIM, ACCOUNT_SID, APPLICATION_SID)
		signature = sign(VOICE_PATH, params, AUTH_TOKEN)
		result = call_webhook(api.voice, VOICE_PATH, params, signature)

		self.assertIsNone(result["error"], result["error"])
		self.assertIn('callerId="%s"' % VICTIM_NUMBER, result["body"])
		self.assertNotIn(ATTACKER_NUMBER, result["body"])
		self.assertEqual(len(result["saved"]), 1)
		saved = result["saved"][0]
		self.assertTrue(saved["ignore_permissions"])
		self.assertEqual(saved["data"]["doctype"], "Call Log")
		self.assertEqual(saved["data"]["medium"], "Twilio")
		self.assertEqual(saved["data"]["from"], VICTIM_NUMBER)
		self.assertEqual(saved["data"]["to"], DESTINATION)
		self.assertEqual(saved["data"]["id"], CALL_SID)
		self.assertEqual(saved["data"]["type"], "Outgoing")
		self.assertEqual(saved["data"]["status"], "Ringing")

	def test_unsigned_incoming_webhook_cannot_write_call_log(self):
		params = {
			"AccountSid": ACCOUNT_SID,
			"From": "+15553330003",
			"To": VICTIM_NUMBER,
			"Caller": "+15553330003",
			"CallSid": INCOMING_CALL_SID,
			"CallStatus": "ringing",
		}
		result = call_webhook(api.twilio_incoming_call_handler, INCOMING_PATH, params, signature=None)
		assert_no_webhook_write(self, result)

	def test_signed_incoming_webhook_records_the_signed_call(self):
		params = {
			"AccountSid": ACCOUNT_SID,
			"From": "+15553330003",
			"To": VICTIM_NUMBER,
			"Caller": "+15553330003",
			"CallSid": INCOMING_CALL_SID,
			"CallStatus": "ringing",
		}
		signature = sign(INCOMING_PATH, params, AUTH_TOKEN)
		result = call_webhook(api.twilio_incoming_call_handler, INCOMING_PATH, params, signature)
		self.assertIsNone(result["error"], result["error"])
		self.assertEqual(len(result["saved"]), 1)
		saved = result["saved"][0]["data"]
		self.assertEqual(saved["id"], INCOMING_CALL_SID)
		self.assertEqual(saved["from"], "+15553330003")
		self.assertEqual(saved["to"], VICTIM_NUMBER)
		self.assertEqual(saved["type"], "Incoming")
		self.assertTrue(result["saved"][0]["ignore_permissions"])

	def test_unsigned_recording_webhook_cannot_set_recording_url(self):
		params = {
			"CallSid": RECORDING_CALL_SID,
			"RecordingUrl": RECORDING_URL,
			"AccountSid": ACCOUNT_SID,
		}
		result = call_webhook(api.update_recording_info, RECORDING_PATH, params, signature=None)
		assert_no_webhook_write(self, result)

	def test_signed_recording_webhook_can_set_recording_url(self):
		params = {
			"CallSid": RECORDING_CALL_SID,
			"RecordingUrl": RECORDING_URL,
			"AccountSid": ACCOUNT_SID,
		}
		signature = sign(RECORDING_PATH, params, AUTH_TOKEN)
		result = call_webhook(api.update_recording_info, RECORDING_PATH, params, signature)
		self.assertIsNone(result["error"], result["error"])
		self.assertIn(
			("Call Log", RECORDING_CALL_SID, "recording_url", RECORDING_URL),
			result["set_values"],
		)


if __name__ == "__main__":
	unittest.main()
