# These tests exercise the whitelisted phone-number listing the product
# exposes at /api/method/twilio_integration.twilio_integration.api.get_twilio_phone_numbers.
#
# They fail while any signed-in user can receive incoming numbers that were
# not assigned to them, or can cause the company Twilio account to be listed.
# They pass once that listing is limited to a role that manages voice settings,
# or once an ordinary user receives only a number assigned to that same user
# and the account list is not requested for anyone else.
#
# generate_access_token, create_call_log, update_call_log, and get_contact_details
# are not this listing. They are left untested. Nothing else calls
# incoming_phone_numbers.list.
#
# Run from the repository root:
#   python3 -m unittest tests.test_phone_number_listing_authorization

import importlib
import json
import sys
import types
import unittest
from urllib.parse import unquote

from requests.sessions import Session

METHOD = "twilio_integration.twilio_integration.api.get_twilio_phone_numbers"
ENDPOINT = "/api/method/" + METHOD

# Obvious placeholders. These are not live credentials.
ACCOUNT_SID = "ACplaceholder"
AUTH_TOKEN_PLACEHOLDER = "placeholder-auth-token"
API_SECRET_PLACEHOLDER = "placeholder-api-secret"

# +1 555 0100 is an unassigned voice line. +1 555 0101 is assigned to another user.
UNASSIGNED_NUMBER = "+15555550100"
OTHER_USER_NUMBER = "+15555550101"
ACCOUNT_NUMBERS = (UNASSIGNED_NUMBER, OTHER_USER_NUMBER)

PORTAL_USER = "portal@example.com"
CLERK_USER = "clerk@example.com"
MANAGER_USER = "manager@example.com"
AGENT_USER = "agent@example.com"

# Has Role rows, excluding the standard All and Guest roles that Frappe adds.
ROLE_ROWS = {
	PORTAL_USER: ["Customer"],
	CLERK_USER: ["Sales User"],
	MANAGER_USER: ["System Manager"],
	AGENT_USER: ["Sales User"],
}
USER_TYPES = {
	PORTAL_USER: "Website User",
	CLERK_USER: "System User",
	MANAGER_USER: "System User",
	AGENT_USER: "System User",
}
# Voice Call Settings.name is the user. The portal user has no row.
VOICE_NUMBERS = {
	AGENT_USER: OTHER_USER_NUMBER,
	CLERK_USER: OTHER_USER_NUMBER,
}
SESSIONS = {
	"sid-portal": {"user": PORTAL_USER},
	"sid-clerk": {"user": CLERK_USER},
	"sid-manager": {"user": MANAGER_USER},
}


class _dict(dict):
	def __getattr__(self, key):
		ret = self.get(key)
		if not ret and key.startswith("__"):
			raise AttributeError(key)
		return ret

	def __setattr__(self, key, value):
		self[key] = value

	def update(self, other):
		super().update(other)
		return self


class ValidationError(Exception):
	http_status_code = 417


class PermissionError(Exception):
	http_status_code = 403


class CSRFTokenError(Exception):
	http_status_code = 400


class AuthenticationError(Exception):
	http_status_code = 401


class DoesNotExistError(ValidationError):
	http_status_code = 404


# Same lists the v13 whitelist decorator fills. The decorator below is the
# function from frappe/__init__.py at frappe v13.0.0 (3932d1a9).
whitelisted = []
guest_methods = []
xss_safe_methods = []
allowed_http_methods_for_whitelisted_func = {}


def _(msg, lang=None, context=None):
	return msg


def whitelist(allow_guest=False, xss_safe=False, methods=None):
	if not methods:
		methods = ["GET", "POST", "PUT", "DELETE"]

	def innerfn(fn):
		global whitelisted, guest_methods, xss_safe_methods, allowed_http_methods_for_whitelisted_func
		whitelisted.append(fn)
		allowed_http_methods_for_whitelisted_func[fn] = methods
		if allow_guest:
			guest_methods.append(fn)
			if xss_safe:
				xss_safe_methods.append(fn)
		return fn

	return innerfn


def throw(msg, exc=ValidationError, title=None, is_minimizable=None, wide=None, as_list=False):
	raise exc(msg)


def get_roles(username=None):
	"""frappe.permissions.get_roles at frappe v13.0.0, against the fixture rows."""
	user = username or frappe.session.user
	if not user or user == "Guest":
		return ["Guest"]
	if user == "Administrator":
		return ["Administrator", "System Manager", "All", "Guest"]
	return list(ROLE_ROWS.get(user, [])) + ["All", "Guest"]


def only_for(roles, message=False):
	"""frappe.only_for at frappe v13.0.0. in_test is false on a normal request."""
	if frappe.flags.in_test:
		return
	if not isinstance(roles, (tuple, list)):
		roles = (roles,)
	if not set(roles).intersection(get_roles()):
		raise PermissionError


def has_permission(doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False):
	"""Twilio Settings grants read/write only to System Manager (twilio_settings.json)."""
	user = user or frappe.session.user
	roles = set(get_roles(user))
	if user == "Administrator":
		allowed = True
	elif doctype == "Twilio Settings":
		allowed = "System Manager" in roles
	else:
		allowed = False
	if throw and not allowed:
		raise PermissionError("No permission for {0}".format(doctype))
	return allowed


class TwilioSettingsDoc(object):
	"""Document.load_from_db for a Single doctype does not check permissions."""

	def __init__(self):
		self.doctype = "Twilio Settings"
		self.name = "Twilio Settings"
		self.account_sid = ACCOUNT_SID
		self.enabled = 1
		self.api_key = "SKplaceholder"
		self.twiml_sid = "APplaceholder"
		self.flags = _dict()

	def get_password(self, fieldname="password", raise_exception=True):
		# BaseDocument.get_password decrypts __Auth with no permission check.
		values = {
			"auth_token": AUTH_TOKEN_PLACEHOLDER,
			"api_secret": API_SECRET_PLACEHOLDER,
		}
		if fieldname not in values:
			if raise_exception:
				raise AuthenticationError("Password not found")
			return None
		return values[fieldname]


SETTINGS = TwilioSettingsDoc()


def get_doc(*args, **kwargs):
	doctype = args[0] if args else kwargs.get("doctype")
	name = args[1] if len(args) > 1 else kwargs.get("name")
	if doctype == "Twilio Settings":
		return SETTINGS
	if doctype == "User":
		if name not in USER_TYPES:
			raise DoesNotExistError(name)
		doc = _dict(name=name, user_type=USER_TYPES[name])
		doc.get_restricted_ip_list = lambda: []
		return doc
	if doctype == "Voice Call Settings":
		if name not in VOICE_NUMBERS:
			raise DoesNotExistError("{0} {1} not found".format(doctype, name))
		return _dict(name=name, twilio_number=VOICE_NUMBERS[name])
	raise DoesNotExistError(doctype)


class _DB(object):
	def get_value(self, doctype, filters=None, fieldname="name", **kwargs):
		name = filters
		if isinstance(filters, dict):
			name = filters.get("name")
		if doctype == "Voice Call Settings" and fieldname == "twilio_number":
			return VOICE_NUMBERS.get(name)
		if doctype == "User" and fieldname == "user_type":
			return USER_TYPES.get(name)
		return None

	def get_single_value(self, doctype, field):
		if doctype == "Twilio Settings" and field == "enabled":
			return SETTINGS.enabled
		return None

	def sql(self, *args, **kwargs):
		return []

	def get_all(self, *args, **kwargs):
		return []


def get_hooks(hook=None, default=None, app_name=None):
	# override_whitelisted_methods is commented out in hooks.py.
	if hook == "override_whitelisted_methods":
		return {}
	return default if default is not None else {}


def run_server_script_api(method):
	# No Server Script fixtures ship with this app, so the _api map is empty.
	return None


def get_attr(method_string):
	modulename = ".".join(method_string.split(".")[:-1])
	methodname = method_string.split(".")[-1]
	return getattr(importlib.import_module(modulename), methodname)


def call(fn, *args, **kwargs):
	import inspect
	spec = inspect.getfullargspec(fn)
	newargs = {}
	for key in kwargs:
		if key in spec.args or spec.varkw:
			newargs[key] = kwargs.get(key)
	newargs.pop("ignore_permissions", None)
	newargs.pop("flags", None)
	return fn(*args, **newargs)


def is_whitelisted(method):
	# frappe.handler.is_whitelisted at frappe v13.0.0.
	if frappe.session["user"] == "Guest":
		if method not in frappe.guest_methods:
			frappe.throw(_("Not permitted"), frappe.PermissionError)
		if method not in frappe.xss_safe_methods:
			for key, value in frappe.form_dict.items():
				if isinstance(value, str):
					frappe.form_dict[key] = frappe.utils.sanitize_html(value)
	else:
		if method not in frappe.whitelisted:
			frappe.throw(_("Not permitted"), frappe.PermissionError)


def is_valid_http_method(method):
	http_method = frappe.local.request.method
	if http_method not in frappe.allowed_http_methods_for_whitelisted_func[method]:
		frappe.throw(_("Not permitted"), frappe.PermissionError)


def validate_auth():
	# frappe.api.validate_auth: no Authorization header means the cookie session stands.
	header = None
	if getattr(frappe.local, "request", None) is not None:
		header = frappe.local.request.headers.get("Authorization")
	if header is None:
		return
	raise AssertionError("this test does not send an Authorization header")


def validate_csrf_token():
	# frappe.auth.HTTPRequest.validate_csrf_token. A session with no csrf token
	# (login that has not been through boot) is allowed through.
	if frappe.local.request.method in ("POST", "PUT", "DELETE"):
		if not frappe.local.session:
			return
		if (
			not frappe.local.session.data.csrf_token
			or frappe.local.session.data.device == "mobile"
			or frappe.conf.get("ignore_csrf", None)
		):
			return
		csrf_token = frappe.local.request.headers.get("X-Frappe-CSRF-Token")
		if not csrf_token and "csrf_token" in frappe.local.form_dict:
			csrf_token = frappe.local.form_dict.csrf_token
			del frappe.local.form_dict["csrf_token"]
		if frappe.local.session.data.csrf_token != csrf_token:
			frappe.throw(_("Invalid Request"), frappe.CSRFTokenError)


def validate_ip_address(user):
	doc = get_doc("User", user)
	if not doc.get_restricted_ip_list():
		return


def resume_session(sid):
	"""Session.get_session_data_from_db: the user column for this sid, else Guest."""
	if not sid or sid == "Guest":
		return "Guest"
	row = SESSIONS.get(sid)
	if not row:
		return "Guest"
	validate_ip_address(row["user"])
	return row["user"]


def execute_cmd(cmd):
	for hook in frappe.get_hooks("override_whitelisted_methods", {}).get(cmd, []):
		cmd = hook
		break
	if run_server_script_api(cmd):
		return None
	method = get_attr(cmd)
	is_whitelisted(method)
	is_valid_http_method(method)
	return frappe.call(method, **frappe.form_dict)


def handle_request(method, path, cookies, query):
	"""application() path for /api/method: form dict, session, csrf, then handler."""
	args = _dict(query or {})
	args.pop("_", None)
	frappe.local.form_dict = args
	frappe.form_dict = args
	frappe.local.request = frappe.request
	sid = unquote(cookies.get("sid", "Guest"))
	user = resume_session(sid)
	session = _dict(user=user, sid=sid, data=_dict(user=user, device="desktop", user_type=USER_TYPES.get(user)))
	frappe.session = session
	frappe.local.session = session
	validate_csrf_token()
	if frappe.conf.rate_limit:
		raise AssertionError("rate_limit is not configured on a default site")
	parts = path[1:].split("/", 3)
	call_name = parts[1] if len(parts) > 1 else None
	dotted = parts[2] if len(parts) > 2 else None
	if call_name != "method":
		raise AssertionError(path)
	validate_auth()
	frappe.local.form_dict.cmd = dotted
	data = execute_cmd(dotted)
	if data is not None:
		frappe.response["message"] = data
	return frappe.response.get("message")


def _install_frappe_module():
	module = types.ModuleType("frappe")
	module.__path__ = []
	module._dict = _dict
	module.whitelist = whitelist
	module.whitelisted = whitelisted
	module.guest_methods = guest_methods
	module.xss_safe_methods = xss_safe_methods
	module.allowed_http_methods_for_whitelisted_func = allowed_http_methods_for_whitelisted_func
	module._ = _
	module.throw = throw
	module.get_roles = get_roles
	module.only_for = only_for
	module.has_permission = has_permission
	module.get_doc = get_doc
	module.get_hooks = get_hooks
	module.get_attr = get_attr
	module.call = call
	module.PermissionError = PermissionError
	module.ValidationError = ValidationError
	module.CSRFTokenError = CSRFTokenError
	module.AuthenticationError = AuthenticationError
	module.DoesNotExistError = DoesNotExistError
	module.flags = _dict(in_test=False, in_install=False, in_migrate=False, in_patch=False)
	module.conf = _dict(developer_mode=0, rate_limit=None, ignore_csrf=None)
	module.db = _DB()
	module.local = _dict(flags=module.flags, response=_dict())
	module.response = module.local.response
	module.session = _dict(user="Guest", data=_dict())
	module.form_dict = _dict()
	module.cache = lambda: None

	utils = types.ModuleType("frappe.utils")
	utils.get_url = lambda path=None: "http://test.local"
	utils.sanitize_html = lambda value, *args, **kwargs: value
	module.utils = utils

	contacts = types.ModuleType("frappe.contacts")
	contacts.__path__ = []
	doctype = types.ModuleType("frappe.contacts.doctype")
	doctype.__path__ = []
	contact_pkg = types.ModuleType("frappe.contacts.doctype.contact")
	contact_pkg.__path__ = []
	contact_mod = types.ModuleType("frappe.contacts.doctype.contact.contact")
	contact_mod.get_contact_with_phone_number = lambda phone: None

	pyngrok = types.ModuleType("pyngrok")

	class _Ngrok(object):
		@staticmethod
		def get_tunnels():
			return []

		@staticmethod
		def connect(port):
			raise AssertionError("ngrok is not used when listing phone numbers")

	pyngrok.ngrok = _Ngrok

	sys.modules["frappe"] = module
	sys.modules["frappe.utils"] = utils
	sys.modules["frappe.contacts"] = contacts
	sys.modules["frappe.contacts.doctype"] = doctype
	sys.modules["frappe.contacts.doctype.contact"] = contact_pkg
	sys.modules["frappe.contacts.doctype.contact.contact"] = contact_mod
	sys.modules["pyngrok"] = pyngrok
	return module


frappe = _install_frappe_module()

# Import the product after the framework module is in place. The package
# __init__ imports api, which registers @frappe.whitelist() on the real function.
sys.path.insert(0, "/workspace")
import twilio_integration.twilio_integration.api  # noqa: E402


def _account_list_requests(prepared):
	hits = []
	for request in prepared:
		url = getattr(request, "url", "") or ""
		if "IncomingPhoneNumbers" in url:
			hits.append(url.split("?", 1)[0])
	return hits


def invoke(sid, http_method, query=None):
	frappe.local.response = _dict()
	frappe.response = frappe.local.response
	request = types.SimpleNamespace(
		method=http_method,
		path=ENDPOINT,
		cookies={} if sid is None else {"sid": sid},
		headers={},
		host="test.local",
	)
	frappe.request = request
	prepared = []
	original = Session.send

	def send(self, prepared_request, **kwargs):
		prepared.append(prepared_request)
		body = {
			"incoming_phone_numbers": [
				{"phone_number": UNASSIGNED_NUMBER, "sid": "PNplaceholder1"},
				{"phone_number": OTHER_USER_NUMBER, "sid": "PNplaceholder2"},
			],
			"page": 0,
			"page_size": 50,
			"uri": "/2010-04-01/Accounts/{0}/IncomingPhoneNumbers.json".format(ACCOUNT_SID),
		}
		response = types.SimpleNamespace(
			status_code=200,
			text=json.dumps(body),
			headers={"Content-Type": "application/json"},
		)
		return response

	Session.send = send
	try:
		try:
			message = handle_request(http_method, ENDPOINT, request.cookies, query or {})
			return "ok", message, _account_list_requests(prepared)
		except Exception as exc:
			return "error", exc, _account_list_requests(prepared)
	finally:
		Session.send = original


def _assert_no_account_listing(testcase, sid, http_method, query):
	status, payload, calls = invoke(sid, http_method, query)
	testcase.assertEqual(
		calls,
		[],
		"the Twilio account incoming-number list was requested for this session",
	)
	user = resume_session(sid)
	allowed = set()
	own = VOICE_NUMBERS.get(user)
	if own:
		allowed.add(own)
	if status == "error":
		testcase.assertIsInstance(payload, (PermissionError, ValidationError))
		return
	if payload is None or payload == "":
		returned = []
	elif isinstance(payload, str):
		returned = [payload]
	else:
		returned = list(payload)
	testcase.assertTrue(
		set(returned).issubset(allowed),
		"{0} received {1}, which includes a number that user was not assigned".format(user, returned),
	)


class TestTwilioPhoneNumberListingAuthorization(unittest.TestCase):
	def test_guest_is_rejected_before_twilio_is_called(self):
		status, payload, calls = invoke(None, "GET")
		self.assertEqual(calls, [])
		self.assertEqual(status, "error")
		self.assertIsInstance(payload, PermissionError)

	def test_website_user_cannot_list_numbers_they_were_not_given(self):
		# The query names a System Manager. The session is the website user.
		# Authorizing the query user and listing the account must not succeed.
		_assert_no_account_listing(
			self,
			"sid-portal",
			"GET",
			{"user": MANAGER_USER},
		)

	def test_desk_user_without_voice_admin_role_cannot_list_other_numbers(self):
		# POST is allowed when the session has no csrf token yet (auth.py).
		_assert_no_account_listing(
			self,
			"sid-clerk",
			"POST",
			{"user": MANAGER_USER},
		)

	def test_system_manager_can_list_every_incoming_number(self):
		status, payload, calls = invoke("sid-manager", "GET")
		self.assertEqual(status, "ok", payload)
		self.assertEqual(set(payload), set(ACCOUNT_NUMBERS))
		for url in calls:
			self.assertIn(
				"/Accounts/{0}/IncomingPhoneNumbers.json".format(ACCOUNT_SID),
				url,
			)
			self.assertNotIn("PhoneNumber=", url)


if __name__ == "__main__":
	unittest.main()
