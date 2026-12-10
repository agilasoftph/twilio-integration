# -*- coding: utf-8 -*-
"""Authorization tests for call-log status updates.

These tests exercise ``update_call_log`` the way Frappe's HTTP dispatcher
does: whitelist check, then argument filtering, then the function. They fail
while a signed-in user without write permission on the target Call Log can
change that log. The log must stay as it was. A write share on a different
Call Log does not authorize this one, and writing the other log instead is
still a failure.

The Frappe and ERPNext objects here implement the permission and save steps
read from frappe v13.0.2 and the Call Log DocType shipped in erpnext v13.0.2
(the releases nearest this app commit; ``requirements.txt`` does not pin
either package). Twilio's ``CallInstance`` is the real class from twilio
6.44.2, which is the version pinned in ``requirements.txt``.

Untested siblings, because they do not take a caller-chosen status through
to a saved Call Log:

* ``create_call_log`` is whitelisted and saves with permissions ignored, but
  the HTTP argument is a string or dict and has no ``to_dict``, so the insert
  never runs.
* ``update_recording_info`` is guest-reachable and calls ``update_call_log``
  without a status, so the stored status comes from the fetched Twilio call,
  not from the request. It then writes ``recording_url`` with
  ``frappe.db.set_value``, which does not check permissions. That is a
  different write.
"""

from __future__ import unicode_literals

import inspect
import os
import sys
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
	sys.path.insert(0, ROOT)

# Call Log permissions and the status Select options from
# erpnext v13.0.2 erpnext/telephony/doctype/call_log/call_log.json.
CALL_LOG_PERMISSIONS = (
	{
		"role": "System Manager",
		"permlevel": 0,
		"read": 1,
		"write": 1,
		"create": 1,
		"delete": 1,
	},
	{
		"role": "Employee",
		"permlevel": 0,
		"read": 1,
	},
)
CALL_LOG_STATUS_OPTIONS = (
	"Ringing\nIn Progress\nCompleted\nFailed\nBusy\nNo Answer\nQueued\nCanceled"
).split("\n")

EMPLOYEE = "employee@example.com"
OTHER_USER = "agent@example.com"
ORIGINAL_STATUS = "Ringing"
TWILIO_STATUS = "in-progress"
ATTACKER_STATUS = "No Answer"


class _Dict(dict):
	def __getattr__(self, key):
		return self.get(key)

	def __setattr__(self, key, value):
		self[key] = value


class PermissionError(Exception):
	pass


class ValidationError(Exception):
	pass


class DoesNotExistError(Exception):
	pass


def _message(text, *args, **kwargs):
	return text


def _ensure_module(name):
	if name in sys.modules:
		return sys.modules[name]
	module = types.ModuleType(name)
	sys.modules[name] = module
	if "." in name:
		parent_name, attr = name.rsplit(".", 1)
		setattr(_ensure_module(parent_name), attr, module)
	return module


# Populated by the test case before each request.
STORE = {}
SHARES = set()
USER_ROLES = {}


def _roles_for(user):
	# frappe/permissions.py get_roles: Guest is only Guest; other users get
	# their Has Role rows plus All and Guest.
	if user == "Guest":
		return ["Guest"]
	return list(USER_ROLES.get(user, [])) + ["All", "Guest"]


def _role_permissions(user):
	roles = set(_roles_for(user))
	perms = {"if_owner": {}}
	applicable = [
		perm for perm in CALL_LOG_PERMISSIONS
		if perm["role"] in roles and int(perm.get("permlevel") or 0) == 0
	]
	has_if_owner = any(perm.get("if_owner") for perm in applicable)
	for ptype in ("read", "write", "create", "delete"):
		allowed = any(perm.get(ptype) for perm in applicable)
		perms[ptype] = 1 if allowed else 0
		if allowed and has_if_owner and ptype != "create":
			without_owner = any(
				perm.get(ptype) and not perm.get("if_owner") for perm in applicable
			)
			if not without_owner:
				perms["if_owner"][ptype] = 1
				perms[ptype] = 1 if ptype == "read" else 0
	return perms


def _has_permission(doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False):
	# frappe/__init__.py has_permission -> frappe/permissions.py has_permission
	# and get_doc_permissions. No User Permission rows are configured, so
	# has_user_permission returns True (permissions.py:213-214).
	if not doctype and doc is not None:
		doctype = doc.doctype
	user = user or frappe.session.user
	if user == "Administrator":
		allowed = True
	elif doc is not None:
		perms = dict(_role_permissions(user))
		owner = (doc.get("owner") or "")
		if owner.lower() == user.lower():
			perms.update(perms.get("if_owner") or {})
		allowed = bool(perms.get(ptype))
		if not allowed and ptype in ("read", "write", "share", "email", "print"):
			allowed = (doctype, doc.name, user, ptype) in SHARES
	else:
		allowed = bool(_role_permissions(user).get(ptype))
	if throw and not allowed:
		raise PermissionError("Not permitted")
	return allowed


def _only_for(roles, message=False):
	# frappe/__init__.py only_for. flags.in_test is left unset so the
	# short-circuit at the top of only_for does not skip the check.
	if frappe.local.flags.in_test:
		return
	if not isinstance(roles, (tuple, list)):
		roles = (roles,)
	if not set(roles).intersection(_roles_for(frappe.session.user)):
		raise PermissionError("Not permitted")


def _get_newargs(fn, kwargs):
	# frappe/__init__.py get_newargs, including the pop of ignore_permissions
	# and flags so a caller cannot pass those into the whitelisted function.
	try:
		spec = inspect.getfullargspec(fn)
		fnargs = spec.args
		varkw = spec.varkw
	except TypeError:
		fnargs, _, varkw, _ = inspect.getargspec(fn)
	newargs = {}
	for key in kwargs:
		if key in fnargs or varkw:
			newargs[key] = kwargs.get(key)
	newargs.pop("ignore_permissions", None)
	newargs.pop("flags", None)
	return newargs


def _call(fn, *args, **kwargs):
	if isinstance(fn, str):
		fn = frappe.get_attr(fn)
	return fn(*args, **_get_newargs(fn, kwargs))


class _SelectField(object):
	def __init__(self, fieldname, options):
		self.fieldname = fieldname
		self.options = options


class _Meta(object):
	def get_select_fields(self):
		return [_SelectField("status", "\n".join(CALL_LOG_STATUS_OPTIONS))]


class CallLogDocument(object):
	"""Save path from frappe/model/document.py Document._save.

	``check_permission`` runs before the row is written. ``has_permission``
	returns True immediately when ``flags.ignore_permissions`` is set
	(document.py:193-195), which is what skips the DocPerm check.
	``_validate_selects`` (base_document.py:633) still requires the status to
	be one of the Select options; it does not check read_only.
	"""

	def __init__(self, name):
		row = STORE[name]
		self.doctype = "Call Log"
		self.name = name
		self.status = row["status"]
		self.duration = row["duration"]
		self.owner = row["owner"]
		self.flags = _Dict()
		self.meta = _Meta()

	def get(self, key, default=None):
		return getattr(self, key, default)

	def set(self, key, value):
		setattr(self, key, value)

	def has_permission(self, permtype="read", verbose=False):
		if self.flags.ignore_permissions:
			return True
		return _has_permission(self.doctype, permtype, self)

	def check_permission(self, permtype="read", permlevel=None):
		if not self.has_permission(permtype):
			raise PermissionError("Insufficient Permission for Call Log")

	def _validate_selects(self):
		if frappe.flags.in_import:
			return
		for df in self.meta.get_select_fields():
			value = self.get(df.fieldname)
			if not value or not df.options:
				continue
			options = (df.options or "").split("\n")
			if not [option for option in options if option]:
				continue
			value = str(value).strip()
			self.set(df.fieldname, value)
			if value not in options:
				raise ValidationError("Invalid status")

	def save(self, *args, **kwargs):
		ignore_permissions = kwargs.get("ignore_permissions", None)
		if ignore_permissions is not None:
			self.flags.ignore_permissions = ignore_permissions
		self.check_permission("write", "save")
		self._validate_selects()
		STORE[self.name]["status"] = self.status
		STORE[self.name]["duration"] = self.duration
		return self


class _DB(object):
	def exists(self, dt, dn=None, cache=False):
		if dt == "Call Log" and dn in STORE:
			return dn
		return None

	def get_value(self, dt, dn, field, **kwargs):
		if dt == "Call Log" and dn in STORE:
			if field == "*":
				return dict(STORE[dn], name=dn, doctype=dt)
			if field == "name":
				return dn
			return STORE[dn].get(field)
		return None

	def set_value(self, dt, dn, field, val=None, **kwargs):
		# frappe/database/database.py set_value writes the row and does not
		# check permissions. A status write through here is still a write.
		if dt != "Call Log" or dn not in STORE:
			return
		if isinstance(field, dict):
			for key, value in field.items():
				if key in STORE[dn]:
					STORE[dn][key] = value
		elif field in STORE[dn]:
			STORE[dn][field] = val

	def commit(self):
		return None


def _get_doc(*args, **kwargs):
	# frappe/model/document.py get_doc loads the row. It does not check
	# permissions; Document.__init__ calls load_from_db directly.
	if args and isinstance(args[0], str) and len(args) >= 2 and args[0] == "Call Log":
		name = args[1]
		if name not in STORE:
			raise DoesNotExistError(name)
		return CallLogDocument(name)
	raise ValueError("Unexpected get_doc arguments: {0}".format(args))


def _whitelist(allow_guest=False, xss_safe=False, methods=None):
	# frappe/__init__.py whitelist. Registration only; no role check.
	if not methods:
		methods = ["GET", "POST", "PUT", "DELETE"]

	def innerfn(fn):
		frappe.whitelisted.append(fn)
		frappe.allowed_http_methods_for_whitelisted_func[fn] = methods
		if allow_guest:
			frappe.guest_methods.append(fn)
		return fn

	return innerfn


def _is_whitelisted(method):
	# frappe/handler.py is_whitelisted.
	if frappe.session.user == "Guest":
		if method not in frappe.guest_methods:
			raise PermissionError("Not permitted")
	else:
		if method not in frappe.whitelisted:
			raise PermissionError("Not permitted")


def _is_valid_http_method(method):
	# frappe/handler.py is_valid_http_method.
	if frappe.local.request.method not in frappe.allowed_http_methods_for_whitelisted_func[method]:
		raise PermissionError("Not permitted")


def _throw(msg, exc=ValidationError, **kwargs):
	raise exc(msg)


def _install_frappe_stub():
	frappe_module = _ensure_module("frappe")
	frappe_module.whitelist = _whitelist
	frappe_module.whitelisted = []
	frappe_module.guest_methods = []
	frappe_module.allowed_http_methods_for_whitelisted_func = {}
	frappe_module._ = _message
	frappe_module.PermissionError = PermissionError
	frappe_module.ValidationError = ValidationError
	frappe_module.DoesNotExistError = DoesNotExistError
	frappe_module.throw = _throw
	frappe_module.has_permission = _has_permission
	frappe_module.only_for = _only_for
	frappe_module.get_roles = _roles_for
	frappe_module.call = _call
	frappe_module.get_doc = _get_doc
	frappe_module.get_attr = lambda name: None
	frappe_module._dict = _Dict
	frappe_module.session = _Dict(user="Guest")
	frappe_module.flags = _Dict()
	frappe_module.local = _Dict(flags=_Dict(), request=_Dict(method="POST"))
	frappe_module.db = _DB()
	frappe_module.form_dict = _Dict()
	frappe_module.conf = _Dict()

	utils = _ensure_module("frappe.utils")
	utils.get_url = lambda path=None: path or ""

	contact = _ensure_module("frappe.contacts.doctype.contact.contact")
	contact.get_contact_with_phone_number = lambda phone: None

	wrappers = _ensure_module("werkzeug.wrappers")
	wrappers.Response = type("Response", (), {})

	pyngrok = _ensure_module("pyngrok")
	pyngrok.ngrok = _ensure_module("pyngrok.ngrok")

	return frappe_module


frappe = _install_frappe_stub()

from twilio.rest.api.v2010.account.call import CallInstance
from twilio_integration.twilio_integration import api as call_api
from twilio_integration.twilio_integration.twilio_handler import TwilioCallDetails

MAPPED_TWILIO_STATUS = TwilioCallDetails.get_call_status(TWILIO_STATUS)


class _FetchedCall(object):
	"""Stand-in for TwilioClient.calls(sid).fetch().

	``CallContext.fetch`` (twilio 6.44.2
	``twilio/rest/api/v2010/account/call/__init__.py``) GETs the call and
	returns ``CallInstance`` built from the JSON payload. This skips that
	HTTP request and builds the same instance. ``status`` and ``duration``
	are the real ``CallInstance`` properties, filled from ``payload``.
	"""

	def __init__(self, call_sid):
		self.call_sid = call_sid

	def get_call_info(self, call_sid):
		if call_sid != self.call_sid:
			raise DoesNotExistError(call_sid)
		return CallInstance(
			None,
			{"status": TWILIO_STATUS, "duration": "5", "sid": call_sid},
			account_sid="AC" + ("0" * 32),
			sid=call_sid,
		)


class UpdateCallLogAuthorizationTest(unittest.TestCase):
	def setUp(self):
		STORE.clear()
		SHARES.clear()
		USER_ROLES.clear()
		USER_ROLES[EMPLOYEE] = ["Employee"]
		frappe.session.user = "Guest"
		frappe.local.request.method = "POST"
		frappe.flags.in_test = None
		frappe.local.flags.in_test = None
		self.victim = "CA" + ("a" * 32)
		self.other = "CA" + ("b" * 32)
		STORE[self.victim] = {
			"status": ORIGINAL_STATUS,
			"duration": 0,
			"owner": OTHER_USER,
		}
		STORE[self.other] = {
			"status": ORIGINAL_STATUS,
			"duration": 0,
			"owner": OTHER_USER,
		}

	def _connect_for(self, call_sid):
		def connect(cls):
			return _FetchedCall(call_sid)
		call_api.Twilio.connect = classmethod(connect)

	def _dispatch(self, user, call_sid, status):
		"""Same steps as frappe/api.py handle + frappe/handler.py execute_cmd."""
		self._connect_for(call_sid)
		frappe.session.user = user
		frappe.local.request.method = "POST"
		form = {
			"cmd": "twilio_integration.twilio_integration.api.update_call_log",
			"call_sid": call_sid,
			"status": status,
			"ignore_permissions": True,
			"flags": {"ignore_permissions": True},
		}
		frappe.form_dict = _Dict(form)
		method = call_api.update_call_log
		_is_whitelisted(method)
		_is_valid_http_method(method)
		return frappe.call(method, **form)

	def _dispatch_allowing_denial(self, user, call_sid, status):
		try:
			return self._dispatch(user, call_sid, status)
		except (PermissionError, ValidationError):
			return None

	def _assert_unchanged(self, call_sid):
		row = STORE[call_sid]
		self.assertEqual(
			row["status"],
			ORIGINAL_STATUS,
			"Call Log {0} status changed from {1!r} to {2!r}. The caller cannot "
			"write this log. The fetched Twilio status was {3!r} ({4!r}), and "
			"the request status must not be stored either.".format(
				call_sid, ORIGINAL_STATUS, row["status"], TWILIO_STATUS, MAPPED_TWILIO_STATUS
			),
		)
		self.assertEqual(
			row["duration"],
			0,
			"Call Log {0} duration changed even though the caller cannot write it.".format(call_sid),
		)

	def test_employee_cannot_store_request_status(self):
		# Employee has Call Log read and not write (call_log.json permissions).
		self._dispatch_allowing_denial(EMPLOYEE, self.victim, ATTACKER_STATUS)
		self._assert_unchanged(self.victim)

	def test_owner_without_write_cannot_store_request_status(self):
		# Call Log DocPerm has no if_owner write, so the owner is not granted
		# write by get_doc_permissions.
		STORE[self.victim]["owner"] = EMPLOYEE
		self._dispatch_allowing_denial(EMPLOYEE, self.victim, ATTACKER_STATUS)
		self._assert_unchanged(self.victim)

	def test_write_share_on_another_log_does_not_authorize_this_one(self):
		# A write share on self.other authorizes only that log. The request
		# names self.victim, so neither log may take the request status, and
		# self.victim must not be written at all.
		SHARES.add(("Call Log", self.other, EMPLOYEE, "write"))
		self._dispatch_allowing_denial(EMPLOYEE, self.victim, "Failed")
		self._assert_unchanged(self.victim)
		self._assert_unchanged(self.other)

	def test_guest_cannot_update_call_log(self):
		with self.assertRaises(PermissionError):
			self._dispatch("Guest", self.victim, ATTACKER_STATUS)
		self.assertEqual(STORE[self.victim]["status"], ORIGINAL_STATUS)
		self.assertEqual(STORE[self.victim]["duration"], 0)


if __name__ == "__main__":
	unittest.main()
