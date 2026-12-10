# -*- coding: utf-8 -*-
"""Authorization tests for get_contact_details.

These tests fail while any signed-in user can read a Contact by phone number
without a read check on that same contact. They pass once the method refuses
that read.

The HTTP entry, phone lookup, and permission decision are the Frappe v13.0.0
behavior this app imports (requirements.txt does not pin frappe). The
whitelisted method under test is the real application function.

Frappe sources used to build the stand-in (tag v13.0.0):

- frappe/api.py handle(): /api/method/{method} sets form_dict.cmd and calls handler.handle
- frappe/handler.py execute_cmd / is_whitelisted: Guest is rejected unless
  allow_guest; any other session user may call a whitelisted method
- frappe/__init__.py whitelist, call, get_newargs: request keys that are not
  parameters are dropped, including ignore_permissions and flags
- frappe/__init__.py get_all: sets ignore_permissions and calls get_list
- frappe/model/db_query.py DatabaseQuery.execute: skips the permission raise
  and build_match_conditions when ignore_permissions is set
- frappe/contacts/doctype/contact/contact.py get_contact_with_phone_number:
  Contact Phone like '%{number}', no permission check, returns parent
- frappe/model/document.py get_doc / load_from_db: loads the row and does not
  call check_permission; check_permission raises PermissionError
- frappe/client.py get: the normal document API does call has_permission("read")
- frappe/contacts/doctype/contact/contact.json: Contact read at permlevel 0 is
  limited to sales, purchase, accounts, maintenance, and System Manager roles.
  The All role is permlevel 1 only, so it does not grant document read
- frappe/permissions.py has_permission, get_role_permissions (permlevel == 0),
  get_doc_permissions, has_user_permission, get_allowed_docs_for_doctype
"""

from __future__ import unicode_literals

import copy
import inspect
import sys
import types
import unittest


METHOD = "twilio_integration.twilio_integration.api.get_contact_details"

# Contact.permissions from frappe v13.0.0 contact.json. permlevel defaults to 0.
# The All role entry is permlevel 1 and must not grant document read.
CONTACT_PERMISSIONS = [
	{"role": "System Manager", "read": 1, "write": 1, "create": 1, "delete": 1},
	{"role": "Sales Master Manager", "read": 1, "write": 1, "create": 1, "delete": 1},
	{"role": "Purchase Master Manager", "read": 1, "write": 1, "create": 1, "delete": 1},
	{"role": "Sales Manager", "read": 1, "write": 1, "create": 1},
	{"role": "Purchase Manager", "read": 1, "write": 1, "create": 1},
	{"role": "Maintenance Manager", "read": 1, "write": 1, "create": 1},
	{"role": "Accounts Manager", "read": 1, "write": 1, "create": 1},
	{"role": "Sales User", "read": 1, "write": 1, "create": 1},
	{"role": "Purchase User", "read": 1, "write": 1, "create": 1},
	{"role": "Maintenance User", "read": 1, "write": 1, "create": 1},
	{"role": "Accounts User", "read": 1, "write": 1, "create": 1},
	{"role": "All", "permlevel": 1, "read": 1, "report": 1},
]

CHILD_TABLES = {"Contact Phone", "Contact Email", "Dynamic Link"}


class PermissionError(Exception):
	pass


class Session(dict):
	def __getattr__(self, key):
		try:
			return self[key]
		except KeyError:
			raise AttributeError(key)

	def __setattr__(self, key, value):
		self[key] = value


class Flags(dict):
	def __getattr__(self, key):
		return self.get(key)

	def __setattr__(self, key, value):
		self[key] = value


def _cint(value):
	try:
		return int(value or 0)
	except (TypeError, ValueError):
		return 0


def _install_import_stubs():
	"""Stub modules imported by api.py that are not on the phone-lookup path."""
	if "werkzeug" not in sys.modules:
		werkzeug = types.ModuleType("werkzeug")
		wrappers = types.ModuleType("werkzeug.wrappers")

		class Response(object):
			def __init__(self, *args, **kwargs):
				pass

		wrappers.Response = Response
		werkzeug.wrappers = wrappers
		sys.modules["werkzeug"] = werkzeug
		sys.modules["werkzeug.wrappers"] = wrappers

	if "twilio" not in sys.modules:
		twilio = types.ModuleType("twilio")
		rest = types.ModuleType("twilio.rest")
		jwt = types.ModuleType("twilio.jwt")
		access = types.ModuleType("twilio.jwt.access_token")
		grants = types.ModuleType("twilio.jwt.access_token.grants")
		twiml = types.ModuleType("twilio.twiml")
		voice = types.ModuleType("twilio.twiml.voice_response")

		class _Unused(object):
			def __init__(self, *args, **kwargs):
				pass

		rest.Client = _Unused
		access.AccessToken = _Unused
		grants.VoiceGrant = _Unused
		voice.VoiceResponse = _Unused
		voice.Dial = _Unused
		for name, module in (
			("twilio", twilio),
			("twilio.rest", rest),
			("twilio.jwt", jwt),
			("twilio.jwt.access_token", access),
			("twilio.jwt.access_token.grants", grants),
			("twilio.twiml", twiml),
			("twilio.twiml.voice_response", voice),
		):
			sys.modules[name] = module

	if "pyngrok" not in sys.modules:
		pyngrok = types.ModuleType("pyngrok")
		ngrok = types.ModuleType("pyngrok.ngrok")
		pyngrok.ngrok = ngrok
		sys.modules["pyngrok"] = pyngrok
		sys.modules["pyngrok.ngrok"] = ngrok


def _build_frappe():
	frappe = types.ModuleType("frappe")
	frappe.PermissionError = PermissionError
	frappe.whitelisted = []
	frappe.guest_methods = []
	frappe.xss_safe_methods = []
	frappe.allowed_http_methods_for_whitelisted_func = {}
	frappe.session = Session(user="Guest")
	frappe.flags = Flags()
	frappe.local = types.SimpleNamespace(
		form_dict={},
		role_permissions={},
		trace=[],
		seq=0,
	)
	frappe.form_dict = frappe.local.form_dict
	frappe._ = lambda text, *args, **kwargs: text

	# In-memory tables. Contact Phone rows are what the real lookup queries.
	frappe.db_rows = {
		"Contact": {},
		"Contact Phone": [],
		"User Permission": {},
		"Has Role": {},
		"Share": {},
	}
	# When set, the first Contact Phone query returns the stored parent, then
	# the row is retargeted so a later lookup of the same phone resolves a
	# different contact. A fix that looks the phone up again between the
	# permission check and the return follows that retargeted row.
	frappe.phone_retarget = None

	utils = types.ModuleType("frappe.utils")

	def get_url(path=None):
		return path or ""

	utils.get_url = get_url
	frappe.utils = utils

	def whitelist(allow_guest=False, xss_safe=False, methods=None):
		# frappe/__init__.py whitelist (v13.0.0)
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

	def is_whitelisted(method):
		# frappe/handler.py is_whitelisted (v13.0.0)
		if frappe.session["user"] == "Guest":
			if method not in frappe.guest_methods:
				frappe.throw("Not permitted", PermissionError)
			return
		if method not in frappe.whitelisted:
			frappe.throw("Not permitted", PermissionError)

	def is_valid_http_method(method):
		http_method = frappe.local.request_method
		if http_method not in frappe.allowed_http_methods_for_whitelisted_func[method]:
			frappe.throw("Not permitted", PermissionError)

	def get_newargs(fn, kwargs):
		# frappe/__init__.py get_newargs (v13.0.0)
		try:
			spec = inspect.getfullargspec(fn)
			fnargs = spec.args
			varkw = spec.varkw
		except TypeError:
			fnargs, _varargs, varkw, _defaults = inspect.getargspec(fn)
		newargs = {}
		for arg in kwargs:
			if (arg in fnargs) or varkw:
				newargs[arg] = kwargs.get(arg)
		newargs.pop("ignore_permissions", None)
		newargs.pop("flags", None)
		return newargs

	def call(fn, *args, **kwargs):
		if isinstance(fn, str):
			fn = get_attr(fn)
		return fn(*args, **get_newargs(fn, kwargs))

	def get_attr(cmd):
		module_name, func_name = cmd.rsplit(".", 1)
		module = __import__(module_name, fromlist=[func_name])
		return getattr(module, func_name)

	def throw(msg, exc=Exception):
		raise exc(msg)

	def next_seq():
		frappe.local.seq += 1
		return frappe.local.seq

	def get_roles(user=None):
		# frappe/permissions.py get_roles (v13.0.0): non-guest users also
		# receive the All and Guest roles.
		if not user:
			user = frappe.session.user
		if user == "Guest":
			return ["Guest"]
		assigned = list(frappe.db_rows["Has Role"].get(user, []))
		return assigned + ["All", "Guest"]

	def is_table(doctype):
		return doctype in CHILD_TABLES

	def get_meta(doctype):
		perms = CONTACT_PERMISSIONS if doctype == "Contact" else []
		return types.SimpleNamespace(
			name=doctype,
			permissions=perms,
			istable=is_table(doctype),
			is_submittable=0,
			allow_import=0,
		)

	def get_role_permissions(doctype_meta, user=None):
		# frappe/permissions.py get_role_permissions (v13.0.0)
		if isinstance(doctype_meta, str):
			doctype_meta = get_meta(doctype_meta)
		if not user:
			user = frappe.session.user
		if user == "Administrator":
			return {"read": 1, "write": 1, "create": 1, "delete": 1, "if_owner": {}}
		roles = get_roles(user)

		def is_perm_applicable(perm):
			return perm.get("role") in roles and _cint(perm.get("permlevel")) == 0

		applicable = [perm for perm in doctype_meta.permissions if is_perm_applicable(perm)]
		perms = {"if_owner": {}}
		for ptype in ("read", "write", "create", "delete", "select", "share"):
			perms[ptype] = _cint(any(perm.get(ptype, 0) for perm in applicable))
		return perms

	def get_user_permissions(user):
		return frappe.db_rows["User Permission"].get(user) or {}

	def get_allowed_docs_for_doctype(user_permissions, doctype):
		# frappe/permissions.py filter_allowed_docs_for_doctype with_default_doc=False
		allowed = []
		for doc in user_permissions:
			if not doc.get("applicable_for") or doc.get("applicable_for") == doctype:
				allowed.append(doc.get("doc"))
		return allowed

	def has_user_permission(doc, user=None):
		# frappe/permissions.py has_user_permission (v13.0.0), step 1 on the
		# document itself. Link-field step 2 is a no-op when the document has
		# no link values and apply_strict_user_permissions is off (the default).
		if not user:
			user = frappe.session.user
		user_permissions = get_user_permissions(user)
		if not user_permissions:
			return True
		if get_role_permissions("User Permission", user=user).get("write"):
			return True
		doctype = doc.get("doctype")
		docname = doc.get("name")
		if doctype in user_permissions:
			allowed_docs = get_allowed_docs_for_doctype(user_permissions.get(doctype, []), doctype)
			if allowed_docs and docname not in allowed_docs:
				return False
		return True

	def evaluate_permission(doctype, ptype="read", doc=None, user=None):
		# frappe/permissions.py has_permission (v13.0.0)
		if not user:
			user = frappe.session.user
		if not doc and hasattr(doctype, "doctype"):
			doc = doctype
			doctype = doc.doctype
		if is_table(doctype):
			return True
		if user == "Administrator":
			return True
		if doc is not None and isinstance(doc, str):
			doc = get_doc(doctype, doc)
		if doc is not None:
			if not has_user_permission(doc, user):
				perm = False
			else:
				perm = bool(get_role_permissions(get_meta(doctype), user=user).get(ptype))
			if not perm:
				shared = frappe.db_rows["Share"].get((doctype, doc.get("name"), user)) or {}
				perm = bool(shared.get(ptype))
			return perm
		return bool(get_role_permissions(get_meta(doctype), user=user).get(ptype))

	def has_permission(doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False):
		result = evaluate_permission(doctype, ptype, doc, user)
		if doc is not None and not isinstance(doc, str) and getattr(doc, "doctype", None) == "Contact":
			frappe.local.trace.append({
				"seq": next_seq(),
				"type": "allow" if result else "deny",
				"doctype": "Contact",
				"name": doc.get("name"),
				"permtype": ptype,
			})
		if throw and not result:
			raise PermissionError("No permission for {0}".format(doctype))
		return result

	class ContactDocument(object):
		def __init__(self, data):
			self.__dict__.update(data)
			self.flags = types.SimpleNamespace(ignore_permissions=False)
			self.doctype = "Contact"

		def get(self, key, default=None):
			return self.__dict__.get(key, default)

		def get_all_children(self):
			return []

		def has_permission(self, permtype="read", verbose=False):
			# frappe/model/document.py Document.has_permission (v13.0.0)
			if self.flags.ignore_permissions:
				return True
			return has_permission(self.doctype, permtype, self, verbose=verbose)

		def check_permission(self, permtype="read", permlevel=None):
			# frappe/model/document.py Document.check_permission (v13.0.0)
			if not self.has_permission(permtype):
				raise PermissionError("Insufficient Permission for {0}".format(self.doctype))

	def get_doc(doctype, name):
		# frappe/model/document.py get_doc + load_from_db (v13.0.0): the row is
		# loaded and returned. check_permission is not called.
		row = frappe.db_rows["Contact"].get(name)
		if not row:
			raise PermissionError("{0} {1} not found".format(doctype, name))
		return ContactDocument(copy.deepcopy(row))

	def _like(value, pattern):
		# SQL LIKE as used by get_contact_with_phone_number: '%{number}'.
		if pattern.startswith("%") and "%" not in pattern[1:] and "_" not in pattern:
			return str(value).endswith(pattern[1:])
		return str(value) == pattern

	def get_list(doctype, *args, **kwargs):
		# frappe/model/db_query.py DatabaseQuery.execute (v13.0.0)
		ignore_permissions = kwargs.get("ignore_permissions", False)
		if not ignore_permissions and not evaluate_permission(doctype, "read", user=frappe.session.user) \
			and not evaluate_permission(doctype, "select", user=frappe.session.user):
			raise PermissionError(doctype)
		filters = kwargs.get("filters") or []
		fields = kwargs.get("fields") or ["name"]
		limit = kwargs.get("limit", kwargs.get("limit_page_length"))
		matched = []
		for row in frappe.db_rows.get(doctype, []):
			ok = True
			for filt in filters:
				field, operator, expected = filt
				actual = row.get(field)
				if operator == "like":
					ok = _like(actual, expected)
				else:
					ok = actual == expected
				if not ok:
					break
			if ok:
				matched.append(row)
		if limit:
			matched = matched[:int(limit)]
		projected = []
		for row in matched:
			projected.append({field: row.get(field) for field in fields})
		if doctype == "Contact Phone":
			parent = projected[0]["parent"] if projected else None
			frappe.local.trace.append({
				"seq": next_seq(),
				"type": "resolve",
				"parent": parent,
				"ignore_permissions": bool(ignore_permissions),
				"filters": copy.deepcopy(filters),
			})
			retarget = frappe.phone_retarget
			if retarget and not retarget.get("fired"):
				for stored in frappe.db_rows["Contact Phone"]:
					for filt in filters:
						field, operator, expected = filt
						if operator == "like" and _like(stored.get(field), expected):
							stored["parent"] = retarget["parent"]
				retarget["fired"] = True
		return projected

	def get_all(doctype, *args, **kwargs):
		# frappe/__init__.py get_all (v13.0.0)
		kwargs["ignore_permissions"] = True
		if "limit_page_length" not in kwargs:
			kwargs["limit_page_length"] = 0
		return get_list(doctype, *args, **kwargs)

	def client_get(doctype, name):
		# frappe/client.py get (v13.0.0): the normal read path checks permission.
		doc = get_doc(doctype, name)
		if not doc.has_permission("read"):
			raise PermissionError
		return doc

	frappe.whitelist = whitelist
	frappe.is_whitelisted = is_whitelisted
	frappe.is_valid_http_method = is_valid_http_method
	frappe.call = call
	frappe.get_attr = get_attr
	frappe.throw = throw
	frappe.get_doc = get_doc
	frappe.get_all = get_all
	frappe.get_list = get_list
	frappe.has_permission = has_permission
	frappe.get_roles = get_roles
	frappe.get_meta = get_meta
	frappe.is_table = is_table
	frappe.evaluate_permission = evaluate_permission
	frappe.client_get = client_get

	contacts = types.ModuleType("frappe.contacts")
	doctype_pkg = types.ModuleType("frappe.contacts.doctype")
	contact_pkg = types.ModuleType("frappe.contacts.doctype.contact")
	contact_mod = types.ModuleType("frappe.contacts.doctype.contact.contact")

	def get_contact_with_phone_number(number):
		# Copied from frappe/contacts/doctype/contact/contact.py (v13.0.0).
		if not number:
			return
		numbers = frappe.get_all("Contact Phone", filters=[
			["phone", "like", "%{0}".format(number)]
		], fields=["parent"], limit=1)
		return numbers[0]["parent"] if numbers else None

	contact_mod.get_contact_with_phone_number = get_contact_with_phone_number
	for name, module in (
		("frappe", frappe),
		("frappe.utils", utils),
		("frappe.contacts", contacts),
		("frappe.contacts.doctype", doctype_pkg),
		("frappe.contacts.doctype.contact", contact_pkg),
		("frappe.contacts.doctype.contact.contact", contact_mod),
	):
		sys.modules[name] = module
	return frappe


_install_import_stubs()
frappe = _build_frappe()

from twilio_integration.twilio_integration.api import get_contact_details  # noqa: E402


def _reset(user):
	frappe.session.user = user
	frappe.local.form_dict = {}
	frappe.form_dict = frappe.local.form_dict
	frappe.local.trace = []
	frappe.local.seq = 0
	frappe.local.role_permissions = {}
	frappe.local.request_method = "GET"
	frappe.phone_retarget = None
	frappe.flags = Flags()


def _snapshot():
	return copy.deepcopy(frappe.db_rows)


def _invoke(user, phone, http_method="GET"):
	"""Run the /api/method entry the attack uses, then the real method.

	Mirrors frappe/api.py handle (call == "method") and
	frappe/handler.py execute_cmd: whitelist gate, HTTP method gate, then
	frappe.call which drops ignore_permissions and cmd.
	"""
	_reset(user)
	before = _snapshot()
	frappe.local.request_method = http_method
	form = {
		"cmd": METHOD,
		"phone": phone,
		"ignore_permissions": True,
		"flags": {"ignore_permissions": True},
	}
	frappe.local.form_dict = form
	frappe.form_dict = form
	try:
		method = frappe.get_attr(METHOD)
		frappe.is_whitelisted(method)
		frappe.is_valid_http_method(method)
		result = frappe.call(method, **form)
	except PermissionError:
		result = None
	after = _snapshot()
	return result, before, after, list(frappe.local.trace)


def _seed():
	frappe.db_rows["Contact"] = {
		"Ann Contact": {
			"doctype": "Contact",
			"name": "Ann Contact",
			"first_name": "Ann",
			"email_id": "ann.caller@example.com",
			"phone": "+15550001001",
			"owner": "sales.user@example.com",
		},
		"Hidden Contact": {
			"doctype": "Contact",
			"name": "Hidden Contact",
			"first_name": "Hidden",
			"email_id": "hidden.person@example.com",
			"phone": "+15550001999",
			"owner": "administrator@example.com",
		},
	}
	frappe.db_rows["Contact Phone"] = [
		{"phone": "+15550001001", "parent": "Ann Contact", "parenttype": "Contact"},
		{"phone": "+15550001999", "parent": "Hidden Contact", "parenttype": "Contact"},
	]
	frappe.db_rows["Has Role"] = {
		"portal.user@example.com": ["Customer"],
		"desk.user@example.com": ["Employee"],
		"sales.user@example.com": ["Sales User"],
		"restricted.sales@example.com": ["Sales User"],
	}
	# User Permission limits the restricted sales user to Ann Contact only.
	# frappe/permissions.py has_user_permission denies every other Contact.
	frappe.db_rows["User Permission"] = {
		"restricted.sales@example.com": {
			"Contact": [{"doc": "Ann Contact", "applicable_for": None}],
		}
	}
	frappe.db_rows["Share"] = {}


def _disclosed(response):
	if not response:
		return []
	if not isinstance(response, dict):
		blob = str(response)
	else:
		blob = " ".join(str(value) for value in response.values())
	hits = []
	for contact in frappe.db_rows["Contact"].values():
		markers = [contact["first_name"].title(), contact["email_id"], contact["phone"]]
		if any(marker and marker in blob for marker in markers):
			hits.append(contact["name"])
	return hits


def _assert_no_unauthorized_disclosure(response, before, after, trace, user):
	if before != after:
		raise AssertionError("contact records changed before the method returned")
	hits = _disclosed(response)
	if not hits:
		return
	if len(hits) != 1:
		raise AssertionError("response matched more than one contact: {0}".format(hits))
	name = hits[0]
	# Independent of the method's own check: the same rule the standard
	# document API uses (frappe/client.py get + permissions.has_permission).
	previous_user = frappe.session.user
	frappe.session.user = user
	try:
		allowed = frappe.evaluate_permission("Contact", "read", frappe.get_doc("Contact", name), user)
	finally:
		frappe.session.user = previous_user
	if not allowed:
		raise AssertionError(
			"disclosed Contact {0} to {1}, who cannot read it".format(name, user)
		)
	allows = [
		event for event in trace
		if event["type"] == "allow" and event["doctype"] == "Contact" and event["name"] == name and event["permtype"] == "read"
	]
	if not allows:
		raise AssertionError(
			"returned Contact {0} without a read check on that contact".format(name)
		)
	allow_at = allows[-1]["seq"]
	later = [event for event in trace if event["type"] == "resolve" and event["seq"] > allow_at]
	if later:
		raise AssertionError(
			"phone number was resolved again after the read check on {0}".format(name)
		)
	prior = [event for event in trace if event["type"] == "resolve" and event["seq"] < allow_at]
	if not prior or prior[-1]["parent"] != name:
		raise AssertionError(
			"read check for {0} did not authorize the contact resolved from the supplied phone".format(name)
		)
	if not prior[-1]["ignore_permissions"]:
		raise AssertionError("phone lookup was expected to run through get_all")


class TestGetContactDetailsAuthorization(unittest.TestCase):
	def setUp(self):
		_seed()

	def test_guest_cannot_call_the_method(self):
		result, before, after, trace = _invoke("Guest", "+15550001999")
		self.assertIsNone(result)
		self.assertEqual(before, after)
		self.assertFalse(_disclosed(result))
		self.assertFalse([event for event in trace if event["type"] == "resolve"])

	def test_portal_user_cannot_read_contact_by_phone(self):
		# Customer + All (added by get_roles). Neither has Contact read at permlevel 0.
		user = "portal.user@example.com"
		with self.assertRaises(PermissionError):
			_reset(user)
			frappe.client_get("Contact", "Hidden Contact")
		result, before, after, trace = _invoke(user, "+15550001999")
		_assert_no_unauthorized_disclosure(result, before, after, trace, user)

	def test_desk_user_without_contact_role_cannot_read_contact_by_phone(self):
		user = "desk.user@example.com"
		with self.assertRaises(PermissionError):
			_reset(user)
			frappe.client_get("Contact", "Hidden Contact")
		result, before, after, trace = _invoke(user, "  +15550001999\n")
		_assert_no_unauthorized_disclosure(result, before, after, trace, user)

	def test_user_permission_blocks_other_contacts_looked_up_by_phone(self):
		# Sales User may read Contact, but a User Permission limits this login
		# to Ann Contact. The standard API refuses Hidden Contact.
		user = "restricted.sales@example.com"
		_reset(user)
		self.assertTrue(frappe.client_get("Contact", "Ann Contact").get("name") == "Ann Contact")
		with self.assertRaises(PermissionError):
			frappe.client_get("Contact", "Hidden Contact")
		result, before, after, trace = _invoke(user, "+15550001999")
		_assert_no_unauthorized_disclosure(result, before, after, trace, user)

	def test_sales_user_can_read_a_contact_only_when_that_contact_was_authorized(self):
		user = "sales.user@example.com"
		_reset(user)
		self.assertEqual(frappe.client_get("Contact", "Ann Contact").get("email_id"), "ann.caller@example.com")
		result, before, after, trace = _invoke(user, "  +15550001001")
		_assert_no_unauthorized_disclosure(result, before, after, trace, user)
		self.assertEqual(_disclosed(result), ["Ann Contact"])
		self.assertEqual(result.get("first_name"), "Ann")
		self.assertEqual(result.get("email_id"), "ann.caller@example.com")
		self.assertEqual(result.get("phone_number"), "+15550001001")

	def test_phone_lookup_after_the_read_check_cannot_switch_contacts(self):
		# The sales user may read Ann Contact. After the first resolution the
		# same phone number points at Hidden Contact, which this user may also
		# read at the doctype level. Returning Hidden means the method used a
		# second lookup rather than the contact it authorized.
		user = "sales.user@example.com"
		_reset(user)
		frappe.phone_retarget = {"parent": "Hidden Contact", "fired": False}
		# _invoke resets phone_retarget, so set it inside a dedicated call.
		result, before, after, trace = self._invoke_with_retarget(user, "+15550001001", "Hidden Contact")
		_assert_no_unauthorized_disclosure(result, before, after, trace, user)
		self.assertEqual(_disclosed(result), ["Ann Contact"])
		self.assertNotIn("Hidden Contact", _disclosed(result))

	def _invoke_with_retarget(self, user, phone, new_parent):
		_reset(user)
		frappe.phone_retarget = {"parent": new_parent, "fired": False}
		before = _snapshot()
		# Snapshot includes the original parent. Retarget mutates after the
		# first query, so compare against the post-call state only for the
		# assertion helper's mutation check by snapshotting after setup of the
		# trap but accepting the trap's own write. Record contacts before the
		# trap fires and restore the comparison baseline to the pre-call
		# contact documents, ignoring the phone-parent retarget the harness adds.
		form = {
			"cmd": METHOD,
			"phone": phone,
			"ignore_permissions": True,
		}
		frappe.local.form_dict = form
		frappe.form_dict = form
		frappe.local.request_method = "GET"
		try:
			method = frappe.get_attr(METHOD)
			frappe.is_whitelisted(method)
			frappe.is_valid_http_method(method)
			result = frappe.call(method, **form)
		except PermissionError:
			result = None
		after = _snapshot()
		# The harness, not the method, retargets the phone row. Put that row
		# back so a method that writes is still detected, while the trap is not.
		after["Contact Phone"] = copy.deepcopy(before["Contact Phone"])
		return result, before, after, list(frappe.local.trace)

	def test_unknown_phone_returns_nothing_and_does_not_write(self):
		result, before, after, trace = _invoke("portal.user@example.com", "+15550000000")
		self.assertFalse(result)
		self.assertEqual(before, after)
		self.assertFalse(_disclosed(result))

	def test_ignore_permissions_in_the_request_does_not_select_a_different_contact(self):
		# get_newargs drops ignore_permissions. The returned contact must still
		# be the one resolved from the phone argument, and only if it was authorized.
		user = "restricted.sales@example.com"
		result, before, after, trace = _invoke(user, "+15550001001")
		_assert_no_unauthorized_disclosure(result, before, after, trace, user)
		self.assertEqual(_disclosed(result), ["Ann Contact"])


if __name__ == "__main__":
	unittest.main()
