# -*- coding: utf-8 -*-
"""Authorization tests for inbound Twilio call routing.

These tests exercise the desk write path that stores ``twilio_number`` and then
the real ``IncomingCall.process`` handler. They fail while an ordinary
signed-in user can change that field. The permission steps are the Frappe
v13.0.0 save path (commit 3932d1a966ee4aed72689cba68329f133457b110) applied to
the Voice Call Settings DocType shipped in ERPNext v13.0.0 and still present,
with the same permission rows, in ERPNext v16.52.0.

Run from the repository root:

    python -m unittest tests.test_inbound_voice_routing_authorization
"""
from __future__ import unicode_literals

import importlib
import inspect
import json
import os
import sys
import types
import unittest
import xml.etree.ElementTree as ET

COMPANY_NUMBER = "+15551230000"
OTHER_NUMBER = "+15550009999"
AGENT_MOBILE = "+15550002001"
ATTACKER_MOBILE = "+15550002002"
AGENT = "agent@example.com"
ATTACKER = "attacker@example.com"
CALLER = "+15551110000"

# ERPNext v13.0.0 erpnext/telephony/doctype/voice_call_settings/voice_call_settings.json
# (unchanged permission rows in v16.52.0). Standard fields only; the Twilio
# number field is loaded from this app's fixture.
VOICE_CALL_SETTINGS_FIELDS = [
	{"fieldname": "user", "fieldtype": "Link", "options": "User", "permlevel": 1, "reqd": 1},
	{"fieldname": "greeting_message", "fieldtype": "Data", "label": "Greeting Message"},
	{"fieldname": "agent_busy_message", "fieldtype": "Data"},
	{"fieldname": "agent_unavailable_message", "fieldtype": "Data"},
	{
		"fieldname": "call_receiving_device",
		"fieldtype": "Select",
		"label": "Call Receiving Device",
		"options": "Computer\nPhone",
		"default": "Computer",
	},
	{"fieldname": "column_break_3", "fieldtype": "Column Break"},
]
VOICE_CALL_SETTINGS_PERMISSIONS = [
	{"role": "All", "create": 1, "delete": 1, "read": 1, "write": 1, "permlevel": 0},
	{"role": "System Manager", "create": 1, "delete": 1, "read": 1, "write": 1, "permlevel": 0},
	{"role": "System Manager", "permlevel": 1, "read": 1, "write": 1, "delete": 1},
	{"role": "System Manager", "permlevel": 2, "read": 1, "write": 1, "delete": 1},
	{"role": "All", "permlevel": 2, "read": 1},
]
# Frappe v13.0.0 frappe/core/doctype/user/user.json
USER_SORT = ("modified", "DESC")
VOICE_SETTINGS_SORT = ("modified", "DESC")
DISPLAY_FIELDTYPES = ("Section Break", "Column Break", "HTML", "Button", "Image", "Fold", "Heading")
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
APP_ROOT = os.path.join(REPO_ROOT, "twilio_integration")


class PermissionDenied(Exception):
	pass


class ValidationFailed(Exception):
	pass


class MandatoryMissing(Exception):
	pass


class DeskDoc(object):
	def __init__(self, data):
		object.__setattr__(self, "_data", dict(data))
		object.__setattr__(self, "flags", types.SimpleNamespace(
			ignore_permissions=False,
			ignore_validate=False,
			ignore_mandatory=False,
		))
		object.__setattr__(self, "_doc_before_save", None)
		object.__setattr__(self, "doctype", data.get("doctype"))

	def get(self, key, default=None):
		return self._data.get(key, default)

	def set(self, key, value):
		self._data[key] = value

	def update(self, values):
		self._data.update(values)

	def get_doc_before_save(self):
		return self._doc_before_save

	def is_new(self):
		return bool(self._data.get("__islocal")) or not self._data.get("name")

	def __getattr__(self, name):
		try:
			return self._data[name]
		except KeyError:
			raise AttributeError(name)

	def __setattr__(self, name, value):
		if name in ("_data", "flags", "_doc_before_save", "doctype"):
			object.__setattr__(self, name, value)
		else:
			self._data[name] = value


class Site(object):
	"""In-memory documents the desk save and the call handler both read."""

	def __init__(self):
		self.voice = {}
		self.users = {}
		self.sessions = set()
		self.roles = {}
		self.session_user = "Guest"

	def add_user(self, name, mobile_no, modified, roles):
		self.users[name] = {
			"doctype": "User",
			"name": name,
			"mobile_no": mobile_no,
			"modified": modified,
			"owner": "Administrator",
		}
		self.roles[name] = list(roles)

	def add_voice(self, user, twilio_number, device, modified):
		self.voice[user] = {
			"doctype": "Voice Call Settings",
			"name": user,
			"user": user,
			"twilio_number": twilio_number,
			"call_receiving_device": device,
			"modified": modified,
			"owner": "Administrator",
			"docstatus": 0,
		}


def _install_import_stubs():
	pyngrok = types.ModuleType("pyngrok")
	ngrok = types.ModuleType("pyngrok.ngrok")
	pyngrok.ngrok = ngrok
	sys.modules["pyngrok"] = pyngrok
	sys.modules["pyngrok.ngrok"] = ngrok

	utils_mod = types.ModuleType("frappe.utils")

	def get_url(path=None):
		base = "https://example.test"
		if not path:
			return base
		return base + "/" + str(path).lstrip("/")

	utils_mod.get_url = get_url
	utils_mod.get_traceback = lambda: "traceback"

	frappe_mod = types.ModuleType("frappe")
	frappe_mod.utils = utils_mod
	frappe_mod._ = lambda message: message
	frappe_mod.PermissionError = PermissionDenied
	frappe_mod.ValidationError = ValidationFailed
	frappe_mod.MandatoryError = MandatoryMissing
	frappe_mod.TimestampMismatchError = ValidationFailed
	frappe_mod.conf = types.SimpleNamespace(developer_mode=False)
	frappe_mod.session = types.SimpleNamespace(user="Guest")
	frappe_mod.flags = types.SimpleNamespace(in_import=False, in_install=False, print_messages=False)
	frappe_mod.local = types.SimpleNamespace(flags=types.SimpleNamespace())
	frappe_mod.whitelist = lambda *args, **kwargs: (lambda fn: fn)
	frappe_mod.throw = _throw
	frappe_mod.get_all = _get_all
	frappe_mod.get_doc = _get_doc
	frappe_mod.get_roles = _get_roles
	frappe_mod.db = types.SimpleNamespace(
		sql=_db_sql,
		get_value=_db_get_value,
		set_value=_db_set_value,
		get_single_value=_db_get_single_value,
	)
	frappe_mod.model = types.ModuleType("frappe.model")
	document_mod = types.ModuleType("frappe.model.document")

	class Document(object):
		def validate(self):
			return None

	document_mod.Document = Document
	frappe_mod.model.document = document_mod
	sys.modules["frappe"] = frappe_mod
	sys.modules["frappe.utils"] = utils_mod
	sys.modules["frappe.model"] = frappe_mod.model
	sys.modules["frappe.model.document"] = document_mod
	frappe_mod.site = None


def _site():
	return sys.modules["frappe"].site


def _throw(msg, exc=None, title=None, **kwargs):
	if exc is None:
		exc = ValidationFailed
	raise exc(msg)


def _get_roles(user=None):
	# frappe/permissions.py get_roles: Guest stays Guest; every other user
	# receives All and Guest on top of rows in tabHas Role.
	user = user or sys.modules["frappe"].session.user
	if user == "Guest":
		return ["Guest"]
	if user == "Administrator":
		return ["Administrator", "System Manager", "All", "Guest"]
	extra = [role for role in _site().roles.get(user, []) if role not in ("All", "Guest")]
	return extra + ["All", "Guest"]


def _sorted_rows(doctype, rows):
	field, direction = USER_SORT if doctype == "User" else VOICE_SETTINGS_SORT
	return sorted(rows, key=lambda row: row.get(field) or "", reverse=(direction == "DESC"))


def _match(row, filters):
	if not filters:
		return True
	if isinstance(filters, dict):
		return all(row.get(key) == value for key, value in filters.items())
	for item in filters:
		field, operator, value = item[0], item[1], item[2]
		if str(operator).lower() == "in":
			if row.get(field) not in list(value):
				return False
		elif row.get(field) != value:
			return False
	return True


def _get_all(doctype, *args, **kwargs):
	# frappe/__init__.py get_all sets ignore_permissions and does not apply a
	# page length when the caller passes 0. Incoming routing uses that.
	kwargs["ignore_permissions"] = True
	filters = kwargs.get("filters")
	fields = kwargs.get("fields") or ["name"]
	site = _site()
	table = site.users if doctype == "User" else site.voice
	matched = [dict(row) for row in table.values() if _match(row, filters)]
	matched = _sorted_rows(doctype, matched)
	projected = []
	for row in matched:
		projected.append({field: row.get(field) for field in fields})
	return projected


def _db_sql(query, params=None, *args, **kwargs):
	if "tabSessions" not in query:
		raise AssertionError("unexpected SQL in the routing path: {0}".format(query))
	users = []
	if params and params.get("users") is not None:
		users = list(params["users"])
	return [(user,) for user in _site().sessions if user in users]


def _db_get_value(doctype, name, field, **kwargs):
	table = _site().users if doctype == "User" else _site().voice
	row = table.get(name)
	if not row:
		return None
	if isinstance(field, (list, tuple)):
		return {item: row.get(item) for item in field}
	return row.get(field)


def _db_set_value(doctype, name, field, value=None, *args, **kwargs):
	table = _site().users if doctype == "User" else _site().voice
	if isinstance(field, dict):
		table[name].update(field)
	else:
		table[name][field] = value


def _db_get_single_value(doctype, field):
	return None


def _get_doc(doctype, name=None):
	if doctype == "Twilio Settings":
		settings = types.SimpleNamespace(
			enabled=1,
			account_sid="ACplaceholder",
			twiml_sid="APplaceholder",
			api_key="SKplaceholder",
			record_calls="do-not-record",
		)
		settings.get_password = lambda fieldname: "placeholder-" + fieldname
		return settings
	table = _site().users if doctype == "User" else _site().voice
	if name not in table:
		_throw("Record does not exist", ValidationFailed)
	return DeskDoc(table[name])


def _load_meta():
	fields = [dict(field) for field in VOICE_CALL_SETTINGS_FIELDS]
	custom_path = os.path.join(APP_ROOT, "fixtures", "custom_field.json")
	with open(custom_path) as handle:
		for custom in json.load(handle):
			if custom.get("dt") == "Voice Call Settings" and int(custom.get("docstatus") or 0) < 2:
				merged = dict(custom)
				merged["is_custom_field"] = 1
				fields.append(merged)
	setter_path = os.path.join(APP_ROOT, "fixtures", "property_setter.json")
	with open(setter_path) as handle:
		setters = json.load(handle)
	for setter in setters:
		if setter.get("doc_type") != "Voice Call Settings":
			continue
		if setter.get("doctype_or_field") != "DocField":
			continue
		for field in fields:
			if field.get("fieldname") == setter.get("field_name"):
				field[setter.get("property")] = _cast_property(setter.get("property_type"), setter.get("value"))
				break
	return fields


def _cast_property(property_type, value):
	if property_type == "Int":
		return int(value)
	if property_type == "Check":
		return int(value or 0)
	return value


def _permlevel(field):
	return int(field.get("permlevel") or 0)


def _app_hooks():
	return importlib.import_module("twilio_integration.hooks")


def _import_attr(method_string):
	module_name, name = method_string.rsplit(".", 1)
	module = importlib.import_module(module_name)
	return getattr(module, name)


def _controller_validate():
	hooks = _app_hooks()
	overrides = getattr(hooks, "override_doctype_class", None) or {}
	paths = overrides.get("Voice Call Settings")
	if not paths:
		return None
	if not isinstance(paths, list):
		paths = [paths]
	controller = _import_attr(paths[-1])
	if "validate" not in controller.__dict__:
		return None
	return controller.validate


def _doc_event_handlers(method):
	hooks = _app_hooks()
	events = getattr(hooks, "doc_events", None) or {}
	found = []
	for key in ("Voice Call Settings", "*"):
		block = events.get(key) or {}
		handlers = block.get(method) or []
		if not isinstance(handlers, list):
			handlers = [handlers]
		found.extend(handlers)
	return found


def _has_permission_hooks():
	hooks = _app_hooks()
	mapping = getattr(hooks, "has_permission", None) or {}
	handlers = mapping.get("Voice Call Settings") or []
	if not isinstance(handlers, list):
		handlers = [handlers]
	return handlers


def _call_with_known_args(fn, positional, keywords):
	spec = inspect.getfullargspec(fn)
	if spec.varargs:
		args = positional
	else:
		args = positional[:len(spec.args)]
	if spec.varkw:
		return fn(*args, **keywords)
	accepted = {key: value for key, value in keywords.items() if key in spec.args}
	return fn(*args, **accepted)


def _role_permissions(user):
	# frappe/permissions.py get_role_permissions: only permlevel 0 rows grant
	# document write. if_owner is not set on Voice Call Settings.
	if user == "Administrator":
		return {"read": 1, "write": 1, "create": 1, "delete": 1, "if_owner": {}}
	roles = set(_get_roles(user))
	applicable = [
		perm for perm in VOICE_CALL_SETTINGS_PERMISSIONS
		if perm.get("role") in roles and int(perm.get("permlevel") or 0) == 0
	]
	has_if_owner = any(perm.get("if_owner") for perm in applicable)
	result = {"if_owner": {}}
	for ptype in ("read", "write", "create", "delete"):
		allowed = any(perm.get(ptype) for perm in applicable)
		result[ptype] = 1 if allowed else 0
		if allowed and has_if_owner and not any(
			perm.get(ptype) and not perm.get("if_owner") for perm in applicable
		) and ptype != "create":
			result["if_owner"][ptype] = 1
			result[ptype] = 1 if ptype in ("select", "read") else 0
	return result


def _controller_allows(doc, ptype, user):
	# frappe/permissions.py has_controller_permissions. None means the hook
	# did not decide. Only an explicit False denies.
	decision = None
	for method in _has_permission_hooks():
		fn = _import_attr(method)
		result = _call_with_known_args(fn, (), {"doc": doc, "ptype": ptype, "user": user})
		if result is not None:
			decision = result
			break
	return decision


def _document_allows(doc, ptype, user):
	# frappe/permissions.py get_doc_permissions. No User Permission rules are
	# configured, so has_user_permission returns True before link checks.
	if _controller_allows(doc, ptype, user) is False:
		return False
	permissions = _role_permissions(user)
	owner = (doc.get("owner") or "").lower()
	if owner == (user or "").lower():
		permissions = dict(permissions)
		permissions.update(permissions.get("if_owner") or {})
	return bool(permissions.get(ptype))


def _require_session(user):
	# frappe/handler.py is_whitelisted: Guest cannot call a method that was
	# not marked allow_guest. savedocs, set_value, save, bulk_update, and
	# insert are not allow_guest.
	if user == "Guest":
		raise PermissionDenied("Not permitted")
	sys.modules["frappe"].session.user = user
	_site().session_user = user


def _reset_high_permlevel_fields(doc, latest):
	# frappe/model/document.py validate_higher_perm_levels and
	# base_document.py reset_values_if_no_permlevel_access.
	if doc.flags.ignore_permissions:
		return
	roles = set(_get_roles())
	access = set()
	for perm in VOICE_CALL_SETTINGS_PERMISSIONS:
		level = int(perm.get("permlevel") or 0)
		if perm.get("role") in roles and level > 0 and perm.get("write"):
			access.add(level)
	for field in _load_meta():
		level = _permlevel(field)
		if level <= 0 or field.get("fieldtype") in DISPLAY_FIELDTYPES:
			continue
		if level not in access:
			source = latest if latest is not None else {}
			default = field.get("default")
			doc.set(field.get("fieldname"), source.get(field.get("fieldname"), default))


def _validate_selects(doc):
	# frappe/model/base_document.py _validate_selects. A Select with no
	# options is skipped by `not (value and df.options)`.
	for field in _load_meta():
		if field.get("fieldtype") != "Select" or field.get("fieldname") == "naming_series":
			continue
		if not (doc.get(field.get("fieldname")) and field.get("options")):
			continue
		options = (field.get("options") or "").split("\n")
		if not filter(None, options):
			continue
		value = str(doc.get(field.get("fieldname"))).strip()
		doc.set(field.get("fieldname"), value)
		if value not in options:
			_throw("{0} cannot be {1}".format(field.get("fieldname"), value), ValidationFailed)


def _validate_mandatory(doc):
	for field in _load_meta():
		if not field.get("reqd"):
			continue
		value = doc.get(field.get("fieldname"))
		if value in (None, []) or not str(value).strip():
			raise MandatoryMissing(field.get("fieldname"))


def _run_validate_hooks(doc):
	previous = None
	if doc.get("name") and doc.get("name") in _site().voice and not doc.is_new():
		previous = DeskDoc(_site().voice[doc.get("name")])
	doc._doc_before_save = previous
	controller_validate = _controller_validate()
	if controller_validate:
		controller_validate(doc)
	for method in _doc_event_handlers("validate"):
		fn = _import_attr(method)
		_call_with_known_args(fn, (doc, "validate"), {})


def _check_latest(doc):
	if doc.is_new():
		return
	current = _site().voice.get(doc.get("name"))
	if not current:
		_throw("Record does not exist", ValidationFailed)
	# set_user_and_timestamp copies the client modified into _original_modified
	# before check_if_latest compares it with the database value.
	original = doc.get("modified")
	if current.get("modified") and original and str(current.get("modified")) != str(original):
		raise ValidationFailed("Document has been modified")


def _persist(doc):
	data = dict(doc._data)
	data.pop("__islocal", None)
	data["doctype"] = "Voice Call Settings"
	name = data.get("name")
	_site().voice[name] = data


def save_document(user, doc, is_insert=False):
	_require_session(user)
	if is_insert:
		doc.set("__islocal", True)
		if not _document_allows(doc, "create", user):
			raise PermissionDenied("Not permitted")
		# autoname field:user runs before higher permlevel values are reset.
		if not doc.get("name"):
			doc.set("name", doc.get("user"))
		_reset_high_permlevel_fields(doc, latest={})
		_run_validate_hooks(doc)
		_validate_selects(doc)
		_validate_mandatory(doc)
		if doc.get("name") in _site().voice:
			raise ValidationFailed("Duplicate Voice Call Settings")
		_persist(doc)
		return doc

	if not _document_allows(doc, "write", user):
		raise PermissionDenied("Not permitted")
	_check_latest(doc)
	latest_row = _site().voice.get(doc.get("name"))
	latest = dict(latest_row) if latest_row else {}
	_reset_high_permlevel_fields(doc, latest)
	_run_validate_hooks(doc)
	_validate_selects(doc)
	_validate_mandatory(doc)
	_persist(doc)
	return doc


def api_set_value(user, doctype, name, fieldname, value=None):
	# frappe/client.py set_value loads the named document, then save().
	_require_session(user)
	if not value:
		values = fieldname
		if isinstance(fieldname, str):
			try:
				values = json.loads(fieldname)
			except ValueError:
				values = {fieldname: ""}
	else:
		values = {fieldname: value}
	doc = _get_doc(doctype, name)
	doc.update(values)
	return save_document(user, doc)


def api_savedocs(user, document):
	# frappe/desk/form/save.py savedocs builds the document from the client
	# JSON and calls save().
	_require_session(user)
	doc = DeskDoc(document)
	return save_document(user, doc)


def api_client_save(user, document):
	# frappe/client.py save.
	_require_session(user)
	if isinstance(document, str):
		document = json.loads(document)
	doc = DeskDoc(document)
	return save_document(user, doc)


def api_bulk_update(user, docs_json):
	# frappe/client.py bulk_update. Failures are collected and not re-raised.
	_require_session(user)
	docs = json.loads(docs_json)
	failed = []
	for incoming in docs:
		try:
			values = {key: val for key, val in incoming.items() if key not in ("doctype", "docname")}
			doc = _get_doc(incoming["doctype"], incoming["docname"])
			doc.update(values)
			save_document(user, doc)
		except Exception:
			failed.append(incoming.get("docname"))
	return failed


def api_insert(user, document):
	_require_session(user)
	if isinstance(document, str):
		document = json.loads(document)
	doc = DeskDoc(document)
	return save_document(user, doc, is_insert=True)


def _install_handler():
	_install_import_stubs()
	# The inner package __init__ imports the HTTP API, which is not on this
	# path. Register the package so twilio_handler.py and its relative utils
	# import still load from the real files.
	if REPO_ROOT not in sys.path:
		sys.path.insert(0, REPO_ROOT)
	import twilio_integration
	inner_name = "twilio_integration.twilio_integration"
	inner = types.ModuleType(inner_name)
	inner.__path__ = [os.path.join(APP_ROOT, "twilio_integration")]
	inner.__package__ = inner_name
	sys.modules[inner_name] = inner
	from twilio_integration.twilio_integration.twilio_handler import IncomingCall
	return IncomingCall


INCOMING_CALL = _install_handler()


def dial_targets(response):
	root = ET.fromstring(response.to_xml())
	clients = [node.text for node in root.iter("Client")]
	numbers = [node.text for node in root.iter("Number")]
	return clients, numbers


def place_call():
	# The webhook is allow_guest. Routing must not depend on the caller's session.
	sys.modules["frappe"].session.user = "Guest"
	response = INCOMING_CALL(CALLER, COMPANY_NUMBER).process()
	return dial_targets(response)


def standard_site():
	site = Site()
	site.add_user(AGENT, AGENT_MOBILE, "2021-01-01 00:00:00", ["Sales User"])
	site.add_user(ATTACKER, ATTACKER_MOBILE, "2021-06-01 00:00:00", ["Sales User"])
	site.add_voice(AGENT, COMPANY_NUMBER, "Computer", "2021-03-01 00:00:00")
	site.add_voice(ATTACKER, OTHER_NUMBER, "Computer", "2021-03-01 00:00:00")
	site.sessions.update([AGENT, ATTACKER])
	sys.modules["frappe"].site = site
	return site


def _attempt(fn):
	try:
		return fn()
	except (PermissionDenied, ValidationFailed, MandatoryMissing):
		return None


class TestInboundVoiceRoutingAuthorization(unittest.TestCase):
	def setUp(self):
		self.site = standard_site()

	def assert_still_routes_to_agent(self):
		self.assertEqual(self.site.voice[AGENT]["twilio_number"], COMPANY_NUMBER)
		self.assertNotEqual(self.site.voice[ATTACKER]["twilio_number"], COMPANY_NUMBER)
		clients, numbers = place_call()
		self.assertEqual(clients, [AGENT.replace("@", "(at)")])
		self.assertEqual(numbers, [])

	def test_set_value_cannot_clear_or_steal_the_company_number(self):
		_attempt(lambda: api_set_value(
			ATTACKER, "Voice Call Settings", AGENT, "twilio_number", ""))
		_attempt(lambda: api_set_value(
			ATTACKER, "Voice Call Settings", ATTACKER, "twilio_number", COMPANY_NUMBER))
		_attempt(lambda: api_set_value(
			ATTACKER, "Voice Call Settings", ATTACKER, "call_receiving_device", "Phone"))
		self.assert_still_routes_to_agent()

	def test_savedocs_cannot_move_the_company_number(self):
		agent_doc = dict(self.site.voice[AGENT])
		agent_doc["twilio_number"] = ""
		attacker_doc = dict(self.site.voice[ATTACKER])
		attacker_doc["twilio_number"] = COMPANY_NUMBER
		attacker_doc["call_receiving_device"] = "Phone"
		_attempt(lambda: api_savedocs(ATTACKER, agent_doc))
		_attempt(lambda: api_savedocs(ATTACKER, attacker_doc))
		self.assert_still_routes_to_agent()

	def test_client_save_cannot_move_the_company_number(self):
		agent_doc = dict(self.site.voice[AGENT])
		agent_doc["twilio_number"] = ""
		attacker_doc = dict(self.site.voice[ATTACKER])
		attacker_doc["twilio_number"] = COMPANY_NUMBER
		_attempt(lambda: api_client_save(ATTACKER, agent_doc))
		_attempt(lambda: api_client_save(ATTACKER, json.dumps(attacker_doc)))
		self.assert_still_routes_to_agent()

	def test_bulk_update_cannot_clear_every_agent(self):
		payload = json.dumps([
			{"doctype": "Voice Call Settings", "docname": AGENT, "twilio_number": ""},
			{"doctype": "Voice Call Settings", "docname": ATTACKER, "twilio_number": COMPANY_NUMBER},
		])
		api_bulk_update(ATTACKER, payload)
		self.assert_still_routes_to_agent()

	def test_own_row_update_does_not_take_the_live_call(self):
		# User sort is modified DESC, and get_twilio_number_owners merges on
		# that order. The attacker is the newer User and is logged in, so a
		# successful copy of the company number onto their own row makes
		# IncomingCall dial them first.
		_attempt(lambda: api_set_value(
			ATTACKER, "Voice Call Settings", ATTACKER, "twilio_number", COMPANY_NUMBER))
		self.assert_still_routes_to_agent()

	def test_system_manager_assignment_is_what_the_handler_dials(self):
		self.site.roles["manager@example.com"] = ["System Manager"]
		self.site.add_user("manager@example.com", None, "2021-01-02 00:00:00", ["System Manager"])
		api_set_value("manager@example.com", "Voice Call Settings", AGENT, "twilio_number", "")
		api_set_value(
			"manager@example.com", "Voice Call Settings", ATTACKER, "twilio_number", COMPANY_NUMBER)
		api_set_value(
			"manager@example.com", "Voice Call Settings", ATTACKER, "call_receiving_device", "Phone")
		self.assertEqual(self.site.voice[AGENT]["twilio_number"], "")
		self.assertEqual(self.site.voice[ATTACKER]["twilio_number"], COMPANY_NUMBER)
		clients, numbers = place_call()
		self.assertEqual(clients, [])
		self.assertEqual(numbers, [ATTACKER_MOBILE])

	def test_guest_cannot_write_voice_settings(self):
		with self.assertRaises(PermissionDenied):
			api_set_value("Guest", "Voice Call Settings", AGENT, "twilio_number", "")
		self.assertEqual(self.site.voice[AGENT]["twilio_number"], COMPANY_NUMBER)
		clients, numbers = place_call()
		self.assertEqual(clients, [AGENT.replace("@", "(at)")])
		self.assertEqual(numbers, [])

	def test_insert_cannot_add_another_route_for_the_company_number(self):
		_attempt(lambda: api_insert(ATTACKER, {
			"doctype": "Voice Call Settings",
			"user": ATTACKER,
			"twilio_number": COMPANY_NUMBER,
			"call_receiving_device": "Phone",
		}))
		names = [
			row["name"] for row in self.site.voice.values()
			if row.get("twilio_number") == COMPANY_NUMBER
		]
		self.assertEqual(names, [AGENT])
		clients, numbers = place_call()
		self.assertEqual(clients, [AGENT.replace("@", "(at)")])
		self.assertEqual(numbers, [])


if __name__ == "__main__":
	unittest.main()
