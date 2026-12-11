# CSRF tests for the whitelisted call-log update.
#
# These tests fail while a logged-in browser can change a Call Log with a
# top-level GET that carries no CSRF token. They pass once that method rejects
# the GET and only a user who may write that Call Log can save it.
#
# Run (Frappe v13.0.0 is the framework this app's manifest leaves unpinned and
# the release tagged three weeks after this commit):
#
#   FRAPPE_V13_PATH=/tmp/frappe-v13 ERPNEXT_V13_PATH=/tmp/erpnext-v13 \
#     /tmp/frappe-venv/bin/python -m pytest \
#     twilio_integration/tests/test_call_status_csrf.py -q

from __future__ import unicode_literals

import datetime
import json
import os
import shutil
import sqlite3
import sys

import pytest
from werkzeug.test import Client
from werkzeug.wrappers import Response

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
FRAPPE_PATH = os.environ.get("FRAPPE_V13_PATH", "/tmp/frappe-v13")
ERPNEXT_PATH = os.environ.get("ERPNEXT_V13_PATH", "/tmp/erpnext-v13")
FAKE_APP_ROOT = "/tmp/csrf-erpnext-app"
SITES_PATH = "/tmp/csrf-sites"
SITE = "testsite"

VICTIM_CALL = "CA11111111111111111111111111111111"
OTHER_CALL = "CA22222222222222222222222222222222"
EMPLOYEE = "employee@example.com"
MANAGER = "manager@example.com"
EMPLOYEE_SID = "sid-employee"
MANAGER_SID = "sid-manager"
CSRF_TOKEN = "placeholder-csrf-token"
ORIGINAL_STATUS = "Ringing"
ORIGINAL_DURATION = "1"
ATTACK_STATUS = "Busy"
TWILIO_DURATION = "42"
TWILIO_STATUS = "completed"

SHARED_CONN = sqlite3.connect(":memory:", check_same_thread=False)
SQL_LOG = []


def _require_sources():
	frappe_init = os.path.join(FRAPPE_PATH, "frappe", "__init__.py")
	call_log = os.path.join(
		ERPNEXT_PATH, "erpnext", "telephony", "doctype", "call_log", "call_log.py"
	)
	call_log_json = os.path.join(
		ERPNEXT_PATH, "erpnext", "telephony", "doctype", "call_log", "call_log.json"
	)
	if not os.path.exists(frappe_init) or not os.path.exists(call_log):
		pytest.fail(
			"Frappe v13.0.0 and ERPNext v13.0.0 sources are required at "
			"{0} and {1}".format(FRAPPE_PATH, ERPNEXT_PATH)
		)
	return call_log, call_log_json


def _install_fake_erpnext(call_log_py):
	"""Package layout so Frappe imports the real Call Log controller.

	crm helpers are only imported by that module. The save path under test
	calls CallLog.validate, which uses frappe's deduplicate_dynamic_links,
	and CallLog.on_update. Those crm helpers are not called for a status update.
	"""
	if os.path.isdir(FAKE_APP_ROOT):
		shutil.rmtree(FAKE_APP_ROOT)
	package = os.path.join(FAKE_APP_ROOT, "erpnext")
	call_log_dir = os.path.join(package, "telephony", "doctype", "call_log")
	crm_utils = os.path.join(package, "crm", "doctype", "utils")
	crm_lead = os.path.join(package, "crm", "doctype", "lead")
	for path in (call_log_dir, crm_utils, crm_lead):
		os.makedirs(path)
	for path in (
		package,
		os.path.join(package, "telephony"),
		os.path.join(package, "telephony", "doctype"),
		call_log_dir,
		os.path.join(package, "crm"),
		os.path.join(package, "crm", "doctype"),
		crm_utils,
		crm_lead,
	):
		open(os.path.join(path, "__init__.py"), "w").close()
	shutil.copy(call_log_py, os.path.join(call_log_dir, "call_log.py"))
	with open(os.path.join(package, "modules.txt"), "w") as handle:
		handle.write("Telephony\n")
	with open(os.path.join(package, "hooks.py"), "w") as handle:
		handle.write(
			"app_name = 'erpnext'\n"
			"app_title = 'ERPNext'\n"
			"app_publisher = 'Frappe'\n"
			"app_description = 'Call Log controller package for tests'\n"
			"app_email = 'developers@example.com'\n"
			"app_license = 'MIT'\n"
		)
	with open(os.path.join(crm_utils, "__init__.py"), "w") as handle:
		handle.write(
			"def strip_number(number):\n"
			"    return number\n"
			"def get_scheduled_employees_for_popup(medium):\n"
			"    return []\n"
		)
	with open(os.path.join(crm_lead, "lead.py"), "w") as handle:
		handle.write(
			"def get_lead_with_phone_number(number):\n"
			"    return None\n"
		)
	# Drop a previously imported stub so the copied controller is what loads.
	for name in list(sys.modules):
		if name == "erpnext" or name.startswith("erpnext."):
			del sys.modules[name]
	if FAKE_APP_ROOT not in sys.path:
		sys.path.insert(0, FAKE_APP_ROOT)


def _prepare_import_paths():
	for path in (REPO_ROOT, FRAPPE_PATH):
		if path not in sys.path:
			sys.path.insert(0, path)


class CursorWrap(object):
	def __init__(self, cursor):
		self._cursor = cursor

	def __getattr__(self, name):
		return getattr(self._cursor, name)

	def execute(self, query, values=None):
		import re

		SQL_LOG.append(query)
		translated = re.sub(r"\bNOW\(\)", "datetime('now')", query, flags=re.IGNORECASE)
		translated = re.sub(r"\s+for update\b", "", translated, flags=re.IGNORECASE)
		translated = translated.replace("START TRANSACTION", "BEGIN")
		verb = translated.strip().split(None, 1)[0].lower() if translated.strip() else ""
		if verb in ("commit", "rollback"):
			try:
				getattr(SHARED_CONN, verb)()
			except sqlite3.OperationalError:
				# MariaDB accepts COMMIT and ROLLBACK with no open transaction.
				pass
			return
		if verb == "begin":
			try:
				self._cursor.execute("BEGIN")
			except sqlite3.OperationalError:
				pass
			return
		if values is None:
			bound = None
		elif isinstance(values, dict):
			translated = re.sub(r"%\((\w+)\)s", r":\1", translated)
			bound = values
		else:
			translated = translated.replace("%s", "?")
			if not isinstance(values, (list, tuple)):
				values = (values,)
			bound = tuple(values)
		try:
			if bound is None:
				return self._cursor.execute(translated)
			return self._cursor.execute(translated, bound)
		except sqlite3.OperationalError as exc:
			raise sqlite3.OperationalError("{0} :: {1}".format(exc, translated))


class MemoryCache(object):
	"""Redis stand-in matching frappe.utils.redis_wrapper.RedisWrapper.

	Values live in this object so they survive frappe.init clearing local.cache.
	The session lookup, expiry math, and CSRF read stay in Frappe.
	"""

	def __init__(self):
		self.kv = {}
		self.hashes = {}

	def make_key(self, key, user=None, shared=False):
		import frappe

		if shared:
			return key
		if user:
			if user is True:
				user = frappe.session.user
			key = "user:{0}:{1}".format(user, key)
		db_name = getattr(frappe.conf, "db_name", None) or "testdb"
		return "{0}|{1}".format(db_name, key).encode("utf-8")

	def hset(self, name, key, value, shared=False):
		import frappe

		if key is None:
			return
		hashed = self.make_key(name, shared=shared)
		stored = self.hashes.setdefault(hashed, {})
		# Keep the DocType meta seeded from the JSON. Frappe rewrites this
		# hash with as_dict(), and rebuilding that pulls DocField from the
		# database, which this stand-in does not host.
		if name == "meta" and key in stored:
			value = stored[key]
		bucket = frappe.local.cache.setdefault(hashed, {})
		bucket[key] = value
		stored[key] = value

	def hget(self, name, key, generator=None, shared=False):
		import frappe

		hashed = self.make_key(name, shared=shared)
		local_bucket = frappe.local.cache.setdefault(hashed, {})
		if not key:
			return None
		if key in local_bucket:
			return local_bucket[key]
		value = self.hashes.get(hashed, {}).get(key)
		if value:
			local_bucket[key] = value
		elif generator:
			value = generator()
			self.hset(name, key, value, shared=shared)
		return value

	def hdel(self, name, key, shared=False):
		import frappe

		hashed = self.make_key(name, shared=shared)
		self.hashes.get(hashed, {}).pop(key, None)
		frappe.local.cache.get(hashed, {}).pop(key, None)

	def set_value(self, key, val, user=None, expires_in_sec=None):
		import frappe

		stored = self.make_key(key, user=user)
		if not expires_in_sec:
			frappe.local.cache[stored] = val
		self.kv[stored] = val

	def get_value(self, key, generator=None, user=None, expires=False):
		import frappe

		original = key
		stored = self.make_key(key, user=user)
		if stored in frappe.local.cache:
			return frappe.local.cache[stored]
		val = self.kv.get(stored)
		if not expires:
			if val is None and generator:
				val = generator()
				self.set_value(original, val, user=user)
			else:
				frappe.local.cache[stored] = val
		return val

	def delete_value(self, keys, user=None, make_keys=True, shared=False):
		if not isinstance(keys, (list, tuple)):
			keys = (keys,)
		for key in keys:
			stored = self.make_key(key, user=user, shared=shared) if make_keys else key
			self.kv.pop(stored, None)
			self.hashes.pop(stored, None)

	def get_keys(self, key):
		return []


def _quote_ident(name):
	return "`" + name.replace("`", "``") + "`"


_INTEGER_COLUMNS = {
	"custom", "issingle", "istable", "is_tree", "is_submittable", "enabled",
	"docstatus", "idx", "duration", "track_changes",
}


def _create_table(table, columns):
	if "modified" not in columns:
		columns = list(columns) + ["modified"]
	defs = ", ".join(
		_quote_ident(column) + (" INTEGER" if column in _INTEGER_COLUMNS else " TEXT")
		for column in columns
	)
	SHARED_CONN.execute("CREATE TABLE IF NOT EXISTS {0} ({1})".format(_quote_ident(table), defs))


def _insert(table, row):
	columns = list(row.keys())
	sql = "INSERT INTO {0} ({1}) VALUES ({2})".format(
		_quote_ident(table),
		", ".join(_quote_ident(column) for column in columns),
		", ".join("?" for _ in columns),
	)
	SHARED_CONN.execute(sql, tuple(row[column] for column in columns))
	SHARED_CONN.commit()


def _seed_database():
	SHARED_CONN.executescript(
		"""
		DROP TABLE IF EXISTS `tabCall Log`;
		DROP TABLE IF EXISTS `tabUser`;
		DROP TABLE IF EXISTS `tabHas Role`;
		DROP TABLE IF EXISTS `tabDocType`;
		DROP TABLE IF EXISTS `tabSingles`;
		DROP TABLE IF EXISTS `tabWorkflow`;
		DROP TABLE IF EXISTS `tabDynamic Link`;
		DROP TABLE IF EXISTS `tabDefaultValue`;
		DROP TABLE IF EXISTS `tabSessions`;
		"""
	)
	_create_table(
		"tabCall Log",
		[
			"name", "owner", "creation", "modified", "modified_by", "parent",
			"parentfield", "parenttype", "idx", "docstatus", "id", "from", "to",
			"medium", "start_time", "end_time", "type", "customer", "status",
			"duration", "recording_url", "summary", "_user_tags", "_comments",
			"_assign", "_liked_by", "_seen",
		],
	)
	_create_table(
		"tabUser",
		[
			"name", "owner", "creation", "modified", "modified_by", "parent",
			"parentfield", "parenttype", "idx", "docstatus", "enabled", "email",
			"first_name", "last_name", "user_image", "user_type", "restrict_ip",
			"last_login", "last_ip", "last_active", "simultaneous_sessions",
			"bypass_restrict_ip_check_if_2fa_enabled", "mobile_no", "username",
			"language",
		],
	)
	_create_table(
		"tabHas Role",
		[
			"name", "owner", "creation", "modified", "modified_by", "parent",
			"parenttype", "parentfield", "idx", "docstatus", "role",
		],
	)
	_create_table(
		"tabDocType",
		["name", "module", "custom", "issingle", "istable", "is_tree", "is_submittable"],
	)
	_create_table("tabSingles", ["doctype", "field", "value"])
	_create_table("tabWorkflow", ["name", "document_type", "is_active"])
	_create_table(
		"tabDynamic Link",
		["name", "parent", "parenttype", "parentfield", "idx", "link_doctype", "link_name"],
	)
	_create_table("tabDefaultValue", ["name", "parent", "defkey", "defvalue", "creation"])
	_create_table("tabLanguage", ["name", "language_name", "enabled"])
	_create_table(
		"tabSessions",
		["name", "user", "sid", "sessiondata", "lastupdate", "status", "device"],
	)
	_insert("tabLanguage", {"name": "en", "language_name": "English", "enabled": "1"})

	def call_row(name, status, duration):
		return {
			"name": name,
			"id": name,
			"owner": MANAGER,
			"creation": "2021-03-11 10:00:00",
			"modified": "2021-03-11 10:00:00",
			"modified_by": "Administrator",
			"docstatus": "0",
			"idx": "0",
			"status": status,
			"duration": duration,
			"from": "+15550001111",
			"to": "+15550002222",
			"type": "Incoming",
			"medium": "Twilio",
		}

	_insert("tabCall Log", call_row(VICTIM_CALL, ORIGINAL_STATUS, ORIGINAL_DURATION))
	_insert("tabCall Log", call_row(OTHER_CALL, "Queued", "5"))

	def user_row(email, first_name):
		return {
			"name": email,
			"email": email,
			"enabled": "1",
			"first_name": first_name,
			"last_name": "User",
			"user_type": "System User",
			"owner": "Administrator",
			"creation": "2021-03-11 09:00:00",
			"modified": "2021-03-11 09:00:00",
			"modified_by": "Administrator",
			"docstatus": "0",
			"idx": "0",
		}

	_insert("tabUser", user_row(EMPLOYEE, "Employee"))
	_insert("tabUser", user_row(MANAGER, "Manager"))
	_insert("tabHas Role", {
		"name": "HR-EMP",
		"parent": EMPLOYEE,
		"parenttype": "User",
		"parentfield": "roles",
		"role": "Employee",
		"idx": "1",
		"docstatus": "0",
	})
	_insert("tabHas Role", {
		"name": "HR-MGR",
		"parent": MANAGER,
		"parenttype": "User",
		"parentfield": "roles",
		"role": "System Manager",
		"idx": "1",
		"docstatus": "0",
	})
	for name, module, custom, issingle in (
		("Call Log", "Telephony", 0, 0),
		("Twilio Settings", "Twilio Integration", 0, 1),
		("User", "Core", 0, 0),
		("DocField", "Core", 0, 0),
		("DocPerm", "Core", 0, 0),
	):
		_insert("tabDocType", {
			"name": name,
			"module": module,
			"custom": custom,
			"issingle": issingle,
			"istable": 0,
			"is_tree": 0,
			"is_submittable": 0,
		})
	for field, value in (
		("enabled", "1"),
		("account_sid", "ACplaceholder"),
		("twiml_sid", "APplaceholder"),
		("api_key", "SKplaceholder"),
		("api_secret", "placeholder-api-secret"),
		("auth_token", "placeholder-auth-token"),
	):
		_insert("tabSingles", {"doctype": "Twilio Settings", "field": field, "value": value})


class _ChildMeta(object):
	"""Stand-in so synthetic field rows do not load DocField from the database."""

	issingle = 0
	istable = 0

	def get_table_fields(self):
		return []

	def get_field(self, fieldname):
		return None

	def get_valid_columns(self):
		return ["name", "fieldname", "fieldtype", "options", "permlevel", "role"]


def _as_base_document(row, child_doctype):
	from frappe.model.base_document import BaseDocument

	copied = dict(row)
	copied["permlevel"] = copied.get("permlevel") or 0
	copied["doctype"] = child_doctype
	copied["docstatus"] = 0
	copied["idx"] = copied.get("idx") or 1
	copied["unique"] = copied.get("unique") or 0
	copied["name"] = copied.get("name") or copied.get("fieldname") or copied.get("role") or child_doctype
	document = BaseDocument(copied)
	document._meta = _ChildMeta()
	return document


def _field_dict(field):
	return _as_base_document(field, "DocField")


def _perm_dict(perm):
	return _as_base_document(perm, "DocPerm")


def _meta_dict(doctype_json, **overrides):
	meta = dict(doctype_json)
	meta["fields"] = [_field_dict(field) for field in doctype_json.get("fields", [])]
	meta["permissions"] = [_perm_dict(perm) for perm in doctype_json.get("permissions", [])]
	meta["links"] = []
	meta["actions"] = []
	meta.setdefault("issingle", 0)
	meta.setdefault("istable", 0)
	meta.setdefault("is_submittable", 0)
	meta.setdefault("allow_import", 0)
	meta.update(overrides)
	return meta


def _load_call_log_meta():
	with open(os.path.join(
		ERPNEXT_PATH, "erpnext", "telephony", "doctype", "call_log", "call_log.json"
	)) as handle:
		return json.load(handle)


def _minimal_meta(name, module, issingle=0):
	return {
		"doctype": "DocType",
		"name": name,
		"module": module,
		"issingle": issingle,
		"istable": 0,
		"is_submittable": 0,
		"custom": 0,
		"allow_import": 0,
		"track_changes": 0,
		"fields": [],
		"permissions": [],
		"links": [],
		"actions": [],
	}


def _seed_cache(cache, call_log_json):
	import frappe

	installed = json.dumps(["frappe", "erpnext", "twilio_integration"])
	defaults = frappe._dict(installed_apps=installed)
	for parent in ("__default", "__global", EMPLOYEE, MANAGER, "Administrator", "Guest"):
		cache.hset("defaults", parent, defaults if parent in ("__default", "__global") else frappe._dict())
	cache.set_value("server_script_map", {"permission_query": {}})
	cache.set_value("webhooks", {})
	cache.hset("notifications", "Call Log", [])
	cache.set_value("time_zone", "UTC")
	cache.set_value("languages", ["en"])
	cache.set_value("system_settings", frappe._dict())
	stamp = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S.%f")
	cache.hset("meta", "Call Log", _meta_dict(call_log_json, track_changes=1))
	cache.hset("meta", "Energy Point Settings", _meta_dict(
		_minimal_meta("Energy Point Settings", "Social", 1),
		issingle=1,
		fields=[_field_dict({"fieldname": "enabled", "fieldtype": "Check", "permlevel": 0})],
	))
	cache.hset("meta", "Twilio Settings", _meta_dict(_minimal_meta("Twilio Settings", "Twilio Integration", 1), issingle=1))
	user_fields = [
		{"fieldname": "enabled", "fieldtype": "Check", "permlevel": 0},
		{"fieldname": "email", "fieldtype": "Data", "permlevel": 0},
		{"fieldname": "first_name", "fieldtype": "Data", "permlevel": 0},
		{"fieldname": "last_name", "fieldtype": "Data", "permlevel": 0},
		{"fieldname": "user_image", "fieldtype": "Data", "permlevel": 0},
		{"fieldname": "user_type", "fieldtype": "Data", "permlevel": 0},
		{"fieldname": "restrict_ip", "fieldtype": "Small Text", "permlevel": 0},
		{"fieldname": "roles", "fieldtype": "Table", "options": "Has Role", "permlevel": 0},
	]
	user_meta = _minimal_meta("User", "Core")
	user_meta["fields"] = user_fields
	cache.hset("meta", "User", _meta_dict(user_meta))
	cache.hset("meta", "Has Role", _meta_dict(_minimal_meta("Has Role", "Core")))
	for sid, user in ((EMPLOYEE_SID, EMPLOYEE), (MANAGER_SID, MANAGER)):
		cache.hset("session", sid, frappe._dict({
			"sid": sid,
			"user": user,
			"data": frappe._dict({
				"user": user,
				"csrf_token": CSRF_TOKEN,
				"last_updated": stamp,
				"session_expiry": "06:00:00",
				"device": "desktop",
				"full_name": user,
				"user_type": "System User",
			}),
		}))


def _write_sites():
	site_path = os.path.join(SITES_PATH, SITE)
	os.makedirs(site_path, exist_ok=True)
	with open(os.path.join(SITES_PATH, "apps.txt"), "w") as handle:
		handle.write("frappe\nerpnext\ntwilio_integration\n")
	with open(os.path.join(site_path, "apps.txt"), "w") as handle:
		handle.write("frappe\nerpnext\ntwilio_integration\n")
	with open(os.path.join(site_path, "site_config.json"), "w") as handle:
		json.dump({
			"db_name": "testdb",
			"db_password": "placeholder-db-password",
			"disable_global_search": 1,
		}, handle)


def _patch_framework(cache):
	import frappe
	import frappe.database
	from frappe.database.mariadb.database import MariaDBDatabase
	from twilio.http.http_client import TwilioHttpClient
	from twilio.http.response import Response as TwilioResponse

	def connect(self):
		self.cur_db_name = self.user
		self._conn = SHARED_CONN
		self._cursor = CursorWrap(SHARED_CONN.cursor())
		frappe.local.rollback_observers = []

	def close(self):
		self._cursor = None
		self._conn = None

	def get_tables(self):
		rows = SHARED_CONN.execute(
			"SELECT name FROM sqlite_master WHERE type='table'"
		).fetchall()
		return {row[0] for row in rows}

	def get_db_table_columns(self, table):
		rows = SHARED_CONN.execute("PRAGMA table_info(" + _quote_ident(table) + ")").fetchall()
		return [row[1] for row in rows]

	MariaDBDatabase.connect = connect
	MariaDBDatabase.close = close
	MariaDBDatabase.get_tables = get_tables
	MariaDBDatabase.get_db_table_columns = get_db_table_columns

	def get_db(*args, **kwargs):
		return MariaDBDatabase()

	frappe.database.get_db = get_db
	frappe.cache = lambda: cache

	real_init = frappe.init

	def init(*args, **kwargs):
		real_init(*args, **kwargs)
		frappe.flags.in_test = True

	frappe.init = init

	def request(self, method, url, params=None, data=None, headers=None, auth=None,
		timeout=None, allow_redirects=False):
		# Real CallContext.fetch issues GET /Accounts/{account}/Calls/{sid}.json.
		if not url.endswith(".json") or "/Calls/" not in url:
			raise AssertionError("unexpected Twilio URL " + url)
		call_sid = url.rsplit("/", 1)[-1].replace(".json", "")
		body = json.dumps({
			"sid": call_sid,
			"account_sid": "ACplaceholder",
			"status": TWILIO_STATUS,
			"duration": TWILIO_DURATION,
			"from": "+15550001111",
			"to": "+15550002222",
			"direction": "inbound",
		})
		return TwilioResponse(200, body)

	TwilioHttpClient.request = request

	import frappe.app as frappe_app
	frappe_app._sites_path = SITES_PATH
	frappe_app._site = SITE
	return frappe_app


def _reset_calls():
	SHARED_CONN.execute(
		"UPDATE `tabCall Log` SET status = ?, duration = ? WHERE name = ?",
		(ORIGINAL_STATUS, ORIGINAL_DURATION, VICTIM_CALL),
	)
	SHARED_CONN.execute(
		"UPDATE `tabCall Log` SET status = ?, duration = ? WHERE name = ?",
		("Queued", "5", OTHER_CALL),
	)
	SHARED_CONN.commit()


def _call_row(name):
	row = SHARED_CONN.execute(
		"SELECT status, duration FROM `tabCall Log` WHERE name = ?",
		(name,),
	).fetchone()
	return {"status": row[0], "duration": str(row[1])}


def _call_count():
	return SHARED_CONN.execute("SELECT COUNT(*) FROM `tabCall Log`").fetchone()[0]


@pytest.fixture(scope="session")
def world():
	call_log_py, _json_path = _require_sources()
	_prepare_import_paths()
	_install_fake_erpnext(call_log_py)
	_write_sites()
	_seed_database()
	os.makedirs("/agent/repos/logs", exist_ok=True)
	import frappe
	cache = MemoryCache()
	frappe.cache = lambda: cache
	# conf.db_name is read by make_key. Seed after a throwaway init so the key
	# prefix matches the site, then drop that local so the request inits cleanly.
	frappe.init(SITE, sites_path=SITES_PATH)
	_seed_cache(cache, _load_call_log_meta())
	frappe.destroy()
	app = _patch_framework(cache)
	client = Client(app.application, Response, use_cookies=False)
	return {"client": client, "frappe": frappe}


def _dispatch(world, method, call_sid, user_sid=None, csrf=None, status=None, extra_args=None,
	same_origin=False):
	import frappe

	_reset_calls()
	# init() is a no-op once a previous request left the process initialised.
	if getattr(frappe.local, "initialised", None):
		frappe.destroy()
	params = {"call_sid": call_sid}
	if status is not None:
		params["status"] = status
	if extra_args:
		params.update(extra_args)
	headers = {
		"Host": SITE,
		"Accept": "application/json",
		"Referer": "https://attacker.example/phish" if not same_origin else "http://testsite/app",
	}
	if user_sid:
		headers["Cookie"] = "sid=" + user_sid
	if same_origin:
		headers["Origin"] = "http://testsite"
	else:
		headers["Origin"] = "https://attacker.example"
		headers["Sec-Fetch-Site"] = "cross-site"
		headers["Sec-Fetch-Mode"] = "navigate"
		headers["Sec-Fetch-Dest"] = "document"
	if csrf:
		headers["X-Frappe-CSRF-Token"] = csrf
	SQL_LOG[:] = []
	response = world["client"].open(
		path="/api/method/twilio_integration.twilio_integration.api.update_call_log",
		method=method,
		query_string=params if method == "GET" else None,
		data=params if method != "GET" else None,
		headers=headers,
		content_type="application/x-www-form-urlencoded",
	)
	return response


def test_session_cookie_is_samesite_lax(world):
	"""The sid cookie Frappe writes is SameSite=Lax, so a browser sends it on
	a top-level cross-site GET. CookieManager.set_cookie defaults samesite to Lax
	and init_cookies does not override it.
	"""
	import frappe
	from frappe.auth import CookieManager

	if getattr(frappe.local, "initialised", None):
		frappe.destroy()
	frappe.init(SITE, sites_path=SITES_PATH)
	frappe.local.session = frappe._dict({
		"sid": EMPLOYEE_SID,
		"user": EMPLOYEE,
		"data": frappe._dict({"device": "desktop"}),
	})
	manager = CookieManager()
	frappe.local.cookie_manager = manager
	manager.init_cookies()
	assert manager.cookies["sid"]["samesite"] == "Lax"
	assert manager.cookies["sid"]["httponly"] is True
	frappe.destroy()


def test_cross_site_get_from_employee_does_not_change_call(world):
	response = _dispatch(
		world, "GET", VICTIM_CALL, user_sid=EMPLOYEE_SID, status=ATTACK_STATUS
	)
	victim = _call_row(VICTIM_CALL)
	other = _call_row(OTHER_CALL)
	assert response.status_code < 500, (response.status_code, response.get_data(as_text=True)[:2000], SQL_LOG[-8:])
	assert victim["status"] == ORIGINAL_STATUS
	assert victim["duration"] == ORIGINAL_DURATION
	assert other["status"] == "Queued"
	assert other["duration"] == "5"


def test_cross_site_get_from_system_manager_does_not_change_call(world):
	response = _dispatch(
		world, "GET", VICTIM_CALL, user_sid=MANAGER_SID, status=ATTACK_STATUS
	)
	victim = _call_row(VICTIM_CALL)
	assert response.status_code >= 400 or victim["status"] == ORIGINAL_STATUS
	assert victim["status"] == ORIGINAL_STATUS
	assert victim["duration"] == ORIGINAL_DURATION
	assert _call_row(OTHER_CALL)["status"] == "Queued"


def test_cross_site_get_without_status_does_not_refresh_duration(world):
	_dispatch(world, "GET", VICTIM_CALL, user_sid=EMPLOYEE_SID, status=None)
	victim = _call_row(VICTIM_CALL)
	assert victim["status"] == ORIGINAL_STATUS
	assert victim["duration"] == ORIGINAL_DURATION


def test_post_without_csrf_does_not_change_call(world):
	_dispatch(
		world, "POST", VICTIM_CALL, user_sid=MANAGER_SID, status=ATTACK_STATUS,
		same_origin=True,
	)
	victim = _call_row(VICTIM_CALL)
	assert victim["status"] == ORIGINAL_STATUS
	assert victim["duration"] == ORIGINAL_DURATION


def test_guest_get_does_not_change_call(world):
	_dispatch(world, "GET", VICTIM_CALL, user_sid=None, status=ATTACK_STATUS)
	assert _call_row(VICTIM_CALL)["status"] == ORIGINAL_STATUS


def test_post_with_csrf_without_write_permission_does_not_change_that_call(world):
	_dispatch(
		world, "POST", VICTIM_CALL, user_sid=EMPLOYEE_SID, csrf=CSRF_TOKEN,
		status=ATTACK_STATUS, same_origin=True,
	)
	victim = _call_row(VICTIM_CALL)
	other = _call_row(OTHER_CALL)
	assert victim["status"] == ORIGINAL_STATUS
	assert victim["duration"] == ORIGINAL_DURATION
	assert other["status"] == "Queued"


def test_post_with_csrf_and_write_permission_updates_only_the_named_call(world):
	_dispatch(
		world, "POST", VICTIM_CALL, user_sid=MANAGER_SID, csrf=CSRF_TOKEN,
		status=ATTACK_STATUS, same_origin=True,
	)
	victim = _call_row(VICTIM_CALL)
	other = _call_row(OTHER_CALL)
	assert victim["status"] == ATTACK_STATUS
	assert victim["duration"] == TWILIO_DURATION
	assert other["status"] == "Queued"
	assert other["duration"] == "5"


def test_cross_site_get_create_call_log_does_not_insert(world):
	import frappe

	if getattr(frappe.local, "initialised", None):
		frappe.destroy()
	before = _call_count()
	headers = {
		"Host": SITE,
		"Accept": "application/json",
		"Cookie": "sid=" + EMPLOYEE_SID,
		"Origin": "https://attacker.example",
		"Referer": "https://attacker.example/phish",
	}
	world["client"].open(
		path="/api/method/twilio_integration.twilio_integration.api.create_call_log",
		method="GET",
		query_string={"call_details": VICTIM_CALL},
		headers=headers,
	)
	assert _call_count() == before
