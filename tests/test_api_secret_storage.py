# -*- coding: utf-8 -*-
"""Storage spec for the Twilio Settings API secret.

Saving Twilio Settings must keep the generated API secret recoverable with the
site encryption key and unrecoverable from a copy of the database tables alone.

These tests fail while the secret is written with a direct database update.
"""

from __future__ import unicode_literals

import copy
import sys
import types
import unittest

from cryptography.fernet import Fernet, InvalidToken


ACCOUNT_SID_PLACEHOLDER = "placeholder-account-sid"
AUTH_TOKEN_PLACEHOLDER = "placeholder-auth-token"
API_KEY_SID_PLACEHOLDER = "placeholder-api-key-sid"
API_SECRET_PLACEHOLDER = "placeholder-api-secret"
TWIML_SID_PLACEHOLDER = "placeholder-twiml-sid"
DOCTYPE = "Twilio Settings"

# Password fields on Twilio Settings. auth_token is stored by the document
# save path; api_secret is the field the settings controller writes itself.
PASSWORD_FIELDS = ("auth_token", "api_secret")
SINGLE_FIELDS = (
	"account_sid",
	"enabled",
	"auth_token",
	"record_calls",
	"api_key",
	"api_secret",
	"twiml_sid",
	"outgoing_voice_medium",
)


class _Dict(dict):
	def __getattr__(self, key):
		try:
			return self[key]
		except KeyError:
			raise AttributeError(key)

	def __setattr__(self, key, value):
		self[key] = value


class Flags(object):
	def __init__(self):
		self.ignore_save_passwords = False


class InMemoryDatabase(object):
	"""Singles and __Auth tables using the v13 write rules.

	frappe.db.set_value on a Single deletes and reinserts the given value
	unchanged (frappe/database/database.py set_value, singles branch).
	set_encrypted_password stores Fernet ciphertext in __Auth
	(frappe/utils/password.py). Neither path is the product code under test.
	"""

	def __init__(self):
		self.singles = {}
		self.auth = {}
		self.value_cache = {}

	def reset(self):
		self.singles.clear()
		self.auth.clear()
		self.value_cache.clear()

	def set_value(self, dt, dn, field, val=None, modified=None, modified_by=None,
		update_modified=True, debug=False, for_update=True):
		to_update = {}
		if update_modified:
			to_update = {
				"modified": modified or "2021-03-11 00:00:00",
				"modified_by": modified_by or "Administrator",
			}
		if isinstance(field, dict):
			to_update.update(field)
		else:
			to_update[field] = val

		# Twilio Settings is a Single: doctype name and document name match,
		# so the write goes to tabSingles rather than a column update.
		if not (dn and dt != dn):
			for key in list(to_update):
				self.singles.pop((dt, key), None)
			for key, value in to_update.items():
				self.singles[(dt, key)] = value
		else:
			raise AssertionError("expected a Single doctype write")

		self.value_cache.pop(dt, None)

	def get_singles_dict(self, doctype, debug=False):
		rows = [(field, value) for (dt, field), value in self.singles.items() if dt == doctype]
		return _Dict(rows)

	def sql(self, *args, **kwargs):
		raise AssertionError("product code must not write the secret through raw SQL")


def _encode(obj):
	if isinstance(obj, str):
		return obj.encode("utf-8")
	return obj


def _cstr(value):
	if isinstance(value, str):
		return value
	if value is None:
		return ""
	if isinstance(value, bytes):
		return value.decode("utf-8")
	return str(value)


def install_frappe_stub():
	database = InMemoryDatabase()

	frappe_mod = types.ModuleType("frappe")
	frappe_mod._twilio_settings_test_stub = True
	frappe_mod._dict = _Dict
	frappe_mod.local = types.SimpleNamespace(conf=_Dict())
	frappe_mod.session = types.SimpleNamespace(user="Administrator")
	frappe_mod.db = database

	def _(message):
		return message

	class AuthenticationError(Exception):
		pass

	class ValidationError(Exception):
		pass

	def throw(message, exc=None):
		if exc is None:
			raise ValidationError(message)
		raise exc(message)

	frappe_mod._ = _
	frappe_mod.throw = throw
	frappe_mod.AuthenticationError = AuthenticationError
	frappe_mod.ValidationError = ValidationError
	frappe_mod.whitelist = lambda *args, **kwargs: (lambda fn: fn)

	utils_mod = types.ModuleType("frappe.utils")

	def get_url(path=None):
		return "http://placeholder.invalid"

	utils_mod.get_url = get_url

	password_mod = types.ModuleType("frappe.utils.password")

	def get_encryption_key():
		return frappe_mod.local.conf.encryption_key

	def encrypt(pwd):
		cipher = Fernet(_encode(get_encryption_key()))
		return _cstr(cipher.encrypt(_encode(pwd)))

	def decrypt(pwd):
		cipher = Fernet(_encode(get_encryption_key()))
		try:
			return _cstr(cipher.decrypt(_encode(pwd)))
		except InvalidToken:
			throw("Encryption key is invalid, Please check site_config.json")

	def set_encrypted_password(doctype, name, pwd, fieldname="password"):
		database.auth[(doctype, name, fieldname)] = {
			"doctype": doctype,
			"name": name,
			"fieldname": fieldname,
			"password": encrypt(pwd),
			"encrypted": 1,
		}

	def get_decrypted_password(doctype, name, fieldname="password", raise_exception=True):
		row = database.auth.get((doctype, name, fieldname))
		if row and row.get("password") and row.get("encrypted") == 1:
			return decrypt(row["password"])
		if raise_exception:
			throw("Password not found", AuthenticationError)
		return None

	password_mod.encrypt = encrypt
	password_mod.decrypt = decrypt
	password_mod.set_encrypted_password = set_encrypted_password
	password_mod.get_decrypted_password = get_decrypted_password
	password_mod.get_encryption_key = get_encryption_key
	utils_mod.password = password_mod

	model_mod = types.ModuleType("frappe.model")
	document_mod = types.ModuleType("frappe.model.document")

	class Document(object):
		def __init__(self, data=None, **kwargs):
			self.flags = Flags()
			self.doctype = DOCTYPE
			self.name = DOCTYPE
			if isinstance(data, dict):
				for key, value in data.items():
					setattr(self, key, value)

		def get(self, fieldname, default=None):
			return getattr(self, fieldname, default)

		def set(self, fieldname, value):
			setattr(self, fieldname, value)

		def is_dummy_password(self, pwd):
			return "".join(set(pwd)) == "*"

		def get_password(self, fieldname="password", raise_exception=True):
			# Same short-circuit as BaseDocument.get_password: a non-masked
			# in-memory value is returned without consulting __Auth.
			current = self.get(fieldname)
			if current and not self.is_dummy_password(current):
				return current
			return get_decrypted_password(
				self.doctype, self.name, fieldname, raise_exception=raise_exception
			)

		def reload(self):
			# Single reload copies tabSingles onto the document and does not
			# decrypt __Auth (Document.load_from_db).
			loaded = database.get_singles_dict(self.doctype)
			for field, value in loaded.items():
				setattr(self, field, value)

	document_mod.Document = Document
	model_mod.document = document_mod

	frappe_mod.utils = utils_mod
	frappe_mod.model = model_mod
	frappe_mod.get_decrypted_password = get_decrypted_password

	sys.modules["frappe"] = frappe_mod
	sys.modules["frappe.utils"] = utils_mod
	sys.modules["frappe.utils.password"] = password_mod
	sys.modules["frappe.model"] = model_mod
	sys.modules["frappe.model.document"] = document_mod

	if "pyngrok" not in sys.modules:
		pyngrok_mod = types.ModuleType("pyngrok")
		pyngrok_mod.ngrok = types.SimpleNamespace(
			get_tunnels=lambda: [],
			connect=lambda *args, **kwargs: "http://placeholder.invalid",
		)
		sys.modules["pyngrok"] = pyngrok_mod

	return frappe_mod


FRAPPE = install_frappe_stub()


def _register_package(name, path):
	module = types.ModuleType(name)
	module.__path__ = [path]
	module.__package__ = name
	sys.modules[name] = module
	return module


def _load_settings_module():
	"""Import the controller without the package __init__ that imports the HTTP API.

	twilio_integration/twilio_integration/__init__.py imports the webhook module,
	which is not on the settings-save path. Registering the parent packages first
	loads twilio_settings.py and utils.py from disk.
	"""
	import pathlib

	root = pathlib.Path(__file__).resolve().parents[1]
	inner = root / "twilio_integration" / "twilio_integration"
	# Top-level __init__ only declares the app version.
	import twilio_integration  # noqa: F401

	_register_package("twilio_integration.twilio_integration", str(inner))
	_register_package(
		"twilio_integration.twilio_integration.doctype",
		str(inner / "doctype"),
	)
	_register_package(
		"twilio_integration.twilio_integration.doctype.twilio_settings",
		str(inner / "doctype" / "twilio_settings"),
	)
	from twilio_integration.twilio_integration.doctype.twilio_settings import twilio_settings
	return twilio_settings


from twilio.rest import Client as TwilioClient
from twilio.rest.api.v2010.account.new_key import NewKeyInstance

settings_module = _load_settings_module()


class FakeNewKeys(object):
	def create(self, friendly_name=None):
		# Build the real SDK object so sid/secret pass through NewKeyInstance.
		payload = {
			"sid": API_KEY_SID_PLACEHOLDER,
			"friendly_name": friendly_name,
			"date_created": "",
			"date_updated": "",
			"secret": API_SECRET_PLACEHOLDER,
		}
		return NewKeyInstance(None, payload, account_sid=ACCOUNT_SID_PLACEHOLDER)


class FakeApplications(object):
	def list(self, friendly_name=None):
		return [types.SimpleNamespace(sid=TWIML_SID_PLACEHOLDER)]


class FakeAccount(object):
	def __init__(self, sid):
		self.sid = sid

	def fetch(self):
		return self


class FakeApi(object):
	def accounts(self, sid):
		return FakeAccount(sid)


class FakeTwilioClient(object):
	def __init__(self, username=None, password=None, account_sid=None, **kwargs):
		self.username = username
		self.password = password
		self.account_sid = account_sid or username
		self.auth = (self.username, self.password)
		self.new_keys = FakeNewKeys()
		self.applications = FakeApplications()
		self.api = FakeApi()


class TestApiSecretStorage(unittest.TestCase):
	def setUp(self):
		FRAPPE.db.reset()
		FRAPPE.local.conf.encryption_key = Fernet.generate_key().decode("utf-8")
		self._original_client = settings_module.Client
		settings_module.Client = FakeTwilioClient

	def tearDown(self):
		settings_module.Client = self._original_client

	def _new_settings(self):
		doc = settings_module.TwilioSettings()
		doc.doctype = DOCTYPE
		doc.name = DOCTYPE
		doc.enabled = 1
		doc.account_sid = ACCOUNT_SID_PLACEHOLDER
		doc.auth_token = AUTH_TOKEN_PLACEHOLDER
		doc.api_key = None
		doc.api_secret = None
		doc.twiml_sid = None
		doc.record_calls = 1
		doc.outgoing_voice_medium = None
		return doc

	def _framework_save_passwords(self, doc):
		"""Document._validate -> _save_passwords, before the table write."""
		if doc.flags.ignore_save_passwords is True:
			return
		for fieldname in PASSWORD_FIELDS:
			new_password = doc.get(fieldname)
			if new_password and not doc.is_dummy_password(new_password):
				FRAPPE.utils.password.set_encrypted_password(
					doc.doctype, doc.name, new_password, fieldname
				)
				doc.set(fieldname, "*" * len(new_password))

	def _framework_update_single(self, doc):
		"""Document.update_single writes the current field values, including masked passwords."""
		for field in SINGLE_FIELDS:
			FRAPPE.db.singles.pop((doc.doctype, field), None)
		for field in SINGLE_FIELDS:
			FRAPPE.db.singles[(doc.doctype, field)] = doc.get(field)

	def _save_settings(self):
		"""Run the document save order that reaches TwilioSettings.on_update."""
		doc = self._new_settings()
		doc.validate()
		self._framework_save_passwords(doc)
		self._framework_update_single(doc)
		doc.on_update()
		return doc

	def test_auth_token_in_the_table_is_only_the_masked_placeholder(self):
		self._save_settings()
		stored = FRAPPE.db.singles[(DOCTYPE, "auth_token")]
		self.assertTrue(stored)
		self.assertNotEqual(stored, AUTH_TOKEN_PLACEHOLDER)
		self.assertTrue(set(stored) == {"*"})
		self.assertEqual(
			FRAPPE.utils.password.get_decrypted_password(DOCTYPE, DOCTYPE, "auth_token"),
			AUTH_TOKEN_PLACEHOLDER,
		)

	def test_database_copy_without_encryption_key_does_not_contain_api_secret(self):
		doc = self._save_settings()
		self.assertEqual(doc.api_key, API_KEY_SID_PLACEHOLDER)

		# A database backup is the singles rows and __Auth rows. The site
		# encryption key stays in site_config.json and is not part of this copy.
		singles = copy.deepcopy(FRAPPE.db.singles)
		auth = copy.deepcopy(FRAPPE.db.auth)
		site_key = FRAPPE.local.conf.encryption_key
		other_key = Fernet.generate_key().decode("utf-8")

		single_values = [value for (_doctype, _field), value in singles.items()]
		self.assertNotIn(API_SECRET_PLACEHOLDER, single_values)
		self.assertEqual(singles[(DOCTYPE, "api_key")], API_KEY_SID_PLACEHOLDER)

		for row in auth.values():
			self.assertNotEqual(row["password"], API_SECRET_PLACEHOLDER)

		stored_secret = auth[(DOCTYPE, DOCTYPE, "api_secret")]
		self.assertEqual(stored_secret["encrypted"], 1)
		FRAPPE.local.conf.encryption_key = other_key
		with self.assertRaises(FRAPPE.ValidationError):
			FRAPPE.utils.password.decrypt(stored_secret["password"])
		FRAPPE.local.conf.encryption_key = site_key
		self.assertEqual(
			FRAPPE.utils.password.decrypt(stored_secret["password"]),
			API_SECRET_PLACEHOLDER,
		)

	def test_reloaded_settings_do_not_keep_a_usable_api_secret_on_the_document(self):
		doc = self._save_settings()
		doc.reload()
		reloaded = doc.get("api_secret")
		self.assertTrue(reloaded in (None, "") or doc.is_dummy_password(reloaded))
		self.assertEqual(doc.get_password("api_secret"), API_SECRET_PLACEHOLDER)

		# The decrypted secret is the basic-auth password the Twilio client sends.
		client = TwilioClient(doc.api_key, doc.get_password("api_secret"), account_sid=doc.account_sid)
		self.assertEqual(client.username, API_KEY_SID_PLACEHOLDER)
		self.assertEqual(client.password, API_SECRET_PLACEHOLDER)
		self.assertEqual(client.auth, (client.username, client.password))

	def test_missing_api_secret_alone_is_stored_encrypted(self):
		"""The same write runs when a key id exists and the secret does not."""
		doc = self._new_settings()
		doc.api_key = API_KEY_SID_PLACEHOLDER
		doc.api_secret = None
		doc.validate()
		self._framework_save_passwords(doc)
		self._framework_update_single(doc)
		doc.set_api_credentials(FakeTwilioClient())

		single_values = list(FRAPPE.db.singles.values())
		self.assertNotIn(API_SECRET_PLACEHOLDER, single_values)
		stored_secret = FRAPPE.db.auth[(DOCTYPE, DOCTYPE, "api_secret")]
		self.assertEqual(
			FRAPPE.utils.password.decrypt(stored_secret["password"]),
			API_SECRET_PLACEHOLDER,
		)
		self.assertEqual(FRAPPE.db.singles[(DOCTYPE, "api_key")], API_KEY_SID_PLACEHOLDER)


if __name__ == "__main__":
	unittest.main()
