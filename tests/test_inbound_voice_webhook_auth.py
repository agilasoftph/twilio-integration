# These tests are the specification for webhook authentication on the guest
# voice endpoints. They fail while those endpoints accept a request that does
# not carry a valid Twilio signature, and they pass once a failed check is
# rejected before any call log write or dial instruction is returned.
#
# The harness dispatches the way Frappe v13 does at commit
# 1448a47f624ead40da1efa1247704a2a0e3406b5 (the framework this app imports,
# unpinned, contemporaneous with this app commit): make_form_dict, guest
# whitelist, HTML sanitizing of form_dict, then frappe.call. Signature checks
# belong to this app; the harness does not perform one.

import inspect
import sys
import types
import unittest
from urllib.parse import urlparse

from bs4 import BeautifulSoup
from twilio.request_validator import RequestValidator
from werkzeug.wrappers import Response


PLACEHOLDER_AUTH_TOKEN = "placeholder-auth-token"
PLACEHOLDER_ACCOUNT_SID = "ACplaceholder"
PLACEHOLDER_APPLICATION_SID = "APplaceholder"

COMPANY_NUMBER = "+15557654321"
AGENT_MOBILE = "+15551230001"
AGENT_LOGIN = "desk.agent@example.com"
AGENT_CLIENT_IDENTITY = "desk.agent(at)example.com"
OUTSIDE_CALLER = "+15550002222"
SPOOFED_CLIENT = "client:spoofed-agent@example.com"
ATTACKER_DESTINATION = "+15550009999"
OTHER_NUMBER = "+10000000000"

INCOMING = "twilio_integration.twilio_integration.api.twilio_incoming_call_handler"
OUTGOING_VOICE = "twilio_integration.twilio_integration.api.voice"
RECORDING = "twilio_integration.twilio_integration.api.update_recording_info"
CREATE_LOG = "twilio_integration.twilio_integration.api.create_call_log"


def _sanitize_html(value):
    """Same early return as frappe.utils.html_utils.sanitize_html for values
    BeautifulSoup does not parse as a tag. Phone numbers and client identities
    take this path and are left unchanged.
    """
    if not isinstance(value, str):
        return value
    if not bool(BeautifulSoup(value, "html.parser").find()):
        return value
    raise AssertionError("fixture contained HTML; the bleach path was not loaded")


class _dict(dict):
    def __getattr__(self, key):
        ret = self.get(key)
        if not ret and key.startswith("__"):
            raise AttributeError(key)
        return ret

    def __setattr__(self, key, value):
        self[key] = value


class _Headers(dict):
    def get(self, key, default=None):
        for name, value in self.items():
            if name.lower() == key.lower():
                return value
        return default


class _Request(object):
    def __init__(self, url, form, method, headers):
        self.url = url
        self.form = form
        self.args = {}
        self.method = method
        self.headers = headers
        self.path = urlparse(url).path
        self.host = urlparse(url).netloc


class ValidationError(Exception):
    http_status_code = 417


class AuthenticationError(Exception):
    http_status_code = 401


class PermissionError(Exception):
    http_status_code = 403


class DuplicateEntryError(Exception):
    http_status_code = 409


class Doc(object):
    def __init__(self, data):
        self.__dict__.update(data)
        self.flags = _dict()

    def get(self, key, default=None):
        return self.__dict__.get(key, default)

    def get_password(self, field):
        passwords = self.__dict__.get("_passwords", {})
        if field not in passwords:
            raise KeyError(field)
        return passwords[field]

    def save(self, *args, **kwargs):
        ignore = kwargs.get("ignore_permissions")
        if ignore is not None:
            self.flags.ignore_permissions = ignore
        if self.get("name"):
            self._write("write")
        else:
            self.insert()
        return self

    def insert(self):
        self._write("create")
        return self

    def _write(self, permtype):
        # frappe.model.document.Document.has_permission returns True when
        # flags.ignore_permissions is set, and insert() checks "create"
        # before db_insert. Call Log grants create only to System Manager.
        if not self.flags.ignore_permissions and frappe.session.user == "Guest":
            raise PermissionError("Insufficient Permission for {0}".format(self.doctype))
        if not self.get("name"):
            self.name = self.get("id")
        key = (self.doctype, self.name)
        if permtype == "create" and (key in frappe.db.pending or key in frappe.db.durable):
            raise DuplicateEntryError(self.name)
        snapshot = {
            key_name: value
            for key_name, value in self.__dict__.items()
            if key_name != "flags"
        }
        frappe.db.pending[key] = snapshot
        frappe.db.transaction_writes += 1


class Database(object):
    def __init__(self):
        self.durable = {}
        self.pending = {}
        self.transaction_writes = 0
        self.voice_settings = []
        self.users = []
        self.sessions = set()
        self.settings = None

    def commit(self):
        self.durable.update(self.pending)
        self.pending = {}
        self.transaction_writes = 0

    def rollback(self):
        self.pending = {}
        self.transaction_writes = 0

    def close(self):
        # PyMySQL 0.9.3 Connection.close sends COM_QUIT and does not COMMIT.
        # The connection is opened with autocommit=False, so uncommitted rows
        # are not durable after the request ends.
        self.rollback()

    def _visible(self, key):
        if key in self.pending:
            return self.pending[key]
        return self.durable.get(key)

    def exists(self, doctype, name):
        return self._visible((doctype, name)) is not None

    def set_value(self, doctype, name, field, value):
        current = self._visible((doctype, name))
        if current is None:
            return
        updated = dict(current)
        updated[field] = value
        self.pending[(doctype, name)] = updated
        self.transaction_writes += 1

    def get_value(self, doctype, name, field):
        if doctype == "Voice Call Settings":
            for row in self.voice_settings:
                if row.get("name") == name:
                    return row.get(field)
        if doctype == "User":
            for row in self.users:
                if row.get("name") == name:
                    return row.get(field)
        found = self._visible((doctype, name))
        if found:
            return found.get(field)
        return None

    def sql(self, query, values=(), *args, **kwargs):
        if "tabSessions" in query:
            requested = values.get("users") if isinstance(values, dict) else ()
            return [(user,) for user in requested if user in self.sessions]
        return []

    def call_logs(self):
        rows = []
        for (doctype, name), row in self.durable.items():
            if doctype == "Call Log":
                rows.append(row)
        return rows


def _rows_for(doctype):
    if doctype == "Voice Call Settings":
        return frappe.db.voice_settings
    if doctype == "User":
        return frappe.db.users
    rows = []
    seen = set()
    for key, row in list(frappe.db.pending.items()) + list(frappe.db.durable.items()):
        if key[0] == doctype and key not in seen:
            seen.add(key)
            rows.append(row)
    return rows


def _get_all(doctype, filters=None, fields=None, **kwargs):
    rows = [dict(row) for row in _rows_for(doctype)]
    if isinstance(filters, dict):
        rows = [
            row for row in rows
            if all(row.get(key) == value for key, value in filters.items())
        ]
    elif isinstance(filters, (list, tuple)):
        for spec in filters:
            field, operator, value = spec
            if operator == "IN":
                rows = [row for row in rows if row.get(field) in value]
            else:
                raise AssertionError("unhandled filter operator {0}".format(operator))
    if fields:
        return [{field: row.get(field) for field in fields} for row in rows]
    return rows


def _get_doc(*args, **kwargs):
    if len(args) == 1 and isinstance(args[0], dict):
        return Doc(dict(args[0]))
    if len(args) == 1 and args[0] == "Twilio Settings":
        if frappe.db.settings is None:
            raise PermissionError("Twilio Settings")
        return frappe.db.settings
    if len(args) == 2:
        found = frappe.db._visible((args[0], args[1]))
        if found is None:
            raise PermissionError(args[1])
        return Doc(dict(found))
    raise AssertionError("unsupported get_doc arguments")


def _throw(msg, exc=ValidationError, title=None, is_minimizable=None, wide=None, as_list=False):
    if frappe.flags.rollback_on_exception:
        frappe.db.rollback()
    raise exc(msg)


def _whitelist(allow_guest=False, xss_safe=False, methods=None):
    if not methods:
        methods = ["GET", "POST", "PUT", "DELETE"]

    def inner(fn):
        frappe.whitelisted.append(fn)
        frappe.allowed_http_methods_for_whitelisted_func[fn] = methods
        if allow_guest:
            frappe.guest_methods.append(fn)
            if xss_safe:
                frappe.xss_safe_methods.append(fn)
        return fn

    return inner


def _get_request_header(key, default=None):
    return frappe.request.headers.get(key, default)


def _translate(msg, lang=None, context=None):
    return msg


def _log_error(*args, **kwargs):
    frappe.logged_errors.append((args, kwargs))


def _get_url(uri=None, full_address=False):
    host_name = "https://erp.example"
    if uri and (uri.startswith("http://") or uri.startswith("https://")):
        return uri
    if not uri:
        return host_name
    if uri.startswith("/"):
        return host_name + uri
    return host_name + "/" + uri


def _install_frappe_stub():
    frappe_mod = types.ModuleType("frappe")
    frappe_mod._dict = _dict
    frappe_mod.whitelist = _whitelist
    frappe_mod.whitelisted = []
    frappe_mod.guest_methods = []
    frappe_mod.xss_safe_methods = []
    frappe_mod.allowed_http_methods_for_whitelisted_func = {}
    frappe_mod.ValidationError = ValidationError
    frappe_mod.AuthenticationError = AuthenticationError
    frappe_mod.PermissionError = PermissionError
    frappe_mod.DuplicateEntryError = DuplicateEntryError
    frappe_mod.throw = _throw
    frappe_mod._ = _translate
    frappe_mod.get_doc = _get_doc
    frappe_mod.get_all = _get_all
    frappe_mod.get_request_header = _get_request_header
    frappe_mod.log_error = _log_error
    frappe_mod.logged_errors = []
    frappe_mod.flags = _dict()
    frappe_mod.conf = _dict()
    frappe_mod.session = _dict(user="Guest", data=_dict(user="Guest"))
    frappe_mod.form_dict = _dict()
    frappe_mod.request = None
    frappe_mod.db = Database()
    frappe_mod.local = frappe_mod

    utils_mod = types.ModuleType("frappe.utils")
    utils_mod.sanitize_html = _sanitize_html
    utils_mod.get_url = _get_url
    frappe_mod.utils = utils_mod

    contact_mod = types.ModuleType("frappe.contacts.doctype.contact.contact")
    contact_mod.get_contact_with_phone_number = lambda phone: None

    pyngrok_mod = types.ModuleType("pyngrok")
    ngrok_mod = types.ModuleType("pyngrok.ngrok")

    def _ngrok_unused(*args, **kwargs):
        raise AssertionError("ngrok is only used when developer_mode is set")

    ngrok_mod.connect = _ngrok_unused
    ngrok_mod.get_tunnels = _ngrok_unused
    pyngrok_mod.ngrok = ngrok_mod

    sys.modules["frappe"] = frappe_mod
    sys.modules["frappe.utils"] = utils_mod
    sys.modules["frappe.contacts"] = types.ModuleType("frappe.contacts")
    sys.modules["frappe.contacts.doctype"] = types.ModuleType("frappe.contacts.doctype")
    sys.modules["frappe.contacts.doctype.contact"] = types.ModuleType(
        "frappe.contacts.doctype.contact"
    )
    sys.modules["frappe.contacts.doctype.contact.contact"] = contact_mod
    sys.modules["pyngrok"] = pyngrok_mod
    sys.modules["pyngrok.ngrok"] = ngrok_mod
    return frappe_mod


frappe = _install_frappe_stub()

import twilio_integration.twilio_integration.api as voice_api
import twilio_integration.twilio_integration.twilio_handler as voice_handler


def _call(fn, kwargs):
    spec = inspect.getfullargspec(fn)
    newargs = {}
    for key in kwargs:
        if key in spec.args or spec.varkw:
            newargs[key] = kwargs[key]
    newargs.pop("ignore_permissions", None)
    newargs.pop("flags", None)
    return fn(**newargs)


def _endpoint_url(method_name):
    return "https://erp.example/api/method/{0}".format(method_name)


def dispatch(method_name, form, http_method="POST", signature=None, url=None):
    """Run one guest request through the Frappe method gate, then the app.

    POST and GET both reach a method decorated with allow_guest=True. Guest
    session data has no csrf_token, so Frappe's CSRF check returns before
    comparing a token. The signature header is only stored on the request;
    nothing here accepts or rejects it.
    """
    method = {
        INCOMING: voice_api.twilio_incoming_call_handler,
        OUTGOING_VOICE: voice_api.voice,
        RECORDING: voice_api.update_recording_info,
        CREATE_LOG: voice_api.create_call_log,
    }[method_name]
    url = url or _endpoint_url(method_name)
    posted = {key: value for key, value in form.items()}
    headers = _Headers()
    if signature is not None:
        headers["X-Twilio-Signature"] = signature

    frappe.session = _dict(user="Guest", data=_dict(user="Guest"))
    frappe.flags = _dict()
    frappe.logged_errors = []
    frappe.request = _Request(url, posted, http_method, headers)
    # make_form_dict copies the body. /api/method then sets cmd to the dotted
    # path. cmd is not part of the POST body Twilio signs.
    frappe.form_dict = _dict(posted)
    frappe.form_dict.cmd = method_name

    if frappe.session["user"] == "Guest":
        if method not in frappe.guest_methods:
            frappe.db.close()
            raise PermissionError("Not permitted")
        if method not in frappe.xss_safe_methods:
            for key, value in list(frappe.form_dict.items()):
                if isinstance(value, str):
                    frappe.form_dict[key] = _sanitize_html(value)
    elif method not in frappe.whitelisted:
        frappe.db.close()
        raise PermissionError("Not permitted")

    allowed = frappe.allowed_http_methods_for_whitelisted_func[method]
    if http_method not in allowed:
        frappe.db.close()
        raise PermissionError("Not permitted")

    try:
        result = _call(method, frappe.form_dict)
    except Exception:
        if http_method in ("POST", "PUT"):
            frappe.db.rollback()
        frappe.db.close()
        raise
    else:
        if http_method in ("POST", "PUT") and frappe.db.transaction_writes:
            frappe.db.commit()
        frappe.db.close()
        return result


def _sign(url, form):
    token = frappe.db.settings.get_password("auth_token")
    return RequestValidator(token).compute_signature(url, form)


class WebhookAuthTests(unittest.TestCase):
    def setUp(self):
        frappe.db = Database()
        frappe.conf = _dict(developer_mode=0)
        passwords = {
            "auth_token": PLACEHOLDER_AUTH_TOKEN,
            "api_secret": "placeholder-api-secret",
        }
        settings = Doc({
            "doctype": "Twilio Settings",
            "name": "Twilio Settings",
            "enabled": 1,
            "account_sid": PLACEHOLDER_ACCOUNT_SID,
            "twiml_sid": PLACEHOLDER_APPLICATION_SID,
            "api_key": "SKplaceholder",
            "record_calls": 0,
            "_passwords": passwords,
        })
        frappe.db.settings = settings
        self._original_get_call_info = voice_handler.Twilio.get_call_info
        voice_handler.Twilio.get_call_info = self._refuse_twilio_fetch

    def tearDown(self):
        voice_handler.Twilio.get_call_info = self._original_get_call_info

    def _refuse_twilio_fetch(self, call_sid):
        raise AssertionError("this test does not let the handler call Twilio")

    def _add_agent(self, login, device, mobile=None, twilio_number=COMPANY_NUMBER, logged_in=False):
        frappe.db.users.append({"name": login, "mobile_no": mobile})
        frappe.db.voice_settings.append({
            "name": login,
            "call_receiving_device": device,
            "twilio_number": twilio_number,
        })
        if logged_in:
            frappe.db.sessions.add(login)

    def _incoming_form(self, **overrides):
        form = {
            "To": COMPANY_NUMBER,
            "From": OUTSIDE_CALLER,
            "Caller": OUTSIDE_CALLER,
            "CallSid": "CA_placeholder_1",
            "CallStatus": "ringing",
            "AccountSid": PLACEHOLDER_ACCOUNT_SID,
        }
        form.update(overrides)
        return form

    def _assert_rejected(self, exc, response, forbidden, expect_no_logs=True):
        if expect_no_logs:
            self.assertEqual(frappe.db.call_logs(), [])
        body = ""
        if response is not None:
            body = response.get_data(as_text=True)
            self.assertIn(response.status_code, (401, 403))
        else:
            self.assertIsInstance(exc, AuthenticationError)
        for secret in forbidden:
            self.assertNotIn(secret, body)

    def _invoke(self, method_name, form, **kwargs):
        try:
            response = dispatch(method_name, form, **kwargs)
        except Exception as exc:
            return exc, None
        return None, response

    def test_guest_methods_are_the_three_voice_webhooks(self):
        guest_names = {fn.__name__ for fn in frappe.guest_methods}
        self.assertIn("twilio_incoming_call_handler", guest_names)
        self.assertIn("voice", guest_names)
        self.assertIn("update_recording_info", guest_names)
        self.assertNotIn(voice_api.create_call_log, frappe.guest_methods)

    def test_unsigned_post_does_not_store_or_reveal_phone_agent(self):
        self._add_agent(AGENT_LOGIN, "Phone", mobile=AGENT_MOBILE)
        form = self._incoming_form()
        exc, response = self._invoke(INCOMING, form, http_method="POST")
        self._assert_rejected(exc, response, [AGENT_MOBILE, AGENT_LOGIN, AGENT_CLIENT_IDENTITY])

    def test_unsigned_get_does_not_store_or_reveal_phone_agent(self):
        self._add_agent(AGENT_LOGIN, "Phone", mobile=AGENT_MOBILE)
        form = self._incoming_form(CallSid="CA_placeholder_get")
        exc, response = self._invoke(INCOMING, form, http_method="GET")
        self._assert_rejected(exc, response, [AGENT_MOBILE, AGENT_LOGIN])

    def test_repeated_unsigned_posts_do_not_fill_the_call_log(self):
        self._add_agent(AGENT_LOGIN, "Phone", mobile=AGENT_MOBILE)
        for index in (1, 2):
            form = self._incoming_form(CallSid="CA_placeholder_repeat_{0}".format(index))
            exc, response = self._invoke(INCOMING, form)
            self._assert_rejected(exc, response, [AGENT_MOBILE])
        self.assertEqual(frappe.db.call_logs(), [])

    def test_wrong_signature_does_not_authorize_the_posted_body(self):
        self._add_agent(AGENT_LOGIN, "Phone", mobile=AGENT_MOBILE)
        form = self._incoming_form()
        exc, response = self._invoke(
            INCOMING, form, signature="not-a-valid-signature"
        )
        self._assert_rejected(exc, response, [AGENT_MOBILE])

    def test_signature_for_a_different_number_does_not_authorize_this_body(self):
        self._add_agent(AGENT_LOGIN, "Phone", mobile=AGENT_MOBILE)
        form = self._incoming_form()
        other = dict(form)
        other["To"] = OTHER_NUMBER
        url = _endpoint_url(INCOMING)
        exc, response = self._invoke(
            INCOMING, form, signature=_sign(url, other), url=url
        )
        self._assert_rejected(exc, response, [AGENT_MOBILE])
        self.assertEqual(frappe.db.call_logs(), [])

    def test_signature_for_a_different_url_does_not_authorize_this_request(self):
        self._add_agent(AGENT_LOGIN, "Phone", mobile=AGENT_MOBILE)
        form = self._incoming_form()
        url = _endpoint_url(INCOMING)
        other_url = url + "?bodySHA256=different"
        exc, response = self._invoke(
            INCOMING, form, signature=_sign(other_url, form), url=url
        )
        self._assert_rejected(exc, response, [AGENT_MOBILE])

    def test_unsigned_post_does_not_reveal_logged_in_desk_identity(self):
        self._add_agent(AGENT_LOGIN, "Computer", mobile=AGENT_MOBILE, logged_in=True)
        form = self._incoming_form(CallSid="CA_placeholder_desk")
        exc, response = self._invoke(INCOMING, form)
        self._assert_rejected(
            exc, response, [AGENT_CLIENT_IDENTITY, AGENT_LOGIN, AGENT_MOBILE]
        )

    def test_unsigned_post_writes_nothing_when_no_agent_is_assigned(self):
        form = self._incoming_form(CallSid="CA_placeholder_empty", Caller=SPOOFED_CLIENT)
        exc, response = self._invoke(INCOMING, form)
        self._assert_rejected(exc, response, [])

    def test_unsigned_post_writes_nothing_when_twilio_is_disabled(self):
        self._add_agent(AGENT_LOGIN, "Phone", mobile=AGENT_MOBILE)
        frappe.db.settings.enabled = 0
        form = self._incoming_form(CallSid="CA_placeholder_disabled")
        exc, response = self._invoke(INCOMING, form)
        self._assert_rejected(exc, response, [AGENT_MOBILE])

    def test_signed_inbound_call_returns_the_agent_for_the_signed_number(self):
        self._add_agent(AGENT_LOGIN, "Phone", mobile=AGENT_MOBILE)
        form = self._incoming_form(Caller=SPOOFED_CLIENT, CallSid="CA_placeholder_signed")
        url = _endpoint_url(INCOMING)
        exc, response = self._invoke(
            INCOMING, form, signature=_sign(url, form), url=url
        )
        self.assertIsNone(exc)
        self.assertIsInstance(response, Response)
        self.assertEqual(response.status_code, 200)
        body = response.get_data(as_text=True)
        self.assertIn(AGENT_MOBILE, body)
        self.assertNotIn(OTHER_NUMBER, body)
        logs = frappe.db.call_logs()
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["id"], form["CallSid"])
        self.assertEqual(logs[0]["from"], form["From"])
        self.assertEqual(logs[0]["to"], form["To"])
        self.assertEqual(logs[0]["type"], "Outgoing")
        self.assertEqual(logs[0]["status"], "Ringing")
        self.assertEqual(logs[0]["medium"], "Twilio")

    def test_signed_inbound_call_returns_the_desk_identity_that_was_authorized(self):
        self._add_agent(AGENT_LOGIN, "Computer", logged_in=True)
        form = self._incoming_form(CallSid="CA_placeholder_desk_signed")
        url = _endpoint_url(INCOMING)
        exc, response = self._invoke(
            INCOMING, form, signature=_sign(url, form), url=url
        )
        self.assertIsNone(exc)
        body = response.get_data(as_text=True)
        self.assertIn(AGENT_CLIENT_IDENTITY, body)
        self.assertEqual(len(frappe.db.call_logs()), 1)
        self.assertEqual(frappe.db.call_logs()[0]["type"], "Incoming")

    def test_guest_cannot_call_create_call_log_directly(self):
        exc, response = self._invoke(CREATE_LOG, {"call_details": "nope"})
        self.assertIsInstance(exc, PermissionError)
        self.assertIsNone(response)
        self.assertEqual(frappe.db.call_logs(), [])

    def test_unsigned_voice_webhook_does_not_dial_or_log_when_sids_match(self):
        self._add_agent(
            "caller.agent@example.com",
            "Computer",
            twilio_number=COMPANY_NUMBER,
            logged_in=True,
        )
        form = {
            "To": ATTACKER_DESTINATION,
            "From": "client:caller.agent@example.com",
            "Caller": "client:caller.agent@example.com",
            "CallSid": "CA_placeholder_voice",
            "CallStatus": "ringing",
            "AccountSid": PLACEHOLDER_ACCOUNT_SID,
            "ApplicationSid": PLACEHOLDER_APPLICATION_SID,
        }
        exc, response = self._invoke(OUTGOING_VOICE, form)
        self._assert_rejected(exc, response, [ATTACKER_DESTINATION])

    def test_signed_voice_webhook_dials_the_signed_destination(self):
        self._add_agent(
            "caller.agent@example.com",
            "Computer",
            twilio_number=COMPANY_NUMBER,
            logged_in=True,
        )
        form = {
            "To": ATTACKER_DESTINATION,
            "From": "client:caller.agent@example.com",
            "Caller": "client:caller.agent@example.com",
            "CallSid": "CA_placeholder_voice_signed",
            "CallStatus": "ringing",
            "AccountSid": PLACEHOLDER_ACCOUNT_SID,
            "ApplicationSid": PLACEHOLDER_APPLICATION_SID,
        }
        url = _endpoint_url(OUTGOING_VOICE)
        exc, response = self._invoke(
            OUTGOING_VOICE, form, signature=_sign(url, form), url=url
        )
        self.assertIsNone(exc)
        body = response.get_data(as_text=True)
        self.assertIn(ATTACKER_DESTINATION, body)
        logs = frappe.db.call_logs()
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]["to"], ATTACKER_DESTINATION)
        self.assertEqual(logs[0]["from"], COMPANY_NUMBER)

    def test_voice_signature_for_other_destination_does_not_authorize_this_dial(self):
        self._add_agent(
            "caller.agent@example.com",
            "Computer",
            twilio_number=COMPANY_NUMBER,
            logged_in=True,
        )
        form = {
            "To": ATTACKER_DESTINATION,
            "From": "client:caller.agent@example.com",
            "Caller": "client:caller.agent@example.com",
            "CallSid": "CA_placeholder_voice_mismatch",
            "CallStatus": "ringing",
            "AccountSid": PLACEHOLDER_ACCOUNT_SID,
            "ApplicationSid": PLACEHOLDER_APPLICATION_SID,
        }
        other = dict(form)
        other["To"] = OTHER_NUMBER
        url = _endpoint_url(OUTGOING_VOICE)
        exc, response = self._invoke(
            OUTGOING_VOICE, form, signature=_sign(url, other), url=url
        )
        self._assert_rejected(exc, response, [ATTACKER_DESTINATION])

    def test_unsigned_recording_webhook_does_not_change_the_call_log(self):
        self._seed_call_log("CA_placeholder_recording")
        voice_handler.Twilio.get_call_info = self._completed_call
        form = {
            "CallSid": "CA_placeholder_recording",
            "RecordingUrl": "https://recordings.example/unsigned",
            "RecordingSid": "RE_placeholder",
        }
        exc, response = self._invoke(RECORDING, form)
        self._assert_rejected(exc, response, [], expect_no_logs=False)
        saved = frappe.db.durable[("Call Log", "CA_placeholder_recording")]
        self.assertIsNone(saved.get("recording_url"))
        self.assertEqual(saved.get("status"), "Ringing")

    def test_signed_recording_webhook_stores_the_signed_url(self):
        self._seed_call_log("CA_placeholder_recording_signed")
        voice_handler.Twilio.get_call_info = self._completed_call
        form = {
            "CallSid": "CA_placeholder_recording_signed",
            "RecordingUrl": "https://recordings.example/signed",
            "RecordingSid": "RE_placeholder_signed",
        }
        url = _endpoint_url(RECORDING)
        exc, response = self._invoke(
            RECORDING, form, signature=_sign(url, form), url=url
        )
        self.assertIsNone(exc)
        saved = frappe.db.durable[("Call Log", "CA_placeholder_recording_signed")]
        self.assertEqual(saved.get("recording_url"), form["RecordingUrl"])

    def test_recording_signature_for_other_url_does_not_authorize_this_write(self):
        self._seed_call_log("CA_placeholder_recording_mismatch")
        voice_handler.Twilio.get_call_info = self._completed_call
        form = {
            "CallSid": "CA_placeholder_recording_mismatch",
            "RecordingUrl": "https://recordings.example/attacker",
            "RecordingSid": "RE_placeholder_mismatch",
        }
        other = dict(form)
        other["RecordingUrl"] = "https://recordings.example/other"
        url = _endpoint_url(RECORDING)
        exc, response = self._invoke(
            RECORDING, form, signature=_sign(url, other), url=url
        )
        self._assert_rejected(exc, response, [], expect_no_logs=False)
        saved = frappe.db.durable[("Call Log", "CA_placeholder_recording_mismatch")]
        self.assertIsNone(saved.get("recording_url"))

    def _seed_call_log(self, call_sid):
        frappe.db.durable[("Call Log", call_sid)] = {
            "doctype": "Call Log",
            "name": call_sid,
            "id": call_sid,
            "from": OUTSIDE_CALLER,
            "to": COMPANY_NUMBER,
            "status": "Ringing",
            "type": "Incoming",
            "medium": "Twilio",
            "duration": None,
            "recording_url": None,
        }

    def _completed_call(self, call_sid):
        return _dict(status="completed", duration=4)


if __name__ == "__main__":
    unittest.main()
