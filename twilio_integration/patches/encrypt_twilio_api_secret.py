from __future__ import unicode_literals
import frappe
from frappe.utils.password import set_encrypted_password


def execute():
	api_secret = frappe.db.get_single_value("Twilio Settings", "api_secret")
	if not api_secret or set(api_secret) == {"*"}:
		return

	set_encrypted_password("Twilio Settings", "Twilio Settings", api_secret, "api_secret")
	frappe.db.set_value("Twilio Settings", "Twilio Settings", "api_secret",
		"*" * len(api_secret), update_modified=False)
