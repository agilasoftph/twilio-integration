import frappe
from frappe import _

# Voice Call Settings grants the All role write, delete and share on every row,
# and inbound calls are routed to whichever row holds the Twilio number, so a
# non-manager may only act on the row named after themselves.
READ_ONLY_PTYPES = ("read", "select", "print", "email", "export", "report")


def is_voice_settings_manager(user):
	return user == "Administrator" or "System Manager" in frappe.get_roles(user)


def has_permission(doc, ptype=None, user=None):
	user = user or frappe.session.user
	if ptype in READ_ONLY_PTYPES or is_voice_settings_manager(user):
		return True
	target = doc.get("name") or doc.get("user")
	return bool(target) and target == user


def validate(doc, method=None):
	if doc.flags.ignore_permissions:
		return
	user = frappe.session.user
	if is_voice_settings_manager(user):
		return
	if doc.get("name") != user or doc.get("user") != user:
		frappe.throw(_("You can only change your own Voice Call Settings."), frappe.PermissionError)

	before = doc.get_doc_before_save()
	previous_number = before.get("twilio_number") if before else None
	if (doc.get("twilio_number") or None) != (previous_number or None):
		frappe.throw(_("Only a System Manager can assign a Twilio number."), frappe.PermissionError)


def on_trash(doc, method=None):
	if doc.flags.ignore_permissions:
		return
	user = frappe.session.user
	if not is_voice_settings_manager(user) and doc.get("name") != user:
		frappe.throw(_("You can only delete your own Voice Call Settings."), frappe.PermissionError)
