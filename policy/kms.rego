package main

import rego.v1

# --- Rotation --------------------------------------------------------------

deny contains msg if {
	some rc in changed("aws_kms_key")
	rc.change.after.enable_key_rotation != true
	msg := sprintf("KMS key %s: automatic key rotation is disabled.", [rc.address])
}

# --- Explicit key policy ---------------------------------------------------

# A CMK created without `policy` receives the AWS default, which grants the
# account root kms:* and defers authorisation entirely to IAM. Any principal
# holding kms:Decrypt on "*" can then read everything the key protects. This is
# the single most common CMK misconfiguration and it is invisible in the
# console, because AWS renders the default policy as though it were authored.
deny contains msg if {
	some rc in changed("aws_kms_key")
	not rc.change.after.policy
	not unknown(rc, "policy")
	msg := sprintf("KMS key %s: no explicit key policy; AWS will apply the permissive default.", [rc.address])
}

deny contains msg if {
	some rc in changed("aws_kms_key")
	unknown(rc, "policy")
	msg := sprintf("KMS key %s: key policy is unknown at plan time and cannot be verified. Make it statically resolvable.", [rc.address])
}

# --- Wildcard principals ---------------------------------------------------

deny contains msg if {
	some rc in changed("aws_kms_key")
	stmt := policy_statements(rc)[_]
	stmt.Effect == "Allow"
	principal_is_wildcard(stmt)
	msg := sprintf("KMS key %s: statement %q allows a wildcard principal.", [rc.address, statement_id(stmt)])
}

# --- Separation of administration from use ---------------------------------

# kms:* is acceptable ONLY for the account root statement AWS requires to keep
# the key manageable. Granting it to any other principal collapses the
# administrator/user split, letting one compromised role both read the data and
# schedule the key for deletion.
deny contains msg if {
	some rc in changed("aws_kms_key")
	stmt := policy_statements(rc)[_]
	stmt.Effect == "Allow"
	"kms:*" in actions(stmt)
	prin := principal_arns(stmt)[_]
	not endswith(prin, ":root")
	msg := sprintf("KMS key %s: statement %q grants kms:* to non-root principal %s.", [rc.address, statement_id(stmt), prin])
}

# --- Durable environments: constrain usage to a service --------------------

# Without a kms:ViaService condition, a principal granted Decrypt can use the
# key directly against material it obtained elsewhere -- a downloaded snapshot,
# for instance. With it, the key only works through the service that owns the
# data.
deny contains msg if {
	is_durable
	some rc in changed("aws_kms_key")
	stmt := policy_statements(rc)[_]
	stmt.Effect == "Allow"
	grants_decrypt(stmt)
	not is_root_statement(stmt)
	not stmt.Condition
	msg := sprintf("KMS key %s: statement %q grants decrypt with no condition; require kms:ViaService.", [rc.address, statement_id(stmt)])
}

# --- Deletion window -------------------------------------------------------

deny contains msg if {
	is_durable
	some rc in changed("aws_kms_key")
	rc.change.after.deletion_window_in_days < 30
	msg := sprintf(
		"KMS key %s: deletion window is %d days; durable environments require 30 to leave room to reverse an accidental deletion.",
		[rc.address, rc.change.after.deletion_window_in_days],
	)
}

# --- Aliases ---------------------------------------------------------------

warn contains msg if {
	some rc in changed("aws_kms_key")
	count(aliases_targeting(rc)) == 0
	msg := sprintf("KMS key %s: no aws_kms_alias targets this key; operators will see a bare key ID in CloudTrail.", [rc.address])
}

aliases_targeting(_) := [a | some a in changed("aws_kms_alias")]

# --- Helpers ---------------------------------------------------------------

policy_statements(rc) := stmts if {
	doc := json.unmarshal(rc.change.after.policy)
	stmts := as_array(doc.Statement)
}

statement_id(stmt) := id if {
	id := object.get(stmt, "Sid", "<unnamed>")
}

actions(stmt) := as_array(object.get(stmt, "Action", []))

# Principal may be a string, an object of lists, or an object of strings.
principal_arns(stmt) := arns if {
	is_object(stmt.Principal)
	arns := as_array(object.get(stmt.Principal, "AWS", []))
}

principal_is_wildcard(stmt) if {
	stmt.Principal == "*"
}

principal_is_wildcard(stmt) if {
	is_object(stmt.Principal)
	"*" in as_array(object.get(stmt.Principal, "AWS", []))
}

is_root_statement(stmt) if {
	arns := principal_arns(stmt)
	count(arns) > 0
	every a in arns {
		endswith(a, ":root")
	}
}

grants_decrypt(stmt) if {
	act := actions(stmt)[_]
	decrypt_action(act)
}

decrypt_action("kms:*")
decrypt_action("kms:Decrypt")
decrypt_action("kms:Decrypt*")
decrypt_action("kms:ReEncrypt*")

# Normalise IAM's string-or-array polymorphism.
as_array(v) := [v] if is_string(v)

as_array(v) := v if is_array(v)
