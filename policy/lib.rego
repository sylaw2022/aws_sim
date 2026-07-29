package main

import rego.v1

# Resources that will EXIST after apply. Pure deletions are excluded: a rule
# that fires on a resource being destroyed would block the very change that
# removes the violation.
changed(kind) := [rc |
	some rc in input.resource_changes
	rc.type == kind
	rc.change.actions != ["delete"]
	rc.change.after != null
]

# `terraform show -json` embeds the input variables, so policies can be
# environment-aware without a second source of truth.
environment := input.variables.environment.value

# Ephemeral CI environments are permitted to trade durability for speed and
# cost. Everything else is held to the full standard.
is_durable if {
	environment != "ci"
}

# A field that Terraform cannot resolve until apply appears in `after_unknown`
# rather than `after`. Treating unknown as compliant is how encryption gates
# silently pass, so callers check this explicitly.
unknown(rc, field) if {
	rc.change.after_unknown[field] == true
}
