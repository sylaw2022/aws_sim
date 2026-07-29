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

# Fail closed when the plan does not declare `environment`.
#
# Every durability rule is gated on `is_durable`, which is undefined without
# this variable -- so a plan from a project that never declares it passes those
# rules by silently not evaluating them, not by complying. That is tolerable
# while this policy set only ever sees plans from this repo. It is a live
# hazard the moment the set is pointed at another repo, which is exactly what
# bin/tf-gate does.
deny contains msg if {
	not usable_environment
	msg := "plan declares no `environment` variable: every durability rule is gated on it and would silently not evaluate. Declare `variable \"environment\"` in the target, or pass -var environment=<ci|staging|prod> to the plan."
}

# Missing, non-string and blank are all rejected. Blank matters on its own:
# `is_durable` compares against "ci", so an empty string reads as durable and
# the rules do fire -- but it is a configuration error either way, and letting
# it through means the environment-aware messages name nothing.
usable_environment if {
	v := input.variables.environment.value
	is_string(v)
	trim_space(v) != ""
}

# A field that Terraform cannot resolve until apply appears in `after_unknown`
# rather than `after`. Treating unknown as compliant is how encryption gates
# silently pass, so callers check this explicitly.
unknown(rc, field) if {
	rc.change.after_unknown[field] == true
}
