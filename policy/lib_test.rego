package main

import rego.v1

# The guard exists because this policy set is reused across repos by
# bin/tf-gate. Without it, a target that never declares `environment` skips
# every `is_durable` rule and reports green for reasons unrelated to
# compliance.

test_plan_without_environment_is_rejected if {
	msgs := deny with input as {"variables": {}, "resource_changes": []}
	count([m | some m in msgs; contains(m, "declares no `environment` variable")]) == 1
}

test_plan_with_environment_passes_the_guard if {
	msgs := deny with input as {
		"variables": {"environment": {"value": "prod"}},
		"resource_changes": [],
	}
	count([m | some m in msgs; contains(m, "declares no `environment` variable")]) == 0
}

# An empty string is a declared-but-useless value: `is_durable` would treat it
# as durable and the rules would fire, so it must not trip the guard for the
# wrong reason. Guard against a regression to `not input.variables.environment`.
test_empty_environment_string_still_trips_the_guard if {
	msgs := deny with input as {
		"variables": {"environment": {"value": ""}},
		"resource_changes": [],
	}
	count([m | some m in msgs; contains(m, "declares no `environment` variable")]) == 1
}
