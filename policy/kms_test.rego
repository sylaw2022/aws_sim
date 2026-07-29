package main

import rego.v1

# Fixtures model the shape of `terraform show -json`, so these tests exercise
# the same parsing path as a real plan.

good_policy := json.marshal({"Statement": [
	{
		"Sid": "EnableIAMUserPermissions",
		"Effect": "Allow",
		"Principal": {"AWS": "arn:aws:iam::111122223333:root"},
		"Action": "kms:*",
		"Resource": "*",
	},
	{
		"Sid": "AllowUseThroughRDS",
		"Effect": "Allow",
		"Principal": {"AWS": ["arn:aws:iam::111122223333:role/app"]},
		"Action": ["kms:Decrypt", "kms:GenerateDataKey*"],
		"Resource": "*",
		"Condition": {"StringEquals": {"kms:ViaService": "rds.ap-southeast-1.amazonaws.com"}},
	},
]})

key_plan(after, env) := {
	"variables": {"environment": {"value": env}},
	"resource_changes": [{
		"address": "aws_kms_key.rds",
		"type": "aws_kms_key",
		"change": {"actions": ["create"], "after": after, "after_unknown": {}},
	}],
}

compliant_key := {
	"enable_key_rotation": true,
	"deletion_window_in_days": 30,
	"policy": good_policy,
}

has_substring(msgs, needle) if {
	some m in msgs
	contains(m, needle)
}

test_compliant_key_produces_no_denials if {
	count(deny) == 0 with input as key_plan(compliant_key, "prod")
}

test_rotation_disabled_is_denied if {
	k := object.union(compliant_key, {"enable_key_rotation": false})
	has_substring(deny, "rotation is disabled") with input as key_plan(k, "prod")
}

test_missing_policy_is_denied if {
	k := object.remove(compliant_key, {"policy"})
	has_substring(deny, "no explicit key policy") with input as key_plan(k, "prod")
}

test_unknown_policy_is_denied if {
	plan := {
		"variables": {"environment": {"value": "prod"}},
		"resource_changes": [{
			"address": "aws_kms_key.rds",
			"type": "aws_kms_key",
			"change": {
				"actions": ["create"],
				"after": {"enable_key_rotation": true, "deletion_window_in_days": 30},
				"after_unknown": {"policy": true},
			},
		}],
	}
	has_substring(deny, "unknown at plan time") with input as plan
}

test_wildcard_principal_is_denied if {
	pol := json.marshal({"Statement": [{
		"Sid": "Open",
		"Effect": "Allow",
		"Principal": "*",
		"Action": ["kms:Decrypt"],
		"Resource": "*",
	}]})
	k := object.union(compliant_key, {"policy": pol})
	has_substring(deny, "wildcard principal") with input as key_plan(k, "prod")
}

test_kms_star_to_non_root_is_denied if {
	pol := json.marshal({"Statement": [{
		"Sid": "TooBroad",
		"Effect": "Allow",
		"Principal": {"AWS": "arn:aws:iam::111122223333:role/app"},
		"Action": "kms:*",
		"Resource": "*",
	}]})
	k := object.union(compliant_key, {"policy": pol})
	has_substring(deny, "grants kms:* to non-root") with input as key_plan(k, "prod")
}

# The root statement legitimately holds kms:* -- AWS requires it to keep the key
# manageable. Flagging it would make the rule unusable, so this pins that it
# does not fire.
test_kms_star_to_root_is_allowed if {
	not has_substring(deny, "grants kms:*") with input as key_plan(compliant_key, "prod")
}

test_decrypt_without_condition_is_denied_in_durable_env if {
	pol := json.marshal({"Statement": [{
		"Sid": "Unconditional",
		"Effect": "Allow",
		"Principal": {"AWS": "arn:aws:iam::111122223333:role/app"},
		"Action": ["kms:Decrypt"],
		"Resource": "*",
	}]})
	k := object.union(compliant_key, {"policy": pol})
	has_substring(deny, "require kms:ViaService") with input as key_plan(k, "prod")
}

test_decrypt_without_condition_is_tolerated_in_ci if {
	pol := json.marshal({"Statement": [{
		"Sid": "Unconditional",
		"Effect": "Allow",
		"Principal": {"AWS": "arn:aws:iam::111122223333:role/app"},
		"Action": ["kms:Decrypt"],
		"Resource": "*",
	}]})
	k := object.union(compliant_key, {"policy": pol})
	not has_substring(deny, "require kms:ViaService") with input as key_plan(k, "ci")
}

test_short_deletion_window_is_denied_in_durable_env if {
	k := object.union(compliant_key, {"deletion_window_in_days": 7})
	has_substring(deny, "deletion window is 7 days") with input as key_plan(k, "prod")
}

# A key being destroyed must not trip the rules -- otherwise the change that
# removes a non-compliant key is itself blocked.
test_destroy_is_ignored if {
	plan := {
		"variables": {"environment": {"value": "prod"}},
		"resource_changes": [{
			"address": "aws_kms_key.rds",
			"type": "aws_kms_key",
			"change": {"actions": ["delete"], "after": null, "after_unknown": {}},
		}],
	}
	count(deny) == 0 with input as plan
}
