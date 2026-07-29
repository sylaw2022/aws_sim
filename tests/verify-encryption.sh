#!/usr/bin/env bash
#
# Runtime proof that encryption is actually in force.
#
# `terraform plan` proves the CONFIG is right. This proves AWS agreed: that the
# instance came up encrypted, that it used OUR key rather than the AWS-managed
# default, that rotation is on, and that the key policy does not admit a
# wildcard principal. Config drift, a silently ignored argument, or a key policy
# rewritten out of band would all pass Tier 2 and fail here.

set -euo pipefail

TF="terraform -chdir=infra"
fail=0

note() { printf '  %s\n' "$*"; }
pass() { printf '\033[32mPASS\033[0m %s\n' "$1"; }
err() {
	printf '\033[31mFAIL\033[0m %s\n' "$1"
	fail=1
}

require() {
	command -v "$1" >/dev/null 2>&1 || {
		echo "missing dependency: $1" >&2
		exit 2
	}
}
require aws
require jq
require terraform

echo "== Resolving stack outputs =="
db_id="$($TF output -raw db_identifier 2>/dev/null || true)"
if [[ -z "$db_id" ]]; then
	# Fall back to deriving it from the endpoint if the output is absent.
	db_id="$($TF output -json 2>/dev/null | jq -r '.db_endpoint.value // ""' | cut -d. -f1)"
fi
[[ -n "$db_id" ]] || {
	echo "could not determine RDS identifier from terraform outputs" >&2
	exit 2
}

expected_rds_key="$($TF output -json kms_key_arns | jq -r '.rds')"
expected_logs_key="$($TF output -json kms_key_arns | jq -r '.logs')"
note "instance:   ${db_id}"
note "expect key: ${expected_rds_key}"

echo
echo "== 1. Storage encryption =="
db_json="$(aws rds describe-db-instances --db-instance-identifier "$db_id" \
	--query 'DBInstances[0]' --output json)"

if [[ "$(jq -r '.StorageEncrypted' <<<"$db_json")" == "true" ]]; then
	pass "storage is encrypted at rest"
else
	err "storage is NOT encrypted"
fi

actual_key="$(jq -r '.KmsKeyId // ""' <<<"$db_json")"
if [[ "$actual_key" == "$expected_rds_key" ]]; then
	pass "encrypted under the expected customer-managed key"
else
	err "key mismatch — expected ${expected_rds_key}, got ${actual_key:-<none>}"
fi

if [[ "$(jq -r '.PubliclyAccessible' <<<"$db_json")" == "false" ]]; then
	pass "instance is not publicly accessible"
else
	err "instance IS publicly accessible"
fi

if [[ "$(jq -r '.IAMDatabaseAuthenticationEnabled' <<<"$db_json")" == "true" ]]; then
	pass "IAM database authentication is enabled"
else
	err "IAM database authentication is disabled"
fi

echo
echo "== 2. Key rotation =="
for key in "$expected_rds_key" "$expected_logs_key"; do
	if [[ "$(aws kms get-key-rotation-status --key-id "$key" --query KeyRotationEnabled --output text)" == "True" ]]; then
		pass "rotation enabled — ${key##*/}"
	else
		err "rotation DISABLED — ${key}"
	fi
done

echo
echo "== 3. Key policy admits no wildcard principal =="
policy="$(aws kms get-key-policy --key-id "$expected_rds_key" \
	--policy-name default --query Policy --output text)"

wildcards="$(jq -r '
  [ .Statement[]
    | select(.Effect == "Allow")
    | select(.Principal == "*" or (.Principal.AWS? // empty | tostring | test("\\*")))
    | .Sid // "<unnamed>"
  ] | join(", ")
' <<<"$policy")"

if [[ -z "$wildcards" ]]; then
	pass "no wildcard-principal Allow statements"
else
	err "wildcard principal in statement(s): ${wildcards}"
fi

echo
echo "== 4. ViaService confinement (advisory) =="
# The key policy confines application roles to using the key THROUGH RDS. A
# direct Encrypt from this session should therefore be denied. If it succeeds,
# either the condition is missing or this CI role holds broad kms:* via IAM —
# both worth knowing, but only the former is a defect, so this is advisory.
if aws kms encrypt --key-id "$expected_rds_key" \
	--plaintext "$(printf 'probe' | base64)" \
	--query CiphertextBlob --output text >/dev/null 2>&1; then
	note "NOTE: direct kms:Encrypt succeeded from the CI session."
	note "      Confirm this role is an intentional key administrator and that"
	note "      application roles carry the kms:ViaService condition."
else
	pass "direct key use denied outside the owning service"
fi

echo
if [[ "$fail" -ne 0 ]]; then
	echo "Encryption verification FAILED." >&2
	exit 1
fi
echo "Encryption verification passed."
