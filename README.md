# aws_sim — Terraform + KMS with a CI pipeline that actually tests it

A reference for deploying AWS infrastructure from CI and **proving** the
security properties hold, rather than asserting them in a comment. Built around
KMS because customer-managed keys are where the gap between "looks encrypted"
and "is encrypted under a key you control" usually opens up.

## Why not LocalStack

LocalStack and moto are excellent for exercising application code against S3 or
DynamoDB. They cannot validate this layer, because **they do not enforce IAM or
KMS key policies**. A key policy with a wildcard principal behaves identically
to a correctly scoped one under an emulator. The failure mode is specific and
common: passes locally, `AccessDenied` in production — or worse, succeeds in
production for a principal that should never have been able to decrypt.

So the strategy here is static analysis and plan-time policy evaluation for
speed, and a small amount of real AWS for the claims that only real AWS can
settle.

## The three tiers

| Tier | Runs | Needs AWS | Cost | Time | What it establishes |
|---|---|---|---|---|---|
| 1 — static | every PR | no | $0 | ~90s | fmt, validate, Checkov, tfsec, **rego unit tests** |
| 2 — plan + policy | every PR | read-only | $0 | ~3 min | the plan AWS would execute satisfies every KMS/RDS/network rule |
| 3 — ephemeral | nightly | yes | real | ~20 min | AWS actually applied it: encrypted, right key, rotation on |

Tier 2 carries most of the value. `terraform plan` resolves every computed
value — key policy JSON, ARNs, conditionals — so the policy gate inspects what
will really be created, without creating it.

## Layout

```
infra/
  versions.tf     provider + partial S3 backend
  variables.tf    typed inputs with validation, incl. cross-variable rules
  kms.tf          three CMKs with explicit, scoped key policies
  network.tf      private VPC, flow logs, locked-down default SG
  rds.tf          encrypted Postgres, managed master password, query logging
  iam.tf          service roles for enhanced monitoring and flow logs
  envs/           ci.tfvars (ephemeral) · prod.tfvars (durable)
policy/
  lib.rego        shared helpers; environment awareness from plan variables
  kms.rego        rotation, explicit policy, wildcard principals, ViaService
  rds.rego        encryption, CMK vs AWS-managed, snapshots, retention
  network.rego    open CIDRs, public subnets
  *_test.rego     21 unit tests — run on every PR with no AWS access
tests/
  verify-encryption.sh   runtime proof against a deployed stack
```

## Quick start

```bash
make check        # fmt + validate + policy unit tests — no credentials needed
make plan ENV=ci  # plan and evaluate the policy gate (needs read-only AWS)
make help
```

## Reusing the gate on another repo

`bin/tf-gate` points this repo's gate at any Terraform root module. The target
is never modified — everything runs against a copy.

```bash
bin/tf-gate ../other-repo/infra --static-only          # no credentials needed
bin/tf-gate ../other-repo/infra --var-file prod.tfvars # adds the policy gate
make gate DIR=../other-repo/infra ARGS=--static-only
```

**Tier A is credential-free. Tier B is not, and cannot be made so.** The AWS
provider resolves data sources at plan time: `data "aws_caller_identity"` calls
STS, and no combination of `skip_credentials_validation`,
`skip_requesting_account_id` or `skip_metadata_api_check` avoids it — those skip
credential *validation*, not data-source *reads*. There is no offline path to a
plan. Supply read-only credentials, or pass `--plan-json` from a run that had
them.

Relative module sources are handled: if the root module references
`../../modules`, the script copies from the ancestor that covers it.

**The policy set requires the target to declare `variable "environment"`.**
Every durability rule is gated on `is_durable`, which is undefined without it —
so those rules would silently not evaluate and the target would report green for
reasons unrelated to compliance. `policy/lib.rego` fails closed on this rather
than skipping quietly. Pass `--var environment=prod` if the target has no such
variable.

## Design decisions worth knowing

**KMS keys cannot be deleted immediately.** The minimum pending-deletion window
is 7 days, the maximum 30. An ephemeral per-PR environment that creates its own
CMK therefore strands one key per run, each billing until the window elapses.
`envs/ci.tfvars` sets `create_kms_keys = false` and reuses long-lived keys by
alias. This is the single most expensive mistake in ephemeral AWS CI.

**Three keys, not one.** Storage, secrets and logs each get a CMK. A shared key
means you cannot revoke one consumer without breaking the others, and CloudTrail
cannot tell you which subsystem used it.

**Every key carries an explicit policy.** A CMK declared without `policy` gets
the AWS default, which grants account root `kms:*` and defers authorisation
entirely to IAM — so anyone with `kms:Decrypt` on `*` can read the data. The
console renders the default policy as though someone wrote it, which is why this
is easy to miss. `policy/kms.rego` fails the build on it.

**The root statement stays.** AWS requires the account-root `kms:*` statement or
the key becomes permanently unmanageable, with no recovery path. Checkov flags
it; the skip is documented at `infra/kms.tf`. Least privilege is carried instead
by `kms:ViaService` conditions on the usage statements, which mean a stolen
`kms:Decrypt` cannot decrypt a snapshot obtained out of band.

**Administration is disjoint from use.** Key admins can rotate and schedule
deletion but cannot decrypt; application roles can decrypt but cannot delete.
One compromised role cannot both exfiltrate and destroy.

**CI relaxations are explicit and bounded.** `ci.tfvars` disables Multi-AZ,
backups and final snapshots — necessary for repeatable teardown. Those same
settings are rejected for any other environment by `policy/rds.rego` and by a
`precondition` in `rds.tf`, so the relaxation cannot leak into prod.

**No long-lived AWS keys.** The workflow assumes a role via GitHub OIDC. The
plan and apply tiers are gated on `AWS_CI_ROLE_ARN` being present and skip
cleanly when it is not, so tiers 1 and 1b run today with no AWS account at all.

## Wiring up AWS

Repository secrets:

| Secret | Purpose |
|---|---|
| `AWS_CI_ROLE_ARN` | OIDC role for plan. Read-only is sufficient. |
| `AWS_SANDBOX_ROLE_ARN` | Optional; write role for the nightly tier. Falls back to `AWS_CI_ROLE_ARN`. |
| `TF_STATE_BUCKET` | S3 bucket for remote state. |

Before the first ephemeral run, provision the three shared CI keys once and put
their alias names in `envs/ci.tfvars`. They are long-lived by design — that is
what keeps teardown free.

## Verified

- `terraform validate` — passes (Terraform 1.9.8, AWS provider 6.56.0)
- `terraform fmt -check -recursive` — clean
- `conftest verify` — 21/21 policy unit tests pass
- `checkov -d infra` — 143 passed, 0 failed, 8 skipped with documented reasons

Not yet exercised: `terraform plan` and the tier-3 apply/verify/destroy path,
both of which need AWS credentials. The policy rules are unit-tested against
plan-shaped fixtures, but have not been run against output from a real
`terraform show -json`.
