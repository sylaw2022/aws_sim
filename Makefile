.DEFAULT_GOAL := help
SHELL := /usr/bin/env bash
ENV ?= ci

.PHONY: help
help: ## Show available targets
	@grep -hE '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | awk -F':.*?## ' '{printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

# --- Tier 1: no credentials, no cost ---------------------------------------

.PHONY: fmt
fmt: ## Rewrite Terraform to canonical format
	terraform -chdir=infra fmt -recursive

.PHONY: validate
validate: ## fmt check + validate (no backend, no AWS)
	terraform -chdir=infra fmt -check -recursive -diff
	terraform -chdir=infra init -backend=false -input=false
	terraform -chdir=infra validate

.PHONY: policy-test
policy-test: ## Unit-test the rego policies (no AWS needed)
	conftest verify --policy policy

.PHONY: check
check: validate policy-test ## Everything runnable offline

.PHONY: gate
gate: ## Run the gate against another repo: make gate DIR=/path/to/root-module
	@test -n "$(DIR)" || { echo "usage: make gate DIR=<terraform-root-module> [ARGS=--static-only]"; exit 2; }
	bin/tf-gate "$(DIR)" $(ARGS)

# --- Tier 2: needs AWS credentials, still $0 -------------------------------

.PHONY: plan
plan: ## Plan ENV=<ci|prod> and evaluate the policy gate
	terraform -chdir=infra plan -input=false -lock=false \
	  -var-file="envs/$(ENV).tfvars" -out=tfplan.binary
	terraform -chdir=infra show -json tfplan.binary > infra/plan.json
	conftest test --policy policy --all-namespaces infra/plan.json

# --- Tier 3: real infrastructure, real cost --------------------------------

.PHONY: apply
apply: ## Apply ENV=<ci|prod>
	terraform -chdir=infra apply -input=false -var-file="envs/$(ENV).tfvars"

.PHONY: verify
verify: ## Prove encryption is live against the deployed stack
	bash tests/verify-encryption.sh

.PHONY: destroy
destroy: ## Destroy ENV=<ci|prod>
	terraform -chdir=infra destroy -input=false -var-file="envs/$(ENV).tfvars"

.PHONY: clean
clean:
	rm -f infra/tfplan.binary infra/plan.json
