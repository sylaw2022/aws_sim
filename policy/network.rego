package main

import rego.v1

open_cidrs := {"0.0.0.0/0"}

deny contains msg if {
	some rc in changed("aws_vpc_security_group_ingress_rule")
	rc.change.after.cidr_ipv4 in open_cidrs
	msg := sprintf("Ingress rule %s: open to the internet (%s).", [rc.address, rc.change.after.cidr_ipv4])
}

deny contains msg if {
	some rc in changed("aws_vpc_security_group_ingress_rule")
	rc.change.after.cidr_ipv6 == "::/0"
	msg := sprintf("Ingress rule %s: open to the internet (::/0).", [rc.address])
}

# Inline ingress blocks on aws_security_group are legacy but still common;
# without this rule an open port declared inline slips past the checks above.
deny contains msg if {
	some rc in changed("aws_security_group")
	ing := rc.change.after.ingress[_]
	cidr := ing.cidr_blocks[_]
	cidr in open_cidrs
	msg := sprintf("Security group %s: inline ingress open to %s.", [rc.address, cidr])
}

deny contains msg if {
	some rc in changed("aws_subnet")
	rc.change.after.map_public_ip_on_launch == true
	contains(rc.address, "database")
	msg := sprintf("Subnet %s: database subnets must not auto-assign public IPs.", [rc.address])
}
