package gate

# License policy: allowlist-based SPDX enforcement.
#
# A package passes when every detected license expression can be satisfied
# with approved licenses:
#   - "MIT"                      the identifier must be approved
#   - "MIT OR GPL-3.0-only"      one alternative must be approved (you may choose it)
#   - "MIT AND BSD-3-Clause"     every term must be approved
#   - "(MIT OR X) AND Y"         with parentheses, every identifier must be approved
#                                (conservative: no full SPDX parser here)
# SPDX identifiers are compared case-insensitively.
#
# No detected license at all is a deny: unknown obligation, unacceptable risk.
#
# Waivers: data.license_waivers accepts named unapproved licenses for one
# package, for a while. Every waiver must expire, and a blocked license is
# never waived:
#
#   "license_waivers": {
#     "pypi/ansible-core": {
#       "licenses": ["GPL-3.0-or-later"],      # required: only these identifiers
#       "reason":   "run as a CLI tool, not linked or redistributed (LEGAL-42)",
#       "expires":  "2027-06-01"               # required, YYYY-MM-DD (UTC, exclusive)
#     }
#   }
#
# Reviewed packages: data.license_reviewed records a license a person read
# where the scanner detects none (a LICENSE file it cannot classify). It
# lifts only the no-license deny, and only for the versions reviewed:
#
#   "license_reviewed": {
#     "go/github.com/modelcontextprotocol/go-sdk": {
#       "license":  "Apache-2.0 AND MIT",      # required: what the files say
#       "versions": ["v1.8.0"],                # required: the versions read
#       "reason":   "LICENSE has a relicensing preamble the scanner cannot classify"
#     }
#   }

import rego.v1

# Deny a single blocked license.
deny contains msg if {
	some expr in licenses
	not compound(expr)
	blocked_license(expr)
	msg := sprintf("blocked license: %s (package: %s)", [expr, pkg_ref])
}

# Deny a single license that is neither approved nor blocked.
deny contains msg if {
	some expr in licenses
	not compound(expr)
	not approved_license(expr)
	not blocked_license(expr)
	not waived_license(expr)
	msg := sprintf("unapproved license: %s (package: %s) — submit for review", [expr, pkg_ref])
}

# Deny a compound expression no approved choice satisfies.
deny contains msg if {
	some expr in licenses
	compound(expr)
	not satisfiable(expr)
	blocked := [id | some id in license_ids(expr); blocked_license(id)]
	unapproved := [id | some id in license_ids(expr); not permitted_license(id); not blocked_license(id)]
	msg := sprintf(
		"license expression not satisfiable with approved licenses: %s (package: %s; blocked: %v; unapproved: %v)",
		[expr, pkg_ref, blocked, unapproved],
	)
}

# Deny if no license information was detected at all.
deny contains msg if {
	count(licenses) == 0
	pkg.name != "unresolved"
	not license_reviewed
	msg := sprintf("no license detected for %s — manual review required", [pkg_ref])
}

# --- helpers ---

approved_ids := {lower(l) | some l in cfg_approved_licenses}

blocked_ids := {lower(l) | some l in cfg_blocked_licenses}

approved_license(id) if lower(trim_space(id)) in approved_ids

blocked_license(id) if lower(trim_space(id)) in blocked_ids

compound(expr) if regex.match(`(?i)\s(AND|OR)\s|[()]`, expr)

# Every identifier in the expression ("X WITH exception" stays one identifier).
license_ids(expr) := {trim_space(id) |
	some id in regex.split(`(?i)\s+(?:AND|OR)\s+`, regex.replace(expr, `[()]`, " "))
	trim_space(id) != ""
}

# The sets of identifiers one may choose between. AND binds tighter than OR,
# so without parentheses "A OR B AND C" is A, or both B and C.
choices(expr) := [terms |
	some alt in regex.split(`(?i)\s+OR\s+`, expr)
	terms := [trim_space(t) | some t in regex.split(`(?i)\s+AND\s+`, alt)]
] if not regex.match(`[()]`, expr)

choices(expr) := [license_ids(expr)] if regex.match(`[()]`, expr)

satisfiable(expr) if {
	some choice in choices(expr)
	every id in choice {
		permitted_license(id)
	}
}

# Approved, or waived for this package.
permitted_license(id) if approved_license(id)

permitted_license(id) if waived_license(id)

waived_license(id) if {
	not blocked_license(id)
	some ref, waiver in cfg_license_waivers
	pkg_is(ref)
	time.now_ns() < waiver_expiry_ns(waiver)
	some allowed in waiver.licenses
	lower(trim_space(allowed)) == lower(trim_space(id))
}

# License waivers that are malformed, expired or name a blocked license are
# reported, like vulnerability waivers. They do not deny on their own.
waiver_problems contains msg if {
	some ref, waiver in cfg_license_waivers
	not waiver_expiry_ns(waiver)
	msg := sprintf("license waiver for %s has no valid \"expires\" date (YYYY-MM-DD): ignored", [ref])
}

waiver_problems contains msg if {
	some ref, waiver in cfg_license_waivers
	waiver_expiry_ns(waiver) <= time.now_ns()
	msg := sprintf("license waiver for %s expired on %s: ignored", [ref, waiver.expires])
}

waiver_problems contains msg if {
	some ref, waiver in cfg_license_waivers
	not is_array(object.get(waiver, "licenses", null))
	msg := sprintf("license waiver for %s has no \"licenses\" list: ignored", [ref])
}

waiver_problems contains msg if {
	some ref, waiver in cfg_license_waivers
	some id in waiver.licenses
	blocked_license(id)
	msg := sprintf("license waiver for %s names blocked license %s: a blocked license is never waived", [ref, id])
}

# A person reviewed this version's license (see header).
license_reviewed if {
	some ref, review in cfg_license_reviewed
	pkg_is(ref)
	review_valid(review)
	pkg.version in review.versions
}

review_valid(review) if {
	is_string(review.license)
	trim_space(review.license) != ""
	is_array(review.versions)
}

waiver_problems contains msg if {
	some ref, review in cfg_license_reviewed
	not review_valid(review)
	msg := sprintf("license review for %s needs a \"license\" and a \"versions\" list: ignored", [ref])
}
