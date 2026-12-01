package gate_test

import data.gate
import rego.v1

lic_input(licenses) := {
	"package": {"ecosystem": "pypi", "name": "somepkg", "version": "1.0.0"},
	"licenses": licenses,
	"vulnerabilities": [],
}

test_approved_license_allowed if {
	count(gate.deny) == 0 with input as lic_input(["MIT"])
}

test_license_ids_case_insensitive if {
	count(gate.deny) == 0 with input as lic_input(["apache-2.0", "mit"])
}

# unicode-ident, under nearly every Rust proc-macro: its exact expression.
test_unicode_ident_allowed if {
	count(gate.deny) == 0 with input as lic_input(["(MIT OR Apache-2.0) AND Unicode-3.0"])
	count(gate.deny) == 0 with input as lic_input(["(MIT OR Apache-2.0) AND Unicode-DFS-2016"])
}

test_blocked_license_denied if {
	gate.deny == {"blocked license: AGPL-3.0-only (package: somepkg@1.0.0)"} with input as lic_input(["AGPL-3.0-only"])
}

test_unapproved_license_denied if {
	gate.deny == {"unapproved license: GPL-3.0-only (package: somepkg@1.0.0) — submit for review"} with input as lic_input(["GPL-3.0-only"])
}

test_one_bad_license_among_good_denied if {
	count(gate.deny) == 1 with input as lic_input(["MIT", "SSPL-1.0"])
}

test_no_license_denied if {
	gate.deny == {"no license detected for somepkg@1.0.0 — manual review required"} with input as lic_input([])
}

# The daemon encodes a nil Go slice as null (syft failed or found nothing).
test_null_licenses_denied if {
	gate.deny == {"no license detected for somepkg@1.0.0 — manual review required"} with input as lic_input(null)
}

test_missing_licenses_denied if {
	count(gate.deny) == 1 with input as {"package": {"ecosystem": "pypi", "name": "somepkg", "version": "1.0.0"}}
}

test_blank_license_strings_ignored if {
	count(gate.deny) == 1 with input as lic_input(["", "  "])
}

test_unresolved_package_without_license_allowed if {
	count(gate.deny) == 0 with input as {
		"package": {"ecosystem": "npm", "name": "unresolved", "version": "unknown"},
		"licenses": [],
	}
}

test_or_with_approved_alternative_allowed if {
	count(gate.deny) == 0 with input as lic_input(["MIT OR GPL-3.0-only"])
}

test_or_without_approved_alternative_denied if {
	count(gate.deny) == 1 with input as lic_input(["AGPL-3.0-only OR GPL-3.0-only"])
}

test_and_all_approved_allowed if {
	count(gate.deny) == 0 with input as lic_input(["MIT AND BSD-3-Clause"])
}

test_and_with_unapproved_term_denied if {
	count(gate.deny) == 1 with input as lic_input(["MIT AND GPL-3.0-only"])
}

test_and_binds_tighter_than_or if {
	count(gate.deny) == 0 with input as lic_input(["GPL-3.0-only OR MIT AND ISC"])
	count(gate.deny) == 1 with input as lic_input(["GPL-3.0-only OR MIT AND SSPL-1.0"])
}

test_lowercase_operators if {
	count(gate.deny) == 0 with input as lic_input(["MIT or GPL-3.0-only"])
}

# With parentheses every identifier must be approved: choosing MIT would
# still leave SSPL-1.0, which a naive OR-first split would miss.
test_parenthesised_expression_is_conservative if {
	count(gate.deny) == 0 with input as lic_input(["(MIT OR Apache-2.0) AND BSD-3-Clause"])
	count(gate.deny) == 1 with input as lic_input(["(MIT OR Apache-2.0) AND SSPL-1.0"])
	count(gate.deny) == 1 with input as lic_input(["(MIT OR GPL-3.0-only) AND ISC"])
}

test_compound_message_lists_offenders if {
	gate.deny == {concat("", [
		"license expression not satisfiable with approved licenses: SSPL-1.0 OR GPL-3.0-only ",
		"(package: somepkg@1.0.0; blocked: [\"SSPL-1.0\"]; unapproved: [\"GPL-3.0-only\"])",
	])} with input as lic_input(["SSPL-1.0 OR GPL-3.0-only"])
}

test_with_exception_is_one_identifier if {
	count(gate.deny) == 1 with input as lic_input(["GPL-2.0-only WITH Classpath-exception-2.0"])
	count(gate.deny) == 0 with input as lic_input(["GPL-2.0-only WITH Classpath-exception-2.0"])
		with data.approved_licenses as ["GPL-2.0-only WITH Classpath-exception-2.0"]
}

test_missing_license_lists_in_data_deny_everything if {
	count(gate.deny) == 1 with input as lic_input(["MIT"])
		with data.approved_licenses as null
		with data.blocked_licenses as null
}

# --- license waivers ---

lic_now := time.parse_ns("2006-01-02", "2026-06-15")

lic_waiver(extra) := object.union({"licenses": ["GPL-3.0-or-later"], "reason": "CLI tool", "expires": "2026-07-01"}, extra)

test_license_waiver_allows if {
	count(gate.deny) == 0 with input as lic_input(["GPL-3.0-or-later"])
		with data.license_waivers as {"pypi/somepkg": lic_waiver({})}
		with time.now_ns as lic_now
}

# Package names are compared in canonical form; license IDs case-insensitively.
test_license_waiver_matches_canonical_name_and_case if {
	count(gate.deny) == 0 with input as lic_input(["gpl-3.0-OR-later"])
		with data.license_waivers as {"pypi/SomePkg": lic_waiver({})}
		with time.now_ns as lic_now
}

test_license_waiver_only_for_its_package if {
	other := object.union(lic_input(["GPL-3.0-or-later"]), {"package": {"ecosystem": "pypi", "name": "otherpkg", "version": "1.0.0"}})
	count(gate.deny) == 1 with input as other
		with data.license_waivers as {"pypi/somepkg": lic_waiver({})}
		with time.now_ns as lic_now
	count(gate.deny) == 1 with input as lic_input(["GPL-3.0-or-later"])
		with data.license_waivers as {"npm/somepkg": lic_waiver({})}
		with time.now_ns as lic_now
}

test_license_waiver_only_for_its_licenses if {
	gate.deny == {"unapproved license: LGPL-3.0-only (package: somepkg@1.0.0) — submit for review"} with input as lic_input(["GPL-3.0-or-later", "LGPL-3.0-only"])
		with data.license_waivers as {"pypi/somepkg": lic_waiver({})}
		with time.now_ns as lic_now
}

test_license_waiver_satisfies_compound if {
	count(gate.deny) == 0 with input as lic_input(["MIT AND GPL-3.0-or-later"])
		with data.license_waivers as {"pypi/somepkg": lic_waiver({})}
		with time.now_ns as lic_now
	count(gate.deny) == 0 with input as lic_input(["EPL-2.0 OR GPL-3.0-or-later"])
		with data.license_waivers as {"pypi/somepkg": lic_waiver({})}
		with time.now_ns as lic_now
}

test_license_waiver_never_waives_blocked if {
	waivers := {"pypi/somepkg": lic_waiver({"licenses": ["AGPL-3.0-only"]})}
	gate.deny == {"blocked license: AGPL-3.0-only (package: somepkg@1.0.0)"} with input as lic_input(["AGPL-3.0-only"])
		with data.license_waivers as waivers
		with time.now_ns as lic_now
	gate.waiver_problems == {"license waiver for pypi/somepkg names blocked license AGPL-3.0-only: a blocked license is never waived"} with data.license_waivers as waivers
		with time.now_ns as lic_now
}

test_license_waiver_does_not_lift_no_license if {
	count(gate.deny) == 1 with input as lic_input([])
		with data.license_waivers as {"pypi/somepkg": lic_waiver({})}
		with time.now_ns as lic_now
}

test_expired_license_waiver_ignored if {
	waivers := {"pypi/somepkg": lic_waiver({"expires": "2026-06-15"})}
	count(gate.deny) == 1 with input as lic_input(["GPL-3.0-or-later"])
		with data.license_waivers as waivers
		with time.now_ns as lic_now
	gate.waiver_problems == {"license waiver for pypi/somepkg expired on 2026-06-15: ignored"} with data.license_waivers as waivers
		with time.now_ns as lic_now
}

test_license_waiver_without_expiry_ignored if {
	waivers := {"pypi/somepkg": {"licenses": ["GPL-3.0-or-later"]}}
	count(gate.deny) == 1 with input as lic_input(["GPL-3.0-or-later"])
		with data.license_waivers as waivers
		with time.now_ns as lic_now
	gate.waiver_problems == {"license waiver for pypi/somepkg has no valid \"expires\" date (YYYY-MM-DD): ignored"} with data.license_waivers as waivers
		with time.now_ns as lic_now
}

test_license_waiver_without_licenses_ignored if {
	waivers := {"pypi/somepkg": {"expires": "2026-07-01"}}
	count(gate.deny) == 1 with input as lic_input(["GPL-3.0-or-later"])
		with data.license_waivers as waivers
		with time.now_ns as lic_now
	gate.waiver_problems == {"license waiver for pypi/somepkg has no \"licenses\" list: ignored"} with data.license_waivers as waivers
		with time.now_ns as lic_now
}

# --- reviewed licenses ---

go_input(version, licenses) := {
	"package": {"ecosystem": "go", "name": "github.com/acme/mod", "version": version},
	"licenses": licenses,
}

review(extra) := object.union({"license": "Apache-2.0 AND MIT", "versions": ["v1.8.0"], "reason": "read by hand"}, extra)

test_reviewed_version_allowed if {
	count(gate.deny) == 0 with input as go_input("v1.8.0", [])
		with data.license_reviewed as {"go/github.com/acme/mod": review({})}
}

test_unreviewed_version_denied if {
	gate.deny == {"no license detected for github.com/acme/mod@v1.9.0 — manual review required"} with input as go_input("v1.9.0", [])
		with data.license_reviewed as {"go/github.com/acme/mod": review({})}
}

test_review_only_for_its_package if {
	count(gate.deny) == 1 with input as go_input("v1.8.0", [])
		with data.license_reviewed as {"go/github.com/acme/other": review({})}
}

# A review lifts only the no-license deny: a detected license is still checked.
test_review_does_not_approve_detected_license if {
	count(gate.deny) == 1 with input as go_input("v1.8.0", ["GPL-3.0-only"])
		with data.license_reviewed as {"go/github.com/acme/mod": review({})}
}

test_review_without_versions_ignored if {
	reviews := {"go/github.com/acme/mod": object.remove(review({}), ["versions"])}
	count(gate.deny) == 1 with input as go_input("v1.8.0", [])
		with data.license_reviewed as reviews
	gate.waiver_problems == {"license review for go/github.com/acme/mod needs a \"license\" and a \"versions\" list: ignored"} with data.license_reviewed as reviews
}

test_review_without_license_ignored if {
	reviews := {"go/github.com/acme/mod": review({"license": " "})}
	count(gate.deny) == 1 with input as go_input("v1.8.0", [])
		with data.license_reviewed as reviews
	count(gate.waiver_problems) == 1 with data.license_reviewed as reviews
}
