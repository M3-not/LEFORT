package report

import (
	"strings"
)

// remediationRule maps a vulnerability family to concrete fixes. The report
// prints these under each finding and again in the remediation roadmap, so an
// operator gets an actionable list without writing it by hand for every run.
type remediationRule struct {
	classes []string
	steps   []string
}

var remediationRules = []remediationRule{
	{classes: []string{"sqli", "sql-injection", "sql"},
		steps: []string{
			"Replace string-concatenated SQL with parameterized queries or an ORM that binds parameters.",
			"Apply least-privilege database accounts: the application should not connect as an owner or admin role.",
			"Add input validation and a WAF rule as defence in depth, not as the primary fix.",
			"Re-test every endpoint that shares the affected query builder, including admin-only routes.",
		}},
	{classes: []string{"xss", "cross-site-scripting", "scripting"},
		steps: []string{
			"Encode output for the context it is rendered in (HTML body, attribute, JavaScript, URL).",
			"Sanitize rich-text input with a maintained allow-list library.",
			"Deploy a Content-Security-Policy that forbids inline script and unknown origins.",
			"Set session cookies HttpOnly so a script cannot read them.",
		}},
	{classes: []string{"rce", "remote-code-execution", "command-injection", "os-command-injection", "shell-injection", "code-execution", "code-injection", "ssti"},
		steps: []string{
			"Remove the code-execution path: never pass request data to a shell, eval, or template compiler.",
			"Replace shell invocations with argument-vector APIs that do not interpret metacharacters.",
			"Run the service as an unprivileged user in a restricted container or sandbox.",
			"Patch the affected component and rotate any secret reachable from the host.",
		}},
	{classes: []string{"deserialization", "deserialisation", "xxe", "xml-external-entity"},
		steps: []string{
			"Disable native object deserialization for untrusted input; use a data-only format with a schema.",
			"Disable external entity and DTD processing in the XML parser.",
			"Patch the affected library to a version that rejects unsafe input by default.",
		}},
	{classes: []string{"path-traversal", "directory-traversal", "lfi", "file-read"},
		steps: []string{
			"Resolve the requested path against a fixed root and reject anything that escapes it.",
			"Use opaque identifiers instead of filesystem paths in request parameters.",
			"Serve user files from object storage with per-object authorization.",
		}},
	{classes: []string{"idor", "bola", "access-control", "broken-access-control", "authorization", "missing-authorization", "incorrect-authorization"},
		steps: []string{
			"Enforce object-level authorization on the server for every request, keyed to the authenticated principal.",
			"Do not rely on identifiers being unguessable; check ownership explicitly.",
			"Add regression tests that request another tenant's object and expect 403/404.",
		}},
	{classes: []string{"mass-assignment"},
		steps: []string{
			"Bind request bodies to an explicit allow-list of writable fields.",
			"Never map role, owner, price or status fields directly from client input.",
			"Add a test that submits a privileged field and asserts it is ignored.",
		}},
	{classes: []string{"data-exposure", "excessive-data-exposure", "information-disclosure", "information-leak"},
		steps: []string{
			"Return response DTOs that contain only the fields the caller needs.",
			"Remove secrets, internal identifiers and debug detail from error responses.",
			"Review the API schema against each response and alert on drift.",
		}},
	{classes: []string{"ssrf", "server-side-request-forgery"},
		steps: []string{
			"Allow-list outbound destinations instead of validating a URL by string pattern.",
			"Resolve the hostname, reject private and link-local ranges, and connect to the resolved address.",
			"Block redirects to a different origin, and run the fetcher with no cloud metadata access.",
		}},
	{classes: []string{"default-credentials", "default-password", "weak-password", "auth-bypass", "authentication", "improper-authentication", "brute-force", "rate-limit"},
		steps: []string{
			"Force a credential change on first use and disable vendor defaults.",
			"Enforce MFA for administrative access and rate-limit authentication attempts.",
			"Invalidate sessions on privilege change and on password reset.",
		}},
	{classes: []string{"csrf", "cross-site-request-forgery"},
		steps: []string{
			"Require a per-session anti-CSRF token on state-changing requests.",
			"Set SameSite=Lax or Strict on session cookies.",
			"Reject cross-origin state changes that lack both a token and an Origin check.",
		}},
	{classes: []string{"misconfiguration", "security-misconfiguration", "headers", "missing-security-header", "cors", "cors-misconfiguration"},
		steps: []string{
			"Turn off directory listing, debug mode and unused administrative interfaces in production.",
			"Set HSTS, X-Content-Type-Options, a frame-ancestors CSP and a strict CORS allow-list.",
			"Review the deployment against the vendor's hardening guide and record the baseline.",
		}},
	{classes: []string{"privilege-escalation", "privesc"},
		steps: []string{
			"Enforce server-side role checks on every privileged action.",
			"Remove unnecessary sudo/setuid paths and apply the principle of least privilege.",
			"Patch the affected kernel or service and re-test the escalation path.",
		}},
	{classes: []string{"secrets", "credential-exposure", "hardcoded-credentials"},
		steps: []string{
			"Rotate the exposed credential immediately and check the provider's access logs.",
			"Move secrets into a managed secret store and load them at runtime.",
			"Add a pre-commit secret scanner and a CI check for credential patterns.",
		}},
	{classes: []string{"upload", "file-upload", "unrestricted-upload", "file-write", "webshell"},
		steps: []string{
			"Validate file type by content, not by extension, and store uploads outside the web root.",
			"Rename uploads to server-generated names and serve them with Content-Disposition: attachment.",
			"Disable script execution in the upload directory.",
		}},
	{classes: []string{"dos", "denial-of-service", "resource-exhaustion", "availability"},
		steps: []string{
			"Bound request size, query cost and concurrency per client.",
			"Add timeouts and circuit breakers around expensive operations.",
			"Rate-limit the endpoint and alert on anomalous resource use.",
		}},
	{classes: []string{"open-redirect"},
		steps: []string{
			"Redirect only to a relative path or an allow-listed origin.",
			"Reject absolute URLs and protocol-relative values in redirect parameters.",
		}},
	{classes: []string{"tls", "ssl", "weak-tls", "crypto", "cryptographic"},
		steps: []string{
			"Disable TLS 1.0/1.1 and the legacy cipher suites; require TLS 1.2 or later.",
			"Replace MD5/SHA-1 with a modern hash and use a vetted library for encryption.",
			"Automate certificate expiry monitoring.",
		}},
	{classes: []string{"vulnerable-component", "outdated-component", "component"},
		steps: []string{
			"Patch the affected component to a supported version and confirm the CVE is resolved.",
			"Add dependency scanning to CI with a policy for critical advisories.",
			"Keep an inventory of deployed versions so a new advisory can be matched quickly.",
		}},
	{classes: []string{"subdomain-takeover", "takeover", "open-bucket", "exposed-bucket"},
		steps: []string{
			"Remove the dangling DNS record or reclaim the cloud resource it points to.",
			"Restrict bucket access and enable public-access blocking at the account level.",
			"Monitor DNS records for references to deprovisioned resources.",
		}},
	{classes: []string{"clickjacking"},
		steps: []string{
			"Send X-Frame-Options: DENY or a frame-ancestors CSP directive.",
			"Require user confirmation for sensitive state changes.",
		}},
	{classes: []string{"business-logic", "logic-flaw", "race-condition"},
		steps: []string{
			"Enforce business rules server-side and make state transitions atomic.",
			"Use idempotency keys and database constraints for operations that can race.",
			"Add tests for concurrent and out-of-order requests.",
		}},
}

// Remediation returns concrete fix steps for a finding. An unknown class gets
// a generic but still actionable list rather than an empty section.
func Remediation(vulnClass, title string) []string {
	class := normalizeReportClass(vulnClass)
	if class != "" {
		for _, rule := range remediationRules {
			for _, c := range rule.classes {
				if class == c || strings.Contains(class, c) || strings.Contains(c, class) {
					return rule.steps
				}
			}
		}
	}
	text := strings.ToLower(title)
	for _, rule := range remediationRules {
		for _, c := range rule.classes {
			if strings.Contains(text, strings.ReplaceAll(c, "-", " ")) {
				return rule.steps
			}
		}
	}
	return []string{
		"Reproduce the finding from the recorded evidence and confirm the affected component.",
		"Apply the vendor's fix or a compensating control (authorization check, input validation, network restriction).",
		"Re-test after the fix and keep the evidence attached to this finding.",
	}
}

// normalizeReportClass lowercases and collapses separators.
func normalizeReportClass(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.NewReplacer(" ", "-", "_", "-", "/", "-").Replace(s)
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	return strings.Trim(s, "-")
}
