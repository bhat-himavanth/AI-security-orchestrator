"""The four API modules. Each reads the facts of one client (built by app/apisec/collect.py from a batch of requests
and the time windows) and turns them into evidence, the same way the link modules turn a URL into evidence.

  api_request    what the requests carried: injection, internal addresses, unknown or retired endpoints, mass assignment
  api_behaviour  what the client did over the window: rate, object enumeration, sweeps, flows, block and allow lists
  api_auth       logins, accounts, tokens and roles
  api_response   what came back: secrets, personal data, stack traces, database errors, server errors

Severities and confidences are design choices, not tuned on data (Phase 26 measures them).
"""
from app.schemas import Evidence, SecurityEvent, Severity
from app.security_modules.base import SecurityModule
from app.security_modules.utils import load_data

LOW, MEDIUM, HIGH, CRITICAL = Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL


def facts_of(event: SecurityEvent) -> dict:
    facts = event.payload.get("facts")
    if not isinstance(facts, dict):
        raise ValueError("the event has no API facts; send API traffic to /ingest/api")
    return facts


def share(part: float, whole: float) -> float:
    return part / whole if whole else 0.0


def by_count(count: int) -> float:
    """One hit is a little less certain than several."""
    return 0.8 if count == 1 else 0.9


class ApiModule(SecurityModule):
    domain = "api"
    cost = "cheap"

    def found(self, event, title, severity, confidence, data, why) -> Evidence:
        return self.make_evidence(event, finding=title, severity=severity, confidence=confidence, data=data, explanation=why)


class ApiRequest(ApiModule):
    name = "api_request"
    description = "Injection patterns, internal addresses, unknown or retired endpoints and mass assignment in API requests."

    INJECTIONS = [
        ("sql", "SQL injection pattern in a request", HIGH, "SQL syntax where data was expected."),
        ("script", "Script injection pattern in a request", MEDIUM, "Script or HTML event handler where data was expected."),
        ("traversal", "Path traversal pattern in a request", HIGH, "A path that climbs out of its folder or names a system file."),
        ("command", "Command or code injection pattern in a request", HIGH, "Shell commands or template expressions where data was expected."),
        ("jndi", "JNDI lookup string in a request", CRITICAL, "A ${jndi:...} string, the Log4Shell attack (CVE-2021-44228)."),
        ("crlf", "Line break injected into a request", MEDIUM, "A line break inside a parameter or header: log forging or header injection."),
        ("serialized", "Serialized object in a request", HIGH, "A serialized Python, Java, PHP or .NET object where data was expected: unsafe deserialization runs code."),
    ]

    def analyze(self, event: SecurityEvent) -> list[Evidence]:
        facts = facts_of(event)
        counts, total = facts.get("request", {}), facts.get("batch_requests", 0)
        limits = load_data("apisec.json")["thresholds"]
        found = []
        for key, title, severity, why in self.INJECTIONS:
            if counts.get(key):
                found.append(self.found(event, title, severity, by_count(counts[key]), {"requests": counts[key]}, why))
        if counts.get("internal_address"):
            found.append(self.found(event, "Internal or metadata address in a parameter", HIGH, 0.8, {"requests": counts["internal_address"]},
                                    "A parameter points the server at an internal or cloud metadata address (SSRF)."))
        if counts.get("parameter_mismatch"):
            found.append(self.found(event, "Parameter does not fit the API schema", MEDIUM, 0.7, {"requests": counts["parameter_mismatch"]},
                                    "A parameter the endpoint does not take, or a value of the wrong type or far too long (tampering)."))
        if counts.get("sensitive_file"):
            found.append(self.found(event, "Request for a backup, hidden or configuration file", MEDIUM, 0.8, {"requests": counts["sensitive_file"]},
                                    "A path such as .bak, .git, .env or WEB-INF: what scanners look for to find leaked code or secrets."))
        if counts.get("unlisted_endpoint"):
            many = counts["unlisted_endpoint"] >= limits["unlisted_endpoint"]["medium"]
            found.append(self.found(event, "Endpoint not in the API inventory", MEDIUM if many else LOW, 0.7, {"requests": counts["unlisted_endpoint"]},
                                    "Calls to paths the inventory does not list: shadow endpoints or probing."))
        if counts.get("retired_endpoint"):
            found.append(self.found(event, "Deprecated endpoint called", LOW, 0.8, {"requests": counts["retired_endpoint"]},
                                    "An old API version is still answering and is being used."))
        if counts.get("method_mismatch"):
            found.append(self.found(event, "Method not declared for the endpoint", LOW, 0.7, {"requests": counts["method_mismatch"]},
                                    "A known path called with a method it does not declare."))
        if counts.get("privileged_write"):
            accepted = counts.get("privileged_write_ok", 0)
            found.append(self.found(event, "Privileged field written by the client", HIGH if accepted else MEDIUM, 0.8,
                                    {"requests": counts["privileged_write"], "accepted": accepted},
                                    "The body sets a field such as role or balance that clients may not write (mass assignment)."))
        elif counts.get("undeclared_fields"):
            found.append(self.found(event, "Undeclared fields in a request body", LOW, 0.6, {"requests": counts["undeclared_fields"]},
                                    "The body has fields the endpoint does not declare."))
        if counts.get("oversized"):
            found.append(self.found(event, "Oversized or deeply nested request", MEDIUM, 0.7, {"requests": counts["oversized"]},
                                    "A very large or deeply nested body, or a huge page size."))
        if counts.get("scanner_agent"):
            found.append(self.found(event, "Attack tool named in the user agent", MEDIUM, 0.9, {"requests": counts["scanner_agent"]},
                                    "The user agent names a scanner or attack tool such as sqlmap, nikto or ffuf."))
        if counts.get("scripted_agent"):
            found.append(self.found(event, "Scripted or empty user agent", LOW, 0.5,
                                    {"requests": counts["scripted_agent"], "share": round(share(counts["scripted_agent"], total), 2)},
                                    "A script, a scanner or no user agent at all. Normal for some integrations."))
        if not facts.get("inventory_endpoints"):
            found.append(self.found(event, "No API inventory loaded", Severity.INFO, 0.0, {},
                                    "Without an inventory, unknown endpoints, roles and writable fields cannot be checked."))
        if not any(item.direction.value == "risk" for item in found):
            found.append(self.found(event, "No suspicious request content", Severity.INFO, 0.9, {"requests": total},
                                    "No injection pattern, internal address or inventory problem in these requests."))
        return found


class ApiBehaviour(ApiModule):
    name = "api_behaviour"
    description = "Rate, object enumeration, endpoint sweeps, missing paths and business flows over a time window."

    def analyze(self, event: SecurityEvent) -> list[Evidence]:
        facts = facts_of(event)
        window, source, counts = facts.get("window", {}), facts.get("source", {}), facts.get("request", {})
        limits = load_data("apisec.json")["thresholds"]
        requests = window.get("requests", 0)
        found = []
        if source.get("known_bad"):
            found.append(self.found(event, "Client address on a blocklist", HIGH, 0.95, {"requests": requests},
                                    "The client address is on a configured blocklist."))
        if source.get("allowlisted"):
            found.append(self.found(event, "Client on the allowlist", Severity.INFO, 0.9, {"requests": requests},
                                    "The client is on the allowlist (monitoring, partner or internal service)."))
        rate = window.get("rate_per_minute", 0)
        if rate >= limits["rate_per_minute"]["medium"]:
            high = rate >= limits["rate_per_minute"]["high"]
            found.append(self.found(event, "Request rate far above normal", HIGH if high else MEDIUM, 0.8 if high else 0.7,
                                    {"requests": requests, "per_minute": rate}, "Far more requests per minute than a person or a normal integration sends."))
        rule = limits["id_enumeration"]
        distinct, run = window.get("distinct_objects", 0), window.get("sequential_run", 0)
        if distinct >= rule["distinct"] and run >= rule["sequential_run"]:
            found.append(self.found(event, "Many object ids walked", HIGH, 0.85, {"requests": requests, "objects": distinct, "in_sequence": run},
                                    "Object ids requested one after another, the pattern of BOLA (IDOR) attacks."))
        elif distinct >= rule["distinct_any_order"]:
            found.append(self.found(event, "Many object ids walked", MEDIUM, 0.7, {"requests": requests, "objects": distinct, "in_sequence": run},
                                    "Far more different objects than one user normally opens."))
        rule = limits["object_denials"]
        denied, asked = window.get("object_denied", 0), window.get("object_requests", 0)
        if denied >= rule["count"] and share(denied, asked) >= rule["share"]:
            found.append(self.found(event, "Many object requests refused", MEDIUM, 0.8, {"requests": requests, "refused": denied, "asked": asked},
                                    "Most object requests were refused: someone is asking for objects that are not theirs."))
        if counts.get("foreign_object"):
            found.append(self.found(event, "Object of another owner returned", HIGH, 0.9, {"requests": counts["foreign_object"]},
                                    "The API returned an object whose owner is not the caller: object-level authorization failed."))
        rule = limits["endpoint_sweep"]
        if window.get("endpoints", 0) >= rule["endpoints"] and window.get("coverage", 0) >= rule["coverage"]:
            found.append(self.found(event, "Client walked most of the API", MEDIUM, 0.7,
                                    {"requests": requests, "endpoints": window["endpoints"], "coverage": window["coverage"]},
                                    "One client called most of the endpoints in a short time: mapping or scraping."))
        rule = limits["not_found_storm"]
        missing = window.get("not_found", 0)
        if missing >= rule["count"] and share(missing, requests) >= rule["share"]:
            found.append(self.found(event, "Many requests for missing paths", MEDIUM, 0.75, {"requests": requests, "not_found": missing},
                                    "Mostly 404 answers: guessing paths with a word list."))
        rule, attempts = limits["repeated_findings"], window.get("attempts", 0)
        if attempts >= rule["requests"]:
            found.append(self.found(event, "Attack patterns in many requests", HIGH, 0.8, {"requests": requests, "attempts": attempts},
                                    "Many requests in the window carried an attack pattern: a persistent attempt, not a stray value."))
        rule, ratio = limits["flow_abuse"], window.get("flow_ratio", 0)
        if ratio > rule["over_limit"]:
            high = ratio >= rule["far_over_limit"]
            found.append(self.found(event, "Sensitive business flow repeated beyond its limit", HIGH if high else MEDIUM, 0.8 if high else 0.75,
                                    {"requests": requests, "times_the_limit": ratio}, "A flow such as sending a one-time code or checkout ran more often than allowed."))
        if not any(item.direction.value == "risk" for item in found):
            found.append(self.found(event, "Request volume and pattern normal", Severity.INFO, 0.8, {"requests": requests},
                                    "Rate, objects, endpoints and flows are within the limits."))
        return found


class ApiAuth(ApiModule):
    name = "api_auth"
    description = "Failed logins, credential stuffing, account and token sharing, unsigned or expired tokens and roles."

    def analyze(self, event: SecurityEvent) -> list[Evidence]:
        facts = facts_of(event)
        window, auth, counts = facts.get("window", {}), facts.get("auth", {}), facts.get("request", {})
        limits = load_data("apisec.json")["thresholds"]
        found = []
        rule = limits["login_failures"]
        failures, attempts = window.get("login_failures", 0), window.get("login_attempts", 0)
        failed_share = share(failures, attempts)
        if failed_share >= rule["share"] and failures >= rule["medium"]:
            high = failures >= rule["high"]
            found.append(self.found(event, "Many failed logins from one client", HIGH if high else MEDIUM, 0.85 if high else 0.75,
                                    {"attempts": attempts, "failed": failures}, "Many failed logins from one client in a short time."))
        if window.get("accounts_tried", 0) >= limits["many_accounts"]["accounts"]:
            found.append(self.found(event, "Many different accounts tried", HIGH, 0.85, {"accounts": window["accounts_tried"], "attempts": attempts},
                                    "One client tried to log in to many accounts: credential stuffing."))
        rule = limits["account_spread"]
        if window.get("account_spread", 0) >= rule["clients"] or window.get("account_countries", 0) >= rule["countries"]:
            found.append(self.found(event, "Account used from many addresses", MEDIUM, 0.75,
                                    {"addresses": window.get("account_spread", 0), "countries": window.get("account_countries", 0)},
                                    "An account this client uses is active from many addresses at once: a possible takeover."))
        if window.get("token_spread", 0) >= limits["token_shared"]["clients"]:
            found.append(self.found(event, "Token used from many addresses", MEDIUM, 0.75, {"addresses": window["token_spread"]},
                                    "A token this client uses is presented from many addresses: it may be stolen or shared."))
        if auth.get("unsigned_token"):
            accepted = auth.get("unsigned_token_ok", 0)
            found.append(self.found(event, "Unsigned token (alg none)", CRITICAL if accepted else HIGH, 0.9 if accepted else 0.8,
                                    {"requests": auth["unsigned_token"], "accepted": accepted},
                                    "A token with algorithm none was sent" + (" and the API accepted it." if accepted else ".")))
        if auth.get("expired_token_ok"):
            found.append(self.found(event, "Expired token accepted", HIGH, 0.85, {"requests": auth["expired_token_ok"]},
                                    "The API answered requests that carried an expired token."))
        if auth.get("token_claims"):
            found.append(self.found(event, "Token issuer or audience not expected", MEDIUM, 0.7, {"requests": auth["token_claims"]},
                                    "The token names an issuer or audience this API does not expect."))
        if counts.get("role_mismatch"):
            accepted = counts.get("role_mismatch_ok", 0)
            found.append(self.found(event, "Privileged function called by a lower role", HIGH if accepted else MEDIUM, 0.85 if accepted else 0.7,
                                    {"requests": counts["role_mismatch"], "accepted": accepted},
                                    "A role called a function reserved for others (BFLA)" + (", and it worked." if accepted else ".")))
        if not any(item.direction.value == "risk" for item in found):
            found.append(self.found(event, "Logins and tokens normal", Severity.INFO, 0.8, {"attempts": attempts},
                                    "No unusual logins, tokens or roles."))
        return found


class ApiResponse(ApiModule):
    name = "api_response"
    description = "Secrets, personal data, stack traces and database errors in responses, and server error storms."

    def analyze(self, event: SecurityEvent) -> list[Evidence]:
        facts = facts_of(event)
        window, answers = facts.get("window", {}), facts.get("response", {})
        limits = load_data("apisec.json")["thresholds"]
        found = []
        if answers.get("secret"):
            found.append(self.found(event, "Secret or key in a response", HIGH, 0.8, {"responses": answers["secret"]},
                                    "A key, password or token appeared in what the API sent back."))
        rule, items = limits["personal_data"], answers.get("personal_data", 0)
        if items >= rule["medium"]:
            high = items >= rule["high"]
            found.append(self.found(event, "Much personal data in responses", HIGH if high else MEDIUM, 0.75 if high else 0.7,
                                    {"items": items}, "Many e-mail addresses or card numbers went to one client."))
        if answers.get("stack_trace"):
            found.append(self.found(event, "Stack trace in a response", LOW, 0.8, {"responses": answers["stack_trace"]},
                                    "Error details that tell an attacker about the software inside."))
        if answers.get("database_error"):
            found.append(self.found(event, "Database error text in a response", MEDIUM, 0.8, {"responses": answers["database_error"]},
                                    "The database reported a syntax error to the client, a sign that input reaches a query."))
        rule, errors, requests = limits["error_storm"], window.get("server_errors", 0), window.get("requests", 0)
        if errors >= rule["count"] and share(errors, requests) >= rule["share"]:
            found.append(self.found(event, "Many server errors for one client", MEDIUM, 0.7, {"errors": errors, "requests": requests},
                                    "This client causes many server errors: fuzzing, or input the API does not handle."))
        if not answers.get("samples"):
            found.append(self.found(event, "No response samples to check", Severity.INFO, 0.0, {},
                                    "The log has no response bodies, so secrets and personal data could not be checked."))
        elif not any(item.direction.value == "risk" for item in found):
            found.append(self.found(event, "Nothing sensitive in responses", Severity.INFO, 0.8, {"responses": answers["samples"]},
                                    "No secrets, personal data in bulk, stack traces or database errors."))
        return found
