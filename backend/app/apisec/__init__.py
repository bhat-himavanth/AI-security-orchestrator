"""API security events (Phase 25): the second kind of event the orchestrator triages, next to links in mail.

records.py    the shape of one API request as a gateway or access log reports it
inventory.py  the API being protected: endpoints, roles, writable fields, sensitive flows
probe.py      the cheap checks on one request (patterns, inventory, tokens, response samples)
windows.py    per-client counters over a sliding time window, keyed by keyed hashes
collect.py    one batch of requests -> one event per client -> the shared pipeline -> audit
modules.py    the four API modules, which turn the facts of a client into evidence
tags.py       OWASP API Security Top 10 (2023) and ATT&CK tags of the API signals
simulate.py   labelled synthetic traffic for tests and demos (normal users and 17 attack scenarios)
"""
