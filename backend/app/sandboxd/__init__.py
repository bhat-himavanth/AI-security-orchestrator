"""The sandbox service (Layer 4): opens a suspicious link in a throw-away browser and reports what the page does.

guard.py   decides which addresses may be opened at all (the part that keeps the sandbox from being used against your own network)
probe.py   one visit in one fresh browser, run as its own process (needs Playwright; only the sandbox container has it)
server.py  the small HTTP service the API talks to
selftest.py  checks of the above against pages served on the spot

This package must not import Playwright at the top level: the API imports guard.py and does not have a browser.
"""
