"""Dashboard clean-up before the mid-term presentation: the "Sign-in is switched off" note and the Analyst id box are
removed from the analyst console (both come back with sign-in, Phase 30). Until then every decision is recorded as "analyst"
and the decided list shows every decision. The tests that typed into the Analyst id box are updated to match.

Run from the repository root:  python3 scripts/patch_dashboard_tidy.py
Safe to run twice: a step that is already done says so and changes nothing. If a file differs from Phase 29c the script
stops before writing that file and names the step.
"""
import sys
from pathlib import Path

problems = []


def edit(path, steps):
    file = Path(path)
    if not file.exists():
        problems.append(f"{path} not found: run this from the repository root")
        return
    text = file.read_text()
    changed, done = 0, 0
    for number, (old, new) in enumerate(steps, start=1):
        if new in text:  # already done (the new text can contain the old one, so test the new text first)
            done += 1
            continue
        if text.count(old) != 1:
            problems.append(f"{path}: step {number}: expected the old text once, found it {text.count(old)} times")
            return
        text = text.replace(old, new)
        changed += 1
    if changed:
        file.write_text(text)
    print(f"  {path}: {changed} changed, {done} already done")


edit('backend/app/web/dashboard.html', [
    ('  <label><input type="checkbox" id="auto" checked> refresh every 30 s</label>\n  <label>Analyst id <input id="analyst" size="12" placeholder="e.g. himavanth" autocomplete="off" title="lower-case letters, digits, dot, dash, underscore"></label>\n  <label id="token-label">Audit token <input id="token" type="password" size="14" placeholder="for approve / release" autocomplete="off"></label>\n',
     '  <label><input type="checkbox" id="auto" checked> refresh every 30 s</label>\n  <input id="analyst" type="hidden" value="analyst"><!-- no name box until sign-in: every decision is recorded as "analyst" -->\n  <label id="token-label">Audit token <input id="token" type="password" size="14" placeholder="for approve / release" autocomplete="off"></label>\n'),
    ('const FULL = new URLSearchParams(location.search).get("view") === "full";\nconst state = { overview: null, evaluation: null, tab: FULL ? "overview" : "analyst", open: new Set(), search: "", proposed: "", sort: "time", picked: new Set(), confirm: null, page: 0, mineOnly: true, days: 30, run: null, point: null, timer: null };\nconst TABS = !FULL ? [["analyst", "Analyst"]] : [["overview", "Overview"], ["approvals", "Approvals"], ["actions", "Actions"], ["mail", "Mail"], ["apitraffic", "API"], ["system", "Layers"], ["audit", "Audit"], ["evaluation", "Evaluation"], ["policy", "Policy"], ["tryit", "Try it"]];\n',
     'const FULL = new URLSearchParams(location.search).get("view") === "full";\nconst state = { overview: null, evaluation: null, tab: FULL ? "overview" : "analyst", open: new Set(), search: "", proposed: "", sort: "time", picked: new Set(), confirm: null, page: 0, days: 30, run: null, point: null, timer: null };\nconst TABS = !FULL ? [["analyst", "Analyst"]] : [["overview", "Overview"], ["approvals", "Approvals"], ["actions", "Actions"], ["mail", "Mail"], ["apitraffic", "API"], ["system", "Layers"], ["audit", "Audit"], ["evaluation", "Evaluation"], ["policy", "Policy"], ["tryit", "Try it"]];\n'),
    ('  if (!box || !state.overview) return;\n  const me = document.getElementById("analyst").value.trim();\n  const all = state.overview.analyst.decided || [];\n  const mine = state.mineOnly && me ? all.filter(item => item.decided_by === me) : all;\n  clear(box).append(\n',
     '  if (!box || !state.overview) return;\n  const mine = state.overview.analyst.decided || [];\n  clear(box).append(\n'),
    ('      ? table(["When", "Item", "Answer", "By"], mine.slice(0, RECENT_SHOWN * 2).map(item => [when(item.decided_ts), h("div", {}, badge(item.proposed_action), item.merged_events ? h("span", { class: "muted" }, "  " + (1 + item.merged_events) + " events") : ""), item.decision, item.decided_by]))\n      : h("div", { class: "empty" }, state.mineOnly && me ? `No decision by ${me} yet.` : "No decision has been made yet."),\n    h("div", { class: "muted" }, "An approved action can be released under Recently done. A rejected or answered item cannot be reopened."));\n',
     '      ? table(["When", "Item", "Answer", "By"], mine.slice(0, RECENT_SHOWN * 2).map(item => [when(item.decided_ts), h("div", {}, badge(item.proposed_action), item.merged_events ? h("span", { class: "muted" }, "  " + (1 + item.merged_events) + " events") : ""), item.decision, item.decided_by]))\n      : h("div", { class: "empty" }, "No decision has been made yet."),\n    h("div", { class: "muted" }, "An approved action can be released under Recently done. A rejected or answered item cannot be reopened."));\n'),
    ('  const order = select(["time", "risk"], state.sort, name => name === "time" ? "soonest to expire first" : "highest risk first", name => { state.sort = name; drawQueue(); });\n  const mine = h("input", { type: "checkbox", id: "al-mine", checked: state.mineOnly ? true : null, onchange: event => { state.mineOnly = event.target.checked; drawDecided(); } });\n  const lookup = h("input", { id: "al-lookupid", style: { width: "min(100%, 24em)", boxSizing: "border-box" }, placeholder: "event id, e.g. SEED-1234567", autocomplete: "off" });\n',
     '  const order = select(["time", "risk"], state.sort, name => name === "time" ? "soonest to expire first" : "highest risk first", name => { state.sort = name; drawQueue(); });\n  const lookup = h("input", { id: "al-lookupid", style: { width: "min(100%, 24em)", boxSizing: "border-box" }, placeholder: "event id, e.g. SEED-1234567", autocomplete: "off" });\n'),
    ('    h("div", { class: "section-title" }, "Decided"),\n    h("div", { class: "row muted" }, mine, h("label", { for: "al-mine" }, "only mine (the analyst id in the header)")),\n    h("div", { id: "al-decided" }),\n',
     '    h("div", { class: "section-title" }, "Decided"),\n    h("div", { id: "al-decided" }),\n'),
    ('  const analyst = document.getElementById("analyst").value.trim();\n  if (!analyst || (!token && !signInOff())) { toast(signInOff() ? "Type an analyst id in the header first." : "Type an analyst id and the audit token in the header first."); return null; }\n  if (!/^[a-z0-9_.\\-]{1,32}$/.test(analyst)) { toast("The analyst id may hold only lower-case letters, digits, dot, dash and underscore (up to 32), for example himavanth."); return null; }\n',
     '  const analyst = document.getElementById("analyst").value.trim();\n  if (!analyst || (!token && !signInOff())) { toast("Type the audit token in the header first."); return null; }\n  if (!/^[a-z0-9_.\\-]{1,32}$/.test(analyst)) { toast("The analyst id may hold only lower-case letters, digits, dot, dash and underscore (up to 32), for example himavanth."); return null; }\n'),
    ('}\ndocument.getElementById("analyst").addEventListener("input", () => { if (state.tab === "analyst") drawDecided(); });\ndocument.getElementById("refresh").addEventListener("click", async () => { state.evaluation = null; await load(); if (state.tab === "evaluation") drawEvaluation(); toast("refreshed"); });\n',
     '}\ndocument.getElementById("refresh").addEventListener("click", async () => { state.evaluation = null; await load(); if (state.tab === "evaluation") drawEvaluation(); toast("refreshed"); });\n'),
])

edit('backend/app/dashboard.py', [
    ('        "problems": problems,\n        "notes": ["Sign-in is switched off: anyone who can open this page can approve and reject. The analyst id is recorded but not verified."] if sign_in_off else [],\n        "auth": {"analyst_actions": "off" if sign_in_off else "token"},\n',
     '        "problems": problems,\n        "notes": [],  # the sign-in note is left out until sign-in is built (Phase 30)\n        "auth": {"analyst_actions": "off" if sign_in_off else "token"},\n'),
])

edit('backend/app/dashboard_browser_test.py', [
    ('    page.wait_for_timeout(600)\n    check("when the page the analyst is on has emptied, the console steps back to the last page that still has items", "offset=50" in asked[-2] and "offset=25" in asked[-1] and "Items 26-45" in words(), str(asked[-2:]))\n    page.fill("#analyst", "tester")\n    page.fill("#token", "secret-for-the-test")\n    approve_rows = lambda: page.evaluate("() => [...document.querySelectorAll(\'#tab-analyst #al-list tbody tr\')].map((row, number) => row.innerText.includes(\'Approve\') ? number : -1).filter(number => number >= 0)")\n',
     '    page.wait_for_timeout(600)\n    check("when the page the analyst is on has emptied, the console steps back to the last page that still has items", "offset=50" in asked[-2] and "offset=25" in asked[-1] and "Items 26-45" in words(), str(asked[-2:]))\n    page.eval_on_selector("#analyst", "(box, name) => box.value = name", "tester")\n    page.fill("#token", "secret-for-the-test")\n    approve_rows = lambda: page.evaluate("() => [...document.querySelectorAll(\'#tab-analyst #al-list tbody tr\')].map((row, number) => row.innerText.includes(\'Approve\') ? number : -1).filter(number => number >= 0)")\n'),
    ('    page.click(following)\n    page.wait_for_timeout(400)\n    page.fill("#analyst", "")\n    page.fill("#token", "")\n    check("the old Load more and Back buttons are gone", "Load 25 more" not in words() and "Back to 25" not in words())\n',
     '    page.click(following)\n    page.wait_for_timeout(400)\n    page.eval_on_selector("#analyst", "(box, name) => box.value = name", "")\n    page.fill("#token", "")\n    check("the old Load more and Back buttons are gone", "Load 25 more" not in words() and "Back to 25" not in words())\n'),
    ('    page.click("#tab-analyst button:has-text(\'Approve\') >> nth=0")\n    page.wait_for_timeout(200)\n    check("Approve without a token and analyst id sends nothing and says why", sent == [] and "Type an analyst id" in page.inner_text("#toast"), page.inner_text("#toast")[:60])\n\n    page.fill("#analyst", "tester")\n    page.fill("#token", "T0KEN")\n    page.fill("#note-analyst", "from the analyst view")\n',
     '    page.click("#tab-analyst button:has-text(\'Approve\') >> nth=0")\n    page.wait_for_timeout(200)\n    check("Approve without a token sends nothing and says why", sent == [] and "Type the audit token" in page.inner_text("#toast"), page.inner_text("#toast")[:60])\n\n    page.eval_on_selector("#analyst", "(box, name) => box.value = name", "tester")\n    page.fill("#token", "T0KEN")\n    page.fill("#note-analyst", "from the analyst view")\n'),
    ('\n    decided_rows = lambda: page.query_selector_all("#tab-analyst #al-decided tbody tr")\n    check("the decided list shows only the analyst\'s own answers, with no note", len(decided_rows()) == 1 and "tester" in decided_rows()[0].inner_text() and "private words" not in page.inner_text("#tab-analyst"))\n    page.uncheck("#al-mine")\n    check("unticking \'only mine\' shows everyone\'s answers", len(decided_rows()) == 2 and "colleague" in page.inner_text("#al-decided"))\n    page.check("#al-mine")\n    page.fill("#analyst", "nobody")\n    check("an analyst with no answers yet is told so", "No decision by nobody yet" in page.inner_text("#al-decided"))\n    page.fill("#analyst", "tester")\n\n    page.fill("#al-lookupid", "B-0")\n',
     '\n    decided_rows = lambda: page.query_selector_all("#tab-analyst #al-decided tbody tr")\n    check("the decided list shows everyone\'s answers (no name box until sign-in), with no note", len(decided_rows()) == 2 and "colleague" in page.inner_text("#al-decided")\n          and "private words" not in page.inner_text("#tab-analyst"))\n    check("there is no \'only mine\' filter and no analyst id box", not page.query_selector("#al-mine") and not page.is_visible("#analyst"))\n\n    page.fill("#al-lookupid", "B-0")\n'),
    ('    check("the full dashboard says so, links back to the console and has export and print", "full dashboard" in page.inner_text("#title") and page.inner_text("#modelink") == "Analyst console" and page.is_visible("#exportjson") and page.is_visible("#print"))\n\n    page.fill("#analyst", "tester")\n    page.fill("#token", "T0KEN")\n    page.click("#tabs button:has-text(\'Approvals\')")\n',
     '    check("the full dashboard says so, links back to the console and has export and print", "full dashboard" in page.inner_text("#title") and page.inner_text("#modelink") == "Analyst console" and page.is_visible("#exportjson") and page.is_visible("#print"))\n\n    page.eval_on_selector("#analyst", "(box, name) => box.value = name", "tester")\n    page.fill("#token", "T0KEN")\n    page.click("#tabs button:has-text(\'Approvals\')")\n'),
    ('    # sign-in switched off (ANALYST_AUTH=off on the server): no token box, a note, and decisions without a token\n    off = {**overview, "analyst": {**overview["analyst"], "trust": {**overview["analyst"]["trust"], "auth": {"analyst_actions": "off"},\n           "notes": ["Sign-in is switched off: anyone who can open this page can approve and reject. The analyst id is recorded but not verified."]}}}\n    served["overview"] = off\n    page.click("#refresh")\n    page.wait_for_timeout(400)\n    check("with sign-in off the token box is hidden and the analyst id box stays", not page.is_visible("#token") and page.is_visible("#analyst"))\n    check("with sign-in off the console says so in amber, not as a problem", "Sign-in is switched off" in page.inner_text("#tab-analyst .statusline.note") and "statusline note" in page.get_attribute("#tab-analyst .statusline.note", "class") and "statusline bad" in page.get_attribute("#tab-analyst .statusline", "class"))\n    sent[:] = []\n    first_approval = next(index for index, item in enumerate(queue) if item["queue"] == "approval")\n    approve_row = f"#tab-analyst #al-list tbody tr:nth-child({first_approval + 1}) button:has-text(\'Approve\')"\n    page.click(approve_row)\n    check("with sign-in off, Approve without an analyst id sends nothing and asks only for the id", sent == [] and "Type an analyst id in the header first" in page.inner_text("#toast") and "token" not in page.inner_text("#toast"), page.inner_text("#toast")[:70])\n    page.fill("#analyst", "tester")\n    page.click(approve_row)\n    page.wait_for_timeout(400)\n    check("with sign-in off, Approve sends the decision and the analyst id and no token header", len(sent) == 1 and sent[0]["body"]["analyst"] == "tester" and sent[0]["body"]["decision"] == "approve" and sent[0]["token"] is None, str(sent))\n    sent[:] = []\n    approval_rows = [index for index, item in enumerate(queue) if item["queue"] == "approval"]\n',
     '    # sign-in switched off (ANALYST_AUTH=off on the server): no token box, a note, and decisions without a token\n    off = {**overview, "analyst": {**overview["analyst"], "trust": {**overview["analyst"]["trust"], "auth": {"analyst_actions": "off"},\n           "notes": []}}}\n    served["overview"] = off\n    page.click("#refresh")\n    page.wait_for_timeout(400)\n    check("with sign-in off the token box is hidden and there is no analyst id box", not page.is_visible("#token") and not page.is_visible("#analyst"))\n    check("with sign-in off the console shows no sign-in note", "Sign-in is switched off" not in page.inner_text("#tab-analyst"))\n    sent[:] = []\n    first_approval = next(index for index, item in enumerate(queue) if item["queue"] == "approval")\n    approve_row = f"#tab-analyst #al-list tbody tr:nth-child({first_approval + 1}) button:has-text(\'Approve\')"\n    page.click(approve_row)\n    page.wait_for_timeout(400)\n    check("with sign-in off, Approve sends the decision as \'analyst\' and no token header", len(sent) == 1 and sent[0]["body"]["analyst"] == "analyst" and sent[0]["body"]["decision"] == "approve" and sent[0]["token"] is None, str(sent))\n    sent[:] = []\n    approval_rows = [index for index, item in enumerate(queue) if item["queue"] == "approval"]\n'),
    ('    page.click("#tab-analyst .bulk button:has-text(\'Confirm: Approve 2\')")\n    page.wait_for_timeout(500)\n    check("with sign-in off a bulk answer works without a token as well", len(sent) == 2 and all(entry["token"] is None and entry["body"]["analyst"] == "tester" for entry in sent), str(sent))\n    served["overview"] = overview\n    page.click("#refresh")\n',
     '    page.click("#tab-analyst .bulk button:has-text(\'Confirm: Approve 2\')")\n    page.wait_for_timeout(500)\n    check("with sign-in off a bulk answer works without a token as well", len(sent) == 2 and all(entry["token"] is None and entry["body"]["analyst"] == "analyst" for entry in sent), str(sent))\n    served["overview"] = overview\n    page.click("#refresh")\n'),
])

edit('backend/app/advice_browser_test.py', [
    ('                page.wait_for_timeout(300)\n                check("without an analyst id nothing is asked", not calls)\n                page.fill("#analyst", "himavanth")\n                page.fill("#token", token)\n',
     '                page.wait_for_timeout(300)\n                check("without the audit token nothing is asked", not calls)\n                page.eval_on_selector("#analyst", "(box, name) => box.value = name", "himavanth")\n                page.fill("#token", token)\n'),
])

edit('backend/app/apisec_browser_test.py', [
    ('    check("the proposed rate limit offers Approve and Reject", log4 > 0 and "Approve" in page.inner_text(f"#tab-analyst #al-list tbody tr:nth-child({log4})"))\n    page.fill("#analyst", "tester")\n    page.click(f"#tab-analyst #al-list tbody tr:nth-child({ssrf}) button:has-text(\'Malicious\')")\n',
     '    check("the proposed rate limit offers Approve and Reject", log4 > 0 and "Approve" in page.inner_text(f"#tab-analyst #al-list tbody tr:nth-child({log4})"))\n    page.eval_on_selector("#analyst", "(box, name) => box.value = name", "tester")\n    page.click(f"#tab-analyst #al-list tbody tr:nth-child({ssrf}) button:has-text(\'Malicious\')")\n'),
])

edit('backend/app/analyst_auth_test.py', [
    ('        shown = trust()\n        check("the overview says sign-in is off, in words, and names the consequence", shown["auth"] == {"analyst_actions": "off"} and len(shown["notes"]) == 1 and "anyone who can open this page can approve" in shown["notes"][0])\n        check("the note is not a problem (the status line stays green)", shown["problems"] == [] or all("Sign-in" not in text for text in shown["problems"]))\n',
     '        shown = trust()\n        check("the overview says sign-in is off, without a note on the page (left out until sign-in is built)", shown["auth"] == {"analyst_actions": "off"} and shown["notes"] == [])\n        check("the note is not a problem (the status line stays green)", shown["problems"] == [] or all("Sign-in" not in text for text in shown["problems"]))\n'),
])

if problems:
    print("\nNOT DONE:")
    for problem in problems:
        print("  " + problem)
    sys.exit(1)
print("\nDashboard patch: done")