# User testing

This is a usability test for the BMS Cybersecurity Validation Lab dashboard.

The point is **not** to confirm the dashboard works. It is to find out whether
someone who did not build it can actually find what they need. If a tester
cannot complete a task, that is the most valuable result this document can
produce — please record it rather than helping them through it.

## Before you start

Have the dashboard running:

```powershell
docker compose up --build
# then open http://localhost:8085
```

or locally:

```powershell
python -m bms_security_lab.main --code-version local-build
python -m bms_security_lab.web.app
# then open http://127.0.0.1:8080
```

## How to run the session

1. Give the tester the URL and **nothing else**. No tour, no explanation of
   what the project does. The dashboard either explains itself or it does not.
2. Read one task at a time, out loud, and then stay quiet.
3. Do not answer questions during a task. If they ask "what does TARA mean?",
   write the question down — it is a finding about the dashboard, not a
   question you should answer.
4. Note where they look first, what they click, and anywhere they hesitate.
5. Mark a task **failed** if they could not complete it unaided, even if they
   eventually found it after a long search.

Recommended testers: at least one person with an engineering background and at
least one without. The two groups fail at different places, and both matter.

---

## Tasks

| # | Task | Done | Time | Notes / where they hesitated |
|---|---|---|---|---|
| 1 | **Identify the overall campaign result.** Did this campaign come out well or badly? How do you know? | ☐ | | |
| 2 | **Find how many test cases completed**, and say how many were planned. | ☐ | | |
| 3 | **Find the evidence integrity information.** Is there anything on this page telling you the results have not been altered? | ☐ | | |
| 4 | **Filter the evidence table** to show only firmware security tests. Then clear the filter. | ☐ | | |
| 5 | **Explain one test that did not pass.** Find a test whose result is not PASS and say, in your own words, whether that is a problem. | ☐ | | |
| 6 | **Download the evidence report** as a file. | ☐ | | |

### Follow-up questions

Ask these after all six tasks, and write the answers in the tester's own words.

| Question | Answer |
|---|---|
| In one sentence, what does this application do? | |
| Was anything confusing or unclear? | |
| Was any wording too technical? Which words? | |
| Was anything you expected to find missing? | |
| Would you trust these results? Why or why not? | |

### Accessibility checks

Worth running at least once per round.

| Check | Result | Notes |
|---|---|---|
| Complete tasks 1–6 using **only the keyboard** (Tab, Shift+Tab, Enter, arrows). Is the focused element always visible? | ☐ | |
| Resize the browser to roughly phone width, or open it on a phone. Is anything cut off or unreadable? | ☐ | |
| Are PASS/FAIL/ERROR results distinguishable **without relying on colour**? | ☐ | |

---

## Tester record

Fill in one block per tester. Do not fill these in ahead of a session.

### Tester 1

| Field | Value |
|---|---|
| Initials | |
| Date | |
| Technical background (yes / no / some) | |
| Browser and device | |
| Tasks completed unaided (of 6) | |

**Observations**

| # | What happened |
|---|---|
| | |
| | |
| | |

**Improvements they suggested**

| # | Suggestion | Action taken |
|---|---|---|
| | | |
| | | |

---

### Tester 2

| Field | Value |
|---|---|
| Initials | |
| Date | |
| Technical background (yes / no / some) | |
| Browser and device | |
| Tasks completed unaided (of 6) | |

**Observations**

| # | What happened |
|---|---|
| | |
| | |
| | |

**Improvements they suggested**

| # | Suggestion | Action taken |
|---|---|---|
| | | |
| | | |

---

### Tester 3

| Field | Value |
|---|---|
| Initials | |
| Date | |
| Technical background (yes / no / some) | |
| Browser and device | |
| Tasks completed unaided (of 6) | |

**Observations**

| # | What happened |
|---|---|
| | |
| | |
| | |

**Improvements they suggested**

| # | Suggestion | Action taken |
|---|---|---|
| | | |
| | | |

---

## Changes made as a result of testing

Record what actually changed. An entry here is worth more than a filled-in
observation table, because it shows the feedback loop closed.

| Date | Change | Driven by |
|---|---|---|
| | | |
| | | |

---

## Design decisions already made for usability

Listed so a tester's confusion can be checked against what was intended. If a
tester is still confused by something in this list, the design did not work and
the list is what needs to change.

| Decision | Intent |
|---|---|
| Plain-language "What this dashboard shows" panel at the top | A non-specialist should understand the project before seeing any number |
| "Expected outcomes matched" instead of "passed" | A test designed to fail and that failed is a success; calling it a pass would be wrong |
| Non-PASS rows labelled **by design** | Stops a reader mistaking an intentional negative test for a real defect |
| Evidence chain status shown as the word VERIFIED | Colour alone is not accessible, and this is the project's most important claim |
| Findings shown as a numbered 1-2-3 lifecycle | Makes "a fix is not done until a retest proves it" visible rather than stated |
| Simulation banner pinned at the top | No viewer should ever believe this is production or live vehicle data |
| Each cryptographic control has a plain-language line above the technical one | Both audiences get an answer without a separate page |
