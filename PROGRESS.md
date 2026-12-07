# Progress Report: Push Notification Privacy Audit

**Project:** Making Android Push Notification Privacy Audits Reproducible
**Course:** EECS 498/598 Systems for Greater Good, University of Michigan, Fall 2026
**Team:** Pallak Dhabalia (`pallakk`), Disha Saxena
**Final deadline:** December 7, 2026

> **Research question:** Can we reduce the effort it takes to study FCM data without hiding failed measurements?

---

## How to use this file

- Add new entries to the **top** of the Progress Log (newest first).
- Every entry needs: **date**, **who**, **what was done**, and **result / evidence** (commit, screenshot, log file, link).
- Tick off items in Next Steps when they're done and move them into the log.
- Use the **Notes & Questions** section at the bottom to leave messages for each other. Sign with your name and the date.
- Never commit the Firebase service account key or any real personal data.

Entry template:

```markdown
### YYYY-MM-DD: Short title
**Who:** Pallak / Disha
**What:** What was done, step by step.
**Result:** What happened, what worked, what didn't.
**Evidence:** Commit hash, file path, screenshot, or link.
**Blockers / follow-ups:** Anything left open.
```

---

## Progress Log

> Dates below are when each step was confirmed done. Fix any date that's off.

### 2026-12-06: README + reproducibility check
**Who:** Pallak
**What:**
- Checked Disha's branch from a fresh copy: all 158 automated tests pass after just `pip install -r requirements.txt`.
- Added a top-level `README.md`: static mode on any laptop, live and synthetic modes on Windows, and limits.
- Removed a hardcoded path to Disha's laptop from `synthetic_smoke.py`.

**Result:** Static mode runs anywhere. Live and synthetic modes are Windows only for now (setup scripts are PowerShell). Mac is not supported yet for device modes.
**Evidence:** `README.md`, branch `pallak/readme-repro`
**Blockers / follow-ups:** Clean-copy reproduction (see Next Steps).

### 2026-12-06: Unified auditor tool
**Who:** Disha
**What:**
- One-command setup (`setup.ps1`): Android SDK, rooted emulator, frida-server and notification listener, all automatic.
- One entry point (`auditor.audit` / `audit.ps1`) with three modes: static, live and synthetic.
- Capture of both the push inside the app (Frida) and the notification shown on screen (listener), with checks for gaps in coverage.
- Merged Pallak's static analyzer and matcher; added static vs live comparison, combined reports and private-data redaction.
- Ready-made test setups for our test app (leaky, encrypted, sync) and Discord (DM foreground/background, idle).

**Result:** Researcher-facing tool working end to end on Disha's laptop.
**Evidence:** branch `feat/automated-fcm-collector` (commits `a1191f8` to `3eb01c4`)

### 2026-12-05: Static analyzer + matcher
**Who:** Pallak
**What:**
- `analyzer.py`: reads an APK and lists the notification fields the app could use.
- `matcher.py`: compares a captured run against those fields and labels exposure.
- Ran static analysis on Discord and our test app, plus one match on a Dec 2 test run.

**Result:** Analysis side of the tool done.
**Evidence:** branch `pallak/analysis` (commit `d267beb`)

### 2026-12-02: Final-week plan
**Who:** Pallak, Disha
**What:**
- Final deliverable: an automated notification security auditor. Given an APK, it reports data exposure.
- Two device modes: live FCM capture and account-free synthetic push injection, checked against each other on our test app and Discord.
- Dropped health apps (notifications are hard to trigger); screening uses apps from the Samarin study instead.
- Split: Disha owns device setup and data collection; Pallak owns static analysis, matching and reports.

**Result:** Plan locked for Dec 7.

### 2026-11-04: Health/wellness app dataset plan + APK sourcing
**Who:** Pallak, Disha
**What:**
- Planned the health/wellness app dataset built with [google-play-scraper](https://pypi.org/project/google-play-scraper/):
  - 9 search groups
  - Filter: 1M+ installs, privacy-related words in the app description
  - Target: 50 to 100 apps
- Planned the narrowing pipeline:
  1. Check for FCM use through [Exodus Privacy](https://reports.exodus-privacy.eu.org/) reports (looking for the `RECEIVE` and `C2D_MESSAGE` permissions)
  2. Confirm in decompiled code with [jadx](https://github.com/skylot/jadx)
  3. Run the remaining apps under [Frida](https://frida.re/) on the emulator
- Switched APK sourcing to [APKMirror](https://www.apkmirror.com/) (used it for Discord) since `apkeep` kept throwing warnings.

**Result:** Pipeline agreed on. Discord APK downloaded.
**Evidence:** TBD (add scraper script / dataset CSV once committed)
**Blockers / follow-ups:** Run the scraper and produce the first app list.

### 2026-11-02: Emulator setup confirmed + app testing order decided
**Who:** Disha, Pallak
**What:**
- Confirmed Disha's emulator setup: Pixel 5 profile, x86_64, Android 14 (API 34), running on her Dell Latitude 5450.
- Decided to sideload apps as APKs (no Play Store on the emulator).
- Testing order:
  1. Messaging apps from the Samarin et al. paper, starting with **Discord**, receiving messages sent from Pallak's iPhone
  2. Then health/wellness apps

**Result:** Setup locked in.
**Evidence:** TBD
**Blockers / follow-ups:** Install Discord APK and capture its first FCM payload.

### 2026-10-28: GitHub repo created + Frida interception working
**Who:** Pallak, Disha
**What:**
- Pallak created the private repo `pallakk/push-notification-audit` and pushed the push sender script (`send.py`).
- Firebase key kept out of the repo.
- Disha given repo access and owner access on the Firebase project.
- Disha set up Frida on her Pixel 5 emulator and got the hook running.

**Result:** Notifications sent from `send.py` are being **successfully intercepted** by the Frida hook on the emulator. This proves we can capture FCM payloads before the app handles them.
**Evidence:** `send.py` in repo; TBD (add Frida script + sample captured payload)
**Blockers / follow-ups:** Start looking at health apps to recreate the Samarin experiment on.

### 2026-10-16: Firebase project + receiver app prototype
**Who:** Pallak, Disha
**What:**
- Set up Firebase project `dp-push-test1` for sending test pushes through [Firebase Cloud Messaging (FCM)](https://firebase.google.com/docs/cloud-messaging).
- Built a test receiver app and ran it on an Android emulator.
- Built the sender side that pushes notifications to the test app.

**Result:** First working end-to-end loop: our sender → FCM → our test app on the emulator. This is our first try at redoing the Samarin FCM experiment on Android.
**Evidence:** TBD
**Blockers / follow-ups:** Get interception working (done 10/28).

### 2026-10-14: Project pitch / presentation
**Who:** Pallak, Disha
**What:**
- Presented "Making Android Push Notification Privacy Audits Reproducible."
- Covered: how FCM delivers pushes, detailed vs minimal payloads, the Samarin et al. (2024) finding (11/20 apps exposed personal info, 4/20 exposed message contents), our proposed experiment runner, evaluation plan, and timeline.

**Result:** Direction set: build a tool that makes FCM privacy experiments repeatable and honest about failed measurements.
**Evidence:** `Project presentation.pdf`
**Blockers / follow-ups:** Start Android setup and prove payload capture.

### 2026-10-11: Direction narrowed to FCM transit layer
**Who:** Pallak, Disha
**What:**
- Decided the technical focus is the **transit layer** (FCM delivery), not third-party push platforms.
- Weighed three options: (1) a non-messaging app niche, (2) a system built on the Samarin method for messaging apps, (3) repeating Samarin on iOS.
- Started filling out the course proposal template (problem statement, related work, contribution, plan) and preparing to defend threat-model assumptions.

**Result:** Landed on a reproducible Android audit system, with health/wellness apps as the "greater good" angle.
**Evidence:** Proposal doc (TBD link)

### 2026-10-07: Push notification idea picked
**Who:** Pallak, Disha
**What:** Pitched "Beyond E2EE: What Happens After the Message Arrives," combining push notification payload privacy testing with AI privacy auditing.
**Result:** Push notification project picked as our semester project.

---

## Next Steps

### Final night (Dec 6 to Dec 7)
- [ ] **Merge:** Disha's PR (`feat/automated-fcm-collector`) into `main`, then this README branch, then close `pallak/analysis`. *(Pallak, Disha)*
- [ ] **Static reproduction on a Mac:** fresh clone, follow only the README, run static mode on the Discord APK. *(Pallak)*
- [ ] **Device reproduction:** fresh clone into a new folder, follow only the README, run one synthetic test and one live Discord test. *(Disha)*
- [ ] **Tick the acceptance checklist** in `docs/DEVICE_PIPELINE.md` for what we actually verified.
- [ ] **Documentation + demo** ready by **December 7**.

### Future work
- Mac/Linux support for live and synthetic modes.
- Maestro flows so live tests don't need a message sent by hand.

### Minimum success
A second researcher can repeat a test using our tool and docs and get the same result.

---

## Key References

- Samarin et al. (PETS 2024), FCM leaks in 20 secure messaging apps: `The medium is the Message.pdf` (in project files)
- Neteler et al., mixed-methods push notification study: `You_Received_100000_From_Johnny...pdf` (in project files)
- [Firebase Cloud Messaging docs](https://firebase.google.com/docs/cloud-messaging)
- [Frida](https://frida.re/) · [Maestro](https://maestro.mobile.dev/) · [jadx](https://github.com/skylot/jadx) · [Exodus Privacy](https://reports.exodus-privacy.eu.org/) · [google-play-scraper](https://pypi.org/project/google-play-scraper/)

---

## Notes & Questions

> Leave messages for each other here. Newest at the top.

- **2026-11-16, Pallak:** Created this file. Disha, please check the dates and fill in the evidence links (Frida script, payload samples) where it says TBD.
