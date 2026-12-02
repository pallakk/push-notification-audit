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

### Immediate (this week, Nov 16 to Nov 22)
- [ ] **Discord capture:** Install the Discord APK on the emulator, send a message from Pallak's iPhone, capture the FCM payload with Frida. Save the raw payload. *(Disha runs, Pallak sends)*
- [ ] **Run the scraper:** Generate the health/wellness app list (50 to 100 apps) with google-play-scraper and commit the CSV. *(Pallak)*
- [ ] **FCM filter:** Check each app on Exodus for `RECEIVE` + `C2D_MESSAGE`, confirm a shortlist with jadx. *(TBD)*
- [ ] **Commit what we have:** Frida hook script, sample captured payloads, and a short setup README so either of us can rerun it. *(Disha)*
- [ ] **Pick 1 to 3 health apps** from the shortlist to test first.

### Next (Nov 23 to Nov 30): build the experiment runner
- [ ] **Collector:** One script that grabs both the FCM payload (Frida) and the displayed alert (notification listener).
- [ ] **Scenario automation:** Use [Maestro](https://maestro.mobile.dev/) to replay app actions so tests can be repeated.
- [ ] **Planted values:** Use synthetic accounts and fake test data so we can check if a planted value shows up in the payload.
- [ ] **Report:** One output per run linking the scenario, captured data, app version, and test status (exposure found / not found / failed or inconclusive).

### Final stretch (Dec 1 to Dec 7): evaluate, write up, demo
- [ ] **Controlled app test:** Run our own test app with known revealing and minimal payloads across data, notification, and mixed message types, and across foreground, background, and app-not-running states.
- [ ] **Interrupted capture test:** Deliberately break a capture and make sure it's reported as failed, not as "no leak."
- [ ] **Real-app test:** Run on at least one independent health app (synthetic accounts, no backend access).
- [ ] **Reliability check:** A second person (Pallak or Disha, whoever didn't run it) repeats a test from the docs alone.
- [ ] **Documentation + demo** ready by **December 7**.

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
