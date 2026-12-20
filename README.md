# TrialGuard

A classroom experiment in free trial abuse detection. Nova AI accepts a trial request. TrialGuard combines a neural network score with 17 forward-chaining rules and stores the result in SQLite.

[Read the illustrated guide](docs/TrialGuard.pdf) · [Signup screenshot](docs/signup.png)

![Dashboard with approved, pending and rejected registrations](docs/dashboard.png)

## Run locally on macOS

Use Python 3.12. Run these commands in the folder containing app.py.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python train.py
python -m unittest -v
export TRIAL_ADMIN_PASSWORD="$(openssl rand -hex 16)"
printf "%s\n" "$TRIAL_ADMIN_PASSWORD"
python app.py
```

Open [Nova AI](http://127.0.0.1:3000/) and [TrialGuard](http://127.0.0.1:3000/admin). Sign in as `admin` with the password printed in your private terminal. Keep it out of screenshots and Git. To restart, activate the environment and repeat the password and server commands. Training generates model.joblib locally. Only load a model you trust.

## Reproduce the demo

Use a fresh demo database and one browser profile. Keep Phone verified checked. Use a throwaway password. The browser never submits it.

| Email | Payment | Expected result |
| --- | --- | --- |
| avery@example.com | Payment_001 | Approved |
| avery@example.com | Payment_001 | Duplicate, no new row |
| jules@example.com | Payment_002 | Pending |
| avery2@example.com | Payment_001 | Rejected |

Open View on Jules to approve or reject the pending request. Reset test data deletes all demo rows after confirmation. The test suite runs in a temporary database.

## Security demo

Start with a reset. Submit the same valid email four times with the same browser. The first creates a record and the next three return duplicate responses. Within 60 seconds, submit a different email with a different payment token. Open its trace to see which review rule fired. Look for R16 and the Rapid browser attempts signal. The automated burst test isolates R16 using four invalid submissions followed by a valid one.

* **Sliding window.** SQLite counts signup attempts from the direct client IP over the last 60 seconds, including duplicate and invalid signup objects. Attempt 21 returns HTTP 429 with Retry-After before model inference. Blocked requests do not extend the window. Old timestamps are pruned on the next attempt. Reset clears both tables.
* **Rule 16.** Five attempts in that window from the same browser ID and IP imply Review. Existing denial rules still take precedence. The browser ID is self-reported and shared networks can affect unrelated people. These thresholds are classroom examples. The network limit is temporary and does not label anyone fraudulent.
* **Access control.** Public visitors can submit signups. Only the administrator can read the records or change a decision. Test with a fresh private window. The original PDF predates these controls.

## What the numbers mean

The generator in train.py samples 20,000 synthetic rows with a fixed seed. The [BAF study](https://proceedings.neurips.cc/paper_files/paper/2022/hash/d9696563856bd350e4e7ac5e5812f23c-Abstract-Datasets_and_Benchmarks.html) informed the choice of signals. All distributions are teaching assumptions. No banking records are used. The 94.83% test accuracy in the guide measures the network alone on this generator.

The browser ID identifies a profile for this origin. A network address can be shared. Payment tokens and the phone checkbox are simulations. The model score is uncalibrated. The policy in app.py prioritizes denial over review and defaults to approval.

## Scope

Keep this demo on localhost. HTTP Basic authentication protects the dashboard, record reads, decisions and reset. Without TRIAL_ADMIN_PASSWORD these are disabled. Browsers may cache credentials, so close the private browser session after the demo. Basic authentication needs HTTPS outside localhost. Use fictional details. The app stores names and emails. Database files, trained models and virtual environments are excluded from Git.

The signup and dashboard scripts are in static/. Chart.js 4.4.7 is bundled under its [MIT license](static/Chart-LICENSE.md).

## Three live checks

Open [/demo](http://127.0.0.1:3000/demo) and choose **Run all three**. Each run uses a temporary in-memory database and the same signup function as /api. The test endpoint reports the inner signup response codes. The HTTP response for the whole report is 200.

| Test | Input | Expected result |
| --- | --- | --- |
| BFS | Ali A/1, Ahmed A/2, Hassan B/2 | Hassan connects to Ali through Ahmed. R17 requests review. |
| Rate limit | Six simultaneous attempts and one at +60 seconds | Five processed, then 429 with Retry-After 60, then 200. Only the demo clock advances. |
| HMAC | Browser A, A, B | First two 64-character values match. Third differs. |

For a manual test on the normal signup form, use fictional emails ali@example.com and ahmed@example.com in one profile with tokens 1 and 2, then hassan@example.com in a private window with token 2. Keep phone verified checked. In the authenticated local dashboard choose Hassan to inspect the path. The stored path reflects signup time. Shared IP alone creates no graph edge. Review does not override stronger denial rules.

Run `python -m unittest -v` for regression tests including unrelated accounts, key changes, rate expiry, and admin access. The model still has ten features. R17 is an additional reasoning rule.

The random 32-byte key is saved separately beside the database with suffix .hmac-key. Keep it private and back it up separately. Removing it breaks historical matching. Earlier SHA-256 identifiers cannot be converted without original inputs. Use a fresh demo database for consistent results. Names and email addresses remain visible to administrators. Use fictional data only. This classroom demo assumes a direct peer IP and needs trusted proxy configuration before wider deployment.
